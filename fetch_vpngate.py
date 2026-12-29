#!/usr/bin/env python3
"""Fetch JP/KR OpenVPN TCP nodes from VPN Gate:
1. Fast TCP pre-filter
2. Real end-to-end OpenVPN + HTTPS connectivity test via headless Mihomo core
3. IP purity / risk check via ipapi.is (ISP vs datacenter, abuser/VPN flags, abuser_score)
4. Pick top 4 cleanest & lowest-latency working nodes per country (JP & KR).
"""

import base64
import csv
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

API_URLS = [
    "https://www.vpngate.net/api/iphone/",
    "http://www.vpngate.net/api/iphone/",
]

TEST_URL = "https://www.gstatic.com/generate_204"
TEST_TIMEOUT_MS = 5000
TARGET_PER_COUNTRY = 4
CANDIDATE_LIMIT_PER_COUNTRY = 35

DATACENTER_KEYWORDS = (
    "amazon", "aws", "google", "gcp", "digitalocean", "vultr", "linode",
    "akamai", "oracle", "microsoft", "azure", "ovh", "hetzner", "alibaba",
    "aliyun", "tencent", "choopa", "m247", "datacamp", "cloudflare",
    "leaseweb", "contabo", "racknerd", "server", "hosting", "cloud",
)


def fetch_csv_text() -> str:
    headers = {"User-Agent": "Mozilla/5.0 (compatible; VPNGateFetcher/3.0)"}
    last_err = None
    for url in API_URLS:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except Exception as e:
            last_err = e
    raise RuntimeError(f"Failed to fetch VPN Gate CSV: {last_err}")


def extract_block(text: str, tag: str) -> str:
    m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", text, re.S | re.I)
    return m.group(1).strip() if m else ""


def parse_ovpn(b64_data: str):
    try:
        raw = base64.b64decode(b64_data).decode("utf-8", errors="ignore")
    except Exception:
        return None

    proto_m = re.search(r"^\s*proto\s+(\S+)", raw, re.M | re.I)
    proto = proto_m.group(1).lower() if proto_m else "tcp"
    if not proto.startswith("tcp"):
        return None

    remote_m = re.search(r"^\s*remote\s+(\S+)\s+(\d+)", raw, re.M | re.I)
    if not remote_m:
        return None
    server, port = remote_m.group(1), int(remote_m.group(2))

    cipher_m = re.search(r"^\s*cipher\s+(\S+)", raw, re.M | re.I)
    cipher = cipher_m.group(1) if cipher_m else "AES-128-CBC"

    auth_m = re.search(r"^\s*auth\s+(\S+)", raw, re.M | re.I)
    auth = auth_m.group(1) if auth_m else "SHA1"

    ca = extract_block(raw, "ca")
    cert = extract_block(raw, "cert")
    key = extract_block(raw, "key")
    if not (ca and cert and key):
        return None

    return {
        "server": server,
        "port": port,
        "cipher": cipher,
        "auth": auth,
        "ca": ca,
        "cert": cert,
        "key": key,
    }


def tcp_check(server: str, port: int, timeout: float = 2.5) -> bool:
    try:
        with socket.create_connection((server, port), timeout=timeout):
            return True
    except Exception:
        return False


def is_datacenter_hint(operator: str, hostname: str) -> bool:
    s = f"{operator} {hostname}".lower()
    return any(k in s for k in DATACENTER_KEYWORDS)


def gather_candidates(rows: list, country: str, max_candidates: int) -> list:
    candidates = []
    seen_ips = set()

    for row in rows:
        if len(row) < 15:
            continue
        if row[6].strip().upper() != country:
            continue
        ip = row[1].strip()
        if not ip or ip in seen_ips:
            continue

        ovpn = parse_ovpn(row[14].strip())
        if not ovpn:
            continue

        seen_ips.add(ip)
        try:
            score = int(row[2])
        except ValueError:
            score = 0
        hostname = re.sub(r"[^a-zA-Z0-9_-]", "", row[0].strip())[:18] or "node"
        operator = row[12].strip()
        dc_hint = is_datacenter_hint(operator, hostname)
        short_hash = hashlib.md5(f"{ovpn['server']}:{ovpn['port']}".encode()).hexdigest()[:4]
        candidates.append({
            "country": country,
            "hostname": hostname,
            "short_hash": short_hash,
            "temp_name": f"{country}-{hostname}-{short_hash}",
            "score": score,
            "dc_hint": dc_hint,
            **ovpn,
        })

    candidates.sort(key=lambda x: (x["dc_hint"], -x["score"]))

    pool = candidates[: max_candidates * 2]
    tcp_alive = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        fut_map = {ex.submit(tcp_check, c["server"], c["port"]): c for c in pool}
        for fut in as_completed(fut_map):
            c = fut_map[fut]
            if fut.result():
                tcp_alive.append(c)

    tcp_alive.sort(key=lambda x: (x["dc_hint"], -x["score"]))
    print(f"[{country}] Parsed={len(candidates)}, TCP-open={len(tcp_alive)}")
    return tcp_alive[:max_candidates]


def indent_block(text: str, spaces: int = 6) -> str:
    prefix = " " * spaces
    return "\n".join(prefix + line for line in text.splitlines())


def format_proxy_yaml(n: dict, name: str, include_dialer: bool) -> list:
    lines = [f'  - name: "{name}"']
    if include_dialer:
        lines.append("    dialer-proxy: 前置")
    lines.extend([
        "    type: openvpn",
        f'    server: {n["server"]}',
        f'    port: {n["port"]}',
        "    proto: tcp",
        "    udp: false",
        '    username: "vpn"',
        '    password: "vpn"',
        f'    cipher: {n["cipher"]}',
        f'    data-ciphers: [{n["cipher"]}]',
        f'    data-ciphers-fallback: {n["cipher"]}',
        f'    auth: {n["auth"]}',
        '    comp-lzo: "no"',
        "    ca: |",
        indent_block(n["ca"], 6),
        "    cert: |",
        indent_block(n["cert"], 6),
        "    key: |",
        indent_block(n["key"], 6),
    ])
    return lines


def test_delay_via_mihomo(api_base: str, proxy_name: str, timeout_ms: int):
    encoded = urllib.parse.quote(proxy_name, safe="")
    qs = urllib.parse.urlencode({"timeout": timeout_ms, "url": TEST_URL})
    url = f"{api_base}/proxies/{encoded}/delay?{qs}"
    try:
        with urllib.request.urlopen(url, timeout=(timeout_ms / 1000.0) + 3.0) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            delay = data.get("delay")
            if isinstance(delay, int) and delay > 0:
                return delay
    except Exception:
        return None
    return None


def real_mihomo_test(mihomo_bin: str, all_candidates: list) -> dict:
    tmpdir = tempfile.mkdtemp(prefix="mihomo_test_")
    cfg_path = os.path.join(tmpdir, "config.yaml")
    ctrl_port = 19090
    api_base = f"http://127.0.0.1:{ctrl_port}"

    cfg_lines = [
        "mixed-port: 17890",
        "allow-lan: false",
        "mode: rule",
        "log-level: error",
        f"external-controller: 127.0.0.1:{ctrl_port}",
        "proxies:",
    ]
    for c in all_candidates:
        cfg_lines.extend(format_proxy_yaml(c, c["temp_name"], include_dialer=False))
    cfg_lines.append("rules:")
    cfg_lines.append("  - MATCH,DIRECT")

    with open(cfg_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(cfg_lines) + "\n")

    proc = subprocess.Popen(
        [mihomo_bin, "-d", tmpdir, "-f", cfg_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )

    delays = {}
    try:
        ready = False
        for _ in range(30):
            try:
                with urllib.request.urlopen(f"{api_base}/version", timeout=1.0) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.3)

        if not ready:
            stderr_out = proc.stderr.read().decode("utf-8", errors="ignore") if proc.stderr else ""
            raise RuntimeError(f"Mihomo controller failed to start: {stderr_out[:500]}")

        with ThreadPoolExecutor(max_workers=8) as ex:
            fut_map = {
                ex.submit(test_delay_via_mihomo, api_base, c["temp_name"], TEST_TIMEOUT_MS): c
                for c in all_candidates
            }
            for fut in as_completed(fut_map):
                c = fut_map[fut]
                d = fut.result()
                if d is not None:
                    delays[c["temp_name"]] = d
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmpdir, ignore_errors=True)

    return delays


def parse_abuser_score(val) -> float | None:
    if not val:
        return None
    m = re.search(r"(\d+(?:\.\d+)?)", str(val))
    return float(m.group(1)) if m else None


def batch_check_ip_api(ips: list) -> dict:
    """Batch query up to 100 IPs in a single free request via ip-api.com."""
    result = {}
    if not ips:
        return result
    url = "http://ip-api.com/batch?fields=status,query,countryCode,isp,org,hosting,proxy,mobile"
    for i in range(0, len(ips), 100):
        chunk = ips[i : i + 100]
        payload = json.dumps(chunk).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Mozilla/5.0 (compatible; VPNGatePurity/2.0)",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                items = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict) and item.get("status") == "success":
                            result[item["query"]] = item
        except Exception as e:
            print(f"  [WARN] ip-api.com batch failed: {e}")
    return result


def check_ipapi_is(ip: str) -> dict | None:
    """Optional secondary risk-score check via ipapi.is (returns None if rate-limited)."""
    url = f"https://api.ipapi.is/?q={urllib.parse.quote(ip)}"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; VPNGatePurity/2.0)"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if isinstance(data, dict) and "error" not in data:
                return data
    except Exception:
        return None
    return None


def enrich_purity(passed_nodes: list) -> dict:
    purity_map = {}
    unique_ips = sorted({n["server"] for n in passed_nodes})
    print(f"Checking IP purity via ip-api.com batch for {len(unique_ips)} working nodes...")
    ipapi_batch = batch_check_ip_api(unique_ips)
    print(f"  ip-api.com returned purity data for {len(ipapi_batch)}/{len(unique_ips)} IPs")

    for ip in unique_ips:
        info = ipapi_batch.get(ip)
        if not info:
            purity_map[ip] = {
                "tier": 2,
                "risk_score": 0.5,
                "label": "Unk",
                "summary": "lookup-failed",
            }
            continue

        is_hosting = bool(info.get("hosting", False))
        is_proxy = bool(info.get("proxy", False))
        is_mobile = bool(info.get("mobile", False))
        isp = str(info.get("isp") or info.get("org") or "")[:28]

        # Tier 0: true residential/mobile, NOT hosting, NOT flagged as proxy/VPN
        # Tier 1: true residential/mobile (NOT hosting), but flagged as proxy/VPN
        # Tier 3: datacenter / hosting
        if not is_hosting and not is_proxy:
            tier = 0
            label = "Clean"
            risk_score = 0.001 if not is_mobile else 0.0005
        elif not is_hosting and is_proxy:
            tier = 1
            label = "Res"
            risk_score = 0.02
        else:
            tier = 3
            label = "DC"
            risk_score = 0.8

        flags = []
        if is_mobile:
            flags.append("Mobile")
        elif not is_hosting:
            flags.append("ISP")
        else:
            flags.append("Hosting/DC")
        if is_proxy:
            flags.append("ProxyFlag")
        else:
            flags.append("NoProxyFlag")

        purity_map[ip] = {
            "tier": tier,
            "risk_score": risk_score,
            "label": label,
            "summary": f"tier={tier} {','.join(flags)} isp='{isp}'",
        }

    # Optional secondary enrichment on top clean candidates via ipapi.is (gentle serial probe)
    clean_ips = [ip for ip, p in purity_map.items() if p["tier"] <= 1][:10]
    enriched = 0
    for ip in clean_ips:
        d2 = check_ipapi_is(ip)
        if not d2:
            break  # Stop immediately if rate-limited
        enriched += 1
        asn_obj = d2.get("asn") if isinstance(d2.get("asn"), dict) else {}
        comp_obj = d2.get("company") if isinstance(d2.get("company"), dict) else {}
        s1 = parse_abuser_score(comp_obj.get("abuser_score"))
        s2 = parse_abuser_score(asn_obj.get("abuser_score"))
        scores = [s for s in (s1, s2) if s is not None]
        if scores:
            purity_map[ip]["risk_score"] = max(scores)
        if d2.get("is_datacenter"):
            purity_map[ip]["tier"] = 3
            purity_map[ip]["label"] = "DC"
        elif d2.get("is_abuser") or d2.get("is_tor"):
            purity_map[ip]["tier"] = max(purity_map[ip]["tier"], 2)
            purity_map[ip]["label"] = "Risk"
        purity_map[ip]["summary"] += f" ipapi_score={purity_map[ip]['risk_score']:.4f}"
        time.sleep(0.25)

    if enriched:
        print(f"  ipapi.is secondary check enriched {enriched} IPs")
    return purity_map


def select_verified(candidates: list, delays: dict, purity_map: dict, country: str, limit: int) -> list:
    passed = []
    for c in candidates:
        d = delays.get(c["temp_name"])
        if d is not None:
            p = purity_map.get(c["server"], {"tier": 2, "risk_score": 0.5, "label": "Unk", "summary": "n/a"})
            passed.append({**c, "delay": d, "purity": p})

    # Rank strictly by: cleanest purity tier -> lowest abuser_score -> lowest real E2E delay
    passed.sort(key=lambda x: (x["purity"]["tier"], round(x["purity"]["risk_score"], 4), x["delay"]))
    selected = passed[:limit]

    result = []
    for idx, n in enumerate(selected, 1):
        label = n["purity"]["label"]
        name = f"{country}-{idx:02d}-{label}-{n['hostname']}-{n['short_hash']}"
        print(f"  [SELECTED] {name} ({n['server']}:{n['port']}) delay={n['delay']}ms | {n['purity']['summary']}")
        result.append({"name": name, **n})
    return result


def dump_provider_yaml(nodes: list, title: str) -> str:
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# {title}",
        f"# Updated: {now} | Verified Clean & Working Nodes: {len(nodes)}",
        "proxies:",
    ]
    for n in nodes:
        lines.extend(format_proxy_yaml(n, n["name"], include_dialer=True))
    return "\n".join(lines) + "\n"


def main():
    mihomo_bin = os.environ.get("MIHOMO_BIN") or shutil.which("mihomo")
    if not mihomo_bin or not os.path.exists(mihomo_bin):
        print("Error: MIHOMO_BIN not found; real E2E OpenVPN testing requires mihomo binary.", file=sys.stderr)
        sys.exit(1)

    csv_text = fetch_csv_text()
    clean_lines = [
        line for line in csv_text.splitlines()
        if line and not line.startswith("*") and not line.startswith("#")
    ]
    rows = list(csv.reader(io.StringIO("\n".join(clean_lines))))

    jp_cands = gather_candidates(rows, "JP", CANDIDATE_LIMIT_PER_COUNTRY)
    kr_cands = gather_candidates(rows, "KR", CANDIDATE_LIMIT_PER_COUNTRY)

    all_cands = jp_cands + kr_cands
    if not all_cands:
        print("Error: No JP/KR TCP OpenVPN candidates found.", file=sys.stderr)
        sys.exit(1)

    print(f"Running real Mihomo OpenVPN E2E tests on {len(all_cands)} candidates...")
    delays = real_mihomo_test(mihomo_bin, all_cands)

    passed_all = [c for c in all_cands if c["temp_name"] in delays]
    print(f"E2E passed total: {len(passed_all)}/{len(all_cands)}")
    if not passed_all:
        print("Error: 0 nodes passed real E2E test; keeping previous YAML files.", file=sys.stderr)
        sys.exit(1)

    purity_map = enrich_purity(passed_all)

    jp_nodes = select_verified(jp_cands, delays, purity_map, "JP", TARGET_PER_COUNTRY)
    kr_nodes = select_verified(kr_cands, delays, purity_map, "KR", TARGET_PER_COUNTRY)

    print(f"Final selected: JP={len(jp_nodes)}/{TARGET_PER_COUNTRY}, KR={len(kr_nodes)}/{TARGET_PER_COUNTRY}")

    outputs = {}
    if jp_nodes:
        jp_yaml = dump_provider_yaml(jp_nodes, "VPN Gate JP OpenVPN Pool (Top 4 Clean & Verified)")
        outputs["vpngate-jp.yaml"] = jp_yaml
        outputs["vpngate-jp-lite.yaml"] = jp_yaml
    if kr_nodes:
        kr_yaml = dump_provider_yaml(kr_nodes, "VPN Gate KR OpenVPN Pool (Top 4 Clean & Verified)")
        outputs["vpngate-kr.yaml"] = kr_yaml
        outputs["vpngate-kr-lite.yaml"] = kr_yaml

    for filename, content in outputs.items():
        with open(filename, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        print(f"Wrote {filename}")


if __name__ == "__main__":
    main()
