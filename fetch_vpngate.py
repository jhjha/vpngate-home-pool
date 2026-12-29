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


def check_ip_purity(ip: str) -> dict:
    """Query ipapi.is for residential/ISP status, VPN/proxy/abuser flags, and abuser_score."""
    url = f"https://api.ipapi.is/?q={urllib.parse.quote(ip)}"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; VPNGatePurity/1.0)"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception:
        return {
            "checked": False,
            "tier": 2,
            "risk_score": 0.5,
            "label": "Unk",
            "summary": "lookup-failed",
        }

    if not isinstance(data, dict) or "error" in data:
        return {
            "checked": False,
            "tier": 2,
            "risk_score": 0.5,
            "label": "Unk",
            "summary": str(data.get("error") if isinstance(data, dict) else data)[:40],
        }

    is_dc = bool(data.get("is_datacenter", False))
    is_tor = bool(data.get("is_tor", False))
    is_abuser = bool(data.get("is_abuser", False))
    is_vpn = bool(data.get("is_vpn", False))
    is_proxy = bool(data.get("is_proxy", False))

    asn_obj = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    comp_obj = data.get("company") if isinstance(data.get("company"), dict) else {}

    asn_type = str(asn_obj.get("type") or "").lower()
    comp_type = str(comp_obj.get("type") or "").lower()
    is_isp = (asn_type == "isp") or (comp_type == "isp")

    s1 = parse_abuser_score(comp_obj.get("abuser_score"))
    s2 = parse_abuser_score(asn_obj.get("abuser_score"))
    scores = [s for s in (s1, s2) if s is not None]
    risk_score = max(scores) if scores else 0.05

    # Purity tier (lower is cleaner)
    if not is_dc and not is_tor and not is_abuser and not is_vpn and not is_proxy and is_isp:
        tier = 0
    elif not is_dc and not is_tor and not is_abuser and is_isp:
        tier = 1
    elif not is_dc and not is_tor and not is_abuser:
        tier = 2
    else:
        tier = 3

    if is_dc:
        label = "DC"
    elif is_abuser or is_tor:
        label = "Risk"
    elif risk_score <= 0.0025:
        label = "VLow"
    elif risk_score <= 0.01:
        label = "Low"
    elif risk_score <= 0.05:
        label = "Med"
    else:
        label = "High"

    flags = []
    if is_isp:
        flags.append("ISP")
    if is_dc:
        flags.append("DC")
    if is_vpn:
        flags.append("VPN")
    if is_proxy:
        flags.append("Proxy")
    if is_abuser:
        flags.append("Abuser")
    if not flags:
        flags.append(asn_type or comp_type or "other")

    summary = f"tier={tier} {','.join(flags)} score={risk_score:.4f} ({label})"
    return {
        "checked": True,
        "tier": tier,
        "risk_score": risk_score,
        "label": label,
        "summary": summary,
    }


def enrich_purity(passed_nodes: list) -> dict:
    purity_map = {}
    unique_ips = sorted({n["server"] for n in passed_nodes})
    print(f"Checking IP purity via ipapi.is for {len(unique_ips)} working nodes...")
    with ThreadPoolExecutor(max_workers=4) as ex:
        fut_map = {ex.submit(check_ip_purity, ip): ip for ip in unique_ips}
        for fut in as_completed(fut_map):
            ip = fut_map[fut]
            purity_map[ip] = fut.result()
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
