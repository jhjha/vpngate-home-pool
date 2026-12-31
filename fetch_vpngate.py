#!/usr/bin/env python3
"""Fetch JP/KR OpenVPN TCP nodes from VPN Gate with Sticky Slot Retention:
1. Load previous slots & 24h dirty-node blacklist from state.json.
2. Fetch CSV over HTTPS-only endpoints with truncation/integrity validation.
3. Pre-filter candidates (skip SoftEther AS36599 & active blacklist; demote public-vpn relays).
4. Re-test existing slots + fresh candidates via headless Mihomo (real OpenVPN E2E, <= 3500ms).
5. Post-connect Geo Gate: probe real exit IP, real country, and optional IPPure score THROUGH
   each working Mihomo tunnel, rejecting country mismatches & non-residential exits.
6. Multi-source purity check on real exit IP (ip-api.com + IPPure + ipapi.is + ip2location.io).
7. Keep healthy verified Clean slots in exact slot/name; fill dead/dirty slots with cleanest
   personal residential nodes first; persist atomically to state.json, dashboard.json, YAML & README.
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

# HTTPS-only endpoints (no plaintext HTTP fallback to prevent MITM poisoning of OpenVPN configs)
API_URLS = [
    "https://www.vpngate.net/api/iphone/",
    "https://www.vpngate.jp/api/iphone/",
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
]

TEST_URL = "https://www.gstatic.com/generate_204"
TEST_TIMEOUT_MS = 4500
MAX_ACCEPTABLE_DELAY_MS = 3500
EXIT_PROBE_TIMEOUT_SEC = 8.0
IPPURE_PROBE_TIMEOUT_SEC = 5.0
EXIT_PROBE_BASE_PORT = 22000
OLD_SLOT_EXTRA_RETRIES = 1
OLD_SLOT_RETRY_TIMEOUT_MS = 4500
OLD_SLOT_RETRY_WAIT_SEC = 2.0
MAX_CLEAN_ABUSER_SCORE = 0.05
MAX_IPPURE_FRAUD_SCORE = 35
BLACKLIST_TTL_SEC = 24 * 3600
TARGET_PER_COUNTRY = 4
CANDIDATE_LIMIT_PER_COUNTRY = 45
STATE_FILE = "state.json"

# SoftEther official VPN Gate operator space (AS36599) — NOT genuine consumer home broadband
SOFTETHER_PREFIXES = ("219.100.37.",)
SOFTETHER_ASNS = ("AS36599",)

EXPECT_COUNTRY_CODES = {
    "JP": {"JP"},
    "KR": {"KR"},
}

DATACENTER_KEYWORDS = (
    "amazon", "aws", "google", "gcp", "digitalocean", "vultr", "linode",
    "akamai", "oracle", "microsoft", "azure", "ovh", "hetzner", "alibaba",
    "aliyun", "tencent", "choopa", "m247", "datacamp", "cloudflare",
    "leaseweb", "contabo", "racknerd", "server", "hosting", "cloud",
)

CST = datetime.timezone(datetime.timedelta(hours=8))


def today_cst_str() -> str:
    return datetime.datetime.now(CST).strftime("%Y-%m-%d")


def now_cst_str() -> str:
    return datetime.datetime.now(CST).strftime("%Y-%m-%d %H:%M CST")


def sanitize_text(val: str, max_len: int = 36) -> str:
    """Strip control chars, line breaks, and YAML/Markdown-breaking chars from untrusted text."""
    s = re.sub(r"[\x00-\x1f\x7f\r\n\t]+", " ", str(val or ""))
    s = re.sub(r'["\'`\\|]', "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def atomic_write_text(path: str, content: str) -> None:
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    os.replace(tmp_path, path)


def validate_csv_text(raw: str) -> list:
    """Validate VPN Gate CSV completeness to reject truncated downloads before touching live slots."""
    lines = [ln.strip() for ln in str(raw or "").splitlines() if ln.strip()]
    if not lines:
        raise ValueError("empty CSV response")
    if lines[0] == "*vpn_servers" and lines[-1] != "*":
        raise ValueError("truncated CSV (missing closing '*' marker)")
    body = [ln for ln in lines if not ln.startswith("*")]
    if not body:
        raise ValueError("CSV contains no header/data rows")
    header_line = body[0].lstrip("#")
    header_cols = next(csv.reader([header_line]), [])
    required = {"HostName", "IP", "CountryShort", "OpenVPN_ConfigData_Base64"}
    if not required.issubset(set(header_cols)):
        raise ValueError(f"missing required CSV columns: {required - set(header_cols)}")
    data_lines = [ln for ln in body[1:] if not ln.startswith("#")]
    rows = [r for r in csv.reader(io.StringIO("\n".join(data_lines))) if len(r) >= 15]
    if len(rows) < 10:
        raise ValueError(f"too few valid CSV rows ({len(rows)})")
    return rows


def fetch_csv_rows() -> list:
    headers = {"User-Agent": "Mozilla/5.0 (compatible; VPNGateFetcher/5.0)"}
    last_err = None
    for url in API_URLS:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            rows = validate_csv_text(raw)
            print(f"[CSV] Loaded {len(rows)} validated rows from {url}")
            return rows
        except Exception as e:
            print(f"  [WARN] CSV source failed ({url}): {e}")
            last_err = e
    raise RuntimeError(f"Failed to fetch valid VPN Gate CSV from all HTTPS sources: {last_err}")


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


def parse_existing_yaml_nodes(filepath: str, country: str) -> list:
    """Bootstrap previous slots from an existing provider YAML when state.json doesn't exist yet."""
    if not os.path.exists(filepath):
        return []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()

    blocks = re.split(r"(?m)^  - name:\s*", text)[1:]
    today = today_cst_str()
    nodes = []
    for idx, blk in enumerate(blocks[:TARGET_PER_COUNTRY], 1):
        lines = blk.splitlines()
        name = lines[0].strip().strip('"').strip("'")
        full = "  - name: " + blk

        def get_field(key: str, default: str = "") -> str:
            m = re.search(rf"(?m)^\s+{key}:\s*(\S+)", full)
            return m.group(1).strip().strip('"').strip("'") if m else default

        def get_pem(key: str) -> str:
            m = re.search(rf"(?ms)^\s+{key}:\s*\|\n((?:      .*\n?)+)", full)
            if not m:
                return ""
            return "\n".join(l[6:] if l.startswith("      ") else l.strip() for l in m.group(1).splitlines()).strip()

        server = get_field("server")
        port_s = get_field("port")
        ca, cert, key_pem = get_pem("ca"), get_pem("cert"), get_pem("key")
        if not (server and port_s.isdigit() and ca and cert and key_pem):
            continue

        short_hash = hashlib.md5(f"{server}:{port_s}".encode()).hexdigest()[:4]
        nodes.append({
            "slot": idx,
            "country": country,
            "name": name,
            "server": server,
            "port": int(port_s),
            "cipher": get_field("cipher", "AES-128-CBC"),
            "auth": get_field("auth", "SHA1"),
            "ca": ca,
            "cert": cert,
            "key": key_pem,
            "hostname": name,
            "short_hash": short_hash,
            "first_seen": today,
            "last_checked": today,
            "consecutive_days": 1,
            "label": "Clean",
            "isp": "",
        })
    return nodes


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict) and "slots" in data:
                    return data
        except Exception as e:
            print(f"[WARN] Failed to load {STATE_FILE}: {e}")

    # Bootstrap from existing YAML files if present
    slots = {
        "JP": parse_existing_yaml_nodes("vpngate-jp.yaml", "JP"),
        "KR": parse_existing_yaml_nodes("vpngate-kr.yaml", "KR"),
    }
    print(f"[Bootstrap] Loaded existing YAML slots: JP={len(slots['JP'])}, KR={len(slots['KR'])}")
    return {"slots": slots}


def tcp_check(server: str, port: int, timeout: float = 2.5) -> bool:
    try:
        with socket.create_connection((server, port), timeout=timeout):
            return True
    except Exception:
        return False


def is_datacenter_hint(operator: str, hostname: str) -> bool:
    s = f"{operator} {hostname}".lower()
    return any(k in s for k in DATACENTER_KEYWORDS)


def is_public_relay_hint(hostname: str) -> bool:
    return str(hostname or "").lower().startswith("public-vpn")


def prune_blacklist(raw_bl, now_ts: int) -> dict:
    if not isinstance(raw_bl, dict):
        return {}
    active = {}
    for ep, meta in raw_bl.items():
        if isinstance(meta, dict) and isinstance(meta.get("until"), (int, float)) and meta["until"] > now_ts:
            active[str(ep)] = {
                "until": int(meta["until"]),
                "reason": sanitize_text(meta.get("reason", ""), 48),
            }
    return active


def is_softether_ip(ip: str) -> bool:
    return bool(ip) and any(ip.startswith(prefix) for prefix in SOFTETHER_PREFIXES)


def is_softether_entity(ip: str, asn_str: str = "", isp_str: str = "", org_str: str = "") -> bool:
    if is_softether_ip(ip):
        return True
    asn_u = str(asn_str or "").upper()
    if any(a in asn_u for a in SOFTETHER_ASNS):
        return True
    combined = f"{isp_str or ''} {org_str or ''}".lower()
    return "softether" in combined


def gather_candidates(
    rows: list,
    country: str,
    max_candidates: int,
    exclude_ips: set,
    blacklist: dict | None = None,
) -> list:
    candidates = []
    seen_ips = set(exclude_ips)
    bl = blacklist or {}
    skipped_softether = 0
    skipped_blacklist = 0

    for row in rows:
        if len(row) < 15:
            continue
        if row[6].strip().upper() != country:
            continue
        ip = row[1].strip()
        if not ip or ip in seen_ips:
            continue
        if is_softether_ip(ip):
            skipped_softether += 1
            continue

        ovpn = parse_ovpn(row[14].strip())
        if not ovpn:
            continue
        if is_softether_ip(ovpn["server"]):
            skipped_softether += 1
            continue
        ep_key = f"{ovpn['server']}:{ovpn['port']}"
        if ep_key in bl:
            skipped_blacklist += 1
            continue

        seen_ips.add(ip)
        try:
            score = int(row[2])
        except ValueError:
            score = 0
        hostname = re.sub(r"[^a-zA-Z0-9_-]", "", row[0].strip())[:18] or "node"
        operator = sanitize_text(row[12].strip(), 60)
        dc_hint = is_datacenter_hint(operator, hostname)
        public_hint = is_public_relay_hint(hostname)
        short_hash = hashlib.md5(ep_key.encode()).hexdigest()[:4]
        candidates.append({
            "country": country,
            "hostname": hostname,
            "short_hash": short_hash,
            "temp_name": f"NEW-{country}-{hostname}-{short_hash}",
            "score": score,
            "dc_hint": dc_hint,
            "public_hint": public_hint,
            **ovpn,
        })

    # Genuine personal residential hosts first; demote public-vpn shared relays & datacenter hints
    candidates.sort(key=lambda x: (x["dc_hint"], x["public_hint"], -x["score"]))

    pool = candidates[: max_candidates * 2]
    tcp_alive = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        fut_map = {ex.submit(tcp_check, c["server"], c["port"]): c for c in pool}
        for fut in as_completed(fut_map):
            c = fut_map[fut]
            if fut.result():
                tcp_alive.append(c)

    tcp_alive.sort(key=lambda x: (x["dc_hint"], x["public_hint"], -x["score"]))
    print(
        f"[{country}] Fresh parsed={len(candidates)}, skipped_softether={skipped_softether}, "
        f"skipped_blacklist={skipped_blacklist}, TCP-open={len(tcp_alive)}"
    )
    return tcp_alive[:max_candidates]


def indent_block(text: str, spaces: int = 6) -> str:
    prefix = " " * spaces
    return "\n".join(prefix + line for line in text.splitlines())


def format_proxy_yaml(n: dict, name: str, include_dialer: bool) -> list:
    safe_name = sanitize_text(name, 64) or "vpngate-node"
    lines = [f'  - name: "{safe_name}"']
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


def real_mihomo_test(mihomo_bin: str, test_items: list) -> dict:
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
    for c in test_items:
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
                for c in test_items
            }
            for fut in as_completed(fut_map):
                c = fut_map[fut]
                d = fut.result()
                if d is not None:
                    delays[c["temp_name"]] = d

        # Give timed-out or slow (> MAX_ACCEPTABLE_DELAY_MS) OLD sticky slots one retry
        # to filter brief jitter while enforcing the 3500ms health threshold.
        retry_old = [
            c for c in test_items
            if str(c.get("temp_name", "")).startswith("OLD-")
            and (c["temp_name"] not in delays or delays[c["temp_name"]] > MAX_ACCEPTABLE_DELAY_MS)
        ]
        for retry_idx in range(1, OLD_SLOT_EXTRA_RETRIES + 1):
            if not retry_old:
                break
            total_attempts = 1 + OLD_SLOT_EXTRA_RETRIES
            attempt_no = 1 + retry_idx
            print(
                f"  [Sticky Retry {retry_idx}/{OLD_SLOT_EXTRA_RETRIES}] "
                f"Waiting {OLD_SLOT_RETRY_WAIT_SEC}s before re-testing {len(retry_old)} old slot(s) "
                f"(timeout={OLD_SLOT_RETRY_TIMEOUT_MS}ms, max_ok={MAX_ACCEPTABLE_DELAY_MS}ms)..."
            )
            time.sleep(OLD_SLOT_RETRY_WAIT_SEC)
            with ThreadPoolExecutor(max_workers=4) as ex:
                fut_map = {
                    ex.submit(test_delay_via_mihomo, api_base, c["temp_name"], OLD_SLOT_RETRY_TIMEOUT_MS): c
                    for c in retry_old
                }
                for fut in as_completed(fut_map):
                    c = fut_map[fut]
                    tname = c["temp_name"]
                    d = fut.result()
                    if d is not None:
                        prev_d = delays.get(tname)
                        best_d = d if prev_d is None else min(prev_d, d)
                        delays[tname] = best_d
                        if best_d <= MAX_ACCEPTABLE_DELAY_MS:
                            print(
                                f"  [RETRY-RESCUED] {tname} recovered on attempt "
                                f"{attempt_no}/{total_attempts} (delay={best_d}ms)"
                            )
                        else:
                            print(
                                f"  [RETRY-SLOW] {tname} still slow on attempt "
                                f"{attempt_no}/{total_attempts} (delay={best_d}ms > {MAX_ACCEPTABLE_DELAY_MS}ms)"
                            )
            retry_old = [
                c for c in retry_old
                if c["temp_name"] not in delays or delays[c["temp_name"]] > MAX_ACCEPTABLE_DELAY_MS
            ]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmpdir, ignore_errors=True)

    return delays


def probe_ippure_via_opener(opener) -> tuple[bool | None, int | None]:
    """Best-effort clean JSON check via tunnel to my.ippure.com/v1/info; degrades gracefully on 403/timeout."""
    try:
        req = urllib.request.Request(
            "https://my.ippure.com/v1/info",
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; VPNGateGeoGate/1.0)",
                "Accept": "application/json",
            },
        )
        with opener.open(req, timeout=IPPURE_PROBE_TIMEOUT_SEC) as resp:
            if resp.status != 200:
                return None, None
            raw = resp.read().decode("utf-8", errors="ignore").strip()
            if not raw.startswith("{"):
                return None, None
            data = json.loads(raw)
            if not isinstance(data, dict):
                return None, None
            is_res = data.get("isResidential") if isinstance(data.get("isResidential"), bool) else None
            fraud_raw = data.get("fraudScore")
            fraud_score = int(round(float(fraud_raw))) if isinstance(fraud_raw, (int, float)) else None
            return is_res, fraud_score
    except Exception:
        return None, None


def probe_single_exit(port: int, is_old: bool) -> dict | None:
    proxy_url = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    attempts = 2 if is_old else 1
    headers = {"User-Agent": "Mozilla/5.0 (compatible; VPNGateGeoGate/1.0)"}

    for attempt in range(attempts):
        base_res = None
        # Primary: ip-api.com over HTTP via tunnel (returns real exit IP + country + ISP/ASN/hosting)
        try:
            req = urllib.request.Request(
                "http://ip-api.com/json/?fields=status,query,countryCode,isp,org,as,hosting,proxy,mobile",
                headers=headers,
            )
            with opener.open(req, timeout=EXIT_PROBE_TIMEOUT_SEC) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if isinstance(data, dict) and data.get("status") == "success" and data.get("query"):
                    cc = str(data.get("countryCode") or "").strip().upper()
                    base_res = {
                        "exit_ip": str(data["query"]).strip(),
                        "exit_cc": cc,
                        "ip_api": data,
                        "source": "ip-api",
                    }
        except Exception:
            pass

        # Fallback: ipinfo.io over HTTPS via tunnel (returns real exit IP + country)
        if base_res is None:
            try:
                req = urllib.request.Request("https://ipinfo.io/json", headers=headers)
                with opener.open(req, timeout=EXIT_PROBE_TIMEOUT_SEC) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    if isinstance(data, dict) and data.get("ip"):
                        cc = str(data.get("country") or "").strip().upper()
                        base_res = {
                            "exit_ip": str(data["ip"]).strip(),
                            "exit_cc": cc,
                            "ip_api": None,
                            "source": "ipinfo",
                        }
            except Exception:
                pass

        if base_res is not None:
            is_res, fraud_score = probe_ippure_via_opener(opener)
            base_res["ippure_res"] = is_res
            base_res["ippure_score"] = fraud_score
            return base_res

        if attempt + 1 < attempts:
            time.sleep(1.5)

    return None


def probe_real_exits_via_mihomo(mihomo_bin: str, passed_items: list) -> dict:
    """Post-connect Geo Gate: open one local HTTP listener per working proxy and probe real exit IP & country."""
    if not passed_items:
        return {}

    tmpdir = tempfile.mkdtemp(prefix="mihomo_geogate_")
    cfg_path = os.path.join(tmpdir, "config.yaml")
    ctrl_port = 19091
    api_base = f"http://127.0.0.1:{ctrl_port}"

    cfg_lines = [
        "allow-lan: false",
        "mode: rule",
        "log-level: error",
        f"external-controller: 127.0.0.1:{ctrl_port}",
        "listeners:",
    ]
    port_map = {}
    for idx, c in enumerate(passed_items):
        p = EXIT_PROBE_BASE_PORT + idx
        port_map[c["temp_name"]] = p
        cfg_lines.extend([
            f'  - name: "probe-{idx}"',
            "    type: http",
            f"    port: {p}",
            "    listen: 127.0.0.1",
            f'    proxy: "{c["temp_name"]}"',
        ])

    cfg_lines.append("proxies:")
    for c in passed_items:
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

    probes = {}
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
            raise RuntimeError(f"Mihomo geo-gate controller failed to start: {stderr_out[:500]}")

        with ThreadPoolExecutor(max_workers=8) as ex:
            fut_map = {
                ex.submit(
                    probe_single_exit,
                    port_map[c["temp_name"]],
                    str(c.get("temp_name", "")).startswith("OLD-"),
                ): c
                for c in passed_items
            }
            for fut in as_completed(fut_map):
                c = fut_map[fut]
                res = fut.result()
                if res:
                    probes[c["temp_name"]] = res
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmpdir, ignore_errors=True)

    return probes


def parse_abuser_score(val) -> float | None:
    if not val:
        return None
    m = re.search(r"(\d+(?:\.\d+)?)", str(val))
    return float(m.group(1)) if m else None


def batch_check_ip_api(ips: list) -> dict:
    result = {}
    if not ips:
        return result
    url = "http://ip-api.com/batch?fields=status,query,countryCode,isp,org,as,hosting,proxy,mobile"
    for i in range(0, len(ips), 100):
        chunk = ips[i : i + 100]
        payload = json.dumps(chunk).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Mozilla/5.0 (compatible; VPNGatePurity/3.0)",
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


def check_ipapi_is(ip: str):
    url = f"https://api.ipapi.is/?q={urllib.parse.quote(ip)}"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; VPNGatePurity/3.0)"})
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


def check_ip2location_io(ip: str):
    """Official free JSON lookup (1,000 req/day) to cross-check is_proxy & ASN."""
    url = f"https://api.ip2location.io/?ip={urllib.parse.quote(ip)}"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; VPNGatePurity/5.0)"})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if isinstance(data, dict) and "error" not in data and data.get("ip"):
                return data
    except Exception:
        return None
    return None


def enrich_purity(
    passed_items: list,
    exit_probes: dict,
    priority_ips: set | None = None,
    delays: dict | None = None,
) -> tuple[dict, bool]:
    purity_map = {}
    priority_set = set(priority_ips or set())
    ip_best_delay = {}
    ipapi_data = {}
    ippure_by_ip = {}
    ips_needing_batch = set()
    all_target_ips = set()

    for n in passed_items:
        tname = n.get("temp_name")
        probe = exit_probes.get(tname)
        target_ip = probe["exit_ip"] if probe and probe.get("exit_ip") else n["server"]
        all_target_ips.add(target_ip)
        if n["server"] in priority_set or str(tname or "").startswith("OLD-"):
            priority_set.add(target_ip)
        d = (delays or {}).get(tname)
        if d is not None:
            if target_ip not in ip_best_delay or d < ip_best_delay[target_ip]:
                ip_best_delay[target_ip] = d
        if probe:
            if isinstance(probe.get("ip_api"), dict):
                ipapi_data[target_ip] = probe["ip_api"]
            else:
                ips_needing_batch.add(target_ip)
            if probe.get("ippure_score") is not None or probe.get("ippure_res") is not None:
                ippure_by_ip[target_ip] = (probe.get("ippure_res"), probe.get("ippure_score"))
        else:
            ips_needing_batch.add(target_ip)

    unique_ips = sorted(all_target_ips)
    missing_ips = sorted(ip for ip in ips_needing_batch if ip not in ipapi_data)
    print(
        f"Checking real exit IP purity for {len(unique_ips)} working nodes "
        f"(direct via tunnel={len(ipapi_data)}, batch fallback={len(missing_ips)}, "
        f"IPPure responded={len(ippure_by_ip)})..."
    )
    if missing_ips:
        batch_res = batch_check_ip_api(missing_ips)
        ipapi_data.update(batch_res)
        print(f"  ip-api.com batch filled {len(batch_res)}/{len(missing_ips)} remaining IPs")
    purity_service_ok = len(ipapi_data) > 0

    for ip in unique_ips:
        info = ipapi_data.get(ip)
        ippure_res, ippure_score = ippure_by_ip.get(ip, (None, None))
        if not info:
            if is_softether_ip(ip):
                purity_map[ip] = {
                    "tier": 3,
                    "risk_score": 0.85,
                    "label": "SoftEther",
                    "isp": "SoftEther (AS36599)",
                    "ippure_res": ippure_res,
                    "ippure_score": ippure_score,
                    "summary": "tier=3 SoftEther (prefix)",
                }
            else:
                purity_map[ip] = {
                    "tier": 2,
                    "risk_score": 0.5,
                    "label": "Unk",
                    "isp": "Unknown",
                    "ippure_res": ippure_res,
                    "ippure_score": ippure_score,
                    "summary": "lookup-failed",
                }
            continue

        is_hosting = bool(info.get("hosting", False))
        is_proxy = bool(info.get("proxy", False))
        is_mobile = bool(info.get("mobile", False))
        isp = sanitize_text(info.get("isp") or info.get("org") or "Unknown", 32) or "Unknown"
        org = sanitize_text(info.get("org") or "", 48)
        as_str = sanitize_text(info.get("as") or "", 48)

        if is_softether_entity(ip, as_str, isp, org):
            tier = 3
            label = "SoftEther"
            risk_score = 0.85
        elif not is_hosting and not is_proxy:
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

        # Apply IPPure residential & fraudScore gate when IPPure returned data
        if tier < 3:
            if ippure_res is False:
                tier = 3
                label = "Risk"
                risk_score = max(risk_score, 0.75)
            elif ippure_score is not None and ippure_score > MAX_IPPURE_FRAUD_SCORE:
                tier = 3
                label = "Risk"
                risk_score = max(risk_score, round(ippure_score / 100.0, 4))

        ippure_note = (
            f" ippure={ippure_score}%({'Res' if ippure_res else 'NonRes' if ippure_res is False else '?'})"
            if ippure_score is not None or ippure_res is not None
            else ""
        )
        purity_map[ip] = {
            "tier": tier,
            "risk_score": risk_score,
            "label": label,
            "isp": isp,
            "asn": as_str,
            "ippure_res": ippure_res,
            "ippure_score": ippure_score,
            "summary": f"tier={tier} {label} isp='{isp}'{ippure_note}",
        }

    # Secondary enrichment via ipapi.is + ip2location.io: ALWAYS cover all existing slot exit IPs first,
    # then top fastest fresh tier<=1 candidates (up to 14 fresh IPs).
    old_clean_ips = [ip for ip in unique_ips if ip in priority_set and purity_map[ip]["tier"] <= 1]
    fresh_clean_ips = sorted(
        [ip for ip in unique_ips if ip not in priority_set and purity_map[ip]["tier"] <= 1],
        key=lambda ip: (purity_map[ip]["tier"], ip_best_delay.get(ip, 99999)),
    )[:14]
    clean_ips = old_clean_ips + fresh_clean_ips

    enriched = 0
    for ip in clean_ips:
        d2 = check_ipapi_is(ip)
        if not d2:
            break
        enriched += 1
        asn_obj = d2.get("asn") if isinstance(d2.get("asn"), dict) else {}
        comp_obj = d2.get("company") if isinstance(d2.get("company"), dict) else {}
        asn_num = f"AS{asn_obj.get('asn')}" if asn_obj.get("asn") else ""
        asn_org = str(asn_obj.get("org") or "")
        comp_name = str(comp_obj.get("name") or "")
        s1 = parse_abuser_score(comp_obj.get("abuser_score"))
        s2 = parse_abuser_score(asn_obj.get("abuser_score"))
        scores = [s for s in (s1, s2) if s is not None]
        if scores:
            purity_map[ip]["risk_score"] = max(scores)
        if is_softether_entity(ip, asn_num, asn_org, comp_name):
            purity_map[ip]["tier"] = 3
            purity_map[ip]["label"] = "SoftEther"
            purity_map[ip]["risk_score"] = 0.85
        elif d2.get("is_datacenter"):
            purity_map[ip]["tier"] = 3
            purity_map[ip]["label"] = "DC"
        elif d2.get("is_abuser") or d2.get("is_tor") or purity_map[ip]["risk_score"] >= MAX_CLEAN_ABUSER_SCORE:
            purity_map[ip]["tier"] = 3
            purity_map[ip]["label"] = "Risk"
        purity_map[ip]["summary"] += f" score={purity_map[ip]['risk_score']:.4f}"
        time.sleep(0.25)

    if enriched:
        print(f"  ipapi.is secondary check enriched {enriched} IPs ({len(old_clean_ips)} existing + up to {len(fresh_clean_ips)} fresh)")

    # Tertiary cross-check via api.ip2location.io (is_proxy + ASN)
    ip2loc_checked = 0
    ip2loc_demoted = 0
    for ip in clean_ips:
        if purity_map[ip]["tier"] >= 2:
            continue
        d3 = check_ip2location_io(ip)
        if not d3:
            break
        ip2loc_checked += 1
        asn_s = f"AS{d3.get('asn')}" if d3.get("asn") else ""
        as_org = str(d3.get("as") or "")
        if is_softether_entity(ip, asn_s, as_org):
            purity_map[ip]["tier"] = 3
            purity_map[ip]["label"] = "SoftEther"
            purity_map[ip]["risk_score"] = 0.85
            purity_map[ip]["summary"] += " ip2loc=SoftEther"
        elif d3.get("is_proxy") is True and purity_map[ip]["tier"] == 0:
            purity_map[ip]["tier"] = 1
            purity_map[ip]["label"] = "Res"
            purity_map[ip]["risk_score"] = max(purity_map[ip]["risk_score"], 0.02)
            purity_map[ip]["summary"] += " ip2loc=proxy"
            ip2loc_demoted += 1
        time.sleep(0.15)

    if ip2loc_checked:
        print(f"  ip2location.io cross-checked {ip2loc_checked} IPs (demoted_to_Res={ip2loc_demoted})")

    return purity_map, purity_service_ok


def ippure_rank_key(p: dict) -> tuple[int, int]:
    """Bucket 0: <=10% (gem), Bucket 1: <=20% (good), Bucket 2: <=35% or unverified."""
    sc = p.get("ippure_score")
    if sc is None:
        return (2, 50)
    if sc <= 10:
        return (0, sc)
    if sc <= 20:
        return (1, sc)
    return (2, sc)


def update_country_slots(
    country: str,
    prev_slots: list,
    fresh_candidates: list,
    delays: dict,
    exit_probes: dict,
    purity_map: dict,
    limit: int,
    purity_service_ok: bool = True,
    blacklist: dict | None = None,
    now_ts: int | None = None,
) -> tuple[list, list, dict]:
    today = today_cst_str()
    ts_now = now_ts if now_ts is not None else int(time.time())
    bl = blacklist if blacklist is not None else {}
    expected_ccs = EXPECT_COUNTRY_CODES.get(country, {country})
    prev_by_slot = {int(n.get("slot", i + 1)): n for i, n in enumerate(prev_slots[:limit])}
    gate_stats = {"geo_rejected": 0, "softether_rejected": 0, "probe_failed": 0, "blacklisted_added": 0}

    def mark_blacklist(server: str, port: int, reason: str) -> None:
        ep = f"{server}:{port}"
        if ep not in bl:
            gate_stats["blacklisted_added"] += 1
        bl[ep] = {"until": ts_now + BLACKLIST_TTL_SEC, "reason": sanitize_text(reason, 48)}

    # Prepare ranked fresh qualified candidates (delay <= MAX_ACCEPTABLE_DELAY_MS + post-connect Geo Gate).
    # Split into Clean (tier 0) and Res fallback (tier 1); NEVER accept Unk/DC/Risk/SoftEther or wrong country.
    fresh_clean = []
    fresh_res = []
    for c in fresh_candidates:
        tname = c["temp_name"]
        d = delays.get(tname)
        if d is None or d > MAX_ACCEPTABLE_DELAY_MS:
            continue
        probe = exit_probes.get(tname)
        if not probe or not probe.get("exit_ip"):
            gate_stats["probe_failed"] += 1
            print(f"  [GEO-SKIP   {country}] {c['server']}:{c['port']} reason=exit_probe_failed")
            continue
        exit_ip = probe["exit_ip"]
        exit_cc = probe.get("exit_cc", "")
        if exit_cc not in expected_ccs:
            gate_stats["geo_rejected"] += 1
            mark_blacklist(c["server"], c["port"], f"geo_mismatch:{country}->{exit_cc or 'UNK'}")
            print(
                f"  [GEO-REJECT {country}] {c['server']}:{c['port']} -> exit={exit_ip} "
                f"want={country} got={exit_cc or 'UNKNOWN'}"
            )
            continue
        p = purity_map.get(exit_ip)
        if not p:
            continue
        if is_softether_ip(c["server"]) or is_softether_ip(exit_ip) or p["label"] == "SoftEther":
            gate_stats["softether_rejected"] += 1
            mark_blacklist(c["server"], c["port"], "softether_as36599")
            print(
                f"  [SOFTETHER-REJECT {country}] {c['server']}:{c['port']} -> exit={exit_ip} ({p['isp']})"
            )
            continue
        if p["tier"] >= 3:
            mark_blacklist(c["server"], c["port"], f"impure:{p['label']}")
            continue
        item = {**c, "delay": d, "exit_ip": exit_ip, "exit_cc": exit_cc, "purity": p}
        if p["tier"] == 0:
            fresh_clean.append(item)
        elif p["tier"] == 1:
            fresh_res.append(item)

    def candidate_sort_key(x: dict):
        ip_bucket, ip_sc = ippure_rank_key(x["purity"])
        return (
            ip_bucket,
            ip_sc,
            round(x["purity"]["risk_score"], 4),
            bool(x.get("public_hint") or is_public_relay_hint(x.get("hostname", ""))),
            x["delay"],
        )

    fresh_clean.sort(key=candidate_sort_key)
    fresh_res.sort(key=candidate_sort_key)
    if any(gate_stats.values()):
        print(
            f"  [{country}] Post-connect gate filtered fresh: "
            f"geo_mismatch={gate_stats['geo_rejected']}, "
            f"softether={gate_stats['softether_rejected']}, "
            f"probe_failed={gate_stats['probe_failed']}, "
            f"blacklisted_24h={gate_stats['blacklisted_added']}"
        )

    final_slots = [None] * limit
    used_ips = set()
    used_exit_ips = set()
    old_res_slots = {}   # slot_idx -> (old, delay, exit_ip, exit_cc, label, isp, ippure_score, ippure_res, summary)
    dropped_info = {}    # slot_idx -> {old_name, old_label, reason_code, reason}
    changes = []

    def build_kept_slot(
        slot_idx: int,
        old: dict,
        d: int,
        exit_ip: str,
        exit_cc: str,
        label: str,
        isp: str,
        ippure_score: int | None,
        ippure_res: bool | None,
    ) -> dict:
        days = int(old.get("consecutive_days", 1))
        if old.get("last_checked") != today:
            days += 1
        return {
            "slot": slot_idx,
            "country": country,
            "name": old["name"],  # Exact original name preserved!
            "server": old["server"],
            "port": old["port"],
            "exit_ip": exit_ip,
            "exit_cc": exit_cc,
            "geo_verified": True,
            "ippure_score": ippure_score,
            "ippure_res": ippure_res,
            "cipher": old["cipher"],
            "auth": old["auth"],
            "ca": old["ca"],
            "cert": old["cert"],
            "key": old["key"],
            "hostname": old.get("hostname", old["name"]),
            "short_hash": old.get("short_hash", ""),
            "first_seen": old.get("first_seen", today),
            "last_checked": today,
            "consecutive_days": days,
            "label": label,
            "isp": sanitize_text(isp, 32) or "Unknown",
            "delay": d,
            "status": "KEPT",
            "replace_reason": None,
        }

    def build_new_slot(slot_idx: int, n: dict, replace_reason: str | None) -> dict:
        p = n["purity"]
        name = f"{country}-{slot_idx:02d}-{p['label']}-{n['hostname']}-{n['short_hash']}"
        return {
            "slot": slot_idx,
            "country": country,
            "name": name,
            "server": n["server"],
            "port": n["port"],
            "exit_ip": n["exit_ip"],
            "exit_cc": n["exit_cc"],
            "geo_verified": True,
            "ippure_score": p.get("ippure_score"),
            "ippure_res": p.get("ippure_res"),
            "cipher": n["cipher"],
            "auth": n["auth"],
            "ca": n["ca"],
            "cert": n["cert"],
            "key": n["key"],
            "hostname": n["hostname"],
            "short_hash": n["short_hash"],
            "first_seen": today,
            "last_checked": today,
            "consecutive_days": 1,
            "label": p["label"],
            "isp": sanitize_text(p["isp"], 32) or "Unknown",
            "delay": n["delay"],
            "status": "NEW",
            "replace_reason": replace_reason,
        }

    # Pass 1: Evaluate existing slots against delay (<= 3500ms), post-connect Geo Gate, SoftEther, and purity
    for slot_idx in range(1, limit + 1):
        old = prev_by_slot.get(slot_idx)
        if not old:
            continue
        tname = old["temp_name"]
        d = delays.get(tname)

        if d is None:
            dropped_info[slot_idx] = {
                "old_name": old["name"],
                "old_label": old.get("label"),
                "reason_code": "timeout",
                "reason": "连接超时",
            }
            print(f"  [DROP   #{slot_idx}] {old['name']} ({old['server']}:{old['port']}) reason=timeout")
            continue

        if d > MAX_ACCEPTABLE_DELAY_MS:
            dropped_info[slot_idx] = {
                "old_name": old["name"],
                "old_label": old.get("label"),
                "reason_code": "slow",
                "reason": f"延迟超标 ({d}ms > {MAX_ACCEPTABLE_DELAY_MS}ms)",
            }
            print(f"  [DROP   #{slot_idx}] {old['name']} ({old['server']}:{old['port']}) reason=slow({d}ms)")
            continue

        probe = exit_probes.get(tname)
        if not probe or not probe.get("exit_ip"):
            gate_stats["probe_failed"] += 1
            dropped_info[slot_idx] = {
                "old_name": old["name"],
                "old_label": old.get("label"),
                "reason_code": "geo_probe_failed",
                "reason": "隧道出口探测失败",
            }
            print(f"  [DROP   #{slot_idx}] {old['name']} ({old['server']}:{old['port']}) reason=exit_probe_failed")
            continue

        exit_ip = probe["exit_ip"]
        exit_cc = probe.get("exit_cc", "")
        if exit_cc not in expected_ccs:
            gate_stats["geo_rejected"] += 1
            mark_blacklist(old["server"], old["port"], f"geo_mismatch:{country}->{exit_cc or 'UNK'}")
            dropped_info[slot_idx] = {
                "old_name": old["name"],
                "old_label": old.get("label"),
                "reason_code": "geo_mismatch",
                "reason": f"实测出口国家不符 (期望 {country}，实测 {exit_cc or '未知'})",
            }
            print(
                f"  [DROP   #{slot_idx}] {old['name']} ({old['server']}:{old['port']} -> exit={exit_ip}) "
                f"reason=geo_mismatch(want={country},got={exit_cc or 'UNKNOWN'})"
            )
            continue

        p = purity_map.get(exit_ip)

        # Handle total ip-api.com outage gracefully without wiping healthy known slots
        eff_tier = p["tier"] if p is not None else 2
        eff_label = p["label"] if p is not None else "Unk"
        eff_isp = p["isp"] if p is not None else (old.get("isp") or "Unknown")
        eff_ippure_score = p.get("ippure_score") if p is not None else None
        eff_ippure_res = p.get("ippure_res") if p is not None else None
        if not purity_service_ok and eff_label == "Unk" and old.get("label") in ("Clean", "Res"):
            eff_label = old["label"]
            eff_tier = 0 if eff_label == "Clean" else 1
            eff_isp = old.get("isp") or eff_isp

        if is_softether_ip(old["server"]) or is_softether_ip(exit_ip) or eff_label == "SoftEther":
            gate_stats["softether_rejected"] += 1
            mark_blacklist(old["server"], old["port"], "softether_as36599")
            dropped_info[slot_idx] = {
                "old_name": old["name"],
                "old_label": old.get("label"),
                "reason_code": "softether",
                "reason": "SoftEther 非家宽网段 (AS36599)",
            }
            print(
                f"  [DROP   #{slot_idx}] {old['name']} ({old['server']}:{old['port']} -> exit={exit_ip}) "
                f"reason=softether"
            )
            continue

        if eff_tier >= 2:
            if eff_tier >= 3:
                mark_blacklist(old["server"], old["port"], f"impure:{eff_label}")
            dropped_info[slot_idx] = {
                "old_name": old["name"],
                "old_label": old.get("label"),
                "reason_code": "impure",
                "reason": f"不纯净 ({eff_label})",
            }
            print(f"  [DROP   #{slot_idx}] {old['name']} ({old['server']}:{old['port']}) reason=impure({eff_label})")
            continue

        if eff_tier == 0:
            kept = build_kept_slot(
                slot_idx, old, d, exit_ip, exit_cc, eff_label, eff_isp, eff_ippure_score, eff_ippure_res
            )
            final_slots[slot_idx - 1] = kept
            used_ips.add(old["server"])
            used_exit_ips.add(exit_ip)
            exit_note = f" -> exit={exit_ip}({exit_cc})" if exit_ip != old["server"] else f" ({exit_cc} verified)"
            print(
                f"  [KEPT   #{slot_idx}] {kept['name']} ({kept['server']}:{kept['port']}{exit_note}) "
                f"day={kept['consecutive_days']} delay={d}ms | {p['summary'] if p else eff_label}"
            )
        else:
            # eff_tier == 1 (Res): upgrade to Clean if a fresh Clean is available; otherwise keep as fallback.
            old_res_slots[slot_idx] = (
                old, d, exit_ip, exit_cc, eff_label, eff_isp,
                eff_ippure_score, eff_ippure_res, p["summary"] if p else eff_label,
            )

    def pop_candidate(pool: list):
        while pool:
            cand = pool.pop(0)
            if cand["server"] not in used_ips and cand["exit_ip"] not in used_exit_ips:
                return cand
        return None

    # Pass 2: Fill empty (dropped or new) slots with fresh Clean nodes first
    for slot_idx in range(1, limit + 1):
        if final_slots[slot_idx - 1] is not None or slot_idx in old_res_slots:
            continue
        n = pop_candidate(fresh_clean)
        if not n:
            continue
        used_ips.add(n["server"])
        used_exit_ips.add(n["exit_ip"])
        drop = dropped_info.get(slot_idx)
        replace_reason = f"原槽位{drop['reason']}，已补新 Clean" if drop else "新补位 Clean"
        filled = build_new_slot(slot_idx, n, replace_reason)
        final_slots[slot_idx - 1] = filled
        changes.append({
            "country": country,
            "slot": slot_idx,
            "action": "replaced" if drop else "filled",
            "reason_code": drop["reason_code"] if drop else "empty",
            "reason": drop["reason"] if drop else "空槽补位",
            "old_name": drop["old_name"] if drop else None,
            "old_label": drop["old_label"] if drop else None,
            "new_name": filled["name"],
            "new_label": filled["label"],
            "new_delay": filled["delay"],
        })
        exit_note = f" -> exit={n['exit_ip']}({n['exit_cc']})" if n["exit_ip"] != n["server"] else f" ({n['exit_cc']} verified)"
        print(
            f"  [FILLED #{slot_idx}] {filled['name']} ({filled['server']}:{filled['port']}{exit_note}) "
            f"day=1 delay={filled['delay']}ms | {n['purity']['summary']}"
        )

    # Pass 3: Upgrade any existing Res slot to a remaining fresh Clean; otherwise keep the existing Res
    for slot_idx in sorted(old_res_slots.keys()):
        old, d, exit_ip, exit_cc, eff_label, eff_isp, eff_ippure_score, eff_ippure_res, summary = old_res_slots[slot_idx]
        n = pop_candidate(fresh_clean)
        if n:
            used_ips.add(n["server"])
            used_exit_ips.add(n["exit_ip"])
            replace_reason = "原槽位为 Res，已升级为 Clean"
            upgraded = build_new_slot(slot_idx, n, replace_reason)
            final_slots[slot_idx - 1] = upgraded
            changes.append({
                "country": country,
                "slot": slot_idx,
                "action": "upgraded",
                "reason_code": "res_upgrade",
                "reason": "原槽位非 Clean (Res)，已升级新 Clean",
                "old_name": old["name"],
                "old_label": eff_label,
                "new_name": upgraded["name"],
                "new_label": upgraded["label"],
                "new_delay": upgraded["delay"],
            })
            print(
                f"  [UPGRADE #{slot_idx}] {old['name']} (Res) -> {upgraded['name']} "
                f"delay={upgraded['delay']}ms | {n['purity']['summary']}"
            )
        else:
            kept = build_kept_slot(
                slot_idx, old, d, exit_ip, exit_cc, eff_label, eff_isp, eff_ippure_score, eff_ippure_res
            )
            final_slots[slot_idx - 1] = kept
            used_ips.add(old["server"])
            used_exit_ips.add(exit_ip)
            print(
                f"  [KEPT-RES #{slot_idx}] {kept['name']} ({kept['server']}:{kept['port']}) "
                f"day={kept['consecutive_days']} delay={d}ms (no fresh Clean left) | {summary}"
            )

    # Pass 4: Fill any remaining empty slots with Res fallback (NEVER DC/Risk/Unk/SoftEther)
    for slot_idx in range(1, limit + 1):
        if final_slots[slot_idx - 1] is not None:
            continue
        drop = dropped_info.get(slot_idx)
        n = pop_candidate(fresh_res)
        if n:
            used_ips.add(n["server"])
            used_exit_ips.add(n["exit_ip"])
            replace_reason = (
                f"原槽位{drop['reason']}，暂无更多 Clean 已用 Res 垫底"
                if drop
                else "暂无更多 Clean，暂用 Res 垫底"
            )
            filled = build_new_slot(slot_idx, n, replace_reason)
            final_slots[slot_idx - 1] = filled
            changes.append({
                "country": country,
                "slot": slot_idx,
                "action": "replaced" if drop else "filled",
                "reason_code": drop["reason_code"] if drop else "empty",
                "reason": (drop["reason"] + "（Res 垫底）") if drop else "空槽补位（Res 垫底）",
                "old_name": drop["old_name"] if drop else None,
                "old_label": drop["old_label"] if drop else None,
                "new_name": filled["name"],
                "new_label": filled["label"],
                "new_delay": filled["delay"],
            })
            print(
                f"  [FALLBACK-RES #{slot_idx}] {filled['name']} ({filled['server']}:{filled['port']}) "
                f"day=1 delay={filled['delay']}ms | {n['purity']['summary']}"
            )
        elif drop:
            changes.append({
                "country": country,
                "slot": slot_idx,
                "action": "dropped",
                "reason_code": drop["reason_code"],
                "reason": f"{drop['reason']}（本轮无合格候选暂空）",
                "old_name": drop["old_name"],
                "old_label": drop["old_label"],
                "new_name": None,
                "new_label": None,
                "new_delay": None,
            })
            print(f"  [EMPTY  #{slot_idx}] No qualified Clean/Res candidate available to replace {drop['old_name']}")

    return [s for s in final_slots if s is not None], changes, gate_stats


def dump_provider_yaml(nodes: list, title: str) -> str:
    lines = [
        f"# {title}",
        f"# Updated: {now_cst_str()} | Sticky Verified Nodes: {len(nodes)}",
        "proxies:",
    ]
    for n in nodes:
        lines.extend(format_proxy_yaml(n, n["name"], include_dialer=True))
    return "\n".join(lines) + "\n"


def render_readme(jp_slots: list, kr_slots: list) -> str:
    def make_table(slots: list) -> str:
        rows = [
            "| 槽位 | 节点名 | 入口 IP:端口 | 实测出口 IP（国家） | 宽带运营商 | 纯净度 / IPPure | 连续存活 | 入选日期 | 本次动作 |",
            "| :---: | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
        ]
        for s in slots:
            action = "保活留用" if s.get("status") == "KEPT" else "新补位"
            exit_ip = s.get("exit_ip") or s["server"]
            exit_cc = s.get("exit_cc") or s["country"]
            ip_sc = s.get("ippure_score")
            purity_cell = f"**{s.get('label', '-')}** ({ip_sc}%)" if ip_sc is not None else f"**{s.get('label', '-')}**"
            rows.append(
                f"| #{s['slot']} | `{s['name']}` | `{s['server']}:{s['port']}` "
                f"| `{exit_ip}` ({exit_cc}) | {s.get('isp', '-')} | {purity_cell} "
                f"| **{s.get('consecutive_days', 1)} 天** | {s.get('first_seen', '-')} | {action} |"
            )
        return "\n".join(rows)

    return f"""# vpngate-home-pool

每天北京时间 **06:00** 自动巡检，同时支持随时通过 Space 按钮或 GitHub Actions 手动触发：
1. **严格纯净保活**：优先复测旧槽位，通过 Mihomo 实测（云端延迟 `<= 3500 ms`，超标给 1 次重试防抖）、**经隧道实测真实出口国家一致**、且通过多重信誉校验（`ip-api` + `IPPure` + `ipapi.is` + `ip2location.io`）仍为 `Clean` 时**原槽位、原名字不变**；
2. **真出口验明正身 + 防假家宽**：连上隧道后实测真实出口 IP 与国家（Post-connect Geo Gate），自动剔除国家不符节点、日本 SoftEther 非家宽网段（`219.100.37.*` / `AS36599`）并降权 `public-vpn-*` 公共中继，脏节点写入 24 小时冷却黑名单；
3. **纯 HTTPS 拉源 + 防截断**：仅通过 HTTPS 拉取并校验 CSV 完整性，所有输出文件原子写入，清洗第三方特殊字符防 YAML 注入；
4. **隐私隔离**：仓库仅含公开 VPN Gate 免费节点，绝不含任何个人机场信息。

> 最近巡检时间：**{now_cst_str()}**

## 日本家宽槽位（JP）

{make_table(jp_slots)}

## 韩国家宽槽位（KR）

{make_table(kr_slots)}
"""


def main():
    mihomo_bin = os.environ.get("MIHOMO_BIN") or shutil.which("mihomo")
    if not mihomo_bin or not os.path.exists(mihomo_bin):
        print("Error: MIHOMO_BIN not found.", file=sys.stderr)
        sys.exit(1)

    state = load_state()
    now_ts = int(time.time())
    blacklist = prune_blacklist(state.get("blacklist"), now_ts)
    if blacklist:
        print(f"[Blacklist] Active 24h entries loaded: {len(blacklist)}")

    prev_jp = state.get("slots", {}).get("JP", [])
    prev_kr = state.get("slots", {}).get("KR", [])

    # Tag previous slots with unique temp_names for Mihomo testing
    prev_items = []
    for n in prev_jp:
        n["temp_name"] = f"OLD-JP-{n['slot']}-{n['server']}-{n['port']}"
        prev_items.append(n)
    for n in prev_kr:
        n["temp_name"] = f"OLD-KR-{n['slot']}-{n['server']}-{n['port']}"
        prev_items.append(n)

    exclude_jp = {n["server"] for n in prev_jp}
    exclude_kr = {n["server"] for n in prev_kr}

    rows = fetch_csv_rows()

    fresh_jp = gather_candidates(rows, "JP", CANDIDATE_LIMIT_PER_COUNTRY, exclude_jp, blacklist)
    fresh_kr = gather_candidates(rows, "KR", CANDIDATE_LIMIT_PER_COUNTRY, exclude_kr, blacklist)

    all_test_items = prev_items + fresh_jp + fresh_kr
    if not all_test_items:
        print("Error: No nodes to test.", file=sys.stderr)
        sys.exit(1)

    print(f"Running real Mihomo E2E tests on {len(prev_items)} old slots + {len(fresh_jp) + len(fresh_kr)} fresh candidates...")
    delays = real_mihomo_test(mihomo_bin, all_test_items)

    passed_all = [c for c in all_test_items if c["temp_name"] in delays]
    print(f"E2E passed total: {len(passed_all)}/{len(all_test_items)}")
    if not passed_all:
        print("Error: 0 nodes passed real E2E test; keeping previous YAML files.", file=sys.stderr)
        sys.exit(1)

    passed_fast = [c for c in passed_all if delays[c["temp_name"]] <= MAX_ACCEPTABLE_DELAY_MS]
    print(
        f"Running post-connect Geo Gate via Mihomo listeners for "
        f"{len(passed_fast)} fast nodes (<= {MAX_ACCEPTABLE_DELAY_MS}ms)..."
    )
    exit_probes = probe_real_exits_via_mihomo(mihomo_bin, passed_fast)
    print(f"Exit IP probed successfully: {len(exit_probes)}/{len(passed_fast)}")

    purity_map, purity_service_ok = enrich_purity(
        passed_fast,
        exit_probes,
        priority_ips=exclude_jp | exclude_kr,
        delays=delays,
    )

    jp_slots, jp_changes, jp_gate = update_country_slots(
        "JP", prev_jp, fresh_jp, delays, exit_probes, purity_map, TARGET_PER_COUNTRY, purity_service_ok,
        blacklist=blacklist, now_ts=now_ts,
    )
    kr_slots, kr_changes, kr_gate = update_country_slots(
        "KR", prev_kr, fresh_kr, delays, exit_probes, purity_map, TARGET_PER_COUNTRY, purity_service_ok,
        blacklist=blacklist, now_ts=now_ts,
    )

    print(
        f"Final sticky slots: JP={len(jp_slots)}/{TARGET_PER_COUNTRY}, "
        f"KR={len(kr_slots)}/{TARGET_PER_COUNTRY} | active_blacklist={len(blacklist)}"
    )

    # Persist YAML pools atomically (standard & lite unified to top 4 sticky slots)
    if jp_slots:
        jp_yaml = dump_provider_yaml(jp_slots, "VPN Gate JP OpenVPN Pool (Top 4 Sticky & Clean)")
        for fn in ("vpngate-jp.yaml", "vpngate-jp-lite.yaml"):
            atomic_write_text(fn, jp_yaml)
            print(f"Wrote {fn}")
    if kr_slots:
        kr_yaml = dump_provider_yaml(kr_slots, "VPN Gate KR OpenVPN Pool (Top 4 Sticky & Clean)")
        for fn in ("vpngate-kr.yaml", "vpngate-kr-lite.yaml"):
            atomic_write_text(fn, kr_yaml)
            print(f"Wrote {fn}")

    # Compute stability summary & update 14-day history
    today = today_cst_str()
    updated_at = now_cst_str()

    def slot_stats(slots: list):
        kept = sum(1 for s in slots if s.get("status") == "KEPT")
        replaced = sum(1 for s in slots if s.get("status") != "KEPT")
        avg_days = round(sum(int(s.get("consecutive_days", 1)) for s in slots) / len(slots), 1) if slots else 0.0
        max_days = max((int(s.get("consecutive_days", 1)) for s in slots), default=0)
        return kept, replaced, avg_days, max_days

    jp_kept, jp_rep, jp_avg, jp_max = slot_stats(jp_slots)
    kr_kept, kr_rep, kr_avg, kr_max = slot_stats(kr_slots)

    if jp_avg >= 3.0 and jp_rep == 0:
        stab_level = "green"
        stab_title = "较稳定"
        stab_msg = f"日本家宽平均已连续存活 {jp_avg} 天（最长 {jp_max} 天），今日 0 更换，适合小号专道。"
    elif jp_rep >= 3 or (jp_avg < 1.5 and jp_rep >= 2):
        stab_level = "red"
        stab_title = "波动偏高"
        stab_msg = f"今日日本槽位更换了 {jp_rep} 个（平均存活 {jp_avg} 天），建议小号专道先切「前置」观察。"
    else:
        stab_level = "yellow"
        stab_title = "观察期 / 轻微波动"
        stab_msg = f"日本槽位今日保活 {jp_kept} / 换 {jp_rep}（平均存活 {jp_avg} 天），固定用保活槽位更稳。"

    stability = {
        "level": stab_level,
        "title": stab_title,
        "message": stab_msg,
        "jp_avg_days": jp_avg,
        "jp_max_days": jp_max,
        "jp_kept": jp_kept,
        "jp_replaced": jp_rep,
        "kr_avg_days": kr_avg,
        "kr_max_days": kr_max,
        "kr_kept": kr_kept,
        "kr_replaced": kr_rep,
    }

    prev_history = state.get("history", [])
    if not isinstance(prev_history, list):
        prev_history = []
    today_entry = {
        "date": today,
        "updated_at": updated_at,
        "jp_kept": jp_kept,
        "jp_replaced": jp_rep,
        "kr_kept": kr_kept,
        "kr_replaced": kr_rep,
        "jp_avg_days": jp_avg,
        "kr_avg_days": kr_avg,
    }
    history = [h for h in prev_history if isinstance(h, dict) and h.get("date") != today]
    history.insert(0, today_entry)
    history = history[:14]

    # Strip temporary fields before writing state.json
    def clean_state_list(slots: list) -> list:
        keep_keys = (
            "slot", "country", "name", "server", "port", "exit_ip", "exit_cc", "geo_verified",
            "ippure_score", "ippure_res",
            "cipher", "auth", "ca", "cert", "key", "hostname", "short_hash", "first_seen",
            "last_checked", "consecutive_days", "label", "isp", "status", "delay",
        )
        return [{k: s.get(k) for k in keep_keys} for s in slots]

    def clean_dashboard_list(slots: list) -> list:
        keep_keys = (
            "slot", "country", "name", "server", "port", "exit_ip", "exit_cc", "geo_verified",
            "ippure_score", "ippure_res",
            "first_seen", "last_checked", "consecutive_days",
            "label", "isp", "status", "delay", "replace_reason",
        )
        return [{k: s.get(k) for k in keep_keys} for s in slots]

    all_slots = jp_slots + kr_slots
    all_changes = jp_changes + kr_changes
    clean_total = sum(1 for s in all_slots if s.get("label") == "Clean")
    res_total = sum(1 for s in all_slots if s.get("label") == "Res")
    ippure_verified_total = sum(1 for s in all_slots if s.get("ippure_score") is not None)
    trigger_event = os.environ.get("GITHUB_EVENT_NAME") or "manual"
    policy = {
        "schedule_cst": "每日 06:00 CST",
        "manual_enabled": True,
        "max_delay_ms": MAX_ACCEPTABLE_DELAY_MS,
        "purity_mode": "Clean 优先 · 多源信誉(ip-api/IPPure/ipapi.is/ip2loc) · 禁 SoftEther/机房 · 真出口验国",
    }
    last_run = {
        "trigger": trigger_event,
        "updated_at": updated_at,
        "kept_total": jp_kept + kr_kept,
        "replaced_total": jp_rep + kr_rep,
        "clean_total": clean_total,
        "res_total": res_total,
        "ippure_verified_total": ippure_verified_total,
        "geo_rejected_total": jp_gate["geo_rejected"] + kr_gate["geo_rejected"],
        "softether_rejected_total": jp_gate["softether_rejected"] + kr_gate["softether_rejected"],
        "blacklist_active": len(blacklist),
        "changes": all_changes,
    }

    new_state = {
        "updated_at": updated_at,
        "stability": stability,
        "policy": policy,
        "last_run": last_run,
        "history": history,
        "blacklist": blacklist,
        "slots": {
            "JP": clean_state_list(jp_slots),
            "KR": clean_state_list(kr_slots),
        },
    }
    atomic_write_text(STATE_FILE, json.dumps(new_state, ensure_ascii=False, indent=2) + "\n")
    print(f"Wrote {STATE_FILE}")

    dashboard_data = {
        "repo": "jhjha/vpngate-home-pool",
        "workflow": "update.yml",
        "updated_at": updated_at,
        "stability": stability,
        "policy": policy,
        "last_run": last_run,
        "history": history[:7],
        "slots": {
            "JP": clean_dashboard_list(jp_slots),
            "KR": clean_dashboard_list(kr_slots),
        },
    }
    atomic_write_text("dashboard.json", json.dumps(dashboard_data, ensure_ascii=False, indent=2) + "\n")
    print("Wrote dashboard.json")

    atomic_write_text("README.md", render_readme(jp_slots, kr_slots))
    print("Wrote README.md")


if __name__ == "__main__":
    main()
