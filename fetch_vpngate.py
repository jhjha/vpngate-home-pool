#!/usr/bin/env python3
"""Fetch JP/KR OpenVPN TCP nodes from VPN Gate with Sticky Slot Retention:
1. Load previous slots from state.json (or bootstrap from existing vpngate-*.yaml).
2. Re-test existing slots + fresh VPN Gate candidates via headless Mihomo (real OpenVPN E2E).
3. Check IP purity via ip-api.com batch + optional ipapi.is enrichment.
4. Keep any existing slot node with its EXACT original name & slot if it is still working
   and not datacenter/high-risk; only fill dead/dirty slots with the cleanest new nodes.
5. Persist state.json and update README.md with a live consecutive-survival-days dashboard.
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
OLD_SLOT_EXTRA_RETRIES = 2
OLD_SLOT_RETRY_TIMEOUT_MS = 8000
OLD_SLOT_RETRY_WAIT_SEC = 2.0
TARGET_PER_COUNTRY = 4
CANDIDATE_LIMIT_PER_COUNTRY = 35
STATE_FILE = "state.json"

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


def fetch_csv_text() -> str:
    headers = {"User-Agent": "Mozilla/5.0 (compatible; VPNGateFetcher/4.0)"}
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


def gather_candidates(rows: list, country: str, max_candidates: int, exclude_ips: set) -> list:
    candidates = []
    seen_ips = set(exclude_ips)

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
            "temp_name": f"NEW-{country}-{hostname}-{short_hash}",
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
    print(f"[{country}] Fresh parsed={len(candidates)}, TCP-open={len(tcp_alive)}")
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

        # Strict-in, lenient-out: give timed-out OLD sticky slots extra retries to avoid false drops on brief jitter
        failed_old = [
            c for c in test_items
            if str(c.get("temp_name", "")).startswith("OLD-") and c["temp_name"] not in delays
        ]
        for retry_idx in range(1, OLD_SLOT_EXTRA_RETRIES + 1):
            if not failed_old:
                break
            total_attempts = 1 + OLD_SLOT_EXTRA_RETRIES
            attempt_no = 1 + retry_idx
            print(
                f"  [Sticky Retry {retry_idx}/{OLD_SLOT_EXTRA_RETRIES}] "
                f"Waiting {OLD_SLOT_RETRY_WAIT_SEC}s before re-testing {len(failed_old)} old slot(s) "
                f"(timeout={OLD_SLOT_RETRY_TIMEOUT_MS}ms)..."
            )
            time.sleep(OLD_SLOT_RETRY_WAIT_SEC)
            with ThreadPoolExecutor(max_workers=4) as ex:
                fut_map = {
                    ex.submit(test_delay_via_mihomo, api_base, c["temp_name"], OLD_SLOT_RETRY_TIMEOUT_MS): c
                    for c in failed_old
                }
                for fut in as_completed(fut_map):
                    c = fut_map[fut]
                    d = fut.result()
                    if d is not None:
                        delays[c["temp_name"]] = d
                        print(
                            f"  [RETRY-RESCUED] {c['temp_name']} recovered on attempt "
                            f"{attempt_no}/{total_attempts} (delay={d}ms)"
                        )
            failed_old = [c for c in failed_old if c["temp_name"] not in delays]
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


def enrich_purity(passed_items: list) -> dict:
    purity_map = {}
    unique_ips = sorted({n["server"] for n in passed_items})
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
                "isp": "Unknown",
                "summary": "lookup-failed",
            }
            continue

        is_hosting = bool(info.get("hosting", False))
        is_proxy = bool(info.get("proxy", False))
        is_mobile = bool(info.get("mobile", False))
        isp = str(info.get("isp") or info.get("org") or "Unknown")[:30]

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

        purity_map[ip] = {
            "tier": tier,
            "risk_score": risk_score,
            "label": label,
            "isp": isp,
            "summary": f"tier={tier} {label} isp='{isp}'",
        }

    # Optional secondary enrichment via ipapi.is for top clean candidates
    clean_ips = [ip for ip, p in purity_map.items() if p["tier"] <= 1][:10]
    enriched = 0
    for ip in clean_ips:
        d2 = check_ipapi_is(ip)
        if not d2:
            break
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
            purity_map[ip]["tier"] = 3
            purity_map[ip]["label"] = "Risk"
        purity_map[ip]["summary"] += f" score={purity_map[ip]['risk_score']:.4f}"
        time.sleep(0.25)

    if enriched:
        print(f"  ipapi.is secondary check enriched {enriched} IPs")
    return purity_map


def update_country_slots(
    country: str,
    prev_slots: list,
    fresh_candidates: list,
    delays: dict,
    purity_map: dict,
    limit: int,
) -> list:
    today = today_cst_str()
    prev_by_slot = {int(n.get("slot", i + 1)): n for i, n in enumerate(prev_slots[:limit])}

    # Prepare ranked fresh working candidates
    fresh_passed = []
    for c in fresh_candidates:
        d = delays.get(c["temp_name"])
        if d is not None:
            p = purity_map.get(c["server"], {"tier": 2, "risk_score": 0.5, "label": "Unk", "isp": "Unknown"})
            fresh_passed.append({**c, "delay": d, "purity": p})
    fresh_passed.sort(key=lambda x: (x["purity"]["tier"], round(x["purity"]["risk_score"], 4), x["delay"]))

    final_slots = [None] * limit
    used_ips = set()

    # Pass 1: Keep every healthy & clean existing slot in its EXACT slot and EXACT name
    for slot_idx in range(1, limit + 1):
        old = prev_by_slot.get(slot_idx)
        if not old:
            continue
        tname = old["temp_name"]
        d = delays.get(tname)
        p = purity_map.get(old["server"])
        if d is not None and p is not None and p["tier"] <= 2:
            days = int(old.get("consecutive_days", 1))
            if old.get("last_checked") != today:
                days += 1
            kept_label = p["label"]
            kept_isp = p["isp"]
            if kept_label == "Unk" and old.get("label") in ("Clean", "Res"):
                kept_label = old["label"]
                kept_isp = old.get("isp") or kept_isp
            kept = {
                "slot": slot_idx,
                "country": country,
                "name": old["name"],  # Exact original name preserved!
                "server": old["server"],
                "port": old["port"],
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
                "label": kept_label,
                "isp": kept_isp,
                "delay": d,
                "status": "KEPT",
            }
            final_slots[slot_idx - 1] = kept
            used_ips.add(old["server"])
            print(f"  [KEPT   #{slot_idx}] {kept['name']} ({kept['server']}:{kept['port']}) day={days} delay={d}ms | {p['summary']}")
        else:
            reason = "timeout" if d is None else f"dirty({p['label']})"
            print(f"  [DROP   #{slot_idx}] {old['name']} ({old['server']}:{old['port']}) reason={reason}")

    # Pass 2: Fill empty slots with cleanest available fresh nodes
    fresh_iter = [c for c in fresh_passed if c["server"] not in used_ips]
    for slot_idx in range(1, limit + 1):
        if final_slots[slot_idx - 1] is not None:
            continue
        if not fresh_iter:
            break
        n = fresh_iter.pop(0)
        used_ips.add(n["server"])
        p = n["purity"]
        name = f"{country}-{slot_idx:02d}-{p['label']}-{n['hostname']}-{n['short_hash']}"
        filled = {
            "slot": slot_idx,
            "country": country,
            "name": name,
            "server": n["server"],
            "port": n["port"],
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
            "isp": p["isp"],
            "delay": n["delay"],
            "status": "NEW",
        }
        final_slots[slot_idx - 1] = filled
        print(f"  [FILLED #{slot_idx}] {filled['name']} ({filled['server']}:{filled['port']}) day=1 delay={n['delay']}ms | {p['summary']}")

    return [s for s in final_slots if s is not None]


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
            "| 槽位 | 节点名 | IP:端口 | 宽带运营商 | 纯净度 | 连续存活 | 入选日期 | 本次动作 |",
            "| :---: | :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
        ]
        for s in slots:
            action = "保活留用" if s.get("status") == "KEPT" else "新补位"
            rows.append(
                f"| #{s['slot']} | `{s['name']}` | `{s['server']}:{s['port']}` "
                f"| {s.get('isp', '-')} | **{s.get('label', '-')}** "
                f"| **{s.get('consecutive_days', 1)} 天** | {s.get('first_seen', '-')} | {action} |"
            )
        return "\n".join(rows)

    return f"""# vpngate-home-pool

每天北京时间 **06:00** 通过 GitHub Actions 自动巡检：
1. **粘性保活（Sticky）**：优先复测昨天的旧节点，只要依然通过 Mihomo 真测且未变脏（非机房/非高风险），**原槽位、原名字完全不变**，尽量连续多天不换 IP。
2. **只补死位**：只有超时挂掉或变脏的槽位，才会用当天最干净（`Clean` 优先）且最快的新节点顶上。
3. **隐私隔离**：仓库仅含公开 VPN Gate 免费节点，绝不含任何个人机场信息。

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

    csv_text = fetch_csv_text()
    clean_lines = [
        line for line in csv_text.splitlines()
        if line and not line.startswith("*") and not line.startswith("#")
    ]
    rows = list(csv.reader(io.StringIO("\n".join(clean_lines))))

    fresh_jp = gather_candidates(rows, "JP", CANDIDATE_LIMIT_PER_COUNTRY, exclude_jp)
    fresh_kr = gather_candidates(rows, "KR", CANDIDATE_LIMIT_PER_COUNTRY, exclude_kr)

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

    purity_map = enrich_purity(passed_all)

    jp_slots = update_country_slots("JP", prev_jp, fresh_jp, delays, purity_map, TARGET_PER_COUNTRY)
    kr_slots = update_country_slots("KR", prev_kr, fresh_kr, delays, purity_map, TARGET_PER_COUNTRY)

    print(f"Final sticky slots: JP={len(jp_slots)}/{TARGET_PER_COUNTRY}, KR={len(kr_slots)}/{TARGET_PER_COUNTRY}")

    # Persist YAML pools (standard & lite unified to top 4 sticky slots)
    if jp_slots:
        jp_yaml = dump_provider_yaml(jp_slots, "VPN Gate JP OpenVPN Pool (Top 4 Sticky & Clean)")
        for fn in ("vpngate-jp.yaml", "vpngate-jp-lite.yaml"):
            with open(fn, "w", encoding="utf-8", newline="\n") as f:
                f.write(jp_yaml)
            print(f"Wrote {fn}")
    if kr_slots:
        kr_yaml = dump_provider_yaml(kr_slots, "VPN Gate KR OpenVPN Pool (Top 4 Sticky & Clean)")
        for fn in ("vpngate-kr.yaml", "vpngate-kr-lite.yaml"):
            with open(fn, "w", encoding="utf-8", newline="\n") as f:
                f.write(kr_yaml)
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
            "slot", "country", "name", "server", "port", "cipher", "auth",
            "ca", "cert", "key", "hostname", "short_hash", "first_seen",
            "last_checked", "consecutive_days", "label", "isp", "status", "delay",
        )
        return [{k: s.get(k) for k in keep_keys} for s in slots]

    def clean_dashboard_list(slots: list) -> list:
        keep_keys = (
            "slot", "country", "name", "server", "port",
            "first_seen", "last_checked", "consecutive_days",
            "label", "isp", "status", "delay",
        )
        return [{k: s.get(k) for k in keep_keys} for s in slots]

    new_state = {
        "updated_at": updated_at,
        "stability": stability,
        "history": history,
        "slots": {
            "JP": clean_state_list(jp_slots),
            "KR": clean_state_list(kr_slots),
        },
    }
    with open(STATE_FILE, "w", encoding="utf-8", newline="\n") as f:
        json.dump(new_state, f, ensure_ascii=False, indent=2)
    print(f"Wrote {STATE_FILE}")

    dashboard_data = {
        "repo": "jhjha/vpngate-home-pool",
        "workflow": "update.yml",
        "updated_at": updated_at,
        "stability": stability,
        "history": history[:7],
        "slots": {
            "JP": clean_dashboard_list(jp_slots),
            "KR": clean_dashboard_list(kr_slots),
        },
    }
    with open("dashboard.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(dashboard_data, f, ensure_ascii=False, indent=2)
    print("Wrote dashboard.json")

    with open("README.md", "w", encoding="utf-8", newline="\n") as f:
        f.write(render_readme(jp_slots, kr_slots))
    print("Wrote README.md")


if __name__ == "__main__":
    main()
