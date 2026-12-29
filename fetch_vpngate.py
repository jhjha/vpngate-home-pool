#!/usr/bin/env python3
"""Fetch active JP/KR OpenVPN TCP nodes from VPN Gate and export Mihomo proxy-provider YAML files.

Only public VPN Gate volunteer nodes are fetched; no private credentials are stored here.
"""

import base64
import csv
import datetime
import hashlib
import io
import re
import socket
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

API_URLS = [
    "https://www.vpngate.net/api/iphone/",
    "http://www.vpngate.net/api/iphone/",
]

DATACENTER_KEYWORDS = (
    "amazon", "aws", "google", "gcp", "digitalocean", "vultr", "linode",
    "akamai", "oracle", "microsoft", "azure", "ovh", "hetzner", "alibaba",
    "aliyun", "tencent", "choopa", "m247", "datacamp", "cloudflare",
    "leaseweb", "contabo", "racknerd", "server", "hosting", "cloud",
)


def fetch_csv_text() -> str:
    headers = {"User-Agent": "Mozilla/5.0 (compatible; VPNGateFetcher/1.0)"}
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


def tcp_check(server: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((server, port), timeout=timeout):
            return True
    except Exception:
        return False


def is_datacenter(operator: str, hostname: str) -> bool:
    s = f"{operator} {hostname}".lower()
    return any(k in s for k in DATACENTER_KEYWORDS)


def collect_country_nodes(rows: list, country: str, limit: int = 8) -> list:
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
        hostname = re.sub(r"[^a-zA-Z0-9_-]", "", row[0].strip())[:24] or "node"
        operator = row[12].strip()
        dc = is_datacenter(operator, hostname)
        candidates.append({
            "hostname": hostname,
            "score": score,
            "dc": dc,
            **ovpn,
        })

    # Prefer residential (non-datacenter) first, then highest score
    candidates.sort(key=lambda x: (x["dc"], -x["score"]))

    # Probe TCP reachability concurrently (test top 40 candidates)
    pool = candidates[:40]
    alive = []
    with ThreadPoolExecutor(max_workers=16) as ex:
        fut_map = {ex.submit(tcp_check, c["server"], c["port"]): c for c in pool}
        for fut in as_completed(fut_map):
            c = fut_map[fut]
            if fut.result():
                alive.append(c)

    alive.sort(key=lambda x: (x["dc"], -x["score"]))
    selected = alive[:limit]

    # Fallback if TCP probe from GitHub runner filtered too aggressively
    if len(selected) < min(4, len(candidates)):
        existing = {(n["server"], n["port"]) for n in selected}
        for c in candidates:
            if (c["server"], c["port"]) not in existing:
                selected.append(c)
                if len(selected) >= limit:
                    break

    result = []
    for idx, n in enumerate(selected, 1):
        short_hash = hashlib.md5(f"{n['server']}:{n['port']}".encode()).hexdigest()[:4]
        name = f"{country}-{idx:02d}-{n['hostname']}-{short_hash}"
        result.append({"name": name, **n})
    return result


def indent_block(text: str, spaces: int = 6) -> str:
    prefix = " " * spaces
    return "\n".join(prefix + line for line in text.splitlines())


def dump_provider_yaml(nodes: list, title: str) -> str:
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# {title}",
        f"# Updated: {now} | Nodes: {len(nodes)}",
        "proxies:",
    ]
    for n in nodes:
        lines.append(f'  - name: "{n["name"]}"')
        lines.append("    dialer-proxy: 前置")
        lines.append("    type: openvpn")
        lines.append(f'    server: {n["server"]}')
        lines.append(f'    port: {n["port"]}')
        lines.append("    proto: tcp")
        lines.append("    udp: false")
        lines.append('    username: "vpn"')
        lines.append('    password: "vpn"')
        lines.append(f'    cipher: {n["cipher"]}')
        lines.append(f'    data-ciphers: [{n["cipher"]}]')
        lines.append(f'    data-ciphers-fallback: {n["cipher"]}')
        lines.append(f'    auth: {n["auth"]}')
        lines.append('    comp-lzo: "no"')
        lines.append("    ca: |")
        lines.append(indent_block(n["ca"], 6))
        lines.append("    cert: |")
        lines.append(indent_block(n["cert"], 6))
        lines.append("    key: |")
        lines.append(indent_block(n["key"], 6))
    return "\n".join(lines) + "\n"


def main():
    csv_text = fetch_csv_text()
    clean_lines = [
        line for line in csv_text.splitlines()
        if line and not line.startswith("*") and not line.startswith("#")
    ]
    rows = list(csv.reader(io.StringIO("\n".join(clean_lines))))

    jp_nodes = collect_country_nodes(rows, "JP", limit=8)
    kr_nodes = collect_country_nodes(rows, "KR", limit=8)

    if not jp_nodes and not kr_nodes:
        print("Error: No JP/KR nodes parsed.", file=sys.stderr)
        sys.exit(1)

    outputs = {
        "vpngate-jp.yaml": dump_provider_yaml(jp_nodes, "VPN Gate JP OpenVPN Pool (PC)"),
        "vpngate-kr.yaml": dump_provider_yaml(kr_nodes, "VPN Gate KR OpenVPN Pool (PC)"),
        "vpngate-jp-lite.yaml": dump_provider_yaml(jp_nodes[:4], "VPN Gate JP OpenVPN Pool (iOS Lite)"),
        "vpngate-kr-lite.yaml": dump_provider_yaml(kr_nodes[:4], "VPN Gate KR OpenVPN Pool (iOS Lite)"),
    }
    for filename, content in outputs.items():
        with open(filename, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        print(f"Wrote {filename}")

    print(f"Done: JP={len(jp_nodes)}, KR={len(kr_nodes)}")


if __name__ == "__main__":
    main()
