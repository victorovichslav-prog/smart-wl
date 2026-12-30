#!/usr/bin/env python3
"""Fetch VLESS whitelist keys from GitHub, probe TCP reachability, and build
Xray leastPing JSON config (smart-neton.json) + Base64 fallback (sub-wl.txt).

Uses Python standard library only.
"""

from __future__ import annotations

import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

USER_AGENT = "smart-wl-hunter/1.0"
GITHUB_API_BASE = "https://api.github.com"
RAW_GITHUB_BASE = "https://raw.githubusercontent.com"

IGARECK_REPO = "igareck/vpn-configs-for-russia"
ZIENG_REPO = "zieng2/wl"

WL_KEYWORDS = ("white", "cidr", "sni", "wl")
EXCLUDED_DIR_FRAGMENTS = ("tor-bridges/",)

MAX_CANDIDATES = 300
TOP_NODES = 20
TCP_TIMEOUT_SEC = 2.5
MAX_WORKERS = 50
HTTP_TIMEOUT_SEC = 20

ALLOWED_TRANSPORTS = {"tcp", "ws", "grpc", "httpupgrade"}
ALLOWED_SECURITY = {"reality", "tls"}

PRIVATE_SUBNETS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "224.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]

VLESS_RE = re.compile(r"vless://[^\s\"'<>]+", re.IGNORECASE)
HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_\-=]+$")

BASE_DIR = Path(__file__).resolve().parent
OUT_JSON = BASE_DIR / "smart-neton.json"
OUT_SUB = BASE_DIR / "sub-wl.txt"


@dataclass(frozen=True)
class SourceFile:
    repo: str
    branch: str
    path: str
    priority_group: int  # 0 = WL priority, 1 = fallback non-WL
    sort_rank: int


@dataclass
class CandidateNode:
    raw_link: str
    host: str
    port: int
    security: str
    transport: str
    sni: str
    remark: str
    outbound_body: dict[str, Any]
    priority_group: int
    source_path: str
    latency_ms: float | None = None


def _github_headers(accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": accept,
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    return headers


def http_get_text(url: str, headers: dict[str, str] | None = None) -> str:
    req = urllib.request.Request(url, headers=headers or {"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SEC) as resp:
        data = resp.read()
    return data.decode("utf-8", errors="replace")


def list_repo_txt_files(repo: str) -> tuple[str, list[str]]:
    """Use GitHub API to discover all .txt files on main/master/default branch."""
    branches_to_try: list[str] = []
    try:
        meta_raw = http_get_text(f"{GITHUB_API_BASE}/repos/{repo}", headers=_github_headers())
        meta = json.loads(meta_raw)
        default_branch = meta.get("default_branch")
        if isinstance(default_branch, str) and default_branch:
            branches_to_try.append(default_branch)
    except Exception as exc:
        print(f"[warn] Could not read repo metadata for {repo}: {exc}", file=sys.stderr)

    for b in ("main", "master"):
        if b not in branches_to_try:
            branches_to_try.append(b)

    last_err: Exception | None = None
    for branch in branches_to_try:
        try:
            tree_url = f"{GITHUB_API_BASE}/repos/{repo}/git/trees/{urllib.parse.quote(branch)}?recursive=1"
            tree_raw = http_get_text(tree_url, headers=_github_headers())
            tree = json.loads(tree_raw)
            paths = [
                item["path"]
                for item in tree.get("tree", [])
                if item.get("type") == "blob"
                and isinstance(item.get("path"), str)
                and item["path"].lower().endswith(".txt")
            ]
            return branch, paths
        except Exception as exc:
            last_err = exc

    raise RuntimeError(f"Failed to list .txt files for {repo}: {last_err}")


def discover_sources() -> list[SourceFile]:
    sources: list[SourceFile] = []

    # 1) igareck/vpn-configs-for-russia — prioritize white/cidr/sni/wl
    try:
        branch, paths = list_repo_txt_files(IGARECK_REPO)
        for path in paths:
            low = path.lower()
            if any(excl in low for excl in EXCLUDED_DIR_FRAGMENTS):
                continue
            is_wl = any(kw in low for kw in WL_KEYWORDS)
            is_export = low.startswith("export/")

            if is_wl:
                if not is_export and "checked" in low:
                    rank = 10
                elif not is_export and "mobile" in low:
                    rank = 15
                elif not is_export:
                    rank = 20
                else:
                    rank = 40
                sources.append(SourceFile(IGARECK_REPO, branch, path, priority_group=0, sort_rank=rank))
            else:
                # Keep non-WL VLESS files only as lower-priority fallback to fill up to TOP_NODES
                if is_export or "vless" not in low:
                    continue
                rank = 60 if "mobile" in low else 70
                sources.append(SourceFile(IGARECK_REPO, branch, path, priority_group=1, sort_rank=rank))
    except Exception as exc:
        print(f"[warn] Source discovery failed for {IGARECK_REPO}: {exc}", file=sys.stderr)

    # 2) zieng2/wl — take all .txt files
    try:
        branch, paths = list_repo_txt_files(ZIENG_REPO)
        for path in paths:
            low = path.lower()
            if "universal" in low:
                rank = 25
            elif "lite" in low:
                rank = 28
            else:
                rank = 32
            sources.append(SourceFile(ZIENG_REPO, branch, path, priority_group=0, sort_rank=rank))
    except Exception as exc:
        print(f"[warn] Source discovery failed for {ZIENG_REPO}: {exc}", file=sys.stderr)

    sources.sort(key=lambda s: (s.priority_group, s.sort_rank, s.path.lower()))
    return sources


def try_b64_decode(chunk: str) -> str | None:
    cleaned = re.sub(r"\s+", "", chunk)
    if len(cleaned) < 20 or len(cleaned) % 4 == 1:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/_\-=]+", cleaned):
        return None
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8", errors="ignore")
            if "vless://" in decoded.lower():
                return decoded
        except Exception:
            continue
    return None


def extract_vless_links(raw_text: str) -> list[str]:
    """Extract vless:// links from plain text or Base64 subscription content."""
    links: list[str] = []

    def collect(text: str) -> None:
        for match in VLESS_RE.findall(text):
            cleaned = match.strip().rstrip(",;)")
            if cleaned:
                links.append(cleaned)

    collect(raw_text)
    if links:
        return links

    # Try decoding whole document as Base64
    decoded_all = try_b64_decode(raw_text)
    if decoded_all:
        collect(decoded_all)
        if links:
            return links

    # Fallback: try line-by-line Base64 (ignoring comment lines)
    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        decoded_line = try_b64_decode(s)
        if decoded_line:
            collect(decoded_line)

    return links


def parse_query_exact(query: str) -> dict[str, str]:
    """Parse URL query string using unquote (NOT unquote_plus) so '+' is preserved."""
    params: dict[str, str] = {}
    if not query:
        return params
    for part in query.split("&"):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            k, v = part, ""
        key = urllib.parse.unquote(k).strip().lower()
        val = urllib.parse.unquote(v).strip()
        if key:
            params[key] = val
    return params


def is_invalid_host(host: str) -> bool:
    low = host.strip().lower()
    if not low or low in {"0.0.0.0", "localhost", "::", "::1", "127.0.0.1"}:
        return True
    if any(ch.isspace() for ch in low):
        return True
    try:
        ip = ipaddress.ip_address(low)
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
            return True
    except ValueError:
        # Domain name — require at least one dot and no invalid chars
        if "." not in low or not re.fullmatch(r"[a-z0-9.\-_]+", low):
            return True
    return False


def is_valid_uuid(raw_id: str) -> bool:
    try:
        parsed = uuid.UUID(raw_id)
        return parsed.int != 0
    except (ValueError, AttributeError):
        return False


def parse_vless_link(link: str, priority_group: int, source_path: str) -> CandidateNode | None:
    try:
        parsed = urllib.parse.urlsplit(link)
    except Exception:
        return None

    if parsed.scheme.lower() != "vless":
        return None

    raw_user = urllib.parse.unquote(parsed.username or "").strip()
    if not is_valid_uuid(raw_user):
        return None

    raw_host = parsed.hostname
    if not raw_host:
        return None
    host = urllib.parse.unquote(raw_host).strip()
    if is_invalid_host(host):
        return None

    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None or not (1 <= port <= 65535):
        return None

    params = parse_query_exact(parsed.query)
    encryption = params.get("encryption") or "none"
    flow = params.get("flow") or ""

    transport = (params.get("type") or params.get("net") or "tcp").lower()
    if transport == "raw":
        transport = "tcp"
    if transport not in ALLOWED_TRANSPORTS:
        return None

    security = (params.get("security") or "none").lower()
    if security not in ALLOWED_SECURITY:
        return None

    stream_settings: dict[str, Any] = {
        "network": transport,
        "security": security,
    }

    sni = params.get("sni") or params.get("servername") or ""
    fp = params.get("fp") or params.get("fingerprint") or ""

    if security == "reality":
        pbk = params.get("pbk") or params.get("publickey") or ""
        sid = params.get("sid") or params.get("shortid") or ""
        spx = params.get("spx") or params.get("spiderx") or ""

        if not pbk or len(pbk) < 32 or not B64URL_RE.fullmatch(pbk):
            return None
        if not sni:
            return None
        if sid and (len(sid) > 16 or not HEX_RE.fullmatch(sid)):
            return None

        reality_settings: dict[str, Any] = {
            "serverName": sni,
            "fingerprint": fp or "chrome",
            "publicKey": pbk,
            "shortId": sid,
        }
        if spx:
            reality_settings["spiderX"] = spx
        stream_settings["realitySettings"] = reality_settings

    elif security == "tls":
        tls_settings: dict[str, Any] = {}
        if sni:
            tls_settings["serverName"] = sni
        if fp:
            tls_settings["fingerprint"] = fp
        alpn_raw = params.get("alpn") or ""
        if alpn_raw:
            alpn_list = [item.strip() for item in alpn_raw.split(",") if item.strip()]
            if alpn_list:
                tls_settings["alpn"] = alpn_list
        allow_insecure_val = (params.get("allowinsecure") or params.get("insecure") or "").lower()
        if allow_insecure_val in {"1", "true", "yes"}:
            tls_settings["allowInsecure"] = True
        stream_settings["tlsSettings"] = tls_settings

    if transport == "tcp":
        header_type = (params.get("headertype") or "none").lower()
        if header_type == "http":
            req_path = params.get("path") or "/"
            req_host = params.get("host") or ""
            req_headers: dict[str, Any] = {}
            if req_host:
                req_headers["Host"] = [h.strip() for h in req_host.split(",") if h.strip()]
            tcp_settings: dict[str, Any] = {
                "header": {
                    "type": "http",
                    "request": {
                        "path": [p.strip() or "/" for p in req_path.split(",")],
                    },
                }
            }
            if req_headers:
                tcp_settings["header"]["request"]["headers"] = req_headers
            stream_settings["tcpSettings"] = tcp_settings

    elif transport == "ws":
        ws_path = params.get("path") or "/"
        ws_host = params.get("host") or ""
        ws_settings: dict[str, Any] = {"path": ws_path}
        if ws_host:
            ws_settings["host"] = ws_host
        stream_settings["wsSettings"] = ws_settings

    elif transport == "grpc":
        service_name = params.get("servicename") or ""
        grpc_settings: dict[str, Any] = {"serviceName": service_name}
        if (params.get("mode") or "").lower() == "multi":
            grpc_settings["multiMode"] = True
        stream_settings["grpcSettings"] = grpc_settings

    elif transport == "httpupgrade":
        hu_path = params.get("path") or "/"
        hu_host = params.get("host") or ""
        hu_settings: dict[str, Any] = {"path": hu_path}
        if hu_host:
            hu_settings["host"] = hu_host
        stream_settings["httpupgradeSettings"] = hu_settings

    settings: dict[str, Any] = {
        "address": host,
        "port": port,
        "id": raw_user,
        "encryption": encryption,
    }
    # Xray only accepts flow on TCP + TLS/Reality
    if flow and transport == "tcp" and security in {"tls", "reality"}:
        settings["flow"] = flow

    outbound_body: dict[str, Any] = {
        "protocol": "vless",
        "settings": settings,
        "streamSettings": stream_settings,
    }

    remark = urllib.parse.unquote(parsed.fragment).strip()
    return CandidateNode(
        raw_link=link,
        host=host,
        port=port,
        security=security,
        transport=transport,
        sni=sni or params.get("host") or "",
        remark=remark,
        outbound_body=outbound_body,
        priority_group=priority_group,
        source_path=source_path,
    )


def fetch_candidates(sources: list[SourceFile]) -> list[CandidateNode]:
    by_host_port: dict[tuple[str, int], CandidateNode] = {}
    stats_parsed = 0
    stats_skipped = 0

    for src in sources:
        if len(by_host_port) >= MAX_CANDIDATES and src.priority_group > 0:
            break
        encoded_path = "/".join(urllib.parse.quote(seg) for seg in src.path.split("/"))
        raw_url = f"{RAW_GITHUB_BASE}/{src.repo}/{urllib.parse.quote(src.branch)}/{encoded_path}"
        try:
            text = http_get_text(raw_url)
        except Exception as exc:
            print(f"[warn] Failed to fetch {src.repo}/{src.path}: {exc}", file=sys.stderr)
            continue

        links = extract_vless_links(text)
        added_here = 0
        for link in links:
            node = parse_vless_link(link, src.priority_group, f"{src.repo}/{src.path}")
            if node is None:
                stats_skipped += 1
                continue
            stats_parsed += 1
            key = (node.host.lower(), node.port)
            existing = by_host_port.get(key)
            if existing is None:
                if len(by_host_port) >= MAX_CANDIDATES and src.priority_group > 0:
                    continue
                by_host_port[key] = node
                added_here += 1
            elif src.priority_group < existing.priority_group:
                by_host_port[key] = node
                added_here += 1

        print(f"[fetch] {src.repo}/{src.path} (tier={src.priority_group}): links={len(links)}, new={added_here}")

    candidates = list(by_host_port.values())
    candidates.sort(key=lambda c: c.priority_group)
    candidates = candidates[:MAX_CANDIDATES]
    print(f"[info] Parsed={stats_parsed}, skipped={stats_skipped}, unique host:port candidates={len(candidates)}")
    return candidates


def tcp_probe(node: CandidateNode, timeout: float = TCP_TIMEOUT_SEC) -> CandidateNode | None:
    start = time.perf_counter()
    try:
        with socket.create_connection((node.host, node.port), timeout=timeout):
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            node.latency_ms = round(elapsed_ms, 1)
            return node
    except OSError:
        return None


def select_top_alive(candidates: list[CandidateNode]) -> list[CandidateNode]:
    alive: list[CandidateNode] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = [pool.submit(tcp_probe, cand) for cand in candidates]
        for fut in concurrent.futures.as_completed(futures):
            result = fut.result()
            if result is not None:
                alive.append(result)

    # Whitelist nodes (priority_group=0) always rank before fallback nodes (priority_group=1),
    # sorted by lowest TCP latency within each tier.
    alive.sort(key=lambda n: (n.priority_group, n.latency_ms if n.latency_ms is not None else 9e9, n.host.lower(), n.port))

    selected: list[CandidateNode] = []
    seen_hosts: set[str] = set()
    for node in alive:
        host_key = node.host.lower()
        if host_key in seen_hosts:
            continue
        seen_hosts.add(host_key)
        selected.append(node)
        if len(selected) >= TOP_NODES:
            break

    wl_count = sum(1 for n in selected if n.priority_group == 0)
    fb_count = len(selected) - wl_count
    print(f"[info] Alive total={len(alive)}, selected unique-host={len(selected)} (WL={wl_count}, fallback={fb_count})")
    return selected


def build_xray_config(nodes: list[CandidateNode]) -> dict[str, Any]:
    outbounds: list[dict[str, Any]] = []
    for idx, node in enumerate(nodes):
        outbound = {"tag": f"proxy-{idx}", **node.outbound_body}
        outbounds.append(outbound)

    outbounds.append({"tag": "direct", "protocol": "freedom"})
    outbounds.append({"tag": "block", "protocol": "blackhole"})

    return {
        "log": {
            "loglevel": "warning",
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": True,
                },
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                },
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "settings": {
                    "allowTransparent": False,
                },
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                },
            },
        ],
        "outbounds": outbounds,
        "observatory": {
            "subjectSelector": ["proxy-"],
            "probeURL": "https://www.gstatic.com/generate_204",
            "probeInterval": "30s",
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [
                {
                    "tag": "auto-balancer",
                    "selector": ["proxy-"],
                    "strategy": {
                        "type": "leastPing",
                    },
                    "fallbackTag": "proxy-0",
                }
            ],
            "rules": [
                {
                    "type": "field",
                    "ip": PRIVATE_SUBNETS,
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "balancerTag": "auto-balancer",
                },
            ],
        },
    }


def write_outputs(nodes: list[CandidateNode]) -> None:
    config = build_xray_config(nodes)
    OUT_JSON.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    plain_sub = "\n".join(node.raw_link for node in nodes)
    b64_sub = base64.b64encode(plain_sub.encode("utf-8")).decode("ascii")
    OUT_SUB.write_text(b64_sub + "\n", encoding="utf-8")


def main() -> int:
    sources = discover_sources()
    if not sources:
        print("[error] No source files discovered from GitHub API.", file=sys.stderr)
        return 1

    print(f"[info] Discovered {len(sources)} source files.")
    candidates = fetch_candidates(sources)
    if not candidates:
        print("[error] No valid VLESS candidates parsed.", file=sys.stderr)
        return 1

    selected = select_top_alive(candidates)
    if not selected:
        print("[error] No alive nodes responded to TCP check.", file=sys.stderr)
        return 1

    write_outputs(selected)

    print("\n=== Selected nodes ===")
    for idx, node in enumerate(selected):
        tier_label = "WL" if node.priority_group == 0 else "FB"
        print(
            f"  proxy-{idx:02d} [{tier_label}] {node.latency_ms:6.1f} ms | "
            f"{node.host}:{node.port} | {node.transport}/{node.security} | "
            f"sni={node.sni or '-'}"
        )

    print(f"\n[done] Wrote {OUT_JSON} ({len(selected)} nodes) and {OUT_SUB}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
