#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VPN Gate OpenVPN 数据源抓取、安全消毒解析与跨轮养池状态管理。

融合特性:
  - 抓取容错 (来自 krisxu23/gate): 官方 API + GitHub 镜像双路回退
  - 安全消毒 (来自 erick-hj010/vpngate-auto-sub): 仅白名单提取 OpenVPN 字段，
    彻底剥离 up/down/script-security 等可执行指令，并精确匹配 data-ciphers
  - 质量过滤: 剔除 public-vpn-* 共享大学中继，结合跨轮 alive_count 养池排序
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import re
import threading
import time
import urllib.parse

import requests

VPNGATE_API_URLS = (
    "https://www.vpngate.net/api/iphone/",
    "http://www.vpngate.net/api/iphone/",
)
VPNGATE_MIRROR_URL = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)

DEFAULT_TARGET_COUNTRIES = ("JP", "KR", "TW", "HK", "SG", "US", "GB", "DE", "TH", "CA")
DEFAULT_MAX_CANDIDATES = 120

_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_STATE_LOCK = threading.Lock()
_REGISTRY_LOCK = threading.Lock()
_VPNGATE_REGISTRY: dict[str, dict] = {}


def safe_token(val: str) -> bool:
    """仅允许安全标量字符进入 YAML，拒绝换行/引号/控制字符注入。"""
    return bool(val) and bool(_TOKEN_RE.match(str(val)))


def parse_ovpn_safe(b64_text: str) -> dict | None:
    """从 Base64 .ovpn 文本白名单提取连接字段与 PEM 证书块，丢弃其余一切指令。"""
    if not b64_text:
        return None
    try:
        cfg = base64.b64decode(b64_text, validate=False).decode("utf-8", errors="replace")
    except Exception:
        return None

    def _block(tag: str) -> str | None:
        m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", cfg, re.S)
        if not m:
            return None
        body = m.group(1).strip()
        if "-----BEGIN " not in body or "-----END " not in body:
            return None
        return body

    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    if not remote:
        return None
    server = remote.group(1).strip()
    port = int(remote.group(2))
    if not (1 <= port <= 65535) or not safe_token(server):
        return None

    proto_m = re.search(r"^proto\s+(\w+)", cfg, re.M)
    proto = proto_m.group(1).lower() if proto_m else "tcp"
    if proto.startswith("tcp"):
        proto = "tcp"
    elif proto.startswith("udp"):
        proto = "udp"
    else:
        return None

    cipher_m = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth_m = re.search(r"^auth\s+(\S+)", cfg, re.M)
    cipher = cipher_m.group(1).strip() if cipher_m else "AES-128-CBC"
    auth = auth_m.group(1).strip().upper() if auth_m else "SHA1"
    if not safe_token(cipher) or not safe_token(auth):
        return None

    ca = _block("ca")
    if not ca:
        return None

    return {
        "server": server,
        "port": port,
        "proto": proto,
        "cipher": cipher,
        "auth": auth,
        "ca": ca,
        "cert": _block("cert"),
        "key": _block("key"),
    }


def _parse_csv_rows(text: str) -> list[dict]:
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("*")]
    if not lines:
        return []
    if lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    rows = []
    for r in csv.DictReader(io.StringIO("\n".join(lines))):
        b64 = (r.get("OpenVPN_ConfigData_Base64") or "").strip()
        if not b64 or not r.get("IP"):
            continue
        rows.append({
            "host": (r.get("HostName") or "").strip(),
            "ip": (r.get("IP") or "").strip(),
            "score": _to_int(r.get("Score"), 0),
            "ping": _to_int(r.get("Ping"), 9999),
            "speed": _to_int(r.get("Speed"), 0),
            "country_short": (r.get("CountryShort") or "").strip().upper(),
            "config_b64": b64,
        })
    return rows


def _parse_mirror_json(data) -> list[dict]:
    items = data if isinstance(data, list) else (data.get("data") if isinstance(data, dict) else [])
    rows = []
    for r in items or []:
        if not isinstance(r, dict):
            continue
        b64 = (r.get("OpenVPN_ConfigData_Base64") or r.get("config_b64") or "").strip()
        ip = (r.get("IP") or r.get("ip") or "").strip()
        if not b64 or not ip:
            continue
        rows.append({
            "host": (r.get("HostName") or r.get("host") or "").strip(),
            "ip": ip,
            "score": _to_int(r.get("Score") or r.get("score"), 0),
            "ping": _to_int(r.get("Ping") or r.get("ping"), 9999),
            "speed": _to_int(r.get("Speed") or r.get("speed"), 0),
            "country_short": (r.get("CountryShort") or r.get("country_short") or "").strip().upper(),
            "config_b64": b64,
        })
    return rows


def _to_int(val, default: int) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def fetch_vpngate_rows(session: requests.Session | None = None, timeout: int = 20) -> tuple[list[dict], str]:
    """优先拉取 VPN Gate 官方 API，失败时回退 GitHub 镜像。"""
    sess = session or requests.Session()
    headers = {"User-Agent": "Mozilla/5.0"}

    for url in VPNGATE_API_URLS:
        try:
            r = sess.get(url, headers=headers, timeout=timeout)
            if r.status_code == 200 and "OpenVPN_ConfigData_Base64" in r.text:
                rows = _parse_csv_rows(r.text)
                if rows:
                    return rows, url
        except Exception:
            continue

    try:
        r = sess.get(VPNGATE_MIRROR_URL, headers=headers, timeout=timeout)
        if r.status_code == 200:
            rows = _parse_mirror_json(r.json())
            if rows:
                return rows, VPNGATE_MIRROR_URL
    except Exception:
        pass
    return [], "none"


def load_vpngate_state(state_path: str) -> dict:
    with _STATE_LOCK:
        if not os.path.isfile(state_path):
            return {}
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}


def update_vpngate_state(state_path: str, alive_keys: list[str], ttl_days: int = 14) -> None:
    """跨轮养池: 累加存活次数并清理长期失活记录。"""
    now = int(time.time())
    cutoff = now - ttl_days * 86400
    with _STATE_LOCK:
        state = {}
        if os.path.isfile(state_path):
            try:
                with open(state_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    state = raw
            except Exception:
                state = {}

        # 淘汰过期条目
        cleaned = {
            k: v for k, v in state.items()
            if isinstance(v, dict) and int(v.get("last_seen", 0)) >= cutoff
        }
        alive_set = set(alive_keys)
        for k in alive_set:
            prev = cleaned.get(k) or {}
            cleaned[k] = {
                "alive_count": int(prev.get("alive_count", 0)) + 1,
                "last_seen": now,
            }

        os.makedirs(os.path.dirname(state_path), exist_ok=True)
        tmp = f"{state_path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cleaned, f, ensure_ascii=False, indent=2)
        os.replace(tmp, state_path)


def make_vpngate_uri(ovpn: dict, country_hint: str = "") -> str:
    """生成稳定唯一 URI 并注册解析后的安全 OpenVPN outbound。"""
    digest = hashlib.sha1(
        f"{ovpn['server']}:{ovpn['port']}:{ovpn['proto']}:{ovpn['cipher']}:{ovpn['ca'][:80]}".encode("utf-8")
    ).hexdigest()[:12]
    uri = (
        f"vpngate://{ovpn['server']}:{ovpn['port']}"
        f"?proto={ovpn['proto']}&cc={urllib.parse.quote(country_hint)}&id={digest}"
    )
    outbound = {
        "type": "openvpn",
        "tag": "node",
        "server": ovpn["server"],
        "server_port": int(ovpn["port"]),
        "proto": ovpn["proto"],
        "cipher": ovpn["cipher"],
        "auth": ovpn["auth"],
        "ca": ovpn["ca"],
        "cert": ovpn.get("cert"),
        "key": ovpn.get("key"),
        "country_hint": country_hint,
    }
    with _REGISTRY_LOCK:
        _VPNGATE_REGISTRY[uri] = outbound
    return uri


def parse_vpngate_uri(uri: str) -> dict | None:
    """从内存注册表还原 OpenVPN outbound 字典。"""
    if not uri or not uri.startswith("vpngate://"):
        return None
    with _REGISTRY_LOCK:
        ob = _VPNGATE_REGISTRY.get(uri)
        return dict(ob) if ob else None


def fetch_vpngate_uris(
    session: requests.Session | None = None,
    state_path: str | None = None,
    target_countries: tuple[str, ...] = DEFAULT_TARGET_COUNTRIES,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
) -> tuple[list[str], str]:
    """拉取并筛选 VPN Gate 非共享志愿节点，返回 (vpngate:// URI 列表, 数据源 URL)。"""
    rows, source_url = fetch_vpngate_rows(session=session)
    if not rows:
        return [], source_url

    state = load_vpngate_state(state_path) if state_path else {}
    country_rank = {cc: idx for idx, cc in enumerate(target_countries)}

    parsed_items = []
    seen = set()
    for row in rows:
        host = (row.get("host") or "").lower()
        # 跳过筑波大学高风控共享中继段
        if host.startswith("public-vpn"):
            continue
        cc = (row.get("country_short") or "").upper()
        if target_countries and cc not in country_rank:
            continue
        ovpn = parse_ovpn_safe(row.get("config_b64", ""))
        if not ovpn:
            continue
        dedup_k = (ovpn["server"], ovpn["port"], ovpn["proto"])
        if dedup_k in seen:
            continue
        seen.add(dedup_k)

        uri = make_vpngate_uri(ovpn, country_hint=cc)
        state_key = f"{ovpn['server']}:{ovpn['port']}:{ovpn['proto']}"
        alive_count = int((state.get(state_key) or {}).get("alive_count", 0))
        parsed_items.append((
            -alive_count,
            country_rank.get(cc, 999),
            -int(row.get("score") or 0),
            int(row.get("ping") or 9999),
            uri,
        ))

    parsed_items.sort(key=lambda x: x[:4])
    uris = [item[4] for item in parsed_items[:max_candidates]]
    return uris, source_url
