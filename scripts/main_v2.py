#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
免费节点自动测活订阅池 v2 — 全协议 · Mihomo 内核 · VPN Gate 链式家宽
======================================================================

架构（三阶段流水线）:
  1. 抓取订阅源 → 解析全部协议 URI 为统一节点对象
     (vless/vmess/trojan/ss/hysteria2/tuic/anytls + VPN Gate OpenVPN)
  2. 真实测活（Mihomo v1.19.34 内核，listeners 多 SOCKS 入站 + 节点出站）:
     - 阶段A 端口预检: TCP/QUIC/UDP-OpenVPN 预检, 快速丢弃死端口
     - 阶段B 真实探测: 多 URL 探测 (gstatic 204 / cloudflare trace) 
       + 经代理取真实出口 IP (api.ip.sb/geoip → 一次拿 country+asn+isp)
       + Cloudflare 限时下载测速 → 断流节点识别 (吞吐量不足)
       + cloudflare trace tls=VERIFIED → MITM/劫持节点识别
  3. 分类与导出:
     - 国家: 出口 IP ip-api.com 批量(45req/min 免费) → MaxMind GeoLite2 兜底
     - 属性: hosting=true/CDN网段/IDC ASN → 机房 | mobile=true → 移动
            | 运营商白名单+rDNS → 家宽
     - 导出: Mihomo YAML (含按国家前置→VPN Gate 链式家宽 residential-mihomo.yaml) + 标准 Base64 订阅
"""

import os
import re
import io
import sys
import gzip
import json
import time
import uuid
import base64
import shutil
import socket
import struct
import hashlib
import zipfile
import platform
import tempfile
import threading
import subprocess
import ipaddress
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED

try:
    import requests
    import yaml
    import maxminddb
except ImportError as e:
    print(f"[!] 缺少依赖: {e} — 请先 pip install -r requirements.txt")
    sys.exit(1)

import vpngate_source as vgs

# ══════════════════════════════════════════════════════════════════
# 配置
# ══════════════════════════════════════════════════════════════════

SOURCE_URLS = [
    # ===== krisxu23/ProxyNodeHub 自建发现 (每 6h 自动更新) =====
    "https://raw.githubusercontent.com/krisxu23/ProxyNodeHub/main/output/subscriptions.txt",
]
# ===== 独立机场订阅源 (通过环境变量 FREESUB_AIRPORT_SOURCE_URLS 注入，支持逗号或换行分隔，避免在公开仓库泄露 Secret Gist URL) =====
AIRPORT_SOURCE_URLS = []
AIRPORT_RAW_URIS = set()
AIRPORT_KEYS = set()

OUTPUT_DIR = "output"
COUNTRY_DIR = os.path.join(OUTPUT_DIR, "by-country")
RESIDENTIAL_COUNTRY_DIR = os.path.join(OUTPUT_DIR, "residential-by-country")
AIRPORT_COUNTRY_DIR = os.path.join(OUTPUT_DIR, "airport-by-country")

MIHOMO_VERSION = "v1.19.34"
WORKDIR = os.path.dirname(os.path.abspath(__file__))          # scripts/
BASEDIR = os.path.dirname(WORKDIR)                              # repo root
RUNTIME_DIR = os.path.join(BASEDIR, "runtime")                  # kernels & db
MIHOMO_BIN = os.path.join(RUNTIME_DIR, "mihomo")
VPNGATE_STATE_PATH = os.path.join(OUTPUT_DIR, "vpngate_state.json")
FREESUB_ENABLE_VPNGATE = os.environ.get("FREESUB_ENABLE_VPNGATE", "1") != "0"

# --- 测活阈值 (毫秒/秒) ---
# ★ 分层超时: 首击宽 (12s 容慢节点), 重试窄 (4s 快速放弃死节点)
#   依据 CI 实测: 25 分钟里 ~60% 时间烧在死节点 3×12s 满额重试上
PROBE_TIMEOUT          = 5.5     # 活性首击超时 (秒) — 容纳慢启动节点
PROBE_RETRY_TIMEOUT    = 2.5     # 活性重试超时 (秒) — 死节点快速放弃
PORT_KNOCK_TIMEOUT     = 1.8     # 端口预检超时
IP_ECHO_TIMEOUT        = 4.0     # 出口 IP 检测超时
SPEED_TEST_BYTES       = 2_500_000   # 2.5MB 下载测速 (2.5MB 足以算准吞吐且 < 70KB/s 判定线不变)
SPEED_TEST_BUDGET      = 5.0         # 测速时间预算 (秒) — 2.5MB@70KB/s=36s 必断流, 5s 预算足够判型
SPEED_MIN_BYTES_PER_S  = 70_000      # 吞吐 < 70KB/s 判定断流/不可用 (标准不变)
IP_ECHO_URLS = [                    # 经代理获取出口 IP (多路冗余)
    "https://api.ip.sb/geoip",                         # JSON: country_code/asn/isp
    "https://ipinfo.io/json",                          # JSON: country/org
    "http://ip-api.com/json/?fields=status,query,countryCode,isp,org,as",  # HTTP free
]
LIVENESS_URLS = [                    # 活性探测 URL (全部强制 HTTPS，防止明文 HTTP 绕过 TLS/MITM 校验)
    "https://www.gstatic.com/generate_204",       # 实测 204 OK
    "https://cp.cloudflare.com/generate_204",
]
SPEED_TEST_URLS = [               # 测速端点多路 (实测部分节点商屏蔽 speed.cloudflare.com)
    "https://speed.cloudflare.com/__down?bytes=" + str(SPEED_TEST_BYTES),
    "https://cachefly.cachefly.net/10mb.test",
]
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"      # warp=on 检测套壳节点
MAX_WORKERS_TEST    = 320           # 同时 Mihomo 实测节点数 (20 并发批 × 16 节点/批)
BATCH_PROBES_SIZE   = 16            # 单个 Mihomo 进程承载的并发探测节点数
MAX_WORKERS_FETCH   = 8
MAX_WORKERS_CLASSIFY = 32
IP_INTEL_CACHE_TTL  = 86400         # IP 情报本地缓存有效期 (秒)
TOTAL_TIME_BUDGET_SEC = int(os.environ.get("FREESUB_TIME_BUDGET_SEC", str(45 * 60)))  # 全局 45 分钟软预算 (适配 1h 高频调度)

# 反雪崩/防收缩保护与轻量测速阈值
MIN_SHRINK_RATIO      = 0.4         # 本轮存活 < 上轮 40% 且上轮 >= 30 时拒绝覆盖
MIN_SHRINK_FLOOR      = 30
SPEED_PROBE_TOP_N     = 40          # 仅对家宽 + 低延迟 Top N 做 1.5MB 截断吞吐测速
SPEED_PROBE_BYTES     = 1_500_000
SPEED_PROBE_TIMEOUT   = 4.0

# ip-api.com 免费批量: 15 req/min, 每 req ≤100 IP (仅 HTTP)
IP_API_BATCH_URL = "http://ip-api.com/batch?fields=status,countryCode,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
IP_API_BATCH_SIZE = 100
IP_API_BATCH_RPS_INTERVAL = 4.2     # 60/15s ≈ 每 4.2s 一批

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

# ══════════════════════════════════════════════════════════════════
# 出口 IP 情报 (本地离线兜底)
# ══════════════════════════════════════════════════════════════════

# Cloudflare 官方 Anycast 全网段 (命中即 CDN 任播, 绝非家宽)
CLOUDFLARE_IP_NETWORKS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22",
    "141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20",
    "197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13",
    "104.24.0.0/14","172.64.0.0/13","131.0.72.0/22",
)]

# Google / Fastly / Akamai 等常见 CDN 与云入口段 (命中即标 CDN/机房)
CDN_IP_NETWORKS_EXTRA = [ipaddress.ip_network(n) for n in (
    # Google
    "8.8.4.0/24","8.8.8.0/24","8.34.208.0/20","8.35.192.0/20","34.64.0.0/10","35.184.0.0/13",
    "35.192.0.0/14","35.196.0.0/15","35.200.0.0/13","35.216.0.0/15","35.220.0.0/14",
    "64.15.112.0/20","64.233.160.0/19","66.102.0.0/20","66.249.64.0/19","72.14.192.0/18",
    "74.125.0.0/16","108.177.0.0/17","142.250.0.0/15","172.217.0.0/16","173.194.0.0/16",
    "209.85.128.0/17","216.58.192.0/19","216.239.32.0/19",
    # Fastly
    "23.235.32.0/20","43.249.72.0/22","103.244.50.0/24","103.245.222.0/23",
    "104.156.80.0/20","140.248.64.0/18","146.75.0.0/16","151.101.0.0/16",
    "157.52.64.0/18","167.82.0.0/17","199.232.0.0/16","204.129.196.0/22",
    # Akamai (核心段)
    "23.32.0.0/13","23.64.0.0/14","23.192.0.0/11","23.197.0.0/16",
    "95.100.0.0/15","104.64.0.0/10","184.24.0.0/13","184.84.0.0/14",
    # Cloudflare Spectrum / 托管入口
    "104.16.0.0/12",
)]

# 已知云/机房 ASN (离线兜底用; 在线 ip-api hosting=true 为主判据)
DATACENTER_ASNS = {
    13335,  # Cloudflare
    16509, 14618,  # AWS
    15169, 396982,  # Google
    8075, 8068,  # Microsoft
    24940,  # Hetzner
    16276,  # OVH
    14061,  # DigitalOcean
    31898, 63949,  # Oracle
    45102,  # Alibaba
    132203,  # Tencent
    20473,  # Choopa/Vultr 早期
    60068,  # Datacamp (CDN77)
    55081,  # Hostinger
    197540,  # Hostinger EU
    51167,  # Contabo
    8560,  # 1&1 / IONOS
    42708,  # IONOS
    201814, 49981,  # Hosthatch/Hostkey 类
    212238, 46652,  # Serverius/OVH 类
    141995, 200019, 136907, 39351, 9009,  # M247/Hosthatch 等
    174, 3356, 1299, 2914, 6939,  # 骨干 (Cogent/Lumen/Arelion/NTT/Hurricane)
    199524, 206096, 49505,  # Selectel/WorldStream
    62240, 49304, 34665, 209242, 219337, 44477,
    200651, 202685, 210644, 205628, 51852, 204544, 397373, 140224,  # 小型 IDC
    54866,  # Parsebian/HydraTransit 类
    # ★ 实测漏网: 收购家宽段/伪装 DSL rDNS 的云边网络 (ip-api proxy=true 案例补充)
    62610,  # Zenlayer (AS62610, rDNS 带 dsl.speakeasy.net 但 proxy=true)
    60205,  # 62610 关联段
    8342,  # Deltacomputers/Evrasia 类
    9009, 47692, 62041, 56630, 57502,  # Serverius/ProXmedia/Clouvider 类
}

# 民用宽带 ASN 白名单 (离线兜底; 关键国家主流运营商)
RESIDENTIAL_ASNS = {
    # 台湾
    3462,    # Chunghwa Telecom (中华电信)
    9924, 17709, 4780, 18049,  # 亚太电信/远传/台湾大哥大/凯擘
    9269, 3491,  # 台湾硕网/和宇宽频
    # 香港
    4760, 476, 4515, 9229, 9266, 10103,  # PCCW/HKT/CUHK/HGC/HKBN/HKTBB
    9059, 38861,  # Hong Kong Broadband
    # 日本
    4713, 2516, 17676, 4721, 2497, 9605, 17511, 9318, 2518, 20193,
    # Softbank/NTT Communications/KDDI/IIJ/Sony/Plala/@nifty/JCN
    4766, 3786, 17816, 9357,
    # 韩国
    4713, 9318, 17816, 9357, 4766,  # KT/LG/SK  
    # 美国
    701, 7018, 7922, 20115, 22773, 10796, 20057, 11427, 10507, 6128,
    33363, 21928, 10777, 33660, 33661, 33662, 36466, 53417, 55136,
    20057, 19024, 12271, 11404, 6983, 33554, 7155, 30162, 10790,
    # Comcast (7922/33487/22263...) / Charter (20115/10796/20057) / Cox / AT&T / Verizon
    702, 703, 704, 705, 706, 709, 710, 711, 712, 713, 714, 715,  # legacy Verizon
    2828, 20001, 3549,  # CenturyLink/Level3 (部分为家宽)
    6167, 6162, 7018,  # AT&T
    5056,  # Cox East
    10796,  # Charter
    11351,  # TWC
    6128,  # Atlantis
    # 英国
    2856, 5607, 20650, 13285, 12576, 12725, 19541, 33950, 5413,
    # BT/TalkTalk/Orange/Virgin/Plusnet/Sky/Eclipse
    # 德国
    3320, 3209, 6805, 8888, 9145, 13237, 15366, 20879, 16097, 15594,
    # DT/Vodafone/EWE/netcup/Telefónica
    # 法国
    3215, 12322, 15557, 5410, 21590, 22869, 8228, 8220, 12670,
    # Orange/Free/SFR/Bouygues/LDN/9.tel
    # 荷兰 / 比利时
    33915, 20857, 5418, 6777, 15535, 6830, 8683,
    # KPN/Ziggo/Tele2/Solcon/Proximus/Telenet
    # 加拿大
    577, 6539, 812, 7992, 22995, 23498, 30645, 11260, 5645, 13331,
    # Bell/Rogers/Corus/Cogeco/Videotron/Telus
    # 澳大利亚 / 新西兰
    1221, 4764, 4761, 4747, 4802, 4804, 38293, 9443, 23871, 4771,
    # Telstra/Optus/iinet/AAPT/Exetel/SparkNZ
    # 新加坡 / 马来西亚
    9506, 9224, 10091, 4657, 32308, 55553, 177545, 9534, 17971, 24210,
    # Singtel/StarHub/M1/MyRepublic/TM/Maxis/Time
    # 巴西 / 拉美
    28573, 26599, 28598, 22085, 27699, 11014, 16832, 16397, 26615,
    # Claro/Vivo/Algar/Brisanet
    # 土耳其 / 俄罗斯 / 哈萨克
    9121, 34984, 15924, 31103, 47853, 25513, 12714, 8359, 12389,
    # Türk Telekom/Vodafone TR/MTS/Rostelecom/Kazakhtelecom
    # 意大利 / 西班牙
    3269, 30722, 12874, 12392, 12474, 3352, 12479, 12430,
    # Telecom Italia/Fastweb/Vodafone IT/Telefónica ES
    # 印度 / 越南 / 泰国 / 菲律宾 / 印尼
    55836, 9829, 9498, 17813, 7552, 9675, 7568, 45773, 45543,
    7590, 17457, 131293, 9336, 23969, 24099, 38251,
    # 印尼 Telkomsel/Indosat/Smartfren; 越南 Viettel/FPT; 泰国 AIS/True (45899 VNPT 混用较多, 交由在线情报判定)
}

# rDNS / ISP 名称关键词 (大小写不敏感; 离线兜底)
IDC_NAME_PATTERNS = [
    "hosting", "hoster", "datacenter", "data center", "cloud", "server",
    "vps", "dedicated", "colo", "colocation", "compute", "storage",
    "amazon", "aws", "google cloud", "microsoft", "azure", "oracle",
    "digitalocean", "linode", "vultr", "choopa", "hetzner", "ovh",
    "contabo", "m247", "leaseweb", "online s.a.s", "scaleway",
    "alibaba", "tencent", "huawei cloud", "ucloud", "jdcloud", "ksyun",
    "fastly", "cloudflare", "akamai", "cdn", "anycast", "edge network",
    "hostkey", "selectel", "aeza", "justhost", "idnica", "hostinger",
    "ionos", "1&1", "godaddy", "namecheap", "sucuri", "ispxk",
    "zenlayer", "zencom", "g-core", "gcore", "netcup", "hetzner",
]

RESIDENTIAL_NAME_PATTERNS = [
    # 通用家宽特征
    "broadband", "pppoe", "pppoa", "dsl", "cable", "fiber", "ftth",
    "fibre", "dynamic", "dial", "dialup", "residential", "home",
    "consumer", "cust", "customer", "subscriber", "pool", "dynamic-ip",
    # 台湾
    "chunghwa", "hinet", "taiwanmobile", "twn", "aptg", "kbro",
    "tfn", "sparq", "seednet", "data communication business group",
    # 香港
    "hkbn", "hong kong broadband", "pccw", "hkt", "hgc", "smartone",
    "netvigator", "citic telecom", "i-cable", "hk cable",
    # 日本
    "softbank", "ocn", "plala", "so-net", "iiJmio home", "eonet",
    "kddi", "jcom", "au broadband", "biglobe", "nifty",
    # 韩国
    "korea telecom", "kt corp", "sk broadband", "lgu+", "lg uplus",
    # 美国
    "comcast", "charter communications", "spectrum", "cox communications",
    "at&t", "at and t", "bellsouth", "sbc internet", "qwest", "centurylink",
    "verizon fios", "verizon online", "frontier communications", "windstream",
    "altice", "optimum online", "rcn", "wave broadband", "consolidated",
    "hughes", "viasat", "starlink", "mediaserv",
    # 欧洲
    "deutsche telekom", "telekom deutschland", "vodafone d2", "kabel deutschland",
    "british telecom", "bt broadband", "virgin media", "sky uk", "talktalk",
    "orange sa", "free SAS".lower(), "sfr", "bouygues", "bbox", "numericable",
    "kpn", "ziggo", "t-mobile netherlands", "proximus", "telenet",
    "telefonica", "movistar", "vodafone espana", "jazztel", "orange es",
    "telecom italia", "fastweb home", "iliad italia", "windtre",
    "swisscom", "a1 telekom", "magyar telekom", "o2 czech",
    "telia sweden", "telenor", "tele2 sweden", "bredband2",
    "rostelecom home", "mgts", "ertelecom", "dom.ru", "mtu-moscow",
    # 亚太其他
    "singtel", "starhub", "m1 limited", "myrepublic", "viewqwest",
    "maxis", "unifi", "time dotcom", "tm net", "celcom",
    "ais", "true internet", "3bb", "dtac tri", "ntc net",
    "viettel", "vnpt", "fpt telecom", "cmc telecom", "vinaphone",
    "pldt", "globe telecom", "converge ict", "sky broadband ph",
    "telkomsel", "indosat", "xl axiata", "biznet networks", "first media",
    # 拉美 / 土耳其 / 其他
    "claro", "vivo", "tim brasil", "oi internet", "net servicos",
    "turk telekom", "superonline", "ttk", "kablonet", "vodafone net",
    " kazakhtelecom", "beeline kz", "izatelecom",
    "bigpond", "iinet", "optus", "tpg internet", "aussie broadband",
    "spark nz", "vodafone nz", "2degrees", "orcon", "slingshot",
]

# 协议 → 全称 (命名用)
PROTOCOL_LABELS = {
    "vless": "VLESS", "vmess": "VMESS", "trojan": "Trojan",
    "ss": "Shadowsocks", "hysteria2": "Hysteria2", "tuic": "TUIC",
    "anytls": "AnyTLS",
}

COUNTRY_NAMES = {
    "HK": "中国香港 (Hong Kong)", "TW": "中国台湾 (Taiwan)", "JP": "日本 (Japan)",
    "SG": "新加坡 (Singapore)", "US": "美国 (United States)", "KR": "韩国 (South Korea)",
    "DE": "德国 (Germany)", "GB": "英国 (United Kingdom)", "CA": "加拿大 (Canada)",
    "FR": "法国 (France)", "NL": "荷兰 (Netherlands)", "RU": "俄罗斯 (Russia)",
    "IN": "印度 (India)", "AU": "澳大利亚 (Australia)", "IT": "意大利 (Italy)",
    "ES": "西班牙 (Spain)", "TR": "土耳其 (Turkey)", "AE": "阿联酋 (UAE)",
    "BR": "巴西 (Brazil)", "MY": "马来西亚 (Malaysia)", "TH": "泰国 (Thailand)",
    "VN": "越南 (Vietnam)", "PH": "菲律宾 (Philippines)", "ID": "印尼 (Indonesia)",
    "MX": "墨西哥 (Mexico)", "AR": "阿根廷 (Argentina)", "CL": "智利 (Chile)",
    "CO": "哥伦比亚 (Colombia)", "PE": "秘鲁 (Peru)", "ZA": "南非 (South Africa)",
    "EG": "埃及 (Egypt)", "KE": "肯尼亚 (Kenya)", "NG": "尼日利亚 (Nigeria)",
    "UA": "乌克兰 (Ukraine)", "PL": "波兰 (Poland)", "SE": "瑞典 (Sweden)",
    "NO": "挪威 (Norway)", "FI": "芬兰 (Finland)", "DK": "丹麦 (Denmark)",
    "CH": "瑞士 (Switzerland)", "AT": "奥地利 (Austria)", "BE": "比利时 (Belgium)",
    "IE": "爱尔兰 (Ireland)", "PT": "葡萄牙 (Portugal)", "GR": "希腊 (Greece)",
    "CZ": "捷克 (Czech)", "RO": "罗马尼亚 (Romania)", "HU": "匈牙利 (Hungary)",
    "IL": "以色列 (Israel)", "SA": "沙特 (Saudi Arabia)", "QA": "卡塔尔 (Qatar)",
    "KZ": "哈萨克斯坦 (Kazakhstan)", "UZ": "乌兹别克斯坦 (Uzbekistan)",
    "PK": "巴基斯坦 (Pakistan)", "BD": "孟加拉 (Bangladesh)", "LK": "斯里兰卡 (Sri Lanka)",
    "NP": "尼泊尔 (Nepal)", "MM": "缅甸 (Myanmar)", "KH": "柬埔寨 (Cambodia)",
    "LA": "老挝 (Laos)", "NZ": "新西兰 (New Zealand)", "EE": "爱沙尼亚 (Estonia)",
    "LV": "拉脱维亚 (Latvia)", "LT": "立陶宛 (Lithuania)", "BG": "保加利亚 (Bulgaria)",
    "RS": "塞尔维亚 (Serbia)", "HR": "克罗地亚 (Croatia)", "SK": "斯洛伐克 (Slovakia)",
    "SI": "斯洛文尼亚 (Slovenia)", "IS": "冰岛 (Iceland)", "LU": "卢森堡 (Luxembourg)",
    "MT": "马耳他 (Malta)", "CY": "塞浦路斯 (Cyprus)", "GE": "格鲁吉亚 (Georgia)",
    "AM": "亚美尼亚 (Armenia)", "AZ": "阿塞拜疆 (Azerbaijan)", "MD": "摩尔多瓦 (Moldova)",
    "BY": "白俄罗斯 (Belarus)", "SC": "塞舌尔 (Seychelles)", "OTHER": "其他地区 (Other)",
}


# ══════════════════════════════════════════════════════════════════
# 工具函数
# ══════════════════════════════════════════════════════════════════

def get_country_flag(country_code: str) -> str:
    if not country_code:
        return "🌐"
    cc = country_code.upper()
    if cc in ("OTHER", "ZZ", "XX", "T1", "A1", "A2"):
        return "🌐"
    if len(cc) == 2 and cc.isalpha() and cc.isascii():
        return chr(ord(cc[0]) + 127397) + chr(ord(cc[1]) + 127397)
    return "🌐"


def b64_decode(data: str) -> str:
    """容错 base64 解码 (支持标准/URL-safe/缺失 padding)"""
    data = data.strip()
    try:
        pad = -len(data) % 4
        if data and data[-1] not in "=":
            data += "=" * pad
        if "+" in data or "/" in data:
            raw = base64.b64decode(data)
        else:
            raw = base64.urlsafe_b64decode(data)
        return raw.decode("utf-8", errors="ignore")
    except Exception:
        pass
    try:
        raw = base64.b64decode(data + "=" * (-len(data) % 4))
        return raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""


# ══════════════════════════════════════════════════════════════════
# HTTP 会话 (两分离设计):
#
# 【设计定位: 测活视角 = GitHub Actions 美国微软云 (海外直连节点)】
#   节点从海外可达即入库; 大陆用户经前置代理(链式)访问 —— 与 CI 同视角。
#   因此: 本地开发机 (大陆网络) 只用于调试, 抓订阅源需借系统代理过墙;
#   生产环境 (Actions) 无代理直连, 天然正确。
#
#   - DIRECT_SESSION (trust_env=True): 抓订阅源/下载数据库/IP情报/Scamalytics。
#       本地: 经系统代理 (v2rayN) 过墙; Actions: 直连 — 两种环境都正确。
#   - PROBE_SESSION (trust_env=False): 经 sing-box SOCKS 探测节点。
#       强制隔离环境代理, 保证测的是"运行机→节点"真实链路。
#       (本地调试时受 GFW 影响的失败 ≠ 节点死亡, Actions 上会得到真实结果;
#        宁可本地多杀, 不可 CI 误杀 — 生产判定以 Actions 为准)
# ══════════════════════════════════════════════════════════════════

_THREAD_LOCAL = threading.local()

def get_direct_session() -> requests.Session:
    """线程隔离的直连 Session (抓订阅源/下载数据库/IP情报/Scamalytics)"""
    sess = getattr(_THREAD_LOCAL, "direct_session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = True
        sess.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
        _THREAD_LOCAL.direct_session = sess
    return sess

def get_probe_session() -> requests.Session:
    """线程隔离的节点探测 Session (强制隔离环境代理, 防污染测试结果)"""
    sess = getattr(_THREAD_LOCAL, "probe_session", None)
    if sess is None:
        sess = requests.Session()
        sess.trust_env = False
        sess.headers.update({"User-Agent": USER_AGENT})
        _THREAD_LOCAL.probe_session = sess
    return sess

# 兼容单线程调用保留的别名
DIRECT_SESSION = requests.Session()
DIRECT_SESSION.trust_env = True
DIRECT_SESSION.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})

PROBE_SESSION = requests.Session()
PROBE_SESSION.trust_env = False
PROBE_SESSION.headers.update({"User-Agent": USER_AGENT})


def http_get(url: str, timeout: int = 15, headers: dict = None) -> requests.Response:
    h = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        h.update(headers)
    return get_direct_session().get(url, timeout=timeout, headers=h)


def ensure_directories():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    os.makedirs(COUNTRY_DIR, exist_ok=True)
    os.makedirs(RESIDENTIAL_COUNTRY_DIR, exist_ok=True)
    os.makedirs(RUNTIME_DIR, exist_ok=True)


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip())
        return True
    except ValueError:
        return False


def parse_host_port(hostinfo: str):
    """解析 '[v6]:port' 或 'v4:port' 或 'host:port'"""
    hostinfo = hostinfo.strip()
    if hostinfo.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", hostinfo)
        if m:
            return m.group(1), int(m.group(2)) if m.group(2) else 0
        return hostinfo, 0
    if hostinfo.count(":") == 1:
        host, _, port = hostinfo.rpartition(":")
        if host and port.isdigit():
            return host, int(port)
    if hostinfo.count(":") > 1 and is_ip_literal(hostinfo):
        return hostinfo, 0  # 裸 IPv6 无端口
    parts = hostinfo.rsplit(":", 1)
    if len(parts) == 2 and parts[1].isdigit():
        return parts[0], int(parts[1])
    return hostinfo, 0


# ══════════════════════════════════════════════════════════════════
# 环境准备 (sing-box / GeoLite)
# ══════════════════════════════════════════════════════════════════

def download_file(url: str, dest: str, timeout: int = 300, retries: int = 3):
    """下载文件到本地; 分块流式 + 原子替换 + 重试 + 镜像切换
    (GitHub 直连失败自动尝试 jsdelivr 镜像 — 本地大陆网络/CI 偶发限流都更稳)"""
    if os.path.exists(dest) and os.path.getsize(dest) > 1024:
        return
    # 镜像: github.com/OWNER/REPO/... → cdn.jsdelivr.net/gh/OWNER/REPO@...
    mirrors = [url]
    m = re.match(r"^https://(?:github\.com|raw\.githubusercontent\.com)/([^/]+)/([^/]+)/(?:raw|releases/download)/(.+)$", url)
    if m and "releases/download" not in url:
        owner, repo, path = m.groups()
        mirrors.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo.replace('.git','')}@{path}")
    print(f"[*] 下载: {url}")
    tmp = dest + ".part"
    last_err = None
    for mirror in mirrors:
        for attempt in range(retries):
            try:
                with DIRECT_SESSION.get(mirror, timeout=timeout, stream=True,
                                        headers={"Accept": "*/*"}) as r:
                    r.raise_for_status()
                    with open(tmp, "wb") as f:
                        for chunk in r.iter_content(chunk_size=1 << 20):
                            if chunk:
                                f.write(chunk)
                if os.path.getsize(tmp) < 1024:
                    raise RuntimeError(f"下载不完整: {os.path.getsize(tmp)} bytes")
                os.replace(tmp, dest)
                return
            except Exception as e:
                last_err = e
                if attempt < retries - 1:
                    wait = 3 * (attempt + 1)
                    print(f"[!] 下载失败 (第{attempt+1}次): {str(e)[:70]} — {wait}s 后重试")
                    time.sleep(wait)
        if len(mirrors) > 1 and mirror != mirrors[-1]:
            print(f"[!] 切换镜像: {mirrors[1]}")
    # 清理失败的半截文件
    try:
        if os.path.exists(tmp):
            os.remove(tmp)
    except OSError:
        pass
    raise RuntimeError(f"下载最终失败 ({mirrors[0]}): {last_err}")


def setup_environment():
    print("[*] 准备 Mihomo 内核与 GeoLite2 离线数据库 ...")
    os.makedirs(RUNTIME_DIR, exist_ok=True)

    # --- Mihomo (>= 1.19.34, 原生支持 openvpn + listeners + dialer-proxy) ---
    exe = MIHOMO_BIN + (".exe" if os.name == "nt" else "")
    if not os.path.exists(exe) or os.path.getsize(exe) < 1024:
        system = "windows" if os.name == "nt" else "linux"
        ext = "zip" if system == "windows" else "gz"
        url = (f"https://github.com/MetaCubeX/mihomo/releases/download/"
               f"{MIHOMO_VERSION}/mihomo-{system}-amd64-{MIHOMO_VERSION}.{ext}")
        archive = os.path.join(RUNTIME_DIR, f"mihomo.{ext}")
        download_file(url, archive)
        if system == "windows":
            with zipfile.ZipFile(archive) as z:
                for name in z.namelist():
                    if name.endswith(".exe"):
                        with z.open(name) as src, open(exe, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                        break
        else:
            with gzip.open(archive, "rb") as src, open(exe, "wb") as dst:
                shutil.copyfileobj(src, dst)
        os.chmod(exe, 0o755)
        try:
            os.remove(archive)
        except OSError:
            pass
    # 校验内核可运行
    try:
        ver = subprocess.run([exe, "-v"], capture_output=True, text=True, timeout=20)
        first = (ver.stdout or "").splitlines()[0] if ver.stdout else "?"
        print(f"[+] Mihomo 内核就绪: {first.strip()}")
    except Exception as e:
        print(f"[!] Mihomo 内核无法运行: {e}")
        raise

    # --- GeoLite2 数据库 ---
    country_db = os.path.join(RUNTIME_DIR, "Country.mmdb")
    asn_db = os.path.join(RUNTIME_DIR, "ASN.mmdb")
    download_file("https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb", country_db)
    download_file("https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb", asn_db)
    print(f"[+] GeoLite 数据库就绪: Country={os.path.getsize(country_db)//1024}KB, ASN={os.path.getsize(asn_db)//1024}KB")


# ═══════════════════════════════════════════N═══════════════════════
# 节点 URI 解析 (全协议 → sing-box outbound JSON)
# ═══════════════════════════════════════════N═══════════════════════

def _query_dict(query: str) -> dict:
    return {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}


def _parse_tls_params(params: dict, host: str) -> dict:
    """从 URI query 提取 TLS/Reality 设置 → sing-box 格式"""
    security = params.get("security", "").lower()
    tls = {}
    if security == "reality":
        pbk = params.get("pbk", "")
        if not pbk:
            return None
        tls = {
            "enabled": True,
            "server_name": params.get("sni", params.get("peer", host)),
            "utls": {"enabled": True, "fingerprint": params.get("fp", "chrome")},
            "reality": {"enabled": True, "public_key": pbk, "short_id": params.get("sid", "")},
        }
    elif security in ("tls", "xtls"):
        tls = {
            "enabled": True,
            "server_name": params.get("sni", params.get("peer", host)),
            "insecure": params.get("allowInsecure", "0") in ("1", "true"),
            "alpn": params.get("alpn", "").split(",") if params.get("alpn") else None,
        }
        if params.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": params["fp"]}
        if tls.get("alpn") is None:
            del tls["alpn"]
    return tls or None


def _parse_transport(params: dict) -> dict:
    """从 URI query 提取传输层 → sing-box transport 格式"""
    network = params.get("type", "tcp").lower()
    if network in ("tcp", "none", "raw"):
        return None
    if network == "ws":
        t = {"type": "ws"}
        if params.get("path"):
            t["path"] = urllib.parse.unquote(params["path"])
        if params.get("host"):
            t["headers"] = {"Host": params["host"]}
        # 0-RTT early data (v2ray ws 0-RTT: path 含 ?ed=2560 时由 max-early-data 指定)
        if params.get("ed"):
            t["max_early_data"] = 2560
            t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        return t
    if network in ("grpc", "gun"):
        t = {"type": "grpc"}
        if params.get("serviceName"):
            t["service_name"] = urllib.parse.unquote(params["serviceName"])
        return t
    if network in ("h2", "http"):   # v2ray 生态两种写法都有: type=h2 / type=http (导出用 http, 兼容两者)
        t = {"type": "http"}
        host = params.get("host", "")
        if host:
            t["host"] = [h for h in host.split(",") if h]
        if params.get("path"):
            t["path"] = urllib.parse.unquote(params["path"])
        return t
    if network == "httpupgrade":
        t = {"type": "httpupgrade"}
        if params.get("path"):
            t["path"] = urllib.parse.unquote(params["path"])
        if params.get("host"):
            t["host"] = params["host"]
        return t
    return None


def parse_vless(uri: str):
    """vless://uuid@host:port?params#name"""
    m = re.match(r"^vless://([^@#]+)@(\[[^\]]+\]|[^:@/]+):(\d+)(?:[/?]([^#]*))?(?:#(.*))?$", uri)
    if not m:
        return None
    user, host, port, query, _name = m.groups()
    params = _query_dict(query or "")
    tls = _parse_tls_params(params, host)
    if params.get("security", "").lower() == "reality" and tls is None:
        return None  # reality 缺 pbk 无法测
    outbound = {
        "type": "vless",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "uuid": user,
    }
    flow = params.get("flow", "")
    if flow and ("vision" in flow or "xtls" in flow):
        outbound["flow"] = flow
    if tls:
        outbound["tls"] = tls
    transport = _parse_transport(params)
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_vmess(uri: str):
    """vmess://base64({v,ps,add,port,id,aid,net,tls,sni,path,host,type})"""
    data = json.loads(b64_decode(uri[8:]))
    if not data:
        return None
    server = str(data.get("add", "")).strip()
    port = int(data.get("port", 0) or 0)
    if not server or port <= 0:
        return None
    outbound = {
        "type": "vmess",
        "tag": "node",
        "server": server,
        "server_port": port,
        "uuid": str(data.get("id", "")).strip(),
        "security": "auto",
    }
    aid = int(data.get("aid", 0) or 0)
    if aid > 0:
        outbound["alter_id"] = aid
    net = str(data.get("net", "tcp")).lower()
    if data.get("tls") in ("tls", "1", 1, True):
        outbound["tls"] = {
            "enabled": True,
            "server_name": str(data.get("sni") or data.get("host") or server).strip(),
            "insecure": str(data.get("verify_cert", "false")).lower() in ("true", "1"),
        }
    transport = None
    if net in ("ws",):
        transport = {"type": "ws"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["headers"] = {"Host": str(data["host"])}
    elif net in ("grpc", "gun"):
        transport = {"type": "grpc"}
        if data.get("path"):
            transport["service_name"] = str(data["path"])
    elif net == "h2":
        transport = {"type": "http"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["host"] = [str(data["host"])]
    elif net == "httpupgrade":
        transport = {"type": "httpupgrade"}
        if data.get("path"):
            transport["path"] = str(data["path"])
        if data.get("host"):
            transport["host"] = str(data["host"])
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_trojan(uri: str):
    """trojan://password@host:port?params#name"""
    m = re.match(r"^trojan://([^@#]+)@(\[[^\]]+\]|[^:@/]+):(\d+)(?:[/?]([^#]*))?(?:#(.*))?$", uri)
    if not m:
        return None
    password, host, port, query, _ = m.groups()
    params = _query_dict(query or "")
    outbound = {
        "type": "trojan",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "password": urllib.parse.unquote(password),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni", params.get("peer", host)),
            "insecure": params.get("allowInsecure", "0") in ("1", "true"),
        },
    }
    if params.get("alpn"):
        outbound["tls"]["alpn"] = params["alpn"].split(",")
    if params.get("fp"):
        outbound["tls"]["utls"] = {"enabled": True, "fingerprint": params["fp"]}
    transport = _parse_transport(params)
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_ss(uri: str):
    """ss://base64(method:password)@host:port#name  或  ss://method:password@... (SIP002)"""
    body = uri[5:].split("#", 1)[0]
    name = urllib.parse.unquote(uri.split("#", 1)[1]) if "#" in uri else ""
    # SIP002: method:password@host:port
    if "@" in body:
        userinfo, _, hostinfo = body.rpartition("@")
        host, port = parse_host_port(hostinfo.split("/")[0].split("?")[0])
        method, password = "", ""
        if ":" in userinfo:
            method, _, password = userinfo.partition(":")
        else:
            dec = b64_decode(userinfo)
            if ":" in dec:
                method, _, password = dec.partition(":")
        method = urllib.parse.unquote(method)
        password = urllib.parse.unquote(password)
        if not (host and port > 0 and method and password):
            return None
        return _ss_outbound(host, port, method, password)
    # legacy: base64(method:password@host:port)
    dec = b64_decode(body)
    if "@" in dec:
        userinfo, _, hostinfo = dec.rpartition("@")
        host, port = parse_host_port(hostinfo.strip())
        method, _, password = userinfo.partition(":")
        if host and port > 0 and method:
            return _ss_outbound(host, port, urllib.parse.unquote(method), urllib.parse.unquote(password))
    return None


def _ss_outbound(host, port, method, password):
    return {
        "type": "shadowsocks",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "method": method.strip().lower(),
        "password": password,
    }


def parse_hysteria2(uri: str):
    """hy2:// / hysteria2:// auth@host:port?sni=..&obfs=salamander&obfs-password=..&insecure=1
    注: auth 可能含 : / 等特殊字符 (如 https:// 前缀的密码) — 以最后一个 @ 为锚点分割"""
    prefix = "hysteria2://" if uri.startswith("hysteria2://") else "hy2://"
    body = uri[len(prefix):].split("#", 1)[0]
    # 以最后一个 @ 分割 (密码内可能含 @); host 部分不含 @
    at = body.rfind("@")
    if at <= 0:
        return None
    auth, rest = body[:at], body[at+1:]
    m = re.match(r"^(\[[^\]]+\]|[^:/?#]+):(\d+)(?:[/?]([^#]*))?$", rest)
    if not m:
        return None
    host, port, query = m.groups()
    params = _query_dict(query or "")
    outbound = {
        "type": "hysteria2",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "password": urllib.parse.unquote(auth),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni", params.get("peer", host)),
            "insecure": params.get("allowInsecure", "0") in ("1", "true") or params.get("insecure", "0") in ("1", "true"),
        },
    }
    if params.get("alpn"):
        outbound["tls"]["alpn"] = params["alpn"].split(",")
    if params.get("obfs", "") and params["obfs"] not in ("none", ""):
        outbound["obfs"] = {"type": params["obfs"], "password": params.get("obfs-password", "")}
    mport = params.get("mport") or params.get("ports")
    if mport:
        # 实测验证: server_ports 只接受 "start:end" 区间; 裸单端口 "443" 会 FATAL
        # 单端口保留在 server_port, 区间放 server_ports (两者可共存, 实测 check 通过)
        singles, ranges = [], []
        for part in str(mport).split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, _, b = part.partition("-")
                if a.strip().isdigit() and b.strip().isdigit():
                    if a.strip() == b.strip():
                        singles.append(a.strip())
                    else:
                        ranges.append(f"{a.strip()}:{b.strip()}")
            elif part.isdigit():
                singles.append(part)
        if ranges or singles:
            # 全部转为 "start:end" 区间格式 (实测: 裸单端口 FATAL)
            outbound["server_ports"] = ranges + [f"{s}:{s}" for s in singles]
            outbound.pop("server_port", None)  # 端口跳跃节点无固定单端口
    return outbound


def _parse_port_range(spec: str):
    """'2087-2097,443' → sing-box server_ports 格式 ['2087:2097', '443:443'] (实测: 裸单端口 FATAL, 必须区间)"""
    result = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if a.strip().isdigit() and b.strip().isdigit():
                result.append(f"{a.strip()}:{b.strip()}")
        elif part.isdigit():
            result.append(f"{part}:{part}")
    return result


def parse_tuic(uri: str):
    """tuic://uuid:password@host:port?congestion_control=bbr&alpn=h3&sni=..&udp_relay_mode=native#name"""
    m = re.match(r"^tuic://([^@#/?]+)@(\[[^\]]+\]|[^:@/?]+):(\d+)(?:[/?]([^#]*))?$", uri.split("#")[0])
    if not m:
        return None
    userinfo, host, port, query = m.groups()
    if ":" not in userinfo:
        return None
    uuid_, _, password = userinfo.partition(":")
    params = _query_dict(query or "")
    outbound = {
        "type": "tuic",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "uuid": urllib.parse.unquote(uuid_),
        "password": urllib.parse.unquote(password),
        "congestion_control": params.get("congestion_control", "bbr"),
        "udp_relay_mode": params.get("udp_relay_mode", "native"),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni", host),
            "insecure": params.get("allow_insecure", "0") in ("1", "true"),
            "alpn": [a for a in params.get("alpn", "h3").split(",") if a],
        },
    }
    return outbound


def parse_anytls(uri: str):
    """anytls://password@host:port?sni=..&insecure=1#name"""
    m = re.match(r"^anytls://([^@#/?]+)@(\[[^\]]+\]|[^:@/?]+):(\d+)(?:[/?]([^#]*))?$", uri.split("#")[0])
    if not m:
        return None
    password, host, port, query = m.groups()
    params = _query_dict(query or "")
    outbound = {
        "type": "anytls",
        "tag": "node",
        "server": host,
        "server_port": int(port),
        "password": urllib.parse.unquote(password),
        "tls": {
            "enabled": True,
            "server_name": params.get("sni", host),
            "insecure": params.get("insecure", "0") in ("1", "true") or params.get("allowInsecure", "0") in ("1", "true"),
        },
    }
    if params.get("alpn"):
        outbound["tls"]["alpn"] = params["alpn"].split(",")
    return outbound


def parse_ssh(uri: str):
    """ssh://user:pass@host:port#name (少见于免费池, 顺手支持)"""
    m = re.match(r"^ssh://([^@#/?]+)@(\[[^\]]+\]|[^:@/?]+):(\d+)?", uri.split("#")[0])
    if not m:
        return None
    userinfo, host, port = m.groups()
    outbound = {
        "type": "ssh",
        "tag": "node",
        "server": host,
        "server_port": int(port or 22),
        "user": urllib.parse.unquote(userinfo.split(":")[0]),
    }
    if ":" in userinfo:
        outbound["user"] = urllib.parse.unquote(userinfo.split(":")[0])
        outbound["password"] = urllib.parse.unquote(userinfo.split(":", 1)[1])
    return outbound


PARSERS = {
    "vless://": parse_vless,
    "vmess://": parse_vmess,
    "trojan://": parse_trojan,
    "ss://": parse_ss,
    "hy2://": parse_hysteria2,
    "hysteria2://": parse_hysteria2,
    "tuic://": parse_tuic,
    "anytls://": parse_anytls,
    "ssh://": parse_ssh,
    "vpngate://": vgs.parse_vpngate_uri,
}

# 排除明显加密残缺/占位节点
BLACKLIST_NAME_HINTS = re.compile(r"(剩余流量|流量重置|expire|expired|官网|套餐|telegram\.me|t\.me/|获取订阅)", re.I)


def parse_node_uri(uri: str):
    """解析节点 URI → (outbound, server, port, protocol) ; 失败返回 None"""
    for prefix, parser in PARSERS.items():
        if uri.startswith(prefix):
            try:
                out = parser(uri)
            except Exception:
                return None
            if not out:
                return None
            proto = out["type"]
            port = out.get("server_port")
            if port is None:  # 端口跳跃节点: 无固定端口, 取区间首个起点用于预检
                ports = out.get("server_ports") or []
                first = ports[0].split(":")[0] if ports else "0"
                port = int(first)
            if port <= 0:
                return None
            return out, out["server"], int(port), proto
    return None


def _clash_yaml_to_uris(text: str) -> set:
    results = set()
    if "proxies:" not in text:
        return results
    try:
        doc = yaml.safe_load(text)
    except Exception:
        return results
    proxies = doc.get("proxies") if isinstance(doc, dict) else None
    if not isinstance(proxies, list):
        return results
    for p in proxies:
        if not isinstance(p, dict):
            continue
        t = str(p.get("type") or "").lower()
        server = str(p.get("server") or "").strip()
        port = int(p.get("port") or 0) if str(p.get("port") or "").isdigit() else 0
        if not server or port <= 0:
            continue
        name = str(p.get("name") or f"{t}-{server}").strip()
        sni = str(p.get("sni") or p.get("servername") or "").strip()
        insecure = bool(p.get("skip-cert-verify"))
        net = str(p.get("network") or "").lower()
        ws = p.get("ws-opts") if isinstance(p.get("ws-opts"), dict) else {}
        grpc = p.get("grpc-opts") if isinstance(p.get("grpc-opts"), dict) else {}
        alpn = p.get("alpn") if isinstance(p.get("alpn"), list) else []
        host = f"[{server}]" if ":" in server and not server.startswith("[") else server
        frag = urllib.parse.quote(name)
        if t == "ss" and p.get("cipher") and p.get("password"):
            ui = base64.urlsafe_b64encode(f"{p['cipher']}:{p['password']}".encode()).decode()
            results.add(f"ss://{ui}@{host}:{port}#{frag}")
        elif t == "trojan" and p.get("password"):
            q = {"security": "tls"}
            if sni:
                q["sni"] = sni
            if insecure:
                q["allowInsecure"] = "1"
            if alpn:
                q["alpn"] = ",".join(str(x) for x in alpn)
            if net == "ws":
                q["type"] = "ws"
                if ws.get("path"):
                    q["path"] = str(ws["path"])
                if isinstance(ws.get("headers"), dict) and ws["headers"].get("Host"):
                    q["host"] = str(ws["headers"]["Host"])
            elif net == "grpc" and grpc.get("grpc-service-name"):
                q["type"] = "grpc"
                q["serviceName"] = str(grpc["grpc-service-name"])
            results.add(f"trojan://{urllib.parse.quote(str(p['password']))}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "vless" and p.get("uuid"):
            q = {"security": "tls" if p.get("tls") else "none"}
            ro = p.get("reality-opts") if isinstance(p.get("reality-opts"), dict) else {}
            if ro.get("public-key"):
                q["security"] = "reality"
                q["pbk"] = str(ro["public-key"])
                q["sid"] = str(ro.get("short-id") or "")
            if sni:
                q["sni"] = sni
            if p.get("flow"):
                q["flow"] = str(p["flow"])
            if p.get("client-fingerprint"):
                q["fp"] = str(p["client-fingerprint"])
            if insecure:
                q["allowInsecure"] = "1"
            if net == "ws":
                q["type"] = "ws"
                if ws.get("path"):
                    q["path"] = str(ws["path"])
                if isinstance(ws.get("headers"), dict) and ws["headers"].get("Host"):
                    q["host"] = str(ws["headers"]["Host"])
            elif net == "grpc" and grpc.get("grpc-service-name"):
                q["type"] = "grpc"
                q["serviceName"] = str(grpc["grpc-service-name"])
            results.add(f"vless://{p['uuid']}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "vmess" and p.get("uuid"):
            obj = {
                "v": "2",
                "ps": name,
                "add": server,
                "port": str(port),
                "id": str(p["uuid"]),
                "aid": str(p.get("alterId") or 0),
                "scy": str(p.get("cipher") or "auto"),
                "net": net or "tcp",
                "type": "none",
                "tls": "tls" if p.get("tls") else "",
                "sni": sni,
            }
            if net == "ws":
                obj["path"] = str(ws.get("path") or "")
                obj["host"] = str((ws.get("headers") or {}).get("Host") or "") if isinstance(ws.get("headers"), dict) else ""
            elif net == "grpc":
                obj["path"] = str(grpc.get("grpc-service-name") or "")
            results.add("vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode())
        elif t == "hysteria2" and (p.get("password") or p.get("auth")):
            pw = str(p.get("password") or p.get("auth"))
            q = {}
            if sni:
                q["sni"] = sni
            if insecure:
                q["insecure"] = "1"
            if p.get("obfs"):
                q["obfs"] = str(p["obfs"])
            if p.get("obfs-password"):
                q["obfs-password"] = str(p["obfs-password"])
            if p.get("ports"):
                q["mport"] = str(p["ports"])
            results.add(f"hysteria2://{urllib.parse.quote(pw)}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "tuic" and p.get("uuid") and p.get("password"):
            q = {
                "congestion_control": str(p.get("congestion-controller") or "bbr"),
                "udp_relay_mode": str(p.get("udp-relay-mode") or "native"),
            }
            if sni:
                q["sni"] = sni
            if alpn:
                q["alpn"] = ",".join(str(x) for x in alpn)
            if insecure:
                q["allow_insecure"] = "1"
            results.add(f"tuic://{p['uuid']}:{urllib.parse.quote(str(p['password']))}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
        elif t == "anytls" and p.get("password"):
            q = {}
            if sni:
                q["sni"] = sni
            if insecure:
                q["insecure"] = "1"
            if p.get("client-fingerprint"):
                q["fp"] = str(p["client-fingerprint"])
            results.add(f"anytls://{urllib.parse.quote(str(p['password']))}@{host}:{port}?{urllib.parse.urlencode(q)}#{frag}")
    return results


def extract_nodes_from_text(text: str) -> set:
    results = set()
    if not text:
        return results
    probe = text.strip()
    # 最多三层 base64 解包 (订阅常见整体 base64)
    for _ in range(3):
        if any(p in probe for p in ("vmess://", "vless://", "ss://", "trojan://",
                                     "hy2://", "hysteria2://", "tuic://", "anytls://")):
            break
        decoded = b64_decode(probe)
        if not decoded or decoded == probe:
            break
        probe = decoded
    # 直接文本也可能混杂 base64 行
    lines_blob = probe
    pattern = (r'((?:vmess|vless|trojan|ss|hy2|hysteria2|tuic|anytls|ssh)://'
               r'[^\s"\'<>\\]+)')
    for m in re.findall(pattern, lines_blob):
        clean = m.strip().rstrip(".,;'\"")
        if len(clean) > 12:
            results.add(clean)
    if not results and "proxies:" in probe:
        results.update(_clash_yaml_to_uris(probe))
    return results


def resolve_date_url(url: str, ref_date: datetime = None) -> list[str]:
    """支持日期模板占位符 ({YYYY}/{MM}/{DD}/{YYYYMMDD}/{YYYY-MM-DD})，并生成昨日回退候选"""
    if not any(tok in url for tok in ("{YYYY}", "{YY}", "{MM}", "{DD}", "{YYYYMMDD}", "{YYYY-MM-DD}")):
        return [url]
    now = ref_date or datetime.now(timezone.utc)
    candidates = []
    for delta in (0, 1):
        dt = now - timedelta(days=delta)
        resolved = (
            url.replace("{YYYYMMDD}", dt.strftime("%Y%m%d"))
            .replace("{YYYY-MM-DD}", dt.strftime("%Y-%m-%d"))
            .replace("{YYYY}", dt.strftime("%Y"))
            .replace("{YY}", dt.strftime("%y"))
            .replace("{MM}", dt.strftime("%m"))
            .replace("{DD}", dt.strftime("%d"))
        )
        if resolved not in candidates:
            candidates.append(resolved)
    return candidates


def _get_airport_source_urls() -> list[str]:
    env_raw = os.environ.get("FREESUB_AIRPORT_SOURCE_URLS", "")
    extra = [u.strip() for u in re.split(r"[\s,;]+", env_raw) if u.strip().startswith(("http://", "https://"))]
    merged, seen = [], set()
    for u in list(AIRPORT_SOURCE_URLS) + extra:
        if u not in seen:
            seen.add(u)
            merged.append(u)
    return merged


def _mask_source_url(url: str, is_airport: bool = False, idx: int = 0) -> str:
    if not is_airport:
        return url
    return f"airport-secret://{idx}" if idx else "airport-secret://source"


def fetch_raw_nodes() -> list:
    global AIRPORT_RAW_URIS
    AIRPORT_RAW_URIS = set()
    nodes = set()
    health_records = []
    print("[*] 抓取全部订阅源 ...")

    airport_urls = _get_airport_source_urls()
    airport_url_set = set(airport_urls)
    fetch_jobs = [(u, False, 0) for u in SOURCE_URLS] + [
        (u, True, idx) for idx, u in enumerate(airport_urls, start=1)
    ]

    def _extract_sub_url_list(text: str) -> list[str]:
        urls, seen = [], set()
        for ln in (text or "").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if not s.startswith(("http://", "https://")) or " " in s or "\t" in s:
                return []
            if s not in seen:
                seen.add(s)
                urls.append(s)
        return urls

    def _fetch_secondary_airport(sub_url: str, parent_idx: int, sub_idx: int):
        label = f"airport-secret://{parent_idx}.{sub_idx}"
        t0 = time.time()
        last_err, last_status = None, None
        for attempt in range(2):
            try:
                r = http_get(sub_url, timeout=25)
                last_status = r.status_code
                if r.status_code == 200:
                    got = extract_nodes_from_text(r.text)
                    return label, got, None, last_status, round((time.time() - t0) * 1000)
                last_err = f"HTTP {r.status_code}"
                if r.status_code in (404, 410):
                    break
            except Exception as e:
                last_err = str(e)[:70]
            if attempt < 1:
                time.sleep(2)
        return label, set(), last_err, last_status, round((time.time() - t0) * 1000)

    def _fetch(job):
        url, is_airport, idx = job
        candidates = resolve_date_url(url)
        last_err = None
        last_status = None
        t0 = time.time()
        for cand_url in candidates:
            for attempt in range(3):
                try:
                    r = http_get(cand_url, timeout=30)
                    last_status = r.status_code
                    if r.status_code == 200:
                        got = extract_nodes_from_text(r.text)
                        sub_urls = _extract_sub_url_list(r.text) if (is_airport and not got) else []
                        return url, cand_url, got, None, last_status, round((time.time() - t0) * 1000), is_airport, idx, sub_urls
                    last_err = f"HTTP {r.status_code}"
                    if r.status_code in (404, 410):
                        break
                except Exception as e:
                    last_err = str(e)[:70]
                if attempt < 2:
                    time.sleep(3)
        return url, candidates[-1], set(), last_err, last_status, round((time.time() - t0) * 1000), is_airport, idx, []

    secondary_jobs = []
    with ThreadPoolExecutor(MAX_WORKERS_FETCH) as ex:
        futs = [ex.submit(_fetch, j) for j in fetch_jobs]
        for f in as_completed(futs):
            url, resolved_url, got, err, status_code, elapsed_ms, is_airport, idx, sub_urls = f.result()
            display_url = _mask_source_url(url, is_airport=is_airport, idx=idx)
            display_resolved = _mask_source_url(resolved_url, is_airport=is_airport, idx=idx)
            if sub_urls:
                print(f"[*] {display_url} [机场清单] → 展开 {len(sub_urls)} 条二级订阅")
                for sub_idx, s_url in enumerate(sub_urls, start=1):
                    secondary_jobs.append((s_url, idx, sub_idx))
                health_records.append({
                    "url": display_url,
                    "resolved_url": display_resolved,
                    "source_type": "airport_list",
                    "ok": True,
                    "status_code": status_code,
                    "raw_count": len(sub_urls),
                    "error": None,
                    "elapsed_ms": elapsed_ms,
                })
                continue
            health_records.append({
                "url": display_url,
                "resolved_url": display_resolved,
                "source_type": "airport" if is_airport else "public",
                "ok": err is None,
                "status_code": status_code,
                "raw_count": len(got),
                "error": err,
                "elapsed_ms": elapsed_ms,
            })
            if err:
                print(f"[!] 拉取失败 {display_url} → {err}")
            else:
                tag = " [机场]" if is_airport else ""
                print(f"[+] {display_url}{tag} → {len(got)} 节点")
            if is_airport or url in airport_url_set:
                AIRPORT_RAW_URIS.update(got)
            nodes.update(got)

    if secondary_jobs:
        with ThreadPoolExecutor(MAX_WORKERS_FETCH) as ex:
            sfuts = [ex.submit(_fetch_secondary_airport, su, pi, si) for su, pi, si in secondary_jobs]
            for f in as_completed(sfuts):
                label, got, err, status_code, elapsed_ms = f.result()
                health_records.append({
                    "url": label,
                    "resolved_url": label,
                    "source_type": "airport",
                    "ok": err is None,
                    "status_code": status_code,
                    "raw_count": len(got),
                    "error": err,
                    "elapsed_ms": elapsed_ms,
                })
                if err:
                    print(f"[!] 拉取失败 {label} [机场] → {err}")
                else:
                    print(f"[+] {label} [机场] → {len(got)} 节点")
                AIRPORT_RAW_URIS.update(got)
                nodes.update(got)

    if AIRPORT_RAW_URIS:
        print(f"[*] 机场源去重原始节点: {len(AIRPORT_RAW_URIS)}")

    if FREESUB_ENABLE_VPNGATE:
        t_vg = time.time()
        try:
            vg_uris, vg_src = vgs.fetch_vpngate_uris(
                session=get_direct_session(),
                state_path=VPNGATE_STATE_PATH,
            )
            nodes.update(vg_uris)
            health_records.append({
                "url": "vpngate://api/iphone",
                "resolved_url": vg_src,
                "ok": len(vg_uris) > 0,
                "status_code": 200 if vg_uris else None,
                "raw_count": len(vg_uris),
                "error": None if vg_uris else "empty vpngate list",
                "elapsed_ms": round((time.time() - t_vg) * 1000),
            })
            print(f"[+] VPN Gate ({vg_src}) → {len(vg_uris)} 个去重志愿节点")
        except Exception as e:
            health_records.append({
                "url": "vpngate://api/iphone",
                "resolved_url": "none",
                "ok": False,
                "status_code": None,
                "raw_count": 0,
                "error": str(e)[:70],
                "elapsed_ms": round((time.time() - t_vg) * 1000),
            })
            print(f"[!] VPN Gate 拉取失败: {e}")

    try:
        ensure_directories()
        health_payload = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "total_sources": len(health_records),
            "ok_sources": sum(1 for h in health_records if h["ok"]),
            "failed_sources": sum(1 for h in health_records if not h["ok"]),
            "total_raw_unique": len(nodes),
            "sources": sorted(health_records, key=lambda x: (not x["ok"], -x["raw_count"], x["url"])),
        }
        with open(os.path.join(OUTPUT_DIR, "sources_health.json"), "w", encoding="utf-8") as f:
            json.dump(health_payload, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[!] 写入 sources_health.json 失败: {e}")

    print(f"[*] 初始抓取总量: {len(nodes)}")
    return list(nodes)


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 A: 端口预检 (削减死节点, 避免后面浪费 sing-box 全流程)
# ═══════════════════════════════════════════N═══════════════════════

# DoH 域名解析 (Cloudflare): 防 DNS 污染 (本地大陆网络); Actions 上顺带跳过其国内 DNS 限制
_DNS_CACHE = {}
_DNS_LOCK = threading.Lock()
_DNS_HOST_LOCKS = {}


def resolve_host(host: str) -> str:
    """线程安全的 DoH 解析 (支持 A/AAAA、单飞去重与失败负缓存); 失败退回系统 DNS"""
    if not host or is_ip_literal(host):
        return host or ""
    with _DNS_LOCK:
        if host in _DNS_CACHE:
            return _DNS_CACHE[host]
        host_lock = _DNS_HOST_LOCKS.setdefault(host, threading.Lock())

    with host_lock:
        with _DNS_LOCK:
            if host in _DNS_CACHE:
                return _DNS_CACHE[host]

        doh_timeout = 2.5 if os.environ.get("GITHUB_ACTIONS", "").lower() == "true" else 5.0
        # 1) DoH (Cloudflare 1.1.1.1, 走线程隔离 DIRECT_SESSION 可过墙)
        sess = get_direct_session()
        for qtype, rtype in (("A", 1), ("AAAA", 28)):
            try:
                r = sess.get(
                    f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(host)}&type={qtype}",
                    headers={"Accept": "application/dns-json"}, timeout=doh_timeout)
                if r.status_code == 200:
                    answers = r.json().get("Answer") or []
                    for a in answers:
                        if a.get("type") == rtype and a.get("data"):
                            ip = a["data"].strip()
                            with _DNS_LOCK:
                                _DNS_CACHE[host] = ip
                            return ip
            except Exception:
                pass
        # 2) 系统 DNS 兜底 (同时支持 IPv4 / IPv6)
        try:
            ip = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)[0][4][0]
            with _DNS_LOCK:
                _DNS_CACHE[host] = ip
            return ip
        except Exception:
            with _DNS_LOCK:
                _DNS_CACHE[host] = ""
            return ""


def knock_port(server: str, port: int, protocol_type: str, transport_proto: str = "") -> bool:
    """TCP 直连预检 (DoH 解析防本地 DNS 污染); QUIC 与 UDP OpenVPN 直接放行阶段B
    注: 预检失败不淘汰 (本地大陆视角的假死 ≠ 节点死亡), 只影响排序;
        生死由阶段B Mihomo 全流程测活裁决 (Actions 海外视角)"""
    if protocol_type in ("hysteria2", "tuic") or (protocol_type == "openvpn" and transport_proto == "udp"):
        # QUIC / UDP OpenVPN 无法轻量预检 UDP 端口连通性, 且本地 UDP 常被 QoS → 放行交阶段B
        return True
    try:
        ip = resolve_host(server)
        if not ip:
            return False
        with socket.create_connection((ip, port), timeout=PORT_KNOCK_TIMEOUT):
            return True
    except Exception:
        return False


def prefilter_candidates(candidates: list) -> list:
    """端口预检: CI 海外环境下直接淘汰 TCP 预检失败的死节点 (hy2/tuic/UDP-OpenVPN 已放行);
    本地开发机仍保留低优先级待测以防 GFW 视角误杀"""
    print(f"[*] 端口预检 (TCP {PORT_KNOCK_TIMEOUT}s, 512 并发): {len(candidates)} 候选 ...")
    passed, deferred = [], []

    def _knock(item):
        raw, outbound, server, port, proto = item
        t_proto = str((outbound or {}).get("proto") or "").lower()
        return knock_port(server, port, proto, transport_proto=t_proto)

    with ThreadPoolExecutor(max_workers=512) as ex:
        total = len(candidates)
        chunk_size = 10000
        for start in range(0, total, chunk_size):
            chunk = candidates[start:start + chunk_size]
            for item, ok in zip(chunk, ex.map(_knock, chunk)):
                (passed if ok else deferred).append(item)
            done = min(start + chunk_size, total)
            if total > chunk_size and done < total:
                print(f"[*] 端口预检进度: {done}/{total}, 通过 {len(passed)}")

    in_ci = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    if in_ci:
        print(f"[+] 预检通过: {len(passed)} | CI 海外直连直接淘汰死端口: {len(deferred)}")
        return passed
    print(f"[+] 预检通过: {len(passed)} | 预检未过(本地调试保留低优先级待全测): {len(deferred)}")
    return passed + deferred


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 B: sing-box 真实测活
# ═══════════════════════════════════════════N═══════════════════════

def _alloc_socks_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _resolve_front_proxy():
    """读取 FRONT_PROXY 环境变量，返回 (front_clash_proxy, front_str) 或 (None, '')"""
    front = os.environ.get("FRONT_PROXY", "").strip()
    if not front:
        return None, ""
    m = re.match(r"^(socks5h?|http)://([^:]+):(\d+)$", front)
    if not m:
        return None, ""
    scheme, fhost, fport = m.groups()
    ftype = "socks5" if scheme.startswith("socks5") else "http"
    front_out = {
        "name": "front-proxy",
        "type": ftype,
        "server": fhost,
        "port": int(fport),
        "udp": (ftype == "socks5"),
    }
    return front_out, front


def _mihomo_test_scaffold(listeners: list, proxies: list) -> dict:
    return {
        "mixed-port": 0,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "silent",
        "ipv6": True,
        "geodata-mode": False,
        "geo-auto-update": False,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "listeners": listeners,
        "proxies": proxies,
        "rules": ["MATCH,DIRECT"],
    }


def _resolve_test_relay(chain_relay: dict = None) -> tuple[dict | None, str | None]:
    if chain_relay:
        relay_proxy = outbound_to_clash(chain_relay, "chain-relay")
        if relay_proxy:
            relay_proxy.pop("dialer-proxy", None)
            return relay_proxy, "chain-relay"
        return None, None
    front_out, front_str = _resolve_front_proxy()
    if front_out:
        print_once("_FRONT_ENABLED", f"[*] 前置代理已启用: {front_str} (模拟 CI 海外视角)")
        return front_out, "front-proxy"
    return None, None


def build_test_config(outbound: dict, socks_port: int, chain_relay: dict = None) -> dict | None:
    """构建单节点 Mihomo 测活 YAML 字典; 不支持转换的协议返回 None"""
    node_proxy = outbound_to_clash(outbound, "node")
    if not node_proxy:
        return None
    proxies = [node_proxy]
    relay_proxy, relay_name = _resolve_test_relay(chain_relay)
    if relay_proxy and relay_name:
        proxies.append(relay_proxy)
        node_proxy["dialer-proxy"] = relay_name
    listeners = [{
        "name": "socks-in",
        "type": "socks",
        "listen": "127.0.0.1",
        "port": socks_port,
        "proxy": "node",
    }]
    return _mihomo_test_scaffold(listeners, proxies)


def build_batch_test_config(outbounds_with_ports: list, chain_relay: dict = None) -> dict:
    """构建单 Mihomo 多 listener 多出站批量探测配置: [(outbound, socks_port), ...]"""
    proxies = []
    listeners = []
    relay_proxy, relay_name = _resolve_test_relay(chain_relay)
    if relay_proxy:
        proxies.append(relay_proxy)

    for idx, (ob, socks_port) in enumerate(outbounds_with_ports):
        out_tag = f"node-{idx}"
        node_proxy = outbound_to_clash(ob, out_tag)
        if not node_proxy:
            continue
        if relay_name:
            node_proxy["dialer-proxy"] = relay_name
        proxies.append(node_proxy)
        listeners.append({
            "name": f"socks-in-{idx}",
            "type": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "proxy": out_tag,
        })

    return _mihomo_test_scaffold(listeners, proxies)


_PRINTED_ONCE = set()
_PRINT_LOCK = threading.Lock()


def print_once(key: str, msg: str):
    with _PRINT_LOCK:
        if key not in _PRINTED_ONCE:
            _PRINTED_ONCE.add(key)
            print(msg)


def check_udp_dns(socks_port: int, timeout: float = 2.5) -> tuple:
    """经 SOCKS5 UDP Associate 向 1.1.1.1:53 发送 DNS 查询，验证 UDP 转发与远程 DNS 解析能力。
    返回 (udp_ok, dns_ok)
    """
    ctrl = None
    udp_sock = None
    try:
        ctrl = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
        ctrl.settimeout(timeout)
        # SOCKS5 握手: 无认证
        ctrl.sendall(b"\x05\x01\x00")
        if ctrl.recv(2) != b"\x05\x00":
            return False, False
        # UDP ASSOCIATE (0.0.0.0:0)
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        resp = ctrl.recv(22)
        if len(resp) < 10 or resp[0] != 5 or resp[1] != 0:
            return False, False
        atyp = resp[3]
        if atyp == 1:  # IPv4
            relay_ip = socket.inet_ntoa(resp[4:8])
            relay_port = struct.unpack("!H", resp[8:10])[0]
        elif atyp == 4 and len(resp) >= 22:  # IPv6
            relay_ip = socket.inet_ntop(socket.AF_INET6, resp[4:20])
            relay_port = struct.unpack("!H", resp[20:22])[0]
        else:
            return False, False
        if relay_ip in ("0.0.0.0", "::"):
            relay_ip = "127.0.0.1"

        # 构造最小 DNS A 查询: www.gstatic.com
        txid = 0x4242
        qname = b"\x03www\x07gstatic\x03com\x00"
        dns_req = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
        # SOCKS5 UDP 封装头: RSV(2) FRAG(1) ATYP(1=IPv4) DST.ADDR(4) DST.PORT(2)
        udp_pkt = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53) + dns_req

        af = socket.AF_INET6 if ":" in relay_ip else socket.AF_INET
        udp_sock = socket.socket(af, socket.SOCK_DGRAM)
        udp_sock.settimeout(timeout)
        udp_sock.sendto(udp_pkt, (relay_ip, relay_port))
        data, _ = udp_sock.recvfrom(2048)
        if len(data) < 12:
            return False, False
        # 解包 SOCKS5 UDP 头
        r_atyp = data[3]
        hdr_len = 10 if r_atyp == 1 else (22 if r_atyp == 4 else 0)
        if hdr_len == 0 or len(data) < hdr_len + 12:
            return False, False
        dns_resp = data[hdr_len:]
        r_txid, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", dns_resp[:12])
        if r_txid != txid:
            return False, False
        rcode = flags & 0x0F
        return True, (rcode == 0 and ancount >= 1)
    except Exception:
        return False, False
    finally:
        for s in (udp_sock, ctrl):
            if s:
                try:
                    s.close()
                except Exception:
                    pass


def _probe_via_socks(item, socks_port: int, fast_liveness: bool = False) -> dict:
    """对已就绪的本地 SOCKS5 端口执行完整健康度探测 (活性/延迟/出口IP/MITM/WARP/UDP/断流)"""
    raw, outbound, server, port, proto = item
    sess = get_probe_session()
    proxies = {"http": f"socks5h://127.0.0.1:{socks_port}",
               "https": f"socks5h://127.0.0.1:{socks_port}"}

    # --- 1) 活性探测: 全部 HTTPS + 每次独立计时 (冷门区 fast_liveness 仅单次初筛，避免双超时空等) ---
    alive_hits, latency_ms = 0, 99999
    first_probe_url = None
    first_probe_empty = False
    probe_urls = LIVENESS_URLS[:1] if fast_liveness else LIVENESS_URLS
    for i, url in enumerate(probe_urls):
        timeout = PROBE_TIMEOUT if i == 0 else PROBE_RETRY_TIMEOUT
        t_req = time.time()
        try:
            r = sess.get(url, proxies=proxies, timeout=timeout, allow_redirects=False, verify=True)
            if r.status_code in (204, 200):
                alive_hits += 1
                latency_ms = int((time.time() - t_req) * 1000)
                first_probe_url = url
                first_probe_empty = (len(r.content) == 0)
                break
        except Exception:
            continue
    if alive_hits == 0:
        return None

    # --- 2+3) 并行探测: 真实出口 IP / MITM 劫持(仅首击未测 gstatic 时补测) / WARP trace / UDP+DNS ---
    need_mitm_recheck = not (first_probe_url == "https://www.gstatic.com/generate_204" and first_probe_empty)

    def _fetch_exit_ip():
        s_local = get_probe_session()
        e_ip = e_cc = e_asn = e_org = e_isp = None
        for url in IP_ECHO_URLS:
            try:
                r = s_local.get(url, proxies=proxies, timeout=IP_ECHO_TIMEOUT)
                if r.status_code != 200:
                    continue
                j = r.json()
                ip = (j.get("ip") or j.get("query") or j.get("your_ip") or "").strip()
                if not ip:
                    continue
                e_ip = ip
                if url.startswith("https://api.ip.sb"):
                    e_cc = j.get("country_code")
                    e_asn = j.get("asn")
                    e_org = (j.get("asn_organization") or j.get("organization") or "")
                    e_isp = (j.get("isp") or j.get("organization") or "")
                elif url.startswith("https://ipinfo.io"):
                    e_cc = e_cc or (j.get("country") or "").upper()
                    org = j.get("org") or ""
                    if org and not e_asn:
                        mm = re.match(r"^AS(\d+)\s+(.*)", org)
                        if mm:
                            e_asn, e_org = int(mm.group(1)), mm.group(2)
                    e_isp = e_isp or org
                elif "ip-api.com" in url:
                    e_cc = e_cc or (j.get("countryCode") or "").upper()
                    e_asn = e_asn or j.get("as")
                    e_org = e_org or j.get("asname") or j.get("org") or ""
                    e_isp = e_isp or j.get("isp") or j.get("org") or ""
                break
            except Exception:
                continue
        return e_ip, e_cc, e_asn, e_org, e_isp

    def _check_mitm():
        if not need_mitm_recheck:
            return False
        s_local = get_probe_session()
        try:
            r = s_local.get("https://www.gstatic.com/generate_204", proxies=proxies,
                            timeout=PROBE_RETRY_TIMEOUT, allow_redirects=False, verify=True)
            return not (r.status_code in (204, 200) and len(r.content) == 0)
        except Exception:
            return True

    def _check_warp():
        s_local = get_probe_session()
        try:
            r = s_local.get(TRACE_URL, proxies=proxies, timeout=PROBE_RETRY_TIMEOUT, verify=True)
            return r.status_code == 200 and bool(re.search(r"^warp=on", r.text, re.M))
        except Exception:
            return False

    meta_workers = 4 if need_mitm_recheck else 3
    with ThreadPoolExecutor(max_workers=meta_workers) as meta_ex:
        fut_ip = meta_ex.submit(_fetch_exit_ip)
        fut_warp = meta_ex.submit(_check_warp)
        fut_udp = meta_ex.submit(check_udp_dns, socks_port, 2.5)
        fut_mitm = meta_ex.submit(_check_mitm) if need_mitm_recheck else None

        exit_ip, exit_country, exit_asn, exit_asn_org, exit_isp = fut_ip.result()
        is_warp = fut_warp.result()
        udp_ok, dns_ok = fut_udp.result()
        mitm_risk = fut_mitm.result() if fut_mitm else False

    # --- 4) 断流检测: TTFB 后开始计传输时间, 且不丢弃中途卡死已收字节 ---
    speed_bps = 0
    ttfb_ms = 0
    for speed_url in SPEED_TEST_URLS:
        downloaded = 0
        t_req_start = time.time()
        t_transfer = None
        last_chunk_time = None
        try:
            with sess.get(speed_url, proxies=proxies,
                          timeout=(5, SPEED_TEST_BUDGET), stream=True) as r:
                if r.status_code != 200:
                    continue
                t_transfer = time.time()
                ttfb_ms = int((t_transfer - t_req_start) * 1000)
                last_chunk_time = t_transfer
                for chunk in r.iter_content(chunk_size=65536):
                    now = time.time()
                    if chunk:
                        downloaded += len(chunk)
                        last_chunk_time = now
                    if now - t_transfer > SPEED_TEST_BUDGET:
                        break
                    if now - last_chunk_time > 3.0:
                        break
            if downloaded > 0 and t_transfer is not None:
                elapsed = max(time.time() - t_transfer, 0.001)
                speed_bps = int(downloaded / elapsed)
                break
        except Exception:
            if downloaded > 0 and t_transfer is not None:
                # 已进入传输后中途断流/超时: 如实按已耗时计算吞吐，不重试掩盖
                elapsed = max(time.time() - t_transfer, 0.001)
                speed_bps = int(downloaded / elapsed)
                break
            continue

    is_stalled = speed_bps < SPEED_MIN_BYTES_PER_S

    return {
        "raw": raw,
        "server": server,
        "port": port,
        "proto": proto,
        "alive": True,
        "latency_ms": int(latency_ms),
        "ttfb_ms": ttfb_ms,
        "exit_ip": exit_ip,
        "exit_country_online": exit_country,
        "exit_asn_online": exit_asn,
        "exit_asn_org_online": (exit_asn_org or "")[:120],
        "exit_isp_online": (exit_isp or "")[:120],
        "mitm_risk": mitm_risk,
        "is_warp": is_warp,
        "udp_ok": udp_ok,
        "dns_ok": dns_ok,
        "speed_bps": speed_bps,
        "is_stalled": is_stalled,
    }


def _wait_ports_ready(proc, ports: list, timeout: float = 6.0) -> bool:
    deadline = time.time() + timeout
    pending = list(ports)
    while time.time() < deadline and pending:
        if proc.poll() is not None:
            return False
        next_pending = []
        for p in pending:
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=0.35):
                    pass
            except Exception:
                next_pending.append(p)
        pending = next_pending
        if pending:
            time.sleep(0.12)
    return len(pending) == 0


def _mihomo_exe() -> str:
    return MIHOMO_BIN + (".exe" if os.name == "nt" else "")


def _check_mihomo_cfg(exe: str, cfg_path: str, home_dir: str, timeout: int = 15) -> bool:
    try:
        chk = subprocess.run(
            [exe, "-d", home_dir, "-t", "-f", cfg_path],
            capture_output=True, text=True, timeout=timeout,
            creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
        )
        return chk.returncode == 0
    except Exception:
        return False


def _start_mihomo(exe: str, cfg_path: str, home_dir: str):
    return subprocess.Popen(
        [exe, "-d", home_dir, "-f", cfg_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
    )


def _stop_mihomo(proc, home_dir: str = None):
    if proc and proc.poll() is None:
        proc.kill()
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
    if home_dir:
        shutil.rmtree(home_dir, ignore_errors=True)


def test_single_node(item, keep_alive_check=True, chain_relay: dict = None, fast_liveness: bool = False):
    """单节点独立 Mihomo 测活 (用于单测、异常回退与链式复测)"""
    raw, outbound, server, port, proto = item
    socks_port = _alloc_socks_port()
    config = build_test_config(outbound, socks_port, chain_relay=chain_relay)
    if not config:
        return None

    os.makedirs(RUNTIME_DIR, exist_ok=True)
    home_dir = tempfile.mkdtemp(prefix="mh_one_", dir=RUNTIME_DIR)
    cfg_path = os.path.join(home_dir, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False)

    exe = _mihomo_exe()
    if not _check_mihomo_cfg(exe, cfg_path, home_dir, timeout=15):
        shutil.rmtree(home_dir, ignore_errors=True)
        return None

    proc = None
    try:
        proc = _start_mihomo(exe, cfg_path, home_dir)
        ready_timeout = 12.0 if proto == "openvpn" else 6.0
        if not _wait_ports_ready(proc, [socks_port], timeout=ready_timeout):
            return None
        return _probe_via_socks(item, socks_port, fast_liveness=fast_liveness)
    except Exception:
        return None
    finally:
        _stop_mihomo(proc, home_dir)


def test_batch_nodes(items: list, chain_relay: dict = None, fast_liveness: bool = False) -> list:
    """批量常驻单 Mihomo 进程并发探测一组节点; 若整批校验/启动失败则自动回退单节点"""
    if not items:
        return []
    if len(items) == 1:
        r = test_single_node(items[0], chain_relay=chain_relay, fast_liveness=fast_liveness)
        return [r] if r else []

    ports = [_alloc_socks_port() for _ in items]
    outbounds_with_ports = [(it[1], p) for it, p in zip(items, ports)]
    config = build_batch_test_config(outbounds_with_ports, chain_relay=chain_relay)
    if not config.get("listeners"):
        return []

    os.makedirs(RUNTIME_DIR, exist_ok=True)
    home_dir = tempfile.mkdtemp(prefix="mh_bat_", dir=RUNTIME_DIR)
    cfg_path = os.path.join(home_dir, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False)

    exe = _mihomo_exe()
    if not _check_mihomo_cfg(exe, cfg_path, home_dir, timeout=20):
        shutil.rmtree(home_dir, ignore_errors=True)
        results = []
        with ThreadPoolExecutor(max_workers=min(8, len(items))) as sub_ex:
            for r in sub_ex.map(lambda it: test_single_node(it, chain_relay=chain_relay, fast_liveness=fast_liveness), items):
                if r:
                    results.append(r)
        return results

    active_ports = [ls["port"] for ls in config["listeners"]]
    port_to_item = {ls["port"]: it for ls, it in zip(config["listeners"], [it for it in items if outbound_to_clash(it[1], "x")])}
    proc = None
    try:
        proc = _start_mihomo(exe, cfg_path, home_dir)
        if not _wait_ports_ready(proc, active_ports, timeout=10.0):
            raise RuntimeError("batch mihomo ports not ready")
        results = []
        pairs = [(port_to_item[p], p) for p in active_ports if p in port_to_item]
        with ThreadPoolExecutor(max_workers=len(pairs)) as sub_ex:
            for r in sub_ex.map(lambda pair: _probe_via_socks(pair[0], pair[1], fast_liveness=fast_liveness), pairs):
                if r:
                    results.append(r)
        return results
    except Exception:
        _stop_mihomo(proc, home_dir)
        proc = None
        home_dir = None
        results = []
        with ThreadPoolExecutor(max_workers=min(8, len(items))) as sub_ex:
            for r in sub_ex.map(lambda it: test_single_node(it, chain_relay=chain_relay, fast_liveness=fast_liveness), items):
                if r:
                    results.append(r)
        return results
    finally:
        _stop_mihomo(proc, home_dir)


def run_liveness_test(candidates: list, deadline_ts: float = None, priority_raws: set = None) -> list:
    batches = [candidates[i:i + BATCH_PROBES_SIZE] for i in range(0, len(candidates), BATCH_PROBES_SIZE)]
    batch_workers = max(1, MAX_WORKERS_TEST // BATCH_PROBES_SIZE)
    print(f"[*] Mihomo 批量常驻真实测活: {len(candidates)} 节点 ({len(batches)} 批, 每批≤{BATCH_PROBES_SIZE}, 并发批={batch_workers}) ...")
    results = []
    done_count = 0
    next_print = 160
    budget_hit = False

    with ThreadPoolExecutor(max_workers=batch_workers) as ex:
        batch_iter = iter(batches)
        pending = {}
        max_inflight = batch_workers * 2

        def _submit_more():
            while len(pending) < max_inflight:
                if deadline_ts and time.time() >= deadline_ts:
                    return True
                try:
                    b = next(batch_iter)
                except StopIteration:
                    return False
                batch_fast = bool(priority_raws is not None and not any(it[0] in priority_raws for it in b))
                pending[ex.submit(test_batch_nodes, b, None, batch_fast)] = len(b)
            return False

        budget_hit = _submit_more()
        while pending:
            done_futs, _ = wait(pending.keys(), return_when=FIRST_COMPLETED)
            for fut in done_futs:
                b_len = pending.pop(fut)
                batch_res = fut.result() or []
                done_count += b_len
                results.extend(batch_res)
            if done_count >= next_print or (not pending and done_count == len(candidates)):
                print(f"[*] 测活进度: {done_count}/{len(candidates)}, 通过 {len(results)}")
                while next_print <= done_count:
                    next_print += 160
            if not budget_hit:
                budget_hit = _submit_more()
                if budget_hit:
                    print(f"[*] 已达 {TOTAL_TIME_BUDGET_SEC // 60} 分钟时间预算上限，停止派发新批次 (已完成 {done_count}/{len(candidates)})，等待在跑批次收尾...")

    alive = [r for r in results if r["alive"] and not r["is_stalled"]]
    mitm = sum(1 for r in results if r["mitm_risk"])
    stalled = sum(1 for r in results if r["is_stalled"])
    udp_ok = sum(1 for r in alive if r.get("udp_ok"))
    print(f"[+] 测活完成: 真活 {len(alive)} (UDP通 {udp_ok}) | 断流淘汰 {stalled} | MITM 风险 {mitm}")
    return results


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 B2: 家宽链式复测 (chain relay retest)
# ════════════════════════════════════════════════════════════════════

def chain_retest(test_results: list) -> list:
    """家宽链式复测: 模拟用户 v2rayN 链式 (前置 → 家宽节点 → 目标)

    改进:
      - 选取最多 3 个不同 ASN/协议的最低延迟节点作备选 relay (优先支持 UDP 的节点)
      - 并发双跳复测，任一 relay 通过即保留家宽资格，避免单点 relay 误杀
      - 通过函数参数传递 chain_relay，不再污染全局 os.environ
    """
    ip_api_info = {}
    all_exit_ips = list({r["exit_ip"] for r in test_results if r.get("exit_ip")})
    if all_exit_ips:
        try:
            ip_api_info = ip_api_batch_lookup(all_exit_ips)
        except Exception as e:
            print(f"[!] 链式复测: ip-api 批量失败 ({e}), 跳过链式复测")
            return test_results

    res_candidates = {}
    for r in test_results:
        if not (r.get("alive") and not r.get("is_stalled")):
            continue
        rec = ip_api_info.get(r.get("exit_ip"), {})
        t, c = classify_network_type(r["exit_ip"], r.get("exit_country_online"),
                                     r.get("exit_asn_online"),
                                     r.get("exit_asn_org_online"), rec or None)
        if t in ("residential", "mobile") and c >= 60:
            res_candidates[(r["server"].lower(), r["port"], r["proto"])] = r

    if not res_candidates:
        print("[*] 链式复测: 无家宽候选, 跳过")
        return test_results
    print(f"[*] 链式复测: {len(res_candidates)} 个家宽候选")

    # 选最多 3 个不同 ASN/协议的低延迟节点作 relay (优先 UDP 通且非 WARP)
    alive_sorted = sorted(
        [r for r in test_results if r.get("alive") and not r.get("is_stalled") and not r.get("mitm_risk")],
        key=lambda x: (0 if x.get("udp_ok") else 1, 0 if not x.get("is_warp") else 1, x.get("latency_ms", 99999)))

    relays = []
    seen_relay_asn = set()
    for r in alive_sorted:
        if r.get("proto") == "openvpn":
            continue
        if (r["server"].lower(), r["port"], r["proto"]) in res_candidates:
            continue
        relay_asn = r.get("exit_asn_online") or r["proto"]
        if relay_asn in seen_relay_asn and len(alive_sorted) > 5:
            continue
        relay_out = r.get("outbound")
        if not relay_out:
            p = parse_node_uri(r["raw"])
            if p:
                relay_out = p[0]
        if not relay_out or not outbound_to_clash(relay_out, "relay-check"):
            continue
        relay_out = dict(relay_out)
        relay_out.pop("detour", None)
        relay_out.pop("dialer-proxy", None)
        relays.append((r, relay_out))
        seen_relay_asn.add(relay_asn)
        if len(relays) >= 3:
            break

    if not relays:
        print("[!] 链式复测: 无可用 relay 节点, 跳过")
        return test_results

    print("[*] 链式备选 relay: " + ", ".join(
        f"{rr['proto']} {rr['server']}:{rr['port']}({rr['latency_ms']}ms)" for rr, _ in relays))

    # 逐个 relay 并发复测未通过的家宽候选，任一 relay 通过即算过关
    pending_keys = list(res_candidates.keys())
    passed_keys = set()
    for relay_meta, relay_out in relays:
        if not pending_keys:
            break
        relay_udp = bool(relay_meta.get("udp_ok"))
        items_to_test = []
        key_for_raw = {}
        for k in pending_keys:
            r = res_candidates[k]
            ob = r.get("outbound") or (parse_node_uri(r["raw"]) or [None])[0]
            if not ob:
                continue
            # UDP OpenVPN 节点必须经过支持 UDP 的前置 relay 测试，避免非 UDP relay 误杀
            if r.get("proto") == "openvpn" and ob.get("proto") == "udp" and not relay_udp:
                continue
            items_to_test.append((r["raw"], ob, r["server"], r["port"], r["proto"]))
            key_for_raw[r["raw"]] = k
        if not items_to_test:
            continue

        batches = [items_to_test[i:i + BATCH_PROBES_SIZE] for i in range(0, len(items_to_test), BATCH_PROBES_SIZE)]
        with ThreadPoolExecutor(max_workers=min(3, len(batches))) as ex:
            for batch_res in ex.map(lambda b: test_batch_nodes(b, chain_relay=relay_out), batches):
                for recheck in batch_res:
                    if recheck and recheck.get("alive") and not recheck.get("is_stalled"):
                        k = key_for_raw.get(recheck.get("raw"))
                        if k:
                            passed_keys.add(k)
        pending_keys = [k for k in pending_keys if k not in passed_keys]

    for k in pending_keys:
        res_candidates[k]["_chain_failed"] = True

    print(f"[+] 链式复测完成: 双跳可用 {len(passed_keys)} | 双跳失败降级 {len(pending_keys)}")
    return test_results


# ═══════════════════════════════════════════N═══════════════════════
# 阶段 C: 出口 IP 批量情报 (ip-api.com 免费 batch) + 离线兜底
# ═══════════════════════════════════════════N═══════════════════════

_IP_CACHE_LOCK = threading.Lock()
_IP_CACHE_MEM = None


def _ip_cache_path() -> str:
    return os.path.join(RUNTIME_DIR, "ip_intel_cache.json")


def _load_ip_cache() -> dict:
    global _IP_CACHE_MEM
    with _IP_CACHE_LOCK:
        if _IP_CACHE_MEM is not None:
            return _IP_CACHE_MEM
        path = _ip_cache_path()
        data = {}
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                now = time.time()
                if isinstance(raw, dict):
                    data = {k: v for k, v in raw.items()
                            if isinstance(v, dict) and (now - v.get("ts", 0) < IP_INTEL_CACHE_TTL)}
            except Exception:
                data = {}
        _IP_CACHE_MEM = data
        return _IP_CACHE_MEM


def _save_ip_cache():
    with _IP_CACHE_LOCK:
        if _IP_CACHE_MEM is None:
            return
        try:
            os.makedirs(RUNTIME_DIR, exist_ok=True)
            tmp = _ip_cache_path() + ".part"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(_IP_CACHE_MEM, f)
            os.replace(tmp, _ip_cache_path())
        except Exception:
            pass


def ip_api_batch_lookup(ip_list: list) -> dict:
    """ip-api.com batch (带 24h 本地缓存，防止同次运行重复请求与超限)"""
    cache = _load_ip_cache()
    now = time.time()
    info = {}
    missing = []
    with _IP_CACHE_LOCK:
        for ip in ip_list:
            ent = cache.get(f"ipapi:{ip}")
            if ent and (now - ent.get("ts", 0) < IP_INTEL_CACHE_TTL):
                info[ip] = ent["val"]
            else:
                missing.append(ip)
    if not missing:
        return info

    sess = get_direct_session()
    total_batches = (len(missing) + IP_API_BATCH_SIZE - 1) // IP_API_BATCH_SIZE
    for bi, i in enumerate(range(0, len(missing), IP_API_BATCH_SIZE), 1):
        chunk = missing[i:i + IP_API_BATCH_SIZE]
        payload = [{"query": ip} for ip in chunk]
        for attempt in range(3):
            try:
                r = sess.post(IP_API_BATCH_URL, json=payload, timeout=20)
                if r.status_code == 200:
                    with _IP_CACHE_LOCK:
                        for rec in r.json():
                            q = rec.get("query")
                            if q:
                                info[q] = rec
                                cache[f"ipapi:{q}"] = {"ts": time.time(), "val": rec}
                    break
                elif r.status_code == 429:
                    time.sleep(4 + attempt * 3)
                else:
                    time.sleep(2)
            except Exception:
                time.sleep(2)
        if total_batches >= 3 and (bi % 5 == 0 or bi == total_batches):
            print(f"[*] ip-api 进度: 批 {bi}/{total_batches} ({len(info)}/{len(ip_list)} IP)")
        if bi < total_batches:
            time.sleep(IP_API_BATCH_RPS_INTERVAL)
    _save_ip_cache()
    return info


def offline_ip_lookup(ip: str, country_reader, asn_reader) -> tuple:
    """GeoLite2 离线查询 → (country, asn, org)"""
    country, asn, org = None, None, None
    try:
        c = country_reader.get(ip)
        if c and c.get("country", {}).get("iso_code"):
            country = c["country"]["iso_code"]
    except Exception:
        pass
    try:
        a = asn_reader.get(ip)
        if a:
            asn = a.get("autonomous_system_number")
            org = a.get("autonomous_system_organization", "")
    except Exception:
        pass
    return country, asn, org


def get_rdns(ip: str) -> str:
    """基于 DoH PTR 的反向域名解析 (不修改全局 socket.setdefaulttimeout)"""
    try:
        ptr = ipaddress.ip_address(ip).reverse_pointer
        r = get_direct_session().get(
            f"https://cloudflare-dns.com/dns-query?name={ptr}&type=PTR",
            headers={"Accept": "application/dns-json"}, timeout=3)
        if r.status_code == 200:
            for ans in r.json().get("Answer") or []:
                if ans.get("type") == 12 and ans.get("data"):
                    return ans["data"].rstrip(".").lower()
    except Exception:
        pass
    return ""


# 商宽/固定IP/机房特征词 (即使在民用 ASN 下出现也应降级, 防止商宽VPS混入家宽)
BUSINESS_STATIC_PATTERNS = [
    "static", "business", "corp", "enterprise", "office", "leased",
    "dedicated", "vps", "server", "colo", "colocation", "hosting", "cloud",
]


def _match_name_pattern(text: str, patterns: list, word_boundary_short: bool = True) -> bool:
    """对民用短词 (<=4 字符纯字母数字) 使用边界正则，避免如 cust->custom / ais->maison 误命中"""
    if not text:
        return False
    for kw in patterns:
        if word_boundary_short and len(kw) <= 4 and kw.isalnum():
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text):
                return True
        elif kw in text:
            return True
    return False


def classify_network_type(ip: str, country: str, asn, org: str, ip_api_rec: dict = None) -> tuple:
    """
    返回 (net_type, confidence):
      net_type ∈ {datacenter, residential, mobile, cdn, unknown}
    优先级: CDN 网段 > ip-api hosting/proxy/mobile > ASN 黑白名单(配合商宽/rDNS复核) > 名称关键词
    """
    ip_str = str(ip)
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return "unknown", 0

    # 1) CDN / Anycast 网段 (硬判据)
    for net in CLOUDFLARE_IP_NETWORKS:
        if ip_obj in net:
            return "cdn", 100
    for net in CDN_IP_NETWORKS_EXTRA:
        if ip_obj in net:
            return "cdn", 95

    asn_int = None
    if isinstance(asn, int):
        asn_int = asn
    elif isinstance(asn, str) and asn:
        m = re.match(r"AS(\d+)", asn)
        if m:
            asn_int = int(m.group(1))

    org_lower = (org or "").lower()
    hosting_flag = False
    mobile_flag = False
    proxy_flag = False

    # 2) ip-api.com 在线字段 (最高可信)
    if ip_api_rec:
        hosting_flag = bool(ip_api_rec.get("hosting"))
        mobile_flag = bool(ip_api_rec.get("mobile"))
        proxy_flag = bool(ip_api_rec.get("proxy"))
        rec_asn = ip_api_rec.get("as") or ""
        m = re.match(r"AS(\d+)", str(rec_asn))
        if m and asn_int is None:
            asn_int = int(m.group(1))
        org_lower = (ip_api_rec.get("asname") or ip_api_rec.get("org") or org_lower).lower()

    if hosting_flag:
        return "datacenter", 90
    if proxy_flag:
        return "datacenter", 88
    if mobile_flag:
        return "mobile", 85

    # 3) ASN 黑名单
    if asn_int and asn_int in DATACENTER_ASNS:
        return "datacenter", 80

    # 3b) 民用 ASN 白名单: 不直接返回, 需复核 ISP 名称与 rDNS 是否含商宽/固定IP/机房特征
    if asn_int and asn_int in RESIDENTIAL_ASNS:
        if _match_name_pattern(org_lower, IDC_NAME_PATTERNS, False) or _match_name_pattern(org_lower, BUSINESS_STATIC_PATTERNS, False):
            return "datacenter", 75
        rdns = get_rdns(ip_str)
        if rdns and (_match_name_pattern(rdns, IDC_NAME_PATTERNS, False) or _match_name_pattern(rdns, BUSINESS_STATIC_PATTERNS, False)):
            return "datacenter", 75
        return "residential", 82

    # 4) ISP 名称关键词
    if org_lower:
        if _match_name_pattern(org_lower, IDC_NAME_PATTERNS, False):
            return "datacenter", 70
        if _match_name_pattern(org_lower, RESIDENTIAL_NAME_PATTERNS, True):
            return "residential", 70

    # 5) rDNS 兜底
    rdns = get_rdns(ip_str)
    if rdns:
        if _match_name_pattern(rdns, IDC_NAME_PATTERNS, False) or _match_name_pattern(rdns, BUSINESS_STATIC_PATTERNS, False):
            return "datacenter", 60
        if _match_name_pattern(rdns, RESIDENTIAL_NAME_PATTERNS, True):
            return "residential", 60

    return "unknown", 30


# ═══════════════════════════════════════════N═══════════════════════
# 节点 → 各客户端配置转换
# ═══════════════════════════════════════════N═══════════════════════

def outbound_to_clash(node: dict, name: str) -> dict:
    """sing-box outbound → Clash (Meta/mihomo) proxy dict"""
    t = node.get("type")
    server = node["server"]
    # 端口跳跃节点 (hy2 mport) 的 outbound 只有 server_ports, 没有 server_port —
    # clash-meta 仍要求 port 字段 (跳跃区间由下方 ports 承载), 取首区间起始端口兜底。
    # 两者都没有 → 该节点无法用 clash 表达, 直接跳过, 不能拖垮整轮导出。
    if node.get("server_port"):
        port = node["server_port"]
    elif node.get("server_ports"):
        try:
            port = int(str(node["server_ports"][0]).split(":")[0])
        except (IndexError, ValueError):
            return None
    else:
        return None
    proxy = {"name": name, "server": server, "port": port, "udp": True}

    if t == "vless":
        proxy["type"] = "vless"
        proxy["uuid"] = node["uuid"]
        if node.get("flow"):
            proxy["flow"] = node["flow"]
        tls = node.get("tls") or {}
        if tls.get("reality"):
            proxy["tls"] = True
            proxy["reality-opts"] = {"public-key": tls["reality"]["public_key"]}
            if tls["reality"].get("short_id"):
                proxy["reality-opts"]["short-id"] = tls["reality"]["short_id"]
            proxy["servername"] = tls.get("server_name") or server
            if tls.get("utls"):
                proxy["client-fingerprint"] = tls["utls"].get("fingerprint", "chrome")
        elif tls.get("enabled"):
            proxy["tls"] = True
            proxy["servername"] = tls.get("server_name") or server
            proxy["skip-cert-verify"] = bool(tls.get("insecure"))
            if tls.get("utls"):
                proxy["client-fingerprint"] = tls["utls"].get("fingerprint", "chrome")
        transport = node.get("transport") or {}
        if transport.get("type"):
            proxy["network"] = transport["type"]
            if transport["type"] == "ws":
                proxy["ws-opts"] = {"path": transport.get("path", "/")}
                if transport.get("headers"):
                    proxy["ws-opts"]["headers"] = transport["headers"]
            elif transport["type"] == "grpc":
                proxy["grpc-opts"] = {"grpc-service-name": transport.get("service_name", "")}
            elif transport["type"] == "http":
                proxy["network"] = "h2"
                proxy["h2-opts"] = {"host": transport.get("host", []),
                                    "path": transport.get("path", "/")}
            elif transport["type"] == "httpupgrade":
                proxy["network"] = "httpupgrade"
                proxy["httpupgrade-opts"] = {"path": transport.get("path", "/"),
                                              "headers": {"Host": transport.get("host", "")}}
    elif t == "vmess":
        proxy["type"] = "vmess"
        proxy["uuid"] = node["uuid"]
        proxy["alterId"] = node.get("alter_id", 0)
        proxy["cipher"] = "auto"
        tls = node.get("tls") or {}
        if tls.get("enabled"):
            proxy["tls"] = True
            proxy["servername"] = tls.get("server_name") or server
            proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        transport = node.get("transport") or {}
        if transport.get("type"):
            proxy["network"] = transport["type"]
            if transport["type"] == "ws":
                proxy["ws-opts"] = {"path": transport.get("path", "/")}
                if transport.get("headers"):
                    proxy["ws-opts"]["headers"] = transport["headers"]
            elif transport["type"] == "grpc":
                proxy["grpc-opts"] = {"grpc-service-name": transport.get("service_name", "")}
            elif transport["type"] == "http":
                proxy["network"] = "h2"
                proxy["h2-opts"] = {"host": transport.get("host", []),
                                    "path": transport.get("path", "/")}
    elif t == "trojan":
        proxy["type"] = "trojan"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        transport = node.get("transport") or {}
        if transport.get("type"):
            proxy["network"] = transport["type"]
            if transport["type"] == "ws":
                proxy["ws-opts"] = {"path": transport.get("path", "/")}
            elif transport["type"] == "grpc":
                proxy["grpc-opts"] = {"grpc-service-name": transport.get("service_name", "")}
    elif t == "shadowsocks":
        proxy["type"] = "ss"
        proxy["cipher"] = node["method"]
        proxy["password"] = node["password"]
    elif t == "hysteria2":
        proxy["type"] = "hysteria2"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        if node.get("obfs"):
            proxy["obfs"] = node["obfs"].get("type")
            proxy["obfs-password"] = node["obfs"].get("password", "")
        if node.get("server_ports"):
            proxy["ports"] = ",".join(p.replace(":", "-") for p in node["server_ports"])
    elif t == "tuic":
        proxy["type"] = "tuic"
        proxy["uuid"] = node["uuid"]
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
        proxy["congestion-controller"] = node.get("congestion_control", "bbr")
        proxy["udp-relay-mode"] = node.get("udp_relay_mode", "native")
        if tls.get("alpn"):
            proxy["alpn"] = tls["alpn"]
    elif t == "anytls":
        proxy["type"] = "anytls"
        proxy["password"] = node["password"]
        tls = node.get("tls") or {}
        proxy["sni"] = tls.get("server_name") or server
        proxy["skip-cert-verify"] = bool(tls.get("insecure"))
    elif t == "openvpn":
        ovpn_proto = str(node.get("proto") or "tcp").lower()
        cipher = node.get("cipher") or "AES-128-CBC"
        ca = (node.get("ca") or "").strip()
        if not ca:
            return None
        proxy["type"] = "openvpn"
        proxy["proto"] = ovpn_proto
        proxy["udp"] = (ovpn_proto == "udp")
        proxy["username"] = "vpn"
        proxy["password"] = "vpn"
        proxy["cipher"] = cipher
        # 必须仅列出节点自身声明的 cipher: Mihomo 会优先选用 data-ciphers 首项，
        # 若把 GCM 排在 CBC 节点前会导致握手成功但数据全黑洞超时
        proxy["data-ciphers"] = [cipher]
        proxy["data-ciphers-fallback"] = cipher
        proxy["auth"] = node.get("auth") or "SHA1"
        proxy["comp-lzo"] = "no"
        proxy["ca"] = ca + "\n"
        if node.get("cert"):
            proxy["cert"] = node["cert"].strip() + "\n"
        if node.get("key"):
            proxy["key"] = node["key"].strip() + "\n"
    else:
        return None
    if node.get("dialer_proxy"):
        proxy["dialer-proxy"] = node["dialer_proxy"]
    return proxy


def outbound_to_v2ray_link(node: dict, name: str) -> str:
    """内部节点对象 → v2rayN 兼容 Base64 URI (OpenVPN 不支持标准 URI，直接跳过)"""
    t = node.get("type")
    if t == "openvpn":
        return ""
    # 端口跳跃节点 (hy2 mport): 无 server_port 时取 server_ports 首区间起始端口
    if "server_port" in node:
        port = node["server_port"]
    elif node.get("server_ports"):
        port = int(str(node["server_ports"][0]).split(":")[0])
    else:
        return ""
    server = node["server"]
    tls = node.get("tls") or {}
    transport = node.get("transport") or {}

    if t == "vmess":
        ttype = transport.get("type", "tcp")
        data = {
            "v": "2", "ps": name, "add": server, "port": str(port),
            "id": node["uuid"], "aid": str(node.get("alter_id", 0)),
            "scy": "auto", "net": ttype,
            "type": "none",
            "host": "", "path": "",
            "tls": "tls" if tls.get("enabled") else "",
            "sni": tls.get("server_name", ""),
        }
        if ttype == "ws":
            if transport.get("path"):
                data["path"] = transport["path"]
            if (transport.get("headers") or {}).get("Host"):
                data["host"] = transport["headers"]["Host"]
            if transport.get("max_early_data"):
                data["path"] = (data["path"] or "") + f"?ed={transport['max_early_data']}"
        elif ttype == "grpc":
            if transport.get("service_name"):
                data["path"] = transport["service_name"]
        elif ttype == "http":
            if transport.get("path"):
                data["path"] = transport["path"]
            if transport.get("host"):
                data["host"] = ",".join(transport["host"])
        elif ttype == "httpupgrade":
            if transport.get("path"):
                data["path"] = transport["path"]
            if transport.get("host"):
                data["host"] = transport["host"]
        return "vmess://" + base64.b64encode(json.dumps(data, ensure_ascii=False).encode()).decode()
    if t == "vless":
        q = {}
        ttype = transport.get("type")
        if ttype:
            q["type"] = ttype
            if ttype == "ws":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if (transport.get("headers") or {}).get("Host"):
                    q["host"] = transport["headers"]["Host"]
                if transport.get("max_early_data"):
                    q["ed"] = str(transport["max_early_data"])
            elif ttype == "grpc":
                if transport.get("service_name"):
                    q["serviceName"] = transport["service_name"]
            elif ttype == "http":
                if transport.get("host"):
                    q["host"] = ",".join(transport["host"])
                if transport.get("path"):
                    q["path"] = transport["path"]
            elif ttype == "httpupgrade":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if transport.get("host"):
                    q["host"] = transport["host"]
        if tls.get("reality"):
            q["security"] = "reality"
            q["pbk"] = tls["reality"]["public_key"]
            q["sid"] = tls["reality"].get("short_id", "")
            q["fp"] = (tls.get("utls") or {}).get("fingerprint", "chrome")
            if tls.get("server_name"):
                q["sni"] = tls["server_name"]
        elif tls.get("enabled"):
            q["security"] = "tls"
            if tls.get("server_name"):
                q["sni"] = tls["server_name"]
            if tls.get("alpn"):
                q["alpn"] = ",".join(tls["alpn"])
            if tls.get("utls"):
                q["fp"] = tls["utls"].get("fingerprint", "chrome")
            if tls.get("insecure"):
                q["allowInsecure"] = "1"
        if node.get("flow"):
            q["flow"] = node["flow"]
        query = urllib.parse.urlencode(q)
        return f"vless://{node['uuid']}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "trojan":
        q = {"security": "tls"}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("alpn"):
            q["alpn"] = ",".join(tls["alpn"])
        if (tls.get("utls") or {}).get("fingerprint"):
            q["fp"] = tls["utls"]["fingerprint"]
        if tls.get("insecure"):
            q["allowInsecure"] = "1"
        ttype = transport.get("type")
        if ttype:
            q["type"] = ttype
            if ttype == "ws":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if (transport.get("headers") or {}).get("Host"):
                    q["host"] = transport["headers"]["Host"]
                if transport.get("max_early_data"):
                    q["ed"] = str(transport["max_early_data"])
            elif ttype == "grpc":
                if transport.get("service_name"):
                    q["serviceName"] = transport["service_name"]
            elif ttype == "httpupgrade":
                if transport.get("path"):
                    q["path"] = transport["path"]
                if transport.get("host"):
                    q["host"] = transport["host"]
        query = urllib.parse.urlencode(q)
        return f"trojan://{urllib.parse.quote(node['password'])}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "shadowsocks":
        # SIP002: userinfo = urlsafe-base64(method:password), ★ 必须保留 padding ("=")
        # 实测: rstrip("=") 砍 padding 后 v2rayN 解析失败 (无 padding 的畸形 base64)
        # urlsafe 字母表 (A-Za-z0-9-_) + "=" 均为 URI 合法字符, 不需再 quote (quote 反而破坏 "=")
        userinfo = base64.urlsafe_b64encode(
            f"{node['method']}:{node['password']}".encode()).decode()
        return f"ss://{userinfo}@{server}:{port}#{urllib.parse.quote(name)}"
    if t == "hysteria2":
        q = {}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("insecure"):
            q["insecure"] = "1"
        if node.get("obfs"):
            q["obfs"] = node["obfs"].get("type", "salamander")
            q["obfs-password"] = node["obfs"].get("password", "")
        if node.get("server_ports"):
            q["mport"] = ",".join(p.replace(":", "-") for p in node["server_ports"])
        query = urllib.parse.urlencode(q)
        return f"hysteria2://{urllib.parse.quote(node['password'])}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "tuic":
        q = {
            "congestion_control": node.get("congestion_control", "bbr"),
            "udp_relay_mode": node.get("udp_relay_mode", "native"),
            "alpn": ",".join((tls.get("alpn") or ["h3"])),
        }
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("insecure"):
            q["allow_insecure"] = "1"
        query = urllib.parse.urlencode(q)
        return f"tuic://{urllib.parse.quote(node['uuid'])}:{urllib.parse.quote(node['password'])}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    if t == "anytls":
        q = {}
        if tls.get("server_name"):
            q["sni"] = tls["server_name"]
        if tls.get("insecure"):
            q["insecure"] = "1"
        query = urllib.parse.urlencode(q)
        return f"anytls://{urllib.parse.quote(node['password'])}@{server}:{port}?{query}#{urllib.parse.quote(name)}"
    return ""


# ═══════════════════════════════════════════N═══════════════════════
# 分类 + 导出
# ═══════════════════════════════════════════N═══════════════════════

def scamalytics_fraud_score(ip: str) -> int:
    """Scamalytics 免费风控评分 (带 24h 本地缓存)
    返回 0-100: 越高越危险; 失败返回 -1 (不参与判定)"""
    cache = _load_ip_cache()
    with _IP_CACHE_LOCK:
        ent = cache.get(f"scam:{ip}")
        if ent and (time.time() - ent.get("ts", 0) < IP_INTEL_CACHE_TTL):
            return int(ent["val"])
    try:
        r = get_direct_session().get(f"https://scamalytics.com/ip/{ip}", timeout=10)
        if r.status_code != 200:
            return -1
        m = re.search(r"Fraud Score:\s*(\d+)", r.text)
        if not m:
            return -1
        score = int(m.group(1))
        with _IP_CACHE_LOCK:
            cache[f"scam:{ip}"] = {"ts": time.time(), "val": score}
        return score
    except Exception:
        return -1


def ipapi_is_verify(ip: str) -> dict:
    """ipapi.is 免费交叉源 (1000 req/天, 带 24h 本地缓存，提取完整结构化风控字段)"""
    cache = _load_ip_cache()
    with _IP_CACHE_LOCK:
        ent = cache.get(f"ipapi_is:{ip}")
        if ent and (time.time() - ent.get("ts", 0) < IP_INTEL_CACHE_TTL):
            return ent["val"]
    try:
        r = get_direct_session().get(f"https://api.ipapi.is/?q={ip}", timeout=10)
        if r.status_code != 200:
            return {}
        j = r.json()
        comp = j.get("company")
        asn_obj = j.get("asn")
        comp_name = comp.get("name", "") if isinstance(comp, dict) else str(comp or "")
        comp_type = (comp.get("type", "") if isinstance(comp, dict) else "").lower()
        asn_org = asn_obj.get("org", "") if isinstance(asn_obj, dict) else str(asn_obj or "")
        asn_type = (asn_obj.get("type", "") if isinstance(asn_obj, dict) else "").lower()
        abuser_raw = comp.get("abuser_score", "") if isinstance(comp, dict) else ""
        abuser_score = 0.0
        if isinstance(abuser_raw, (int, float)):
            abuser_score = float(abuser_raw)
        elif isinstance(abuser_raw, str):
            m = re.match(r"([0-9.]+)", abuser_raw)
            if m:
                abuser_score = float(m.group(1))
        val = {
            "company": comp_name,
            "company_type": comp_type,
            "asn": asn_org,
            "asn_type": asn_type,
            "country": j.get("country") or "",
            "is_datacenter": bool(j.get("is_datacenter")),
            "is_vpn": bool(j.get("is_vpn")),
            "is_proxy": bool(j.get("is_proxy")),
            "is_tor": bool(j.get("is_tor")),
            "is_abuser": bool(j.get("is_abuser")),
            "abuser_score": abuser_score,
        }
        with _IP_CACHE_LOCK:
            cache[f"ipapi_is:{ip}"] = {"ts": time.time(), "val": val}
        return val
    except Exception:
        return {}


def classify_and_export(test_results: list):
    print("[*] 出口 IP 情报与分类 ...")
    # 收集全部出口 IP
    all_exit_ips = []
    seen_ip = set()
    no_exit_ip = []
    for r in test_results:
        if r["exit_ip"] and r["exit_ip"] not in seen_ip:
            seen_ip.add(r["exit_ip"])
            all_exit_ips.append(r["exit_ip"])
    print(f"[*] 待查询出口 IP: {len(all_exit_ips)} 个 (ip-api.com 批量 {len(test_results)} 节点)")

    ip_api_info = {}
    scam_scores = {}
    if all_exit_ips:
        try:
            est_batches = (len(all_exit_ips) + IP_API_BATCH_SIZE - 1) // IP_API_BATCH_SIZE
            print(f"[*] ip-api 批量: {est_batches} 批 × ~4.2s ≈ {est_batches * 4.2:.0f}s (免费限 15 req/min, 请耐心) ...")
            ip_api_info = ip_api_batch_lookup(all_exit_ips)
            print(f"[+] ip-api.com 批量情报: {len(ip_api_info)}/{len(all_exit_ips)}")
        except Exception as e:
            print(f"[!] ip-api 批量失败, 将全量走离线: {e}")

    country_reader = asn_reader = None
    try:
        country_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "Country.mmdb"))
        asn_reader = maxminddb.open_database(os.path.join(RUNTIME_DIR, "ASN.mmdb"))
    except Exception as e:
        print(f"[!] MaxMind 数据库打开失败: {e}")

    nodes = []
    for r in test_results:
        exit_ip = r["exit_ip"]
        online_country = r.get("exit_country_online")
        country = online_country
        asn, org = r.get("exit_asn_online"), r.get("exit_asn_org_online")
        if isinstance(asn, int):
            pass
        elif isinstance(asn, str):
            m = re.match(r"AS(\d+)", asn)
            asn = int(m.group(1)) if m else None

        # 在线情报缺失 → 离线 mmdb 兜底
        if country_reader and (not country or not asn):
            off_c, off_asn, off_org = offline_ip_lookup(exit_ip, country_reader, asn_reader)
            country = country or off_c
            asn = asn or off_asn
            org = org or off_org

        # ★ 仅当有 exit_ip 但查不到国家 (如出口为内网/特殊段) 时，才谨慎回退入口 IP；
        #    无任何 exit_ip 的节点直接归为 OTHER，避免把出站异常节点混入具体国家
        if exit_ip and (not country or country in ("OTHER", "ZZ")) and r.get("server"):
            srv_ip = r["server"] if is_ip_literal(r["server"]) else resolve_host(r["server"])
            if srv_ip and country_reader:
                off_c, srv_asn, srv_org = offline_ip_lookup(srv_ip, country_reader, asn_reader)
                if off_c and off_c not in ("OTHER", "ZZ"):
                    country = off_c
                    asn, org = asn or srv_asn, org or srv_org

        rec = ip_api_info.get(exit_ip, {})
        net_type, confidence = classify_network_type(
            exit_ip, country, asn, org, rec or None)

        # 无真实出口 IP 的节点: 国家未知, 不入家宽区
        if not exit_ip:
            country = country or "OTHER"

        ob_for_key = r.get("outbound")
        node_key = (
            ((r.get("server") or "").lower(), r.get("port"), r.get("proto"), cred_fingerprint(ob_for_key, r.get("proto", "")))
            if isinstance(ob_for_key, dict)
            else None
        )
        is_airport = bool(r.get("raw") in AIRPORT_RAW_URIS or (node_key and node_key in AIRPORT_KEYS))

        nodes.append({
            "raw": r["raw"],
            "server": r["server"],
            "port": r["port"],
            "proto": r["proto"],
            "outbound": r.get("outbound"),
            "country": (country or "OTHER").upper(),
            "net_type": net_type,
            "confidence": confidence,
            "exit_ip": exit_ip,
            "asn": asn,
            "org": org,
            "isp": r.get("exit_isp_online") or (rec.get("isp") if rec else ""),
            "latency_ms": r["latency_ms"],
            "speed_bps": r["speed_bps"],
            "udp_ok": bool(r.get("udp_ok")),
            "dns_ok": bool(r.get("dns_ok")),
            "is_warp": bool(r.get("is_warp")),
            "is_airport": is_airport,
            "mitm_risk": r["mitm_risk"],
            "is_stalled": r["is_stalled"],
        })

    if country_reader:
        country_reader.close()
    if asn_reader:
        asn_reader.close()

    # ── 风险过滤 ──
    # MITM 劫持节点: 高危, 直接丢弃 (204 能通但证书被劫持 = 中间人)
    safe_nodes = [n for n in nodes if not n["mitm_risk"]]
    mitm_dropped = len(nodes) - len(safe_nodes)
    # 断流节点已无 (在 liveness 阶段淘汰), 但 double-check
    safe_nodes = [n for n in safe_nodes if not n["is_stalled"]]
    print(f"[*] MITM 劫持高风险节点已剔除: {mitm_dropped}")

    # ── Scamalytics 风控评分 (免费 HTML, 逐个; 只查家宽候选 + 抽样普通节点) ──
    # 家宽候选: 全查 (宁缺毋滥); 普通节点: 每 IP 查一次 (通常 <= 出口 IP 数)
    scam_candidates = set()
    for n in safe_nodes:
        if n["net_type"] in ("residential", "mobile") and n["exit_ip"]:
            scam_candidates.add(n["exit_ip"])
    if scam_candidates:
        print(f"[*] Scamalytics 风控评分: 查询 {len(scam_candidates)} 个家宽候选出口 IP ...")
        def _scam(ip):
            return ip, scamalytics_fraud_score(ip)
        with ThreadPoolExecutor(max_workers=6) as ex:
            for ip, score in ex.map(_scam, scam_candidates):
                scam_scores[ip] = score
        got = sum(1 for v in scam_scores.values() if v >= 0)
        print(f"[+] Scamalytics 评分获得: {got}/{len(scam_candidates)}")

    # ── ipapi.is 交叉核验 (只查家宽候选, 免费 1000 次/天) ──
    # ip-api 判 hosting/proxy 也有漏 (伪装家宽: 收购 DSL 段的云边网络)。
    # ipapi.is 独立数据源: company 含 IDC 词 → 否决家宽
    ipapi_verify = {}
    verify_candidates = set()
    for n in safe_nodes:
        if n["net_type"] in ("residential", "mobile") and n["exit_ip"]:
            verify_candidates.add(n["exit_ip"])
    if verify_candidates:
        print(f"[*] ipapi.is 交叉核验: {len(verify_candidates)} 个家宽候选 ...")
        def _verify(ip):
            return ip, ipapi_is_verify(ip)
        with ThreadPoolExecutor(max_workers=4) as ex:
            for ip, info in ex.map(_verify, verify_candidates):
                ipapi_verify[ip] = info
        # 否决: ipapi.is 结构化布尔标志 (is_datacenter/is_proxy/is_vpn/is_tor) + company_type + 机房关键词
        vetoed = 0
        for n in safe_nodes:
            if n["net_type"] not in ("residential", "mobile"):
                continue
            info = ipapi_verify.get(n["exit_ip"]) or {}
            if not info:
                continue
            comp_asn = (str(info.get("company", "")) + " " + str(info.get("asn", ""))).lower()
            is_bad_flag = (
                info.get("is_datacenter") or info.get("is_proxy")
                or info.get("is_vpn") or info.get("is_tor")
                or info.get("company_type") in ("hosting", "business")
                or info.get("asn_type") in ("hosting", "business")
            )
            is_bad_kw = any(kw in comp_asn for kw in (
                "zenlayer", "bunny", "cloudflare", "akamai", "fastly",
                "amazon", "google llc", "microsoft", "digitalocean", "vultr",
                "hetzner", "ovh", "contabo", "leaseweb", "datacamp",
                "serverius", "clouvider", "m247", "gcore", "g-core",
                "choopa", "linode", "alibaba", "tencent", "huawei cloud",
            ))
            if is_bad_flag or is_bad_kw:
                n["net_type"] = "datacenter"
                n["confidence"] = 85
                vetoed += 1
        if vetoed:
            print(f"[*] ipapi.is 否决假家宽: {vetoed} 个 (结构化风控/云商段伪装)")

    # 风险分 >= 75 的家宽候选降级为普通 (Scamalytics 失败时由 ipapi.is abuser 兜底)
    downgraded = 0
    for n in safe_nodes:
        sc = scam_scores.get(n["exit_ip"], -1)
        n["fraud_score"] = sc
        info = ipapi_verify.get(n["exit_ip"]) or {}
        abuser_hit = bool(info.get("is_abuser")) or float(info.get("abuser_score") or 0) >= 0.05
        if n["net_type"] in ("residential", "mobile") and (sc >= 75 or (sc < 0 and abuser_hit)):
            n["net_type"] = "datacenter"
            n["confidence"] = 60
            downgraded += 1
    if downgraded:
        print(f"[*] 高风险 (fraud≥75 或 ipapi.is abuser) 家宽候选降级: {downgraded} 个")

    # ── 去重 (同 出口IP+入口地址+端口+协议 只留最快，保留不同入口/CDN边缘/协议的多路可用节点) ──
    best_by_key = {}
    for n in safe_nodes:
        srv = (n.get("server") or "").lower()
        key = (f"{n['exit_ip']}|{srv}:{n['port']}|{n['proto']}"
               if n["exit_ip"] else f"{srv}:{n['port']}|{n['proto']}|{n['raw'][:64]}")
        cur = best_by_key.get(key)
        if not cur or n["latency_ms"] < cur["latency_ms"]:
            best_by_key[key] = n
    unique_nodes = list(best_by_key.values())
    dup_dropped = len(safe_nodes) - len(unique_nodes)
    print(f"[*] 去重: {len(safe_nodes)} → {len(unique_nodes)} (剔除重复 {dup_dropped})")

    # 去重: 出口IP+端口 唯一化, 家宽区严格防同IP刷屏
    # ★ 链式复测 (chain_retest) 双跳失败的家宽候选 → 不进家宽专区 (降级普通)
    chain_failed_raws = set()
    for r in test_results:
        if r.get("_chain_failed"):
            chain_failed_raws.add(r.get("raw"))
    residential = []
    res_seen_ip = set()
    for n in unique_nodes:
        if n["net_type"] in ("residential", "mobile") and n["confidence"] >= 60:
            if n.get("raw") in chain_failed_raws:
                n["net_type"] = "datacenter"
                n["confidence"] = 70
                continue
            if n["exit_ip"] and n["exit_ip"] not in res_seen_ip:
                res_seen_ip.add(n["exit_ip"])
                residential.append(n)
    # fraud 分极高 (≥90) 的节点整体剔除 (任何区都不要)
    before_total = len(unique_nodes)
    unique_nodes = [n for n in unique_nodes if not (0 <= n.get("fraud_score", -1) >= 90)]
    residential = [n for n in residential if not (0 <= n.get("fraud_score", -1) >= 90)]
    if len(unique_nodes) < before_total:
        print(f"[*] 极高危节点 (fraud≥90) 剔除: {before_total - len(unique_nodes)} 个")
    _save_ip_cache()

    non_residential = [n for n in unique_nodes if n not in residential]
    print(f"[*] 家宽/移动网络节点: {len(residential)} | 普通(机房/CDN): {len(non_residential)}")

    # 排序: 家宽在前, 延迟升序
    unique_nodes.sort(key=lambda x: (0 if x in residential else 1, x["latency_ms"]))
    residential.sort(key=lambda x: x["latency_ms"])
    non_residential.sort(key=lambda x: x["latency_ms"])
    # ★ 链式复测双跳失败的家宽 → 降级普通区 (v2rayN 链式场景不可靠)
    #    保留在总订阅/国家订阅里 (直连场景仍可用), 只是退出家宽专区

    # 重建 outbound (测活阶段的 outbound 已验证可用); 剥离测试专用字段 (detour 等绝不入订阅)
    # P2 安全分级: 剔除明文/弱加密协议，对 allowInsecure/insecure 节点打标降权
    filtered_nodes = []
    weak_dropped = 0
    for n in unique_nodes:
        parsed = parse_node_uri(n["raw"])
        ob = parsed[0] if parsed else (dict(n["outbound"]) if isinstance(n.get("outbound"), dict) else None)
        if ob:
            ob.pop("detour", None)
            ob.pop("dialer_proxy", None)
            n["outbound"] = ob
            sec_ok, insecure_tls, sec_reason = assess_node_security(ob, n.get("proto", ""))
            if not sec_ok:
                weak_dropped += 1
                continue
            n["insecure_tls"] = insecure_tls
            if sec_reason:
                n["security_note"] = sec_reason
        else:
            n["outbound"] = None
        filtered_nodes.append(n)
    if weak_dropped:
        print(f"[*] 安全策略剔除弱加密/不安全节点: {weak_dropped} 个")
    unique_nodes = filtered_nodes
    unique_set = {id(n) for n in unique_nodes}
    residential = [n for n in residential if id(n) in unique_set]
    non_residential = [n for n in unique_nodes if n not in residential]

    # P1 精选节点轻量吞吐测速 (家宽 + 低延迟 Top N)
    probe_top_nodes_speed(residential, non_residential)

    # P1 对精选家宽节点执行 AI 解锁探测 (OpenAI GPT⁺/GPT · Gemini · Claude)
    probe_residential_ai_unlock(residential)

    # P2 多维综合评分排序 (家宽加权 + 延迟 + 吞吐 + AI解锁 + UDP - 安全/风控惩罚)
    res_ids = {id(n) for n in residential}
    for n in unique_nodes:
        n["quality_score"] = compute_node_score(n, is_residential=(id(n) in res_ids))
    unique_nodes.sort(key=lambda x: (-x["quality_score"], x["latency_ms"]))
    residential.sort(key=lambda x: (-x["quality_score"], x["latency_ms"]))
    non_residential.sort(key=lambda x: (-x["quality_score"], x["latency_ms"]))

    return unique_nodes, residential, non_residential


_WEAK_SS_CIPHERS = {
    "rc4", "rc4-md5", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "bf-cfb", "chacha20",
    "salsa20", "none", "plain", "table",
}
_GEMINI_REGION_RE = re.compile(r'\[1,null,null,\d+,\d+,\\?"([A-Z]{3})\\?"')
_GEMINI_BLOCKED_REGIONS = {"CHN", "RUS", "BLR", "CUB", "IRN", "PRK", "SYR"}


def assess_node_security(outbound: dict, proto: str) -> tuple[bool, bool, str]:
    """评估节点传输安全策略 (借鉴 node-quality security.go):
    返回 (is_allowed, is_insecure_tls, reason)
    """
    if not isinstance(outbound, dict):
        return False, False, "empty outbound"
    kind = (outbound.get("type") or proto or "").lower()
    tls_cfg = outbound.get("tls") if isinstance(outbound.get("tls"), dict) else {}
    insecure_tls = bool(tls_cfg.get("insecure"))

    if kind == "shadowsocks":
        method = str(outbound.get("method") or "").lower().strip()
        if method in _WEAK_SS_CIPHERS or method.startswith("camellia-"):
            return False, insecure_tls, f"weak ss cipher: {method}"
    elif kind == "vmess":
        if int(outbound.get("alter_id") or 0) > 0:
            return False, insecure_tls, "vmess legacy alterId > 0"
        sec = str(outbound.get("security") or "auto").lower().strip()
        if sec == "none" and not tls_cfg.get("enabled"):
            return False, insecure_tls, "vmess plaintext without TLS"
    return True, insecure_tls, ("insecure TLS" if insecure_tls else "")


def compute_node_score(node: dict, is_residential: bool = False) -> float:
    """多维综合质量评分: 越高越靠前"""
    score = 300.0 if is_residential else 0.0
    lat = max(0, int(node.get("latency_ms") or 0))
    score += max(0.0, 200.0 - lat * 0.2)
    speed_mbps = float(node.get("speed_mbps") or 0.0)
    if speed_mbps > 0:
        score += min(200.0, speed_mbps * 10.0)
    ai_tags = node.get("ai_tags") or []
    score += len(ai_tags) * 40.0
    if node.get("udp_ok"):
        score += 20.0
    if node.get("insecure_tls"):
        score -= 150.0
    fraud = int(node.get("fraud_score") if node.get("fraud_score") is not None else -1)
    if fraud >= 40:
        score -= fraud * 1.5
    if node.get("speed_stalled"):
        score -= 250.0
    return round(score, 2)


def probe_top_nodes_speed(residential_nodes: list, non_residential_nodes: list):
    """对家宽池 + 低延迟 Top N 节点做 1.5MB 截断式轻量吞吐测速 (避免假活慢节点排在前列)"""
    candidates = []
    seen = set()
    for n in residential_nodes + non_residential_nodes:
        if not n.get("outbound"):
            continue
        k = id(n)
        if k not in seen:
            seen.add(k)
            candidates.append(n)
        if len(candidates) >= SPEED_PROBE_TOP_N:
            break
    if not candidates:
        return
    exe = _mihomo_exe()
    if not os.path.exists(exe):
        return
    print(f"[*] 精选节点轻量吞吐测速 (≤{SPEED_PROBE_BYTES // 1000}KB / {SPEED_PROBE_TIMEOUT:.0f}s): {len(candidates)} 个 ...")
    batch_size = min(16, len(candidates))
    for i in range(0, len(candidates), batch_size):
        batch = candidates[i:i + batch_size]
        ports = [_alloc_socks_port() for _ in batch]
        cfg = build_batch_test_config([(n["outbound"], p) for n, p in zip(batch, ports)])
        if not cfg.get("listeners"):
            continue
        active_ports = [ls["port"] for ls in cfg["listeners"]]
        home_dir = tempfile.mkdtemp(prefix="mh_spd_", dir=RUNTIME_DIR)
        cfg_path = os.path.join(home_dir, "config.yaml")
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        proc = None
        try:
            if not _check_mihomo_cfg(exe, cfg_path, home_dir, timeout=15):
                continue
            proc = _start_mihomo(exe, cfg_path, home_dir)
            if not _wait_ports_ready(proc, active_ports, timeout=8.0):
                continue

            def _speed_one(pair):
                node, sport = pair
                sess = get_probe_session()
                proxies = {"http": f"socks5h://127.0.0.1:{sport}", "https": f"socks5h://127.0.0.1:{sport}"}
                url = f"https://speed.cloudflare.com/__down?bytes={SPEED_PROBE_BYTES}"
                t0 = time.time()
                got_bytes = 0
                try:
                    with sess.get(url, proxies=proxies, timeout=SPEED_PROBE_TIMEOUT, stream=True) as r:
                        if r.status_code == 200:
                            for chunk in r.iter_content(chunk_size=32768):
                                if chunk:
                                    got_bytes += len(chunk)
                                if got_bytes >= SPEED_PROBE_BYTES or (time.time() - t0) >= SPEED_PROBE_TIMEOUT:
                                    break
                except Exception:
                    pass
                dt = max(0.05, time.time() - t0)
                if got_bytes > 0:
                    mbps = round((got_bytes * 8.0) / (dt * 1_000_000.0), 2)
                    node["speed_mbps"] = mbps
                    if (got_bytes / dt) < SPEED_MIN_BYTES_PER_S:
                        node["speed_stalled"] = True

            pairs = [(n, p) for n, p in zip(batch, ports) if p in set(active_ports)]
            with ThreadPoolExecutor(max_workers=min(8, len(pairs))) as ex:
                list(ex.map(_speed_one, pairs))
        except Exception:
            pass
        finally:
            _stop_mihomo(proc, home_dir)
    measured = [n for n in candidates if n.get("speed_mbps")]
    if measured:
        avg_mbps = sum(n["speed_mbps"] for n in measured) / len(measured)
        print(f"[+] 轻量测速完成: {len(measured)}/{len(candidates)} 有效测速 (均值 {avg_mbps:.1f} Mbps)")


def probe_residential_ai_unlock(residential_nodes: list):
    """对精选家宽节点探测 ChatGPT (Web+App -> GPT⁺/GPT) / Gemini / Claude 可达性"""
    targets = [n for n in residential_nodes if n.get("outbound")][:16]
    if not targets:
        return
    exe = _mihomo_exe()
    if not os.path.exists(exe):
        return
    print(f"[*] 精选家宽 AI 解锁探测 (ChatGPT / Gemini / Claude): {len(targets)} 个节点 ...")
    ports = [_alloc_socks_port() for _ in targets]
    cfg = build_batch_test_config([(n["outbound"], p) for n, p in zip(targets, ports)])
    if not cfg.get("listeners"):
        return
    active_ports = [ls["port"] for ls in cfg["listeners"]]
    home_dir = tempfile.mkdtemp(prefix="mh_ai_", dir=RUNTIME_DIR)
    cfg_path = os.path.join(home_dir, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

    proc = None
    try:
        if not _check_mihomo_cfg(exe, cfg_path, home_dir, timeout=15):
            return
        proc = _start_mihomo(exe, cfg_path, home_dir)
        if not _wait_ports_ready(proc, active_ports, timeout=8.0):
            return

        def _check_one(pair):
            node, sport = pair
            sess = get_probe_session()
            proxies = {"http": f"socks5h://127.0.0.1:{sport}", "https": f"socks5h://127.0.0.1:{sport}"}
            tags = []
            # 1) OpenAI Web + Mobile App 双检测 (参考 subs-check-pro/check/platform/openai.go)
            cookies_ok = False
            client_ok = False
            try:
                r = sess.get("https://api.openai.com/compliance/cookie_requirements", proxies=proxies, timeout=5)
                if r.status_code < 500 and "unsupported_country" not in (r.text or "").lower():
                    cookies_ok = True
            except Exception:
                pass
            try:
                r = sess.get(
                    "https://ios.chat.openai.com",
                    proxies=proxies,
                    timeout=5,
                    headers={
                        "User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6_0 like Mac OS X) AppleWebKit/537.36 (KHTML, like Gecko) Mobile/16G29 ChatGPT/3.0",
                        "X-Requested-With": "com.openai.chatgpt",
                        "Accept": "application/json",
                    },
                )
                low = (r.text or "").lower()
                if r.status_code < 500 and "unsupported_country" not in low and "vpn" not in low:
                    client_ok = True
            except Exception:
                pass
            if cookies_ok and client_ok:
                tags.append("GPT⁺")
            elif cookies_ok or client_ok:
                tags.append("GPT")

            # 2) Gemini 检测 (参考 subs-check-pro/check/platform/gemini.go)
            try:
                r = sess.get("https://gemini.google.com/", proxies=proxies, timeout=5, allow_redirects=True)
                sorry_hit = "/sorry/" in (r.url or "") or any("/sorry/" in (h.url or "") for h in (r.history or []))
                if not sorry_hit and r.status_code == 200:
                    m = _GEMINI_REGION_RE.search(r.text or "")
                    if m and m.group(1) not in _GEMINI_BLOCKED_REGIONS:
                        tags.append("Gemini")
            except Exception:
                pass

            # 3) Claude 检测
            try:
                r = sess.get("https://claude.ai/", proxies=proxies, timeout=5, allow_redirects=False)
                cf_mitigated = (r.headers.get("cf-mitigated") or "").lower()
                if r.status_code in (200, 301, 302, 307, 308) and "challenge" not in cf_mitigated:
                    tags.append("Claude")
            except Exception:
                pass
            node["ai_tags"] = tags

        pairs = [(n, p) for n, p in zip(targets, ports) if p in set(active_ports)]
        with ThreadPoolExecutor(max_workers=min(8, len(pairs))) as ex:
            list(ex.map(_check_one, pairs))
        unlocked = sum(1 for n in targets if n.get("ai_tags"))
        print(f"[+] AI 解锁探测完成: {unlocked}/{len(targets)} 个家宽支持 GPT/Gemini/Claude")
    except Exception:
        pass
    finally:
        _stop_mihomo(proc, home_dir)


def make_node_name(item, idx, force_residential=False, force_airport=False):
    cc = item["country"]
    flag = get_country_flag(cc)
    cname = COUNTRY_NAMES.get(cc, cc)
    is_res = item["net_type"] in ("residential", "mobile") and (item["confidence"] >= 60 or force_residential)
    is_air = bool(item.get("is_airport") or force_airport)
    tags = []
    if is_res:
        base_tag = "家宽" if item["net_type"] == "residential" else "移动家宽"
        ai_tags = item.get("ai_tags") or []
        tags.append(f"{base_tag}·{'+'.join(ai_tags)}" if ai_tags else base_tag)
    if is_air:
        tags.append("机场")
    tag = f" ({'·'.join(tags)})" if tags else ""
    # Scamalytics 风控分: 高风险节点名内标注 (R分数), 低危不标 (保持简洁)
    fraud = item.get("fraud_score", -1)
    risk_tag = f" R{fraud}" if 0 <= fraud < 75 and fraud >= 40 else (" ⚠R" if fraud >= 75 else "")
    speed_mbps = float(item.get("speed_mbps") or 0.0)
    spd_tag = f" ⚡{speed_mbps:.1f}M" if speed_mbps >= 1.0 else ""
    tls_tag = " ⚠TLS" if item.get("insecure_tls") else ""
    return f"{flag} {cname} {idx:02d}{tag}{spd_tag}{risk_tag}{tls_tag}"


def export_all(unique_nodes, residential, non_residential):
    ensure_directories()

    skipped = []

    def build_group(nodes_list, force_res=False, force_air=False, include_openvpn=False):
        links, proxies = [], []
        for idx, item in enumerate(nodes_list, start=1):
            name = make_node_name(item, idx, force_res, force_air)
            ob = item.get("outbound")
            if not ob:
                continue
            if not include_openvpn and ob.get("type") == "openvpn":
                continue
            # 单节点转换失败必须隔离
            try:
                lk = outbound_to_v2ray_link(ob, name)
                if lk:
                    links.append(lk)
                cp = outbound_to_clash(ob, name)
                if cp:
                    proxies.append(cp)
            except Exception as e:
                skipped.append(f"{item.get('proto')}/{ob.get('type')}: {type(e).__name__}: {e}")
        return links, proxies

    # 1) 全量 (常规协议，兼容普通 Clash 与 Base64 客户端)
    all_links, all_proxies = build_group(unique_nodes, include_openvpn=False)
    with open(os.path.join(OUTPUT_DIR, "v2ray.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(all_links).encode()).decode())
    export_clash_yaml(all_proxies, os.path.join(OUTPUT_DIR, "clash.yaml"))

    # 2) 家宽总订阅 (常规协议)
    res_links, res_proxies = build_group(residential, force_res=True, include_openvpn=False)
    with open(os.path.join(OUTPUT_DIR, "residential.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(res_links).encode()).decode())
    if res_proxies:
        export_clash_yaml(res_proxies, os.path.join(OUTPUT_DIR, "residential-clash.yaml"))
    else:
        p = os.path.join(OUTPUT_DIR, "residential-clash.yaml")
        if os.path.exists(p):
            os.remove(p)

    # 2.2) 机场总订阅 (独立提取，总合计仍保留在上方 v2ray.txt / clash.yaml 中)
    airport_nodes = [
        n for n in unique_nodes
        if n.get("is_airport") and (n.get("outbound") or {}).get("type") != "openvpn"
    ]
    air_links, air_proxies = build_group(airport_nodes, force_air=True, include_openvpn=False)
    with open(os.path.join(OUTPUT_DIR, "airport.txt"), "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(air_links).encode()).decode())
    if air_proxies:
        export_clash_yaml(air_proxies, os.path.join(OUTPUT_DIR, "airport-clash.yaml"))
    else:
        p = os.path.join(OUTPUT_DIR, "airport-clash.yaml")
        if os.path.exists(p):
            os.remove(p)

    # 2.5) Mihomo (>=1.19.34) 专用链式家宽订阅 (全量按国家分类前置 → VPN Gate / 家宽落地)
    front_candidates = [
        n for n in non_residential
        if n.get("outbound") and n["outbound"].get("type") != "openvpn"
    ]
    front_proxies = []
    udp_front_names = []
    for idx, item in enumerate(front_candidates, start=1):
        ob = item.get("outbound")
        if not ob:
            continue
        fname = f"前置 | {make_node_name(item, idx, False)}"
        try:
            cp = outbound_to_clash(ob, fname)
            if cp:
                front_proxies.append(cp)
                if item.get("udp_ok") and not item.get("is_warp"):
                    udp_front_names.append(fname)
        except Exception as e:
            skipped.append(f"front/{ob.get('type')}: {type(e).__name__}: {e}")

    landing_proxies = []
    alive_vg_keys = []
    for idx, item in enumerate(residential, start=1):
        ob = dict(item.get("outbound") or {})
        if not ob:
            continue
        if ob.get("type") == "openvpn":
            if ob.get("proto") == "udp":
                if not udp_front_names:
                    continue
                ob["dialer_proxy"] = "前置-UDP专线"
            elif front_proxies:
                ob["dialer_proxy"] = "前置"
            alive_vg_keys.append(f"{ob.get('server')}:{ob.get('server_port')}:{ob.get('proto')}")
        lname = make_node_name(item, idx, force_residential=True)
        try:
            cp = outbound_to_clash(ob, lname)
            if cp:
                landing_proxies.append(cp)
        except Exception as e:
            skipped.append(f"landing/{ob.get('type')}: {type(e).__name__}: {e}")

    if alive_vg_keys:
        try:
            vgs.update_vpngate_state(VPNGATE_STATE_PATH, alive_vg_keys)
        except Exception as e:
            print(f"[!] 更新 vpngate_state.json 失败: {e}")

    mihomo_res_path = os.path.join(OUTPUT_DIR, "residential-mihomo.yaml")
    if landing_proxies:
        export_residential_mihomo_yaml(
            front_proxies, landing_proxies, mihomo_res_path, udp_front_names=udp_front_names
        )
    elif os.path.exists(mihomo_res_path):
        os.remove(mihomo_res_path)

    # 3) 按国家 - 普通区
    shutil.rmtree(COUNTRY_DIR, ignore_errors=True)
    os.makedirs(COUNTRY_DIR, exist_ok=True)
    by_cc = {}
    for n in non_residential:
        by_cc.setdefault(n["country"], []).append(n)
    for cc, lst in by_cc.items():
        l, p = build_group(lst, include_openvpn=False)
        with open(os.path.join(COUNTRY_DIR, f"{cc}.txt"), "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(COUNTRY_DIR, f"clash-{cc}.yaml"))

    # 4) 按国家 - 家宽区 (常规协议; VPN Gate OpenVPN 已收录于 residential-mihomo.yaml)
    shutil.rmtree(RESIDENTIAL_COUNTRY_DIR, ignore_errors=True)
    os.makedirs(RESIDENTIAL_COUNTRY_DIR, exist_ok=True)
    res_by_cc = {}
    for n in residential:
        if (n.get("outbound") or {}).get("type") == "openvpn":
            continue
        res_by_cc.setdefault(n["country"], []).append(n)
    for cc, lst in res_by_cc.items():
        l, p = build_group(lst, force_res=True, include_openvpn=False)
        with open(os.path.join(RESIDENTIAL_COUNTRY_DIR, f"{cc}.txt"), "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(RESIDENTIAL_COUNTRY_DIR, f"clash-{cc}.yaml"))

    # 5) 按国家 - 机场区 (独立提取，总合计仍保留在上方全量与普通区中)
    shutil.rmtree(AIRPORT_COUNTRY_DIR, ignore_errors=True)
    os.makedirs(AIRPORT_COUNTRY_DIR, exist_ok=True)
    air_by_cc = {}
    for n in airport_nodes:
        air_by_cc.setdefault(n["country"], []).append(n)
    for cc, lst in air_by_cc.items():
        l, p = build_group(lst, force_air=True, include_openvpn=False)
        with open(os.path.join(AIRPORT_COUNTRY_DIR, f"{cc}.txt"), "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(l).encode()).decode())
        export_clash_yaml(p, os.path.join(AIRPORT_COUNTRY_DIR, f"clash-{cc}.yaml"))

    if skipped:
        uniq_skip = sorted(set(skipped))
        print(f"[!] 导出跳过 {len(skipped)} 个节点 (转换失败已隔离): {len(uniq_skip)} 类原因")
        for s in uniq_skip[:5]:
            print(f"    - {s}")

    print(f"[*] 导出完毕: 全量 {len(all_links)} | 常规家宽 {len(res_links)} | 机场 {len(air_links)} | Mihomo家宽落地 {len(landing_proxies)} (前置 {len(front_proxies)})")
    return len(all_links), len(landing_proxies), len(air_links)


_REGION_DEFS = [
    ("香港", "🇭🇰", "HongKong.svg", re.compile(r"🇭🇰|香港|(?<![A-Za-z])HKG?(?![A-Za-z])|hong\s*kong", re.I)),
    ("日本", "🇯🇵", "Japan.svg", re.compile(r"🇯🇵|日本|东京|大阪|(?<![A-Za-z])JPN?(?![A-Za-z])|japan", re.I)),
    ("美国", "🇺🇸", "America.svg", re.compile(r"🇺🇸|美国|纽约|洛杉矶|(?<![A-Za-z])USA?(?![A-Za-z])|united\s*states|america", re.I)),
    ("新加坡", "🇸🇬", "Singapore.svg", re.compile(r"🇸🇬|新加坡|狮城|(?<![A-Za-z])SGP?(?![A-Za-z])|singapore", re.I)),
    ("台湾", "🇹🇼", "Taiwan.svg", re.compile(r"🇹🇼|台湾|台北|(?<![A-Za-z])TWN?(?![A-Za-z])|taiwan", re.I)),
]
_HOME_REGION_RE = re.compile(r"家宽|住宅|原生\s*IP|家庭宽带|\bISP\b|\bRES\b|residential", re.I)


def _group_names_by_region(names: list) -> tuple:
    """按 MyClash 规则把节点名归类到香港/日本/美国/新加坡/台湾/家宽节点/其他节点"""
    buckets = {r[0]: [] for r in _REGION_DEFS}
    home_names = []
    other_names = []
    for n in names:
        matched_region = False
        for rname, _, _, rx in _REGION_DEFS:
            if rx.search(n):
                buckets[rname].append(n)
                matched_region = True
        if _HOME_REGION_RE.search(n):
            home_names.append(n)
        if not matched_region:
            other_names.append(n)
    return buckets, home_names, other_names


def _clash_rule_providers() -> dict:
    rule_base = "https://fastly.jsdelivr.net/gh/appshubcc/bett-rules@meta/geo/"

    def _rp_domain(subpath):
        return {"type": "http", "format": "mrs", "interval": 86400, "behavior": "domain",
                "url": f"{rule_base}{subpath}", "path": f"./ruleset/{os.path.basename(subpath)}",
                "path-in-bundle": f"geo/{subpath}"}

    def _rp_ip(subpath):
        return {"type": "http", "format": "mrs", "interval": 86400, "behavior": "ipcidr",
                "url": f"{rule_base}{subpath}", "path": f"./ruleset/{os.path.basename(subpath)}",
                "path-in-bundle": f"geo/{subpath}"}

    return {
        "private": _rp_domain("geosite/private.mrs"),
        "private_ip": _rp_ip("geoip/private.mrs"),
        "games_cn": _rp_domain("geosite/category-games@cn.mrs"),
        "games_download_cn": _rp_domain("geosite/category-game-platforms-download@cn.mrs"),
        "synology": _rp_domain("geosite/synology.mrs"),
        "nvidia_cn": _rp_domain("geosite/nvidia@cn.mrs"),
        "apple_cn": _rp_domain("geosite/apple@cn.mrs"),
        "microsoft_cn": _rp_domain("geosite/microsoft@cn.mrs"),
        "geolocation-cn": _rp_domain("geosite/geolocation-cn.mrs"),
        "cn_ip": _rp_ip("geoip/cn.mrs"),
        "geolocation-!cn": _rp_domain("geosite/geolocation-!cn.mrs"),
        "fakeip_filter": _rp_domain("geosite/fakeip-filter.mrs"),
        "cn": _rp_domain("geosite/cn.mrs"),
        "douyin": _rp_domain("geosite/douyin.mrs"),
        "google": _rp_domain("geosite/google.mrs"),
        "google_ip": _rp_ip("geoip/google.mrs"),
        "ai": _rp_domain("geosite/category-ai-!cn.mrs"),
        "telegram": _rp_domain("geosite/telegram.mrs"),
        "telegram_ip": _rp_ip("geoip/telegram.mrs"),
        "steam": _rp_domain("geosite/steam.mrs"),
        "steam_ip": _rp_ip("geoip/steam.mrs"),
        "category-ads": _rp_domain("geosite/category-ads.mrs"),
    }


def _clash_assemble_config(proxies: list, proxy_groups: list, dns_exit_group: str = "默认代理") -> dict:
    china_dns = ["223.5.5.5#DIRECT", "119.29.29.29#DIRECT"]
    foreign_dns = [f"1.1.1.1#{dns_exit_group}", f"https://dns.google/dns-query#{dns_exit_group}"]
    default_dns = ["114.114.114.114#DIRECT", "tls://223.5.5.5#DIRECT", "https://1.12.12.12/dns-query#DIRECT"]
    proxy_server_dns = ["114.114.114.114#DIRECT", "tls://223.5.5.5#DIRECT", "https://doh.pub/dns-query#DIRECT"]

    return {
        "mixed-port": 7890,
        "allow-lan": True,
        "ipv6": True,
        "mode": "rule",
        "log-level": "info",
        "bind-address": "*",
        "unified-delay": True,
        "tcp-concurrent": True,
        "keep-alive-interval": 60,
        "find-process-mode": "strict",
        "external-controller": "127.0.0.1:9090",
        "external-ui": "ui",
        "external-ui-url": "https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip",
        "profile": {"store-selected": True, "store-fake-ip": True},
        "ntp": {"enable": True, "write-to-system": False, "server": "ntp.aliyun.com", "port": 123, "interval": 360},
        "tun": {
            "enable": True, "stack": "mixed", "auto-route": True, "strict-route": True,
            "auto-redirect": True, "auto-detect-interface": True,
            "dns-hijack": ["any:53", "tcp://any:53"],
        },
        "dns": {
            "enable": True, "ipv6": True, "use-hosts": True, "cache-algorithm": "arc",
            "use-system-hosts": True, "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/15", "fake-ip-range6": "2001:2::1/48",
            "fake-ip-filter": ["rule-set:private", "rule-set:fakeip_filter", "rule-set:cn"],
            "default-nameserver": default_dns,
            "proxy-server-nameserver": proxy_server_dns,
            "nameserver": foreign_dns,
            "nameserver-policy": {
                "*": "system",
                "rule-set:private": "system",
                "rule-set:douyin": ["180.184.1.1#DIRECT", "180.184.2.2#DIRECT"],
                "rule-set:cn": china_dns,
            },
            "direct-nameserver": china_dns,
            "direct-nameserver-follow-policy": True,
        },
        "hosts": {
            "doh.pub": ["1.12.12.12", "120.53.53.53"],
            "dns.google": ["8.8.8.8", "8.8.4.4"],
            "services.googleapis.cn": "services.googleapis.com",
            "+.mcdn.bilivideo.com": ["0.0.0.0"],
            "+.mcdn.bilivideo.cn": ["0.0.0.0"],
            "+.edge.mountaintoys.cn": ["0.0.0.0"],
            "+.h2.smtcdns.net": ["0.0.0.0"],
        },
        "proxies": proxies,
        "proxy-groups": proxy_groups,
        "rule-providers": _clash_rule_providers(),
        "rules": [
            "RULE-SET,category-ads,AdBlock",
            "RULE-SET,private,DIRECT",
            "RULE-SET,private_ip,DIRECT,no-resolve",
            "RULE-SET,geolocation-cn,直连",
            "RULE-SET,games_cn,直连",
            "RULE-SET,games_download_cn,直连",
            "RULE-SET,synology,直连",
            "RULE-SET,nvidia_cn,直连",
            "RULE-SET,apple_cn,直连",
            "RULE-SET,microsoft_cn,直连",
            "DOMAIN,fsend.cn,直连",
            "DOMAIN,international-gfe.download.nvidia.com,直连",
            "DOMAIN-SUFFIX,ctaiot.com,直连",
            "RULE-SET,ai,AI",
            "DOMAIN,cdn.usefathom.com,AI",
            "DOMAIN-SUFFIX,intercom.io,AI",
            "DOMAIN-SUFFIX,intercomcdn.com,AI",
            "RULE-SET,google,Google",
            "RULE-SET,telegram,Telegram",
            "RULE-SET,steam,Steam",
            "RULE-SET,geolocation-!cn,默认代理",
            "RULE-SET,cn_ip,直连",
            "RULE-SET,private_ip,DIRECT",
            "RULE-SET,google_ip,Google",
            "RULE-SET,telegram_ip,Telegram",
            "RULE-SET,steam_ip,Steam",
            "MATCH,漏网之鱼",
        ],
    }


def build_clash_config(clash_proxies: list) -> dict:
    """按 AIsouler/MyClash 精简版 Script.js 规范生成完整 Mihomo (Clash.Meta) 配置"""
    names = [p["name"] for p in clash_proxies]
    all_names = names if names else ["DIRECT"]
    buckets, home_names, other_names = _group_names_by_region(names)

    icon_base = "https://fastly.jsdelivr.net/gh/AIsouler/MyClash@main/Icons/svg/"
    direct_proxies = [
        {"name": "🇨🇳 直连 | 双栈", "type": "direct"},
        {"name": "🇨🇳 直连 | IPv4优先", "type": "direct", "ip-version": "ipv4-prefer"},
        {"name": "🇨🇳 直连 | IPv6优先", "type": "direct", "ip-version": "ipv6-prefer"},
    ]
    direct_names = [p["name"] for p in direct_proxies]

    group_base = {
        "timeout": 5000,
        "url": "https://www.apple.com/library/test/success.html",
        "max-failed-times": 3,
        "empty-fallback": "REJECT",
    }
    url_test_base = {
        **group_base,
        "type": "url-test",
        "interval": 600,
        "lazy": True,
        "tolerance": 50,
        "exclude-type": "DIRECT",
        "icon": f"{icon_base}Auto.svg",
        "hidden": True,
    }

    region_groups = []
    region_select_names = []

    def _add_region(rname, icon_file, r_nodes):
        if not r_nodes:
            return
        auto_name = f"{rname}-自动选择"
        region_select_names.append(rname)
        region_groups.append({
            **group_base, "type": "select", "name": rname,
            "icon": f"{icon_base}{icon_file}", "proxies": [auto_name] + r_nodes,
        })
        region_groups.append({
            **url_test_base, "name": auto_name, "proxies": r_nodes,
        })

    for rname, _, icon_file, _ in _REGION_DEFS:
        _add_region(rname, icon_file, buckets[rname])
    _add_region("家宽节点", "Home.svg", home_names)
    _add_region("其他节点", "WorldMap.svg", other_names)

    base_group_names = ["自动选择", "手动选择"]
    svc_candidates = ["默认代理"] + base_group_names + region_select_names
    ai_default = "美国" if "美国" in region_select_names else "默认代理"

    functional_groups = [
        {**group_base, "type": "select", "name": "默认代理", "icon": f"{icon_base}Proxy.svg",
         "proxies": ["自动选择"] + region_select_names + ["手动选择"]},
        {**group_base, "type": "select", "name": "手动选择", "icon": f"{icon_base}Static.svg",
         "proxies": all_names},
        {**url_test_base, "name": "自动选择", "proxies": all_names, "hidden": True},
        {**group_base, "type": "select", "name": "Google", "icon": f"{icon_base}Google.svg",
         "proxies": svc_candidates},
        {**group_base, "type": "select", "name": "AI", "icon": f"{icon_base}OpenAI.svg",
         "proxies": svc_candidates, "default-selected": ai_default},
        {**group_base, "type": "select", "name": "Telegram", "icon": f"{icon_base}Telegram.svg",
         "proxies": svc_candidates},
        {**group_base, "type": "select", "name": "Steam", "icon": f"{icon_base}Steam.svg",
         "proxies": svc_candidates + ["直连"]},
        {**group_base, "type": "select", "name": "AdBlock", "icon": f"{icon_base}AdBlock.svg",
         "proxies": ["REJECT", "REJECT-DROP", "PASS"]},
        {**group_base, "type": "select", "name": "漏网之鱼", "icon": f"{icon_base}Stack.svg",
         "proxies": ["默认代理", "直连"] + region_select_names},
    ]
    direct_group = {
        **group_base, "type": "select", "name": "直连",
        "icon": f"{icon_base}China.svg", "proxies": direct_names,
    }
    global_group = {
        **group_base, "type": "select", "name": "GLOBAL", "icon": f"{icon_base}Global.svg",
        "proxies": [g["name"] for g in functional_groups] + [direct_group["name"]] + [g["name"] for g in region_groups],
    }
    return _clash_assemble_config(
        proxies=clash_proxies + direct_proxies,
        proxy_groups=[global_group] + functional_groups + [direct_group] + region_groups,
        dns_exit_group="默认代理",
    )


def export_clash_yaml(clash_proxies, filepath):
    config = build_clash_config(clash_proxies)
    with open(filepath, "w", encoding="utf-8") as f:
        yaml.dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False)


_CHAIN_REGION_DEFS = [
    ("香港", re.compile(r"🇭🇰|香港|(?<![A-Za-z])HKG?(?![A-Za-z])|hong\s*kong", re.I)),
    ("日本", re.compile(r"🇯🇵|日本|东京|大阪|(?<![A-Za-z])JPN?(?![A-Za-z])|japan", re.I)),
    ("韩国", re.compile(r"🇰🇷|韩国|首尔|(?<![A-Za-z])KOR?(?![A-Za-z])|\bKR\b|korea", re.I)),
    ("新加坡", re.compile(r"🇸🇬|新加坡|狮城|(?<![A-Za-z])SGP?(?![A-Za-z])|singapore", re.I)),
    ("台湾", re.compile(r"🇹🇼|台湾|台北|(?<![A-Za-z])TWN?(?![A-Za-z])|taiwan", re.I)),
    ("美国", re.compile(r"🇺🇸|美国|纽约|洛杉矶|(?<![A-Za-z])USA?(?![A-Za-z])|united\s*states|america", re.I)),
    ("英国", re.compile(r"🇬🇧|英国|伦敦|(?<![A-Za-z])GBR?(?![A-Za-z])|\bUK\b|united\s*kingdom", re.I)),
    ("德国", re.compile(r"🇩🇪|德国|法兰克福|(?<![A-Za-z])DEU?(?![A-Za-z])|germany", re.I)),
]


def _bucket_proxies_by_country(names: list) -> list[tuple[str, list[str]]]:
    buckets = {rname: [] for rname, _ in _CHAIN_REGION_DEFS}
    other = []
    for n in names:
        hit = False
        for rname, rx in _CHAIN_REGION_DEFS:
            if rx.search(n):
                buckets[rname].append(n)
                hit = True
                break
        if not hit:
            other.append(n)
    ordered = [(rname, buckets[rname]) for rname, _ in _CHAIN_REGION_DEFS if buckets[rname]]
    if other:
        ordered.append(("其他", other))
    return ordered


def build_residential_mihomo_config(
    front_proxies: list, landing_proxies: list, udp_front_names: list | None = None
) -> dict:
    """生成 Mihomo (>=1.19.34) 专用链式家宽配置:
    - 前置: freesub 全部普通节点，按国家分 select + url-test 自动优选 (另配 UDP 专线供 UDP OpenVPN)
    - 落地: VPN Gate OpenVPN (dialer-proxy: 前置 / 前置-UDP专线) + 原生家宽，支持自动换班与手动钉死
    - 业务分组: 默认代理及各业务组同时包含家宽落地与全部普通前置国家组
    - DNS: 强制经 #家宽落地 远程 DoH 解析，防止前置或本地 DNS 泄漏
    """
    icon_base = "https://fastly.jsdelivr.net/gh/AIsouler/MyClash@main/Icons/svg/"
    direct_proxies = [
        {"name": "🇨🇳 直连 | 双栈", "type": "direct"},
        {"name": "🇨🇳 直连 | IPv4优先", "type": "direct", "ip-version": "ipv4-prefer"},
        {"name": "🇨🇳 直连 | IPv6优先", "type": "direct", "ip-version": "ipv6-prefer"},
    ]
    direct_names = [p["name"] for p in direct_proxies]

    group_base = {
        "timeout": 5000,
        "url": "https://1.1.1.1/cdn-cgi/trace",
        "expected-status": 200,
        "max-failed-times": 3,
        "empty-fallback": "REJECT",
    }
    landing_url_test_base = {
        **group_base,
        "type": "url-test",
        "interval": 180,
        "lazy": False,
        "tolerance": 80,
        "exclude-type": "DIRECT",
        "icon": f"{icon_base}Auto.svg",
    }
    front_url_test_base = {
        **group_base,
        "type": "url-test",
        "interval": 600,
        "lazy": True,
        "tolerance": 50,
        "exclude-type": "DIRECT",
        "icon": f"{icon_base}Auto.svg",
    }
    front_lb_base = {
        **group_base,
        "type": "load-balance",
        "strategy": "consistent-hashing",
        "interval": 600,
        "lazy": True,
        "exclude-type": "DIRECT",
        "icon": f"{icon_base}Auto.svg",
    }

    # --- 1. 前置组 (按国家分: 自动优选 + 负载均衡置前, 具体节点顺位在后) ---
    front_names = [p["name"] for p in front_proxies]
    front_groups = []
    front_region_selects = []
    front_entry_groups = []
    if front_names:
        for rname, r_nodes in _bucket_proxies_by_country(front_names):
            sel_name = f"前置-{rname}"
            auto_name = f"前置-{rname}-自动"
            lb_name = f"前置-{rname}-均衡"
            front_region_selects.append(sel_name)
            front_groups.append({
                **group_base, "type": "select", "name": sel_name,
                "proxies": [auto_name, lb_name] + r_nodes,
            })
            front_groups.append({
                **front_url_test_base, "name": auto_name, "proxies": r_nodes, "hidden": True,
            })
            front_groups.append({
                **front_lb_base, "name": lb_name, "proxies": r_nodes, "hidden": True,
            })
        front_groups.append({
            **front_url_test_base, "name": "前置-自动优选", "proxies": front_names, "hidden": True,
        })
        front_groups.append({
            **front_lb_base, "name": "前置-负载均衡", "proxies": front_names, "hidden": True,
        })
        front_groups.append({
            **group_base, "type": "select", "name": "前置-手动全选", "proxies": front_names,
        })
        root_members = ["前置-自动优选", "前置-负载均衡"] + front_region_selects + ["前置-手动全选"]
        if udp_front_names:
            front_groups.append({
                **group_base, "type": "select", "name": "前置-UDP专线",
                "proxies": ["前置-UDP-自动", "前置-UDP-均衡"] + list(udp_front_names),
            })
            front_groups.append({
                **front_url_test_base, "name": "前置-UDP-自动",
                "proxies": list(udp_front_names), "hidden": True,
            })
            front_groups.append({
                **front_lb_base, "name": "前置-UDP-均衡",
                "proxies": list(udp_front_names), "hidden": True,
            })
            root_members.append("前置-UDP专线")
        front_root = {
            **group_base, "type": "select", "name": "前置",
            "icon": f"{icon_base}Proxy.svg",
            "proxies": root_members,
        }
        front_entry_groups = ["前置", "前置-自动优选", "前置-负载均衡"] + front_region_selects + ["前置-手动全选"]
    else:
        front_root = {
            **group_base, "type": "select", "name": "前置",
            "icon": f"{icon_base}Proxy.svg", "proxies": ["DIRECT"],
        }
        front_entry_groups = ["前置"]

    # --- 2. 落地组 (自动优选置首，具体单节点顺位在后便于手动钉死) ---
    landing_names = [p["name"] for p in landing_proxies] or ["DIRECT"]
    landing_groups = []
    landing_region_selects = []
    if landing_proxies:
        for rname, r_nodes in _bucket_proxies_by_country(landing_names):
            sel_name = f"落地-{rname}"
            auto_name = f"落地-{rname}-自动"
            landing_region_selects.append(sel_name)
            landing_groups.append({
                **group_base, "type": "select", "name": sel_name,
                "icon": f"{icon_base}Home.svg",
                "proxies": [auto_name] + r_nodes,
            })
            landing_groups.append({
                **landing_url_test_base, "name": auto_name, "proxies": r_nodes, "hidden": True,
            })
    landing_auto = {
        **landing_url_test_base, "name": "落地-自动换班", "proxies": landing_names, "hidden": True,
    }
    landing_root = {
        **group_base, "type": "select", "name": "家宽落地",
        "icon": f"{icon_base}Home.svg",
        "proxies": ["落地-自动换班"] + landing_region_selects,
    }

    default_members = ["家宽落地"] + landing_region_selects + front_entry_groups
    svc_candidates = ["默认代理", "家宽落地"] + landing_region_selects + front_entry_groups
    ai_default = "落地-美国" if "落地-美国" in landing_region_selects else "家宽落地"
    functional_groups = [
        {**group_base, "type": "select", "name": "默认代理", "icon": f"{icon_base}Proxy.svg",
         "proxies": default_members},
        landing_root,
        landing_auto,
        front_root,
        {**group_base, "type": "select", "name": "Google", "icon": f"{icon_base}Google.svg",
         "proxies": svc_candidates},
        {**group_base, "type": "select", "name": "AI", "icon": f"{icon_base}OpenAI.svg",
         "proxies": svc_candidates, "default-selected": ai_default},
        {**group_base, "type": "select", "name": "Telegram", "icon": f"{icon_base}Telegram.svg",
         "proxies": svc_candidates},
        {**group_base, "type": "select", "name": "Steam", "icon": f"{icon_base}Steam.svg",
         "proxies": svc_candidates + ["直连"]},
        {**group_base, "type": "select", "name": "AdBlock", "icon": f"{icon_base}AdBlock.svg",
         "proxies": ["REJECT", "REJECT-DROP", "PASS"]},
        {**group_base, "type": "select", "name": "漏网之鱼", "icon": f"{icon_base}Stack.svg",
         "proxies": ["默认代理", "直连"] + landing_region_selects + front_entry_groups},
    ]
    direct_group = {
        **group_base, "type": "select", "name": "直连",
        "icon": f"{icon_base}China.svg", "proxies": direct_names,
    }
    all_groups = functional_groups + [direct_group] + landing_groups + front_groups
    global_group = {
        **group_base, "type": "select", "name": "GLOBAL", "icon": f"{icon_base}Global.svg",
        "proxies": [g["name"] for g in all_groups],
    }
    return _clash_assemble_config(
        proxies=landing_proxies + front_proxies + direct_proxies,
        proxy_groups=[global_group] + all_groups,
        dns_exit_group="家宽落地",
    )


def export_residential_mihomo_yaml(
    front_proxies: list, landing_proxies: list, filepath: str, udp_front_names: list | None = None
):
    config = build_residential_mihomo_config(front_proxies, landing_proxies, udp_front_names=udp_front_names)
    with open(filepath, "w", encoding="utf-8") as f:
        yaml.dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False)


# ═══════════════════════════════════════════N═══════════════════════
# README 生成
# ═══════════════════════════════════════════N═══════════════════════

def update_readme(total_count, res_count, airport_count=0):
    repo_name = os.environ.get("GITHUB_REPOSITORY", "hezhanleiok/freesub").strip()
    cache_bust = ""
    # 私有化部署 Worker 脚本里的仓库参数 (默认值兜底)
    try:
        owner, repo = repo_name.split("/", 1)
    except ValueError:
        owner, repo = "hezhanleiok", "freesub"

    def count_file(path):
        if not os.path.exists(path):
            return 0
        try:
            with open(path, "r", encoding="utf-8") as f:
                c = f.read().strip()
                if not c:
                    return 0
                decoded = base64.b64decode(c).decode("utf-8", errors="ignore")
                return len([ln for ln in decoded.splitlines() if ln.strip()])
        except Exception:
            return 0

    res_counts, normal_counts, air_counts = {}, {}, {}
    for d, store in (
        (RESIDENTIAL_COUNTRY_DIR, res_counts),
        (COUNTRY_DIR, normal_counts),
        (AIRPORT_COUNTRY_DIR, air_counts),
    ):
        if os.path.exists(d):
            for fn in os.listdir(d):
                if fn.endswith(".txt"):
                    cnt = count_file(os.path.join(d, fn))
                    if cnt > 0:
                        store[fn[:-4]] = cnt

    POPULAR_COUNTRIES = ["HK", "TW", "JP", "SG", "KR", "US", "GB", "DE"]
    POPULAR_RANK = {cc: i for i, cc in enumerate(POPULAR_COUNTRIES)}

    ASIA_PACIFIC = {
        "HK", "TW", "JP", "SG", "KR", "MY", "TH", "VN", "PH", "ID",
        "IN", "AU", "NZ", "KZ", "UZ", "PK", "BD", "LK", "NP", "MM",
        "KH", "LA", "CN", "MN",
    }
    EUROPE = {
        "DE", "GB", "FR", "NL", "CH", "IT", "ES", "PT", "SE", "NO",
        "FI", "DK", "AT", "BE", "IE", "PL", "CZ", "RO", "HU", "GR",
        "EE", "LV", "LT", "BG", "RS", "HR", "SK", "SI", "IS", "LU",
        "MT", "CY", "UA", "MD", "BY", "RU", "GE", "AM", "AZ",
    }
    AMERICAS = {"US", "CA", "MX", "BR", "AR", "CL", "CO", "PE"}
    MEA = {"AE", "SA", "QA", "IL", "TR", "ZA", "EG", "KE", "NG", "SC"}

    def row_for(cc, sub):
        flag = get_country_flag(cc)
        name = COUNTRY_NAMES.get(cc, cc)
        if sub == "residential-by-country":
            cnt = res_counts[cc]
        elif sub == "airport-by-country":
            cnt = air_counts[cc]
        else:
            cnt = normal_counts[cc]
        v2 = f"[CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/{sub}/{cc}.txt) · [Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/{sub}/{cc}.txt)"
        cl = f"[CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/{sub}/clash-{cc}.yaml) · [Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/{sub}/clash-{cc}.yaml)"
        return f"| {flag} {name} | {cnt} | {v2} | {cl} |"

    def render_table(codes, sub):
        if not codes:
            return "| 暂无可用节点 | 0 | - | - |"
        header = "| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |\n| :--- | :---: | :---: | :---: |"
        return header + "\n" + "\n".join(row_for(cc, sub) for cc in codes)

    res_total = sum(res_counts.values())
    res_codes = sorted(
        res_counts.keys(),
        key=lambda cc: (POPULAR_RANK.get(cc, 999), -res_counts[cc]),
    )
    res_rows = []
    if res_total > 0:
        res_v2 = f"[CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/residential.txt) · [Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/residential.txt)"
        res_cl = f"[CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/residential-clash.yaml) · [Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/residential-clash.yaml)"
        res_rows.append(f"| 🌍 **全部家宽合计** | **{res_total}** | {res_v2} | {res_cl} |")
    res_rows.extend(row_for(cc, "residential-by-country") for cc in res_codes)
    res_table = "\n".join(res_rows) if res_rows else "| 暂无可用节点 | 0 | - | - |"

    air_total = sum(air_counts.values())
    air_codes = sorted(
        air_counts.keys(),
        key=lambda cc: (POPULAR_RANK.get(cc, 999), -air_counts[cc]),
    )
    air_rows = []
    if air_total > 0:
        air_v2 = f"[CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/airport.txt) · [Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/airport.txt)"
        air_cl = f"[CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/airport-clash.yaml) · [Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/airport-clash.yaml)"
        air_rows.append(f"| 🌍 **全部机场合计** | **{air_total}** | {air_v2} | {air_cl} |")
    air_rows.extend(row_for(cc, "airport-by-country") for cc in air_codes)
    air_table = "\n".join(air_rows) if air_rows else "| 暂无可用节点 | 0 | - | - |"

    popular_codes = [cc for cc in POPULAR_COUNTRIES if cc in normal_counts]
    ap_codes = sorted([cc for cc in normal_counts if cc in ASIA_PACIFIC], key=lambda x: -normal_counts[x])
    eu_codes = sorted([cc for cc in normal_counts if cc in EUROPE], key=lambda x: -normal_counts[x])
    am_codes = sorted([cc for cc in normal_counts if cc in AMERICAS], key=lambda x: -normal_counts[x])
    mea_codes = sorted([cc for cc in normal_counts if cc in MEA], key=lambda x: -normal_counts[x])
    known_all = ASIA_PACIFIC | EUROPE | AMERICAS | MEA
    other_codes = sorted([cc for cc in normal_counts if cc not in known_all], key=lambda x: (0 if x != "OTHER" else 1, -normal_counts[x]))

    sections = []
    if popular_codes:
        sections.append("### ⭐ 常用热门地区\n\n" + render_table(popular_codes, "by-country"))
    if ap_codes:
        sections.append("### 🌏 亚洲与大洋洲 (Asia-Pacific)\n\n" + render_table(ap_codes, "by-country"))
    if eu_codes:
        sections.append("### 🇪🇺 欧洲地区 (Europe)\n\n" + render_table(eu_codes, "by-country"))
    if am_codes:
        sections.append("### 🌎 美洲地区 (Americas)\n\n" + render_table(am_codes, "by-country"))
    if mea_codes:
        sections.append("### 🌍 中东与非洲 (Middle East & Africa)\n\n" + render_table(mea_codes, "by-country"))
    if other_codes:
        sections.append("### 🌐 其他地区 (Other)\n\n" + render_table(other_codes, "by-country"))
    normal_sections = "\n\n".join(sections) if sections else render_table([], "by-country")

    readme = f"""# 🚀 免费节点自动测活订阅池 (Mihomo 内核 · 链式家宽专线)

> 👤 **定制规范命名**: 所有订阅节点均重命名为 `国旗 地区 序号 (家宽)`
> ⚡ **真实可用保障**: 所有节点由 `Mihomo {MIHOMO_VERSION}` 内核建立实际代理隧道, 完成真实 HTTPS 双向传输握手 + 出口 IP 穿透验证 + Cloudflare 限速下载断流检测 + TLS 证书校验 (MITM 劫持识别) + UDP/DNS 连通性探测, 拒绝虚假通畅、断流节点与高危劫持节点。
> 🛡️ **全协议支持**: VLESS (Reality/Vision) · VMESS · Trojan · Shadowsocks · Hysteria2 · TUIC · AnyTLS · VPN Gate OpenVPN (链式专用)

---

## 📌 全部节点总订阅链接

| 客户端 / 格式类型 | 节点总数 | 免翻 CDN 订阅直链 (国内直连) | 官方原生 Raw 直链 (开启代理) |
| :--- | :---: | :--- | :--- |
| 🚀 **Mihomo / Clash (YAML 格式)** | `{total_count}` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/clash.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/clash.yaml) |
| ⚡ **Base64 通用格式 (V2RayN / 小火箭)** | `{total_count}` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/v2ray.txt) | [官方 Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/v2ray.txt) |
| 🏠 **Mihomo 链式家宽专线 (含 VPN Gate, 需 >=1.19.34)** | `{res_count}` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/residential-mihomo.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/residential-mihomo.yaml) |
| 🛫 **机场订阅专线 · Mihomo / Clash (独立提取)** | `{airport_count}` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/airport-clash.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/airport-clash.yaml) |
| 🛫 **机场订阅专线 · Base64 通用 (独立提取)** | `{airport_count}` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/{repo_name}@main/output/airport.txt) | [官方 Raw 直链](https://raw.githubusercontent.com/{repo_name}/main/output/airport.txt) |

---

## 🏠 按照家宽分类节点订阅 (住宅 IP 专区)

> 家宽判定六重信号: ① ip-api.com `hosting` 字段 ② `mobile` 移动网络字段 ③ Cloudflare/主流 CDN Anycast 网段比对 ④ MaxMind GeoLite2 ASN 白/黑名单 (覆盖 60+ 国家主流民用运营商) ⑤ rDNS/ISP 名称特征 ⑥ Scamalytics 风控评分复核 (fraud ≥75 降级、≥90 剔除)。排除所有云主机/数据中心/CDN 任播, 保留真实民用宽带与移动网络。
> 🔗 **链式家宽用法**: 导入上方 `residential-mihomo.yaml`（需 Mihomo >= 1.19.34，如 Clash Verge Rev / FlClash），其中「前置」按国家分好自动/手动组（由本项目高质 UDP 节点充当），VPN Gate 节点自动写入 `dialer-proxy: "前置"` 作为最终落地，DNS 强制从 `#家宽落地` 出口解析。

| 家宽地区 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
{res_table}

---

## 🛫 按照机场分类节点订阅 (独立提取专区)

> 来源为独立接入的机场订阅池（通过 Actions Secret `FREESUB_AIRPORT_SOURCE_URLS` 配置，经同样的 `Mihomo {MIHOMO_VERSION}` 真隧道测活与风控过滤）。**这些节点仍同时包含在上方总订阅 (`clash.yaml` / `v2ray.txt`) 中**，此处单独列出方便按需单独复制使用。

| 机场地区 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
{air_table}

---

## 🗺️ 按照国家分类节点订阅 (非家宽/数据中心节点)

{normal_sections}

---

## 🔒 私有仓库（Private）无感免翻订阅方案 (基于 Cloudflare Workers)

> 如果你希望将本 GitHub 仓库设置为 **Private (私有仓库)** 保护节点资产，外部客户端无法直接拉取原生 Raw 或公共 CDN 链接，可以通过以下 Cloudflare Worker 搭建轻量级私密网关反代：

### 1. 获取 GitHub 永久个人令牌 (PAT)
1. 进入 GitHub -> **Settings** -> **Developer Settings** -> **Personal access tokens (classic)**。
2. 点击 **Generate new token (classic)**，勾选 `repo` 权限，有效期设为 `No expiration`（永不过期）。
3. 复制保存生成的以 `ghp_` 开头的 Token。

### 2. 部署 Cloudflare Worker
登录 Cloudflare Dashboard，创建一个新的 Worker，复制以下脚本粘贴并部署（把 `OWNER`/`REPO`/`GITHUB_TOKEN` 改成你自己的）：

```javascript
export default {{
  async fetch(request) {{
    const GITHUB_TOKEN = "ghp_你的GitHub永久访问令牌";
    const OWNER = "{owner}";
    const REPO = "{repo}";
    const BRANCH = "main";

    const url = new URL(request.url);
    const filePath = "output" + url.pathname;
    const ghUrl = "https://raw.githubusercontent.com/" + OWNER + "/" + REPO + "/" + BRANCH + "/" + filePath;

    const res = await fetch(ghUrl, {{
      headers: {{
        "Authorization": "token " + GITHUB_TOKEN,
        "User-Agent": "Cloudflare-Worker"
      }}
    }});

    if (!res.ok) {{
      return new Response("Not Found", {{ status: 404 }});
    }}

    return new Response(await res.text(), {{
      headers: {{
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-cache"
      }}
    }});
  }}
}}
```

### 3. 私有订阅链接映射方式
部署后 Worker 会分配一个专属域名（例如 `my-sub.yourname.workers.dev`），你的客户端可以直接无感订阅：
* **总 Base64 订阅**: `https://你的域名.workers.dev/v2ray.txt`
* **总 Mihomo / Clash 订阅**: `https://你的域名.workers.dev/clash.yaml`
* **Mihomo 链式家宽专线**: `https://你的域名.workers.dev/residential-mihomo.yaml`
* **台湾家宽 Base64**: `https://你的域名.workers.dev/residential-by-country/TW.txt`
* **香港家宽 Clash**: `https://你的域名.workers.dev/residential-by-country/clash-HK.yaml`

---

## ⭐ 项目热度

[![Star History Chart](https://api.star-history.com/svg?repos={repo_name}&type=Date)](https://star-history.com/#{repo_name}&Date)

---

## 🛠️ 项目使用说明
1. **自动更新机制**：GitHub Actions 每小时全自动运行并刷新上述全部订阅与数据。
2. **测活标准**：节点必须通过 ① 端口预检 ② Mihomo 实际隧道 3 个 HTTPS generate_204 探测 ③ 真实出口 IP 穿透获取 ④ Cloudflare 2.5MB 限时下载 (吞吐 ≥ 70KB/s) ⑤ TLS 证书校验非 MITM，并附带 UDP/DNS 转发探测。
3. **客户端兼容**：Mihomo YAML（含链式 VPN Gate 专线，需 Mihomo >= 1.19.34）与标准 Base64 订阅（常规协议）。
"""
    with open(os.path.join(BASEDIR, "README.md"), "w", encoding="utf-8") as f:
        f.write(readme)
    print(f"[+] README.md 更新完毕: 总节点 {total_count}, 家宽 {res_count}, 机场 {airport_count}")


# ═══════════════════════════════════════════N═══════════════════════
# 主流程
# ═══════════════════════════════════════════N═══════════════════════

def cred_fingerprint(outbound: dict, proto: str) -> str:
    """生成节点完整指纹: 凭据 + 传输层 + TLS/Reality + 流控，避免不同参数误合并"""
    try:
        fp_obj = {
            "proto": proto,
            "uuid": outbound.get("uuid", "") or outbound.get("user_id", ""),
            "password": outbound.get("password", ""),
            "method": outbound.get("method", ""),
            "server_ports": outbound.get("server_ports", ""),
            "flow": outbound.get("flow", ""),
            "transport": outbound.get("transport", {}),
            "tls": outbound.get("tls", {}),
        }
        raw_json = json.dumps(fp_obj, sort_keys=True, ensure_ascii=False)
        return hashlib.sha1(raw_json.encode("utf-8")).hexdigest()[:16]
    except Exception:
        return uuid.uuid4().hex[:16]


def load_previous_export_count(output_dir: str = OUTPUT_DIR) -> int:
    """读取上一轮成功导出的存活节点数，用于反雪崩收缩保护"""
    report_path = os.path.join(output_dir, "e2e_test_report.json")
    if os.path.isfile(report_path):
        try:
            with open(report_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("unique_exported"), int):
                return data["unique_exported"]
        except Exception:
            pass
    v2_path = os.path.join(output_dir, "v2ray.txt")
    if os.path.isfile(v2_path):
        try:
            with open(v2_path, "r", encoding="utf-8") as f:
                raw = f.read().strip()
            decoded = b64_decode(raw) if raw else ""
            return len([ln for ln in (decoded or "").splitlines() if "://" in ln])
        except Exception:
            pass
    return 0


def check_shrink_guard(new_count: int, prev_count: int) -> tuple[bool, str]:
    """若本轮存活较上轮暴跌超过阈值 (默认 <40% 且上轮 >=30), 返回 (True, reason)"""
    if os.environ.get("FREESUB_ALLOW_SHRINK") == "1":
        return False, ""
    if prev_count >= MIN_SHRINK_FLOOR and new_count < prev_count * MIN_SHRINK_RATIO:
        return True, (
            f"本轮存活 {new_count} < 上轮 {prev_count} × {int(MIN_SHRINK_RATIO * 100)}% "
            f"(最低阈值 {MIN_SHRINK_FLOOR})，拒绝覆盖以防雪崩"
        )
    return False, ""


def verify_output_artifacts(output_dir: str = OUTPUT_DIR) -> list[str]:
    """发布前产物一致性门禁 (借鉴 free-vpn-anti-rkn verify_configs.py)"""
    errs = []
    v2_path = os.path.join(output_dir, "v2ray.txt")
    if not os.path.isfile(v2_path):
        errs.append("missing output/v2ray.txt")
    else:
        raw = open(v2_path, "r", encoding="utf-8").read().strip()
        dec = b64_decode(raw) if raw else ""
        lines = [ln.strip() for ln in (dec or "").splitlines() if "://" in ln]
        if not lines:
            errs.append("output/v2ray.txt decodes to 0 valid URIs")

    def _check_clash_file(path: str):
        if not os.path.isfile(path):
            errs.append(f"missing {path}")
            return
        try:
            cfg = yaml.safe_load(open(path, "r", encoding="utf-8"))
        except Exception as e:
            errs.append(f"invalid YAML {path}: {e}")
            return
        if not isinstance(cfg, dict) or not cfg.get("proxies") or not cfg.get("proxy-groups"):
            errs.append(f"empty proxies or proxy-groups in {path}")
            return
        names = {p.get("name") for p in cfg["proxies"] if p.get("name")} | {
            g.get("name") for g in cfg["proxy-groups"] if g.get("name")
        } | {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
        for g in cfg["proxy-groups"]:
            for ref in g.get("proxies", []):
                if ref not in names:
                    errs.append(f"dangling Clash group ref in {path}: {g.get('name')} -> {ref}")
        for p in cfg["proxies"]:
            dp = p.get("dialer-proxy")
            if dp and dp not in names:
                errs.append(f"dangling dialer-proxy ref in {path}: {p.get('name')} -> {dp}")

    _check_clash_file(os.path.join(output_dir, "clash.yaml"))
    for opt_name in ("residential-clash.yaml", "residential-mihomo.yaml", "airport-clash.yaml"):
        opt_path = os.path.join(output_dir, opt_name)
        if os.path.isfile(opt_path):
            _check_clash_file(opt_path)
    return errs


def main():
    t_start = time.time()
    print(f"==== 免费节点测活订阅池 v2 · 启动于 {datetime.now(timezone.utc).isoformat()} ====")
    ensure_directories()
    setup_environment()

    # 1. 抓取
    raw_nodes = fetch_raw_nodes()

    # 2. 解析
    candidates = []
    parse_fail = 0
    for uri in raw_nodes:
        parsed = parse_node_uri(uri)
        if not parsed:
            parse_fail += 1
            continue
        outbound, server, port, proto = parsed
        # 屏蔽占位/广告节点
        if BLACKLIST_NAME_HINTS.search(urllib.parse.unquote(uri.split("#", 1)[-1] if "#" in uri else "")):
            continue
        candidates.append((uri, outbound, server, port, proto))

    # 2.5 ★ 测前强去重 (完整指纹: 凭据 + 传输层 + TLS/Reality + 流控，避免不同参数误合并)
    seen_keys, deduped, key_by_raw, dup_count = {}, [], {}, 0
    for item in candidates:
        uri, outbound, server, port, proto = item
        key = (server.lower() if server else "", port, proto, cred_fingerprint(outbound, proto))
        if key in seen_keys:
            seen_keys[key].append(uri)  # 记录重复 URI, 测活后回填
            dup_count += 1
        else:
            seen_keys[key] = [uri]
            key_by_raw[uri] = key
            deduped.append(item)
    if dup_count:
        print(f"[*] 测前去重(完整指纹): {len(candidates)} → {len(deduped)} (剔除重复 {dup_count} — 结果将回填)")
    global AIRPORT_KEYS
    AIRPORT_KEYS = {k for k, uris in seen_keys.items() if any(u in AIRPORT_RAW_URIS for u in uris)}
    if AIRPORT_KEYS:
        print(f"[*] 机场来源标记(去重后): {len(AIRPORT_KEYS)} 个唯一节点 (总合计仍包含全部节点)")
    DEDUP_MAP = seen_keys  # 供测活后回填
    candidates = deduped

    proto_stat = {}
    for _, _, _, _, p in candidates:
        proto_stat[p] = proto_stat.get(p, 0) + 1
    print(f"[*] 解析成功(去重后): {len(candidates)} | 失败 {parse_fail} | 协议分布 {proto_stat}")

    if not candidates:
        print("[!] 无可测节点 (订阅源全部失效?) — 保留上次 output, 不覆盖订阅文件")
        return

    # 2.6 ★ 上一轮活池优先 + 多源热度优先 + 其余节点按 UTC 小时轮转切片
    prev_alive_keys = set()
    prev_v2 = os.path.join(OUTPUT_DIR, "v2ray.txt")
    if os.path.exists(prev_v2):
        try:
            with open(prev_v2, "r", encoding="utf-8") as f:
                for u in extract_nodes_from_text(f.read()):
                    p = parse_node_uri(u)
                    if p:
                        ob, srv, pt, pr = p
                        prev_alive_keys.add(((srv or "").lower(), pt, pr, cred_fingerprint(ob, pr)))
        except Exception:
            pass

    tier_live, tier_airport, tier_vpngate, tier_hot, tier_rest = [], [], [], [], []
    for it in candidates:
        k = key_by_raw.get(it[0])
        if k in prev_alive_keys:
            tier_live.append(it)
        elif k in AIRPORT_KEYS or it[0] in AIRPORT_RAW_URIS:
            tier_airport.append(it)
        elif it[4] == "openvpn":
            tier_vpngate.append(it)
        elif len(DEDUP_MAP.get(k, ())) >= 2:
            tier_hot.append(it)
        else:
            tier_rest.append(it)
    tier_hot.sort(key=lambda it: len(DEDUP_MAP.get(key_by_raw.get(it[0]), ())), reverse=True)
    if len(tier_rest) > 1:
        shift = (datetime.now(timezone.utc).hour * 5000) % len(tier_rest)
        tier_rest = tier_rest[shift:] + tier_rest[:shift]
    priority_raws = {it[0] for it in (tier_live + tier_airport + tier_vpngate + tier_hot)}
    candidates = tier_live + tier_airport + tier_vpngate + tier_hot + tier_rest
    print(f"[*] 探测队列编排: 上轮活池 {len(tier_live)} → 机场专线 {len(tier_airport)} → VPN Gate {len(tier_vpngate)} → 多源热门 {len(tier_hot)} → 轮转增量 {len(tier_rest)}")

    # 3. 端口预检
    candidates = prefilter_candidates(candidates)

    # 4. 真实测活 (只测去重后的代表节点，受软时间预算保护；高价值池保留双重试，冷门增量单次快筛)
    deadline_ts = t_start + TOTAL_TIME_BUDGET_SEC
    test_results = run_liveness_test(candidates, deadline_ts=deadline_ts, priority_raws=priority_raws)

    # 4.5 ★ 重复节点结果回填: 严格按完整 4 元组 key (含凭据+传输+TLS 指纹) 精确回填
    if DEDUP_MAP:
        result_by_key = {}
        for r in test_results:
            full_key = key_by_raw.get(r.get("raw"))
            if full_key:
                result_by_key[full_key] = r
        expanded = list(test_results)
        backfilled = 0
        for key, uris in DEDUP_MAP.items():
            if len(uris) <= 1:
                continue
            r = result_by_key.get(key)
            if not r or not r.get("alive"):
                continue
            for extra_uri in uris[1:]:
                clone = dict(r)
                clone["raw"] = extra_uri
                expanded.append(clone)
                backfilled += 1
        if backfilled:
            print(f"[+] 重复节点回填: +{backfilled} (精确指纹继承)")
        test_results = expanded

    # 5. ★ 家宽链式复测: 用最快存活节点做前置双跳复测家宽候选
    #    (模拟用户 v2rayN 链式场景, 双跳失败的家宽降级普通区 — 提高链式可用率)
    test_results = chain_retest(test_results)

    # 6. 分类 + 导出 (无真活节点或触发反雪崩收缩保护时保留上次 output, 不覆盖线上数据)
    if not test_results:
        print("[!] 全部节点测活失败 — 保留上次 output, 不覆盖订阅文件")
        return
    prev_export_count = load_previous_export_count(OUTPUT_DIR)
    unique_nodes, residential, non_residential = classify_and_export(test_results)
    if not unique_nodes:
        print("[!] 分类后无存活节点 — 保留上次 output")
        return
    shrink_hit, shrink_msg = check_shrink_guard(len(unique_nodes), prev_export_count)
    if shrink_hit:
        print(f"[!] 反雪崩保护触发: {shrink_msg}")
        return
    total, res, airport_cnt = export_all(unique_nodes, residential, non_residential)
    verify_errs = verify_output_artifacts(OUTPUT_DIR)
    if verify_errs:
        print(f"[!] 产物一致性门禁告警 ({len(verify_errs)} 项): {verify_errs[:3]}")
    else:
        print("[+] 产物一致性门禁通过 ✅")
    update_readme(total, res, airport_cnt)


    # 统计报告与 e2e_test_report.json
    elapsed = time.time() - t_start
    by_type = {}
    for n in unique_nodes:
        by_type[n["net_type"]] = by_type.get(n["net_type"], 0) + 1
    by_proto = {}
    for n in unique_nodes:
        by_proto[n["proto"]] = by_proto.get(n["proto"], 0) + 1
    by_country = {}
    for n in unique_nodes:
        by_country[n["country"]] = by_country.get(n["country"], 0) + 1

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_sec": round(elapsed, 2),
        "raw_fetched": len(raw_nodes),
        "deduped_candidates": len(candidates),
        "parse_fail": parse_fail,
        "liveness_passed": len(test_results),
        "unique_exported": len(unique_nodes),
        "residential_exported": len(residential),
        "airport_exported": airport_cnt,
        "mitm_dropped": sum(1 for r in test_results if r.get("mitm_risk")),
        "stalled_dropped": sum(1 for r in test_results if r.get("is_stalled")),
        "udp_ok_count": sum(1 for r in test_results if r.get("udp_ok")),
        "dns_ok_count": sum(1 for r in test_results if r.get("dns_ok")),
        "by_type": by_type,
        "by_proto": by_proto,
        "by_country": by_country,
    }
    try:
        with open(os.path.join(OUTPUT_DIR, "e2e_test_report.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[!] 写入 e2e_test_report.json 失败: {e}")

    print("\n===== 运行报告 =====")
    print(f"总耗时: {elapsed:.0f}s | 抓取 {len(raw_nodes)} → 解析成功 {len(candidates)} → 真活 {len(test_results)} → 去重后 {len(unique_nodes)} → 家宽 {len(residential)}")
    print(f"节点类型分布: {by_type}")
    print(f"协议分布(出库): {by_proto}")
    top_c = sorted(by_country.items(), key=lambda x: -x[1])[:10]
    print(f"国家 Top10: {top_c}")


if __name__ == "__main__":
    if "--verify-output" in sys.argv:
        v_errs = verify_output_artifacts(OUTPUT_DIR)
        if v_errs:
            for e in v_errs:
                print(f"[!] {e}")
            sys.exit(1)
        print("[+] output 产物一致性校验通过 ✅")
        sys.exit(0)
    main()
