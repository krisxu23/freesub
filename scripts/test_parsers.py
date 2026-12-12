#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单元自测: 全协议解析器 + Mihomo -t 配置合法性 + VPN Gate 安全消毒 + 链式家宽分类"""
import os, sys, json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main_v2 as mv
import vpngate_source as vgs

BASEDIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_mh_name = "mihomo.exe" if os.name == "nt" else "mihomo"
MH = os.path.join(BASEDIR, "runtime", _mh_name)  # 与 main_v2 运行时同一内核

# ══════════ 测试样本 (覆盖用户全部协议) ══════════
SAMPLES = {
    # VLESS + Reality + Vision (最高误杀率的协议组合)
    "vless_reality_vision": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=0123abcd&type=tcp#TestVlessReality",
    # VLESS + WS + TLS (CDN 中转常见)
    "vless_ws_tls": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@cdn.example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2Fws#TestVlessWs",
    # VLESS + grpc
    "vless_grpc": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?encryption=none&security=tls&sni=example.com&type=grpc&serviceName=grpc-svc#TestVlessGrpc",
    # VLESS + httpupgrade
    "vless_httpupgrade": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:80?encryption=none&security=none&type=httpupgrade&path=%2Fupgrade&host=example.com#TestVlessHU",
    # VLESS + h2
    "vless_h2": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?encryption=none&security=tls&sni=example.com&type=h2&path=%2Fh2path&host=h2.example.com#TestVlessH2",
    # VMess (ws + tls)
    "vmess_ws": "vmess://" + mv.base64.b64encode(json.dumps({
        "v": "2", "ps": "TestVmess", "add": "vm.example.com", "port": "443",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "0",
        "scy": "auto", "net": "ws", "type": "none", "host": "vm.example.com",
        "path": "/vmws", "tls": "tls", "sni": "vm.example.com"}).encode()).decode(),
    # VMess legacy (tcp, no tls, aid>0)
    "vmess_legacy": "vmess://" + mv.base64.b64encode(json.dumps({
        "v": "2", "ps": "TestVmessLegacy", "add": "legacy.example.com", "port": "8080",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "64",
        "scy": "auto", "net": "tcp", "type": "none", "tls": ""}).encode()).decode(),
    # VMess grpc
    "vmess_grpc": "vmess://" + mv.base64.b64encode(json.dumps({
        "v": "2", "ps": "TestVmessGrpc", "add": "grpc.example.com", "port": "443",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "0",
        "scy": "auto", "net": "grpc", "path": "grpc-svc", "tls": "tls"}).encode()).decode(),
    # Trojan (sni + allowInsecure)
    "trojan": "trojan://pass%40word123@example.com:443?sni=www.example.com&allowInsecure=1&type=tcp#TestTrojan",
    # Trojan ws
    "trojan_ws": "trojan://pass123@example.com:443?sni=example.com&type=ws&path=%2Ftjws&host=example.com#TestTrojanWs",
    # SS SIP002 (明文 userinfo)
    "ss_sip002": "ss://aes-256-gcm:cGFzc3dvcmQ%3D@ss.example.com:8388#TestSS",
    # SS legacy base64
    "ss_legacy": "ss://" + mv.base64.urlsafe_b64encode(b"aes-256-gcm:pass123").decode().rstrip("=") + "@legacy-ss.example.com:8388#TestSSLegacy",
    # SS 2022 (密钥格式)
    "ss_2022": "ss://2022-blake3-aes-128-gcm:8J3gp0S5y2X0YVpDZH2YvA%3D%3D@ss2022.example.com:8388#TestSS2022",
    # Hysteria2 (sni + insecure + obfs)
    "hy2": "hy2://pass123@hy2.example.com:443?sni=hy2.example.com&insecure=1&obfs=salamander&obfs-password=obfspw#TestHy2",
    # Hysteria2 端口跳跃 (mport 区间+单端口混合)
    "hy2_hop": "hysteria2://pass123@hop.example.com:443?sni=hop.example.com&insecure=1&mport=2087-2097,443#TestHy2Hop",
    # TUIC v5
    "tuic": "tuic://b831381d-6324-4d53-ad4f-8cda48b30811:pass123@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com&allow_insecure=1#TestTuic",
    # AnyTLS
    "anytls": "anytls://pass123@anytls.example.com:443?sni=anytls.example.com&insecure=1#TestAnytls",
    # IPv6 字面量 (旧版正则必死的场景)
    "vless_ipv6": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@[2001:db8::1]:443?encryption=none&security=tls&sni=v6.example.com&type=tcp#TestIPv6",
    # 域名含端口非常规 (解析应成功)
    "vless_path_edge": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@edge.example.com:8443?encryption=none&security=none&type=ws&path=%2Fed#TestEdge",
}

FAIL = []

def run_test():
    print("=" * 70)
    print("阶段1: 协议解析器单元测试 (17 个样本)")
    print("=" * 70)
    outbounds = {}
    for name, uri in SAMPLES.items():
        parsed = mv.parse_node_uri(uri)
        if not parsed:
            FAIL.append(f"[PARSE-FAIL] {name}: {uri[:60]}")
            print(f"  ❌ {name}: 解析失败")
            continue
        ob, server, port, proto = parsed
        # 出口必备字段 (端口跳跃节点: server_port 被 server_ports 替代)
        if ob.get("server_port") is not None:
            assert ob["server"] == server and ob["server_port"] == port
        else:
            assert ob.get("server_ports"), "既无 server_port 也无 server_ports"
        outbounds[name] = ob
        print(f"  ✅ {name}: {proto} @ {server}:{port}")
        # 额外结构断言
        if name == "vless_reality_vision":
            assert ob.get("flow") == "xtls-rprx-vision", "flow 丢失"
            assert ob["tls"]["reality"]["public_key"], "reality pbk 丢失"
            assert ob["tls"]["utls"]["fingerprint"] == "chrome", "utls fp 丢失"
        if name == "hy2_hop":
            assert ob.get("server_ports"), "mport 端口跳跃丢失"
            # 实测约束: 不能有裸单端口
            for p in ob["server_ports"]:
                assert ":" in p, f"裸单端口 {p} 会导致 sing-box FATAL"
        if name == "tuic":
            assert ob.get("uuid") and ob.get("password") and ob.get("congestion_control")
        if name == "anytls":
            assert ob.get("password") and ob["tls"]["enabled"]

    print()
    print("=" * 70)
    print(f"阶段2: Mihomo -t 配置合法性 ({len(outbounds)} 个 outbound)")
    print("=" * 70)
    import subprocess, tempfile, shutil, yaml as _yaml_chk
    if not os.path.exists(MH):
        print(f"  ⚠️ 未找到 {MH}，跳过 mihomo -t (可在有内核环境下运行)")
    else:
        for name, ob in outbounds.items():
            cfg = mv.build_test_config(ob, 53000 + (hash(name) % 500))
            if not cfg:
                FAIL.append(f"[CONFIG-NONE] {name}: build_test_config 返回空")
                continue
            home_dir = tempfile.mkdtemp(prefix="mh_test_")
            path = os.path.join(home_dir, "config.yaml")
            try:
                with open(path, "w", encoding="utf-8") as f:
                    _yaml_chk.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
                r = subprocess.run([MH, "-d", home_dir, "-t", "-f", path], capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    print(f"  ✅ {name}: mihomo -t PASS")
                else:
                    err = (r.stderr or r.stdout or "").strip().splitlines()
                    err_short = err[-1][:120] if err else "?"
                    FAIL.append(f"[CHECK-FAIL] {name}: {err_short}")
                    print(f"  ❌ {name}: mihomo -t FAIL → {err_short}")
            finally:
                shutil.rmtree(home_dir, ignore_errors=True)

    print()
    print("=" * 70)
    print("阶段3: 网络类型分类逻辑 (离线)")
    print("=" * 70)
    cases = [
        # (ip, asn, org, 期望 net_type)
        ("104.16.1.1", 13335, "cloudflare", "cdn"),             # CF 段硬判
        ("172.67.10.1", 13335, "Cloudflare, Inc.", "cdn"),
        ("8.8.8.8", 15169, "Google LLC", "cdn"),                 # Google 公共 DNS 段
        ("23.94.10.1", 36352, "ColoCrossing", "datacenter"),    # IDC ASN
        ("211.72.35.1", 3462, "Chunghwa Telecom", "residential"),# 台湾中华电信家宽
        ("61.220.50.1", 3462, "CHT", "residential"),
        ("219.85.10.1", 17676, "Softbank BB", "residential"),   # 日本软银家宽
        ("81.19.66.1", 6679, "Skynet", "unknown"),               # 无明显特征
    ]
    for ip, asn, org, expect in cases:
        got, conf = mv.classify_network_type(ip, None, asn, org, None)
        mark = "✅" if got == expect else ("⚠️" if expect == "unknown" else "❌")
        if got != expect and expect != "unknown":
            FAIL.append(f"[CLASSIFY] {ip} {org}: 期望 {expect} 实得 {got}")
        print(f"  {mark} {ip} ({org}) → {got} conf={conf}")

    # ── 阶段4: 导出转换回归 (hy2 端口跳跃: 只有 server_ports, 没有 server_port) ──
    print("阶段4: 导出转换回归 (hy2 端口跳跃 mport → clash / v2ray)")
    ob_mport = mv.parse_hysteria2(
        "hy2://pw@1.2.3.4:443?mport=2000-3000,8443&sni=a.example.com&obfs=salamander&obfs-password=xyz")
    if not ob_mport or "server_port" in ob_mport:
        FAIL.append("[EXPORT] 端口跳跃样本解析异常 (server_port 应被移除)")
    else:
        try:
            cp = mv.outbound_to_clash(ob_mport, "t")
        except Exception as e:
            cp = None
            FAIL.append(f"[EXPORT] outbound_to_clash 抛异常: {type(e).__name__}: {e}")
        if cp:
            if cp.get("port") != 2000:
                FAIL.append(f"[EXPORT] clash port 期望 2000, 实得 {cp.get('port')}")
            elif cp.get("ports") != "2000-3000,8443-8443":
                FAIL.append(f"[EXPORT] clash ports 期望 2000-3000,8443-8443, 实得 {cp.get('ports')}")
            else:
                print(f"  ✅ 端口跳跃 → clash: port={cp.get('port')} ports={cp.get('ports')}")
        link = mv.outbound_to_v2ray_link(ob_mport, "t") or ""
        if "mport=" not in link:
            FAIL.append("[EXPORT] v2ray 链接丢失 mport")
        else:
            print("  ✅ 端口跳跃 → v2ray 链接保留 mport")

    print()
    print("=" * 70)
    print("阶段5: 去重指纹、HTTPS 活性清单与批量配置回归")
    print("=" * 70)
    if any(not u.startswith("https://") for u in mv.LIVENESS_URLS):
        FAIL.append("[SECURITY] LIVENESS_URLS 包含非 HTTPS 地址，可能绕过 MITM 校验")
    else:
        print("  ✅ LIVENESS_URLS 全部为 HTTPS")

    u1 = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?encryption=none&security=tls&sni=a.com&type=ws&path=%2Fws1#n1"
    u2 = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?encryption=none&security=tls&sni=a.com&type=ws&path=%2Fws2#n2"
    u3 = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?encryption=none&security=tls&sni=a.com&type=ws&path=%2Fws1#n3"
    p1, p2, p3 = mv.parse_node_uri(u1), mv.parse_node_uri(u2), mv.parse_node_uri(u3)
    fp1 = mv.cred_fingerprint(p1[0], p1[3])
    fp2 = mv.cred_fingerprint(p2[0], p2[3])
    fp3 = mv.cred_fingerprint(p3[0], p3[3])
    if fp1 == fp2:
        FAIL.append("[DEDUP] 不同 ws path 生成了相同指纹")
    elif fp1 != fp3:
        FAIL.append("[DEDUP] 仅节点备注不同却生成了不同指纹")
    else:
        print(f"  ✅ 完整去重指纹区分传输参数 ({fp1} != {fp2}, == {fp3})")

    batch_cfg = mv.build_batch_test_config([(outbounds["vless_ws_tls"], 53101), (outbounds["trojan"], 53102)])
    if len(batch_cfg.get("listeners", [])) != 2 or len(batch_cfg.get("proxies", [])) != 2:
        FAIL.append("[BATCH] build_batch_test_config listeners 或 proxies 数量错误")
    else:
        print("  ✅ Mihomo 批量探测配置结构正确 (2 listeners / 2 proxies)")

    sample_name = mv.make_node_name({"country": "US", "net_type": "datacenter", "confidence": 90, "fraud_score": 0}, 1)
    if "xiaohe" in sample_name or not sample_name.endswith("01"):
        FAIL.append(f"[NAMING] make_node_name 格式异常: {sample_name}")
    else:
        print(f"  ✅ 节点命名无后缀: {sample_name}")

    # 家宽优化回归: 商宽降级 + 短词边界 + AI 标签 + 冲突 ASN 清理
    biz_type, _ = mv.classify_network_type("211.72.35.1", None, 3462, "Chunghwa Telecom Static Business", None)
    if biz_type != "datacenter":
        FAIL.append(f"[RESIDENTIAL] 民用 ASN 下的商宽特征未降级: {biz_type}")
    elif mv._match_name_pattern("custom-network", ["cust"]):
        FAIL.append("[RESIDENTIAL] 短词边界失效: custom 误命中 cust")
    elif 45899 in mv.DATACENTER_ASNS or 45899 in mv.RESIDENTIAL_ASNS:
        FAIL.append("[RESIDENTIAL] 45899 冲突 ASN 未清理")
    else:
        ai_name = mv.make_node_name({"country": "JP", "net_type": "residential", "confidence": 85, "fraud_score": 0, "ai_tags": ["GPT", "Claude"]}, 1)
        if "(家宽·GPT+Claude)" not in ai_name:
            FAIL.append(f"[RESIDENTIAL] AI 解锁命名异常: {ai_name}")
        else:
            print(f"  ✅ 家宽商宽降级 + 短词边界 + AI 命名正常: {ai_name}")

    # Clash (MyClash) 导出回归: 动态地区分组 + 无美国时 AI 默认回退 + 规则集/DNS
    clash_cfg = mv.build_clash_config([
        {"name": "🇭🇰 中国香港 01", "type": "ss", "server": "1.1.1.1", "port": 443},
        {"name": "🇯🇵 日本 01 (家宽·GPT)", "type": "vless", "server": "2.2.2.2", "port": 443},
    ])
    clash_groups = {g["name"]: g for g in clash_cfg.get("proxy-groups", [])}
    ai_clash = clash_groups.get("AI", {}).get("proxies", [])
    if (
        "香港" not in clash_groups
        or "日本" not in clash_groups
        or "家宽节点" not in clash_groups
        or "美国" in clash_groups
        or "新加坡" in clash_groups
        or "台湾" in clash_groups
        or not ai_clash
        or ai_clash[0] != "默认代理"
        or "rule-providers" not in clash_cfg
        or "dns" not in clash_cfg
    ):
        FAIL.append(f"[EXPORT-CLASH] Clash 配置生成异常: groups={list(clash_groups.keys())}, ai={ai_clash}")
    else:
        print(f"  ✅ Clash (MyClash) 动态分组与回退正常: {list(clash_groups.keys())}")

    # Mihomo 链式家宽专线回归: 按国家分类前置 + VPN Gate dialer-proxy + #家宽落地 DNS + mihomo -t
    import base64 as _b64_vg
    malicious_ovpn = "\n".join([
        "client",
        "proto udp",
        "remote 203.0.113.50 1194",
        "cipher AES-128-CBC",
        "auth SHA1",
        "script-security 2",
        "up /tmp/pwn.sh",
        "<ca>",
        "-----BEGIN CERTIFICATE-----",
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA",
        "-----END CERTIFICATE-----",
        "</ca>",
    ])
    parsed_ovpn = vgs.parse_ovpn_safe(_b64_vg.b64encode(malicious_ovpn.encode()).decode())
    if not parsed_ovpn or parsed_ovpn["proto"] != "udp" or parsed_ovpn["cipher"] != "AES-128-CBC":
        FAIL.append(f"[VPNGATE-PARSE] parse_ovpn_safe 失败: {parsed_ovpn}")
    elif "up" in parsed_ovpn or "script-security" in str(parsed_ovpn):
        FAIL.append("[VPNGATE-SEC] 危险 OpenVPN 指令未被剥离")
    elif not mv.knock_port("203.0.113.50", 1194, "openvpn", transport_proto="udp"):
        FAIL.append("[VPNGATE-KNOCK] UDP OpenVPN 预检未放行")
    else:
        # 校验 DNS 失败负缓存与 1.8s 预检超时设置
        with mv._DNS_LOCK:
            mv._DNS_CACHE["nonexistent.invalid.test"] = ""
        if mv.resolve_host("nonexistent.invalid.test") != "" or mv.PORT_KNOCK_TIMEOUT != 1.8:
            FAIL.append("[DNS-CACHE] 失败负缓存或 PORT_KNOCK_TIMEOUT=1.8 校验失败")
        vg_uri = vgs.make_vpngate_uri(parsed_ovpn, country_hint="JP")
        vg_ob = mv.parse_node_uri(vg_uri)[0]
        vg_ob_export = dict(vg_ob, dialer_proxy="前置-UDP专线")
        vg_clash = mv.outbound_to_clash(vg_ob_export, "🇯🇵 日本 01 (家宽)")
        vg_v2 = mv.outbound_to_v2ray_link(vg_ob, "🇯🇵 日本 01 (家宽)")
        if vg_v2 != "" or not vg_clash or vg_clash.get("dialer-proxy") != "前置-UDP专线" or vg_clash.get("data-ciphers") != ["AES-128-CBC"]:
            FAIL.append(f"[VPNGATE-EXPORT] OpenVPN 转换异常: v2={vg_v2!r}, clash={vg_clash}")
        else:
            front_list = [
                {"name": "前置 | 🇭🇰 中国香港 01", "type": "ss", "server": "1.1.1.1", "port": 443, "cipher": "aes-256-gcm", "password": "pw", "udp": True},
                {"name": "前置 | 🇯🇵 日本 01", "type": "trojan", "server": "2.2.2.2", "port": 443, "password": "pw", "sni": "2.2.2.2", "udp": True},
            ]
            mh_cfg = mv.build_residential_mihomo_config(
                front_list, [vg_clash], udp_front_names=["前置 | 🇭🇰 中国香港 01"]
            )
            mh_groups = {g["name"]: g for g in mh_cfg.get("proxy-groups", [])}
            front_members = mh_groups.get("前置", {}).get("proxies", [])
            default_members = mh_groups.get("默认代理", {}).get("proxies", [])
            ai_members = mh_groups.get("AI", {}).get("proxies", [])
            dns_ns = mh_cfg.get("dns", {}).get("nameserver", [])
            if (
                front_members[:2] != ["前置-自动优选", "前置-负载均衡"]
                or "前置-香港" not in front_members
                or "前置-日本" not in front_members
                or "前置-UDP专线" not in front_members
                or mh_groups.get("前置-日本", {}).get("proxies", [])[:2] != ["前置-日本-自动", "前置-日本-均衡"]
                or mh_groups.get("前置-UDP专线", {}).get("proxies", [])[:2] != ["前置-UDP-自动", "前置-UDP-均衡"]
                or mh_groups.get("前置-负载均衡", {}).get("type") != "load-balance"
                or mh_groups.get("家宽落地", {}).get("proxies", [None])[0] != "落地-自动换班"
                or mh_groups.get("落地-日本", {}).get("proxies", [None])[0] != "落地-日本-自动"
                or clash_groups.get("香港", {}).get("proxies", [None])[0] != "香港-自动选择"
                or "前置-负载均衡" not in default_members
                or "前置-日本" not in default_members
                or "前置-香港" not in ai_members
                or "落地-日本" not in default_members
                or not any("#家宽落地" in ns for ns in dns_ns)
            ):
                FAIL.append(f"[RES-MIHOMO] 链式家宽分组或 DNS 异常: front={front_members}, default={default_members}, dns={dns_ns}")
            else:
                print(f"  ✅ VPN Gate 消毒 + UDP 预检放行 + 链式家宽与默认/业务分组正常 (front={front_members})")

    # P0/P1/P2 回归: 反雪崩收缩保护 + 日期URL + Gemini正则 + 安全策略 + 综合评分 + 命名标签
    from datetime import datetime as _dt, timezone as _tz
    shrink_yes, _ = mv.check_shrink_guard(10, 100)
    shrink_no, _ = mv.check_shrink_guard(50, 100)
    shrink_small, _ = mv.check_shrink_guard(5, 10)
    date_urls = mv.resolve_date_url("https://example.com/{YYYY}/{MM}/{YYYYMMDD}.txt", _dt(2026, 12, 7, tzinfo=_tz.utc))
    gm_match = mv._GEMINI_REGION_RE.search('[1,null,null,12,34,"USA","en"]')
    ss_weak, _, _ = mv.assess_node_security({"type": "shadowsocks", "method": "rc4-md5"}, "ss")
    vm_old, _, _ = mv.assess_node_security({"type": "vmess", "alter_id": 1}, "vmess")
    tls_ok, tls_insec, _ = mv.assess_node_security({"type": "vless", "tls": {"enabled": True, "insecure": True}}, "vless")
    s_good = mv.compute_node_score({"latency_ms": 80, "speed_mbps": 15.0, "ai_tags": ["GPT⁺", "Gemini"], "udp_ok": True}, is_residential=True)
    s_bad = mv.compute_node_score({"latency_ms": 80, "insecure_tls": True, "fraud_score": 60}, is_residential=False)
    spd_name = mv.make_node_name({"country": "US", "net_type": "residential", "confidence": 90, "fraud_score": 0, "ai_tags": ["GPT⁺"], "speed_mbps": 12.34, "insecure_tls": True}, 1)

    if not shrink_yes or shrink_no or shrink_small:
        FAIL.append(f"[P0-SHRINK] 反雪崩判定异常: yes={shrink_yes}, no={shrink_no}, small={shrink_small}")
    elif date_urls != ["https://example.com/2026/12/20261207.txt", "https://example.com/2026/12/20261206.txt"]:
        FAIL.append(f"[P1-DATE] 日期URL解析异常: {date_urls}")
    elif not gm_match or gm_match.group(1) != "USA":
        FAIL.append("[P1-GEMINI] Gemini 地区正则匹配失败")
    elif ss_weak or vm_old or not (tls_ok and tls_insec):
        FAIL.append(f"[P2-SEC] 安全策略异常: ss_weak={ss_weak}, vm_old={vm_old}, tls=({tls_ok},{tls_insec})")
    elif not (s_good > s_bad):
        FAIL.append(f"[P2-SCORE] 综合评分排序异常: good={s_good}, bad={s_bad}")
    elif "⚡12.3M" not in spd_name or "⚠TLS" not in spd_name or "GPT⁺" not in spd_name:
        FAIL.append(f"[P1/P2-NAME] 速度/TLS/AI 命名异常: {spd_name}")
    else:
        import tempfile, base64 as _b64, yaml as _yaml
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "v2ray.txt"), "w", encoding="utf-8") as vf:
                vf.write(_b64.b64encode(b"ss://YWVzLTI1Ni1nY206cHc=@1.1.1.1:443#TW").decode())
            with open(os.path.join(td, "clash.yaml"), "w", encoding="utf-8") as cf:
                _yaml.safe_dump(clash_cfg, cf, allow_unicode=True)
            with open(os.path.join(td, "residential-mihomo.yaml"), "w", encoding="utf-8") as mf:
                _yaml.safe_dump(mh_cfg, mf, allow_unicode=True)
            v_errs = mv.verify_output_artifacts(td)
        if v_errs:
            FAIL.append(f"[P0-VERIFY] 产物门禁校验失败: {v_errs}")
        else:
            if os.path.exists(MH):
                import subprocess, tempfile, shutil
                home_dir = tempfile.mkdtemp(prefix="mh_res_")
                p = os.path.join(home_dir, "res.yaml")
                try:
                    with open(p, "w", encoding="utf-8") as rf:
                        _yaml.safe_dump(mh_cfg, rf, allow_unicode=True, sort_keys=False)
                    r = subprocess.run([MH, "-d", home_dir, "-t", "-f", p], capture_output=True, text=True, timeout=15)
                    if r.returncode != 0:
                        FAIL.append(f"[RES-MIHOMO-CHECK] mihomo -t 失败: {r.stdout} {r.stderr}")
                    else:
                        print("  ✅ residential-mihomo.yaml 通过真实 mihomo -t 校验")
                finally:
                    shutil.rmtree(home_dir, ignore_errors=True)
            print(f"  ✅ P0/P1/P2 回归及产物门禁正常 (score={s_good}>{s_bad}, name={spd_name})")

    print()
    print("=" * 70)
    if FAIL:
        print(f"共 {len(FAIL)} 项失败:")
        for f in FAIL:
            print(f"  - {f}")
        sys.exit(1)
    else:
        print("全部测试通过 ✅")


if __name__ == "__main__":
    run_test()
