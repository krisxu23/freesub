# 🚀 免费节点自动测活订阅池 (Mihomo 内核 · 链式家宽专线)

> 👤 **定制规范命名**: 所有订阅节点均重命名为 `国旗 地区 序号 (家宽)`
> ⚡ **真实可用保障**: 所有节点由 `Mihomo v1.19.34` 内核建立实际代理隧道, 完成真实 HTTPS 双向传输握手 + 出口 IP 穿透验证 + Cloudflare 限速下载断流检测 + TLS 证书校验 (MITM 劫持识别) + UDP/DNS 连通性探测, 拒绝虚假通畅、断流节点与高危劫持节点。
> 🛡️ **全协议支持**: VLESS (Reality/Vision) · VMESS · Trojan · Shadowsocks · Hysteria2 · TUIC · AnyTLS · VPN Gate OpenVPN (链式专用)

---

## 📌 全部节点总订阅链接

| 客户端 / 格式类型 | 节点总数 | 免翻 CDN 订阅直链 (国内直连) | 官方原生 Raw 直链 (开启代理) |
| :--- | :---: | :--- | :--- |
| 🚀 **Mihomo / Clash (YAML 格式)** | `3525` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/clash.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/clash.yaml) |
| ⚡ **Base64 通用格式 (V2RayN / 小火箭)** | `3525` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/v2ray.txt) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/v2ray.txt) |
| 🏠 **Mihomo 链式家宽专线 (含 VPN Gate, 需 >=1.19.34)** | `15` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-mihomo.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-mihomo.yaml) |
| 🛫 **机场订阅专线 · Mihomo / Clash (独立提取)** | `15` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-clash.yaml) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-clash.yaml) |
| 🛫 **机场订阅专线 · Base64 通用 (独立提取)** | `15` | [免翻 CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport.txt) | [官方 Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport.txt) |

---

## 🏠 按照家宽分类节点订阅 (住宅 IP 专区)

> 家宽判定六重信号: ① ip-api.com `hosting` 字段 ② `mobile` 移动网络字段 ③ Cloudflare/主流 CDN Anycast 网段比对 ④ MaxMind GeoLite2 ASN 白/黑名单 (覆盖 60+ 国家主流民用运营商) ⑤ rDNS/ISP 名称特征 ⑥ Scamalytics 风控评分复核 (fraud ≥75 降级、≥90 剔除)。排除所有云主机/数据中心/CDN 任播, 保留真实民用宽带与移动网络。
> 🔗 **链式家宽用法**: 导入上方 `residential-mihomo.yaml`（需 Mihomo >= 1.19.34，如 Clash Verge Rev / FlClash），其中「前置」按国家分好自动/手动组（由本项目高质 UDP 节点充当），VPN Gate 节点自动写入 `dialer-proxy: "前置"` 作为最终落地，DNS 强制从 `#家宽落地` 出口解析。

| 家宽地区 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🌍 **全部家宽合计** | **15** | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-clash.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-clash.yaml) |
| 🇭🇰 中国香港 (Hong Kong) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/HK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/HK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/clash-HK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/clash-HK.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/TW.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/TW.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/clash-TW.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/clash-TW.yaml) |
| 🇰🇷 韩国 (South Korea) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/KR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/KR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/clash-KR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/clash-KR.yaml) |
| 🇺🇸 美国 (United States) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/US.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/US.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/clash-US.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/GB.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/GB.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/clash-GB.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/clash-GB.yaml) |
| 🇻🇳 越南 (Vietnam) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/VN.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/VN.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/residential-by-country/clash-VN.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/residential-by-country/clash-VN.yaml) |

---

## 🛫 按照机场分类节点订阅 (独立提取专区)

> 来源为独立接入的机场订阅池（通过 Actions Secret `FREESUB_AIRPORT_SOURCE_URLS` 配置，经同样的 `Mihomo v1.19.34` 真隧道测活与风控过滤）。**这些节点仍同时包含在上方总订阅 (`clash.yaml` / `v2ray.txt`) 中**，此处单独列出方便按需单独复制使用。

| 机场地区 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🌍 **全部机场合计** | **15** | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-clash.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-clash.yaml) |
| 🇭🇰 中国香港 (Hong Kong) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/HK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/HK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/clash-HK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/clash-HK.yaml) |
| 🇯🇵 日本 (Japan) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/JP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/JP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/clash-JP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/SG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/SG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/clash-SG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/clash-SG.yaml) |
| 🇺🇸 美国 (United States) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/US.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/US.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/clash-US.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/clash-US.yaml) |
| 🇧🇷 巴西 (Brazil) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/BR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/BR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/clash-BR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/clash-BR.yaml) |
| 🇮🇹 意大利 (Italy) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/IT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/IT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/clash-IT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/clash-IT.yaml) |
| 🇳🇱 荷兰 (Netherlands) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/NL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/NL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/airport-by-country/clash-NL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/airport-by-country/clash-NL.yaml) |

---

## 🗺️ 按照国家分类节点订阅 (非家宽/数据中心节点)

### ⭐ 常用热门地区

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇭🇰 中国香港 (Hong Kong) | 23 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/HK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/HK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-HK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-HK.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/TW.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/TW.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-TW.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-TW.yaml) |
| 🇯🇵 日本 (Japan) | 288 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/JP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/JP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-JP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | 109 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/SG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/SG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-SG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-SG.yaml) |
| 🇰🇷 韩国 (South Korea) | 18 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/KR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/KR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-KR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-KR.yaml) |
| 🇺🇸 美国 (United States) | 1374 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/US.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/US.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-US.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-US.yaml) |
| 🇬🇧 英国 (United Kingdom) | 144 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/GB.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/GB.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-GB.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-GB.yaml) |
| 🇩🇪 德国 (Germany) | 393 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/DE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/DE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-DE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-DE.yaml) |

### 🌏 亚洲与大洋洲 (Asia-Pacific)

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇯🇵 日本 (Japan) | 288 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/JP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/JP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-JP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-JP.yaml) |
| 🇸🇬 新加坡 (Singapore) | 109 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/SG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/SG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-SG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-SG.yaml) |
| 🇱🇰 斯里兰卡 (Sri Lanka) | 41 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/LK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/LK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-LK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-LK.yaml) |
| 🇭🇰 中国香港 (Hong Kong) | 23 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/HK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/HK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-HK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-HK.yaml) |
| 🇰🇷 韩国 (South Korea) | 18 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/KR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/KR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-KR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-KR.yaml) |
| 🇦🇺 澳大利亚 (Australia) | 11 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/AU.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/AU.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-AU.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-AU.yaml) |
| 🇮🇳 印度 (India) | 10 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/IN.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/IN.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-IN.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-IN.yaml) |
| 🇹🇼 中国台湾 (Taiwan) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/TW.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/TW.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-TW.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-TW.yaml) |
| 🇹🇭 泰国 (Thailand) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/TH.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/TH.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-TH.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-TH.yaml) |
| 🇧🇩 孟加拉 (Bangladesh) | 4 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/BD.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/BD.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-BD.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-BD.yaml) |
| 🇰🇿 哈萨克斯坦 (Kazakhstan) | 4 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/KZ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/KZ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-KZ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-KZ.yaml) |
| 🇳🇿 新西兰 (New Zealand) | 4 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/NZ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/NZ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-NZ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-NZ.yaml) |
| 🇮🇩 印尼 (Indonesia) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/ID.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/ID.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-ID.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-ID.yaml) |
| 🇲🇾 马来西亚 (Malaysia) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/MY.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/MY.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-MY.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-MY.yaml) |
| 🇻🇳 越南 (Vietnam) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/VN.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/VN.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-VN.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-VN.yaml) |
| 🇰🇭 柬埔寨 (Cambodia) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/KH.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/KH.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-KH.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-KH.yaml) |
| 🇳🇵 尼泊尔 (Nepal) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/NP.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/NP.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-NP.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-NP.yaml) |
| 🇵🇭 菲律宾 (Philippines) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/PH.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/PH.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-PH.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-PH.yaml) |

### 🇪🇺 欧洲地区 (Europe)

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇩🇪 德国 (Germany) | 393 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/DE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/DE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-DE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-DE.yaml) |
| 🇳🇱 荷兰 (Netherlands) | 218 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/NL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/NL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-NL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-NL.yaml) |
| 🇬🇧 英国 (United Kingdom) | 144 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/GB.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/GB.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-GB.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-GB.yaml) |
| 🇫🇷 法国 (France) | 140 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/FR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/FR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-FR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-FR.yaml) |
| 🇧🇪 比利时 (Belgium) | 70 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/BE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/BE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-BE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-BE.yaml) |
| 🇨🇭 瑞士 (Switzerland) | 68 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/CH.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/CH.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-CH.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-CH.yaml) |
| 🇮🇹 意大利 (Italy) | 57 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/IT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/IT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-IT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-IT.yaml) |
| 🇪🇸 西班牙 (Spain) | 48 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/ES.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/ES.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-ES.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-ES.yaml) |
| 🇸🇪 瑞典 (Sweden) | 37 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/SE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/SE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-SE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-SE.yaml) |
| 🇦🇹 奥地利 (Austria) | 26 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/AT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/AT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-AT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-AT.yaml) |
| 🇵🇱 波兰 (Poland) | 22 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/PL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/PL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-PL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-PL.yaml) |
| 🇫🇮 芬兰 (Finland) | 17 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/FI.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/FI.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-FI.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-FI.yaml) |
| 🇷🇺 俄罗斯 (Russia) | 14 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/RU.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/RU.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-RU.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-RU.yaml) |
| 🇱🇻 拉脱维亚 (Latvia) | 13 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/LV.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/LV.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-LV.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-LV.yaml) |
| 🇱🇹 立陶宛 (Lithuania) | 11 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/LT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/LT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-LT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-LT.yaml) |
| 🇳🇴 挪威 (Norway) | 11 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/NO.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/NO.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-NO.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-NO.yaml) |
| 🇪🇪 爱沙尼亚 (Estonia) | 10 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/EE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/EE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-EE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-EE.yaml) |
| 🇱🇺 卢森堡 (Luxembourg) | 9 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/LU.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/LU.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-LU.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-LU.yaml) |
| 🇷🇴 罗马尼亚 (Romania) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/RO.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/RO.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-RO.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-RO.yaml) |
| 🇺🇦 乌克兰 (Ukraine) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/UA.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/UA.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-UA.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-UA.yaml) |
| 🇧🇬 保加利亚 (Bulgaria) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/BG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/BG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-BG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-BG.yaml) |
| 🇮🇸 冰岛 (Iceland) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/IS.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/IS.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-IS.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-IS.yaml) |
| 🇸🇰 斯洛伐克 (Slovakia) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/SK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/SK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-SK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-SK.yaml) |
| 🇨🇿 捷克 (Czech) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/CZ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/CZ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-CZ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-CZ.yaml) |
| 🇬🇷 希腊 (Greece) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/GR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/GR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-GR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-GR.yaml) |
| 🇮🇪 爱尔兰 (Ireland) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/IE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/IE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-IE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-IE.yaml) |
| 🇭🇷 克罗地亚 (Croatia) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/HR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/HR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-HR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-HR.yaml) |
| 🇲🇩 摩尔多瓦 (Moldova) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/MD.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/MD.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-MD.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-MD.yaml) |
| 🇵🇹 葡萄牙 (Portugal) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/PT.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/PT.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-PT.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-PT.yaml) |
| 🇭🇺 匈牙利 (Hungary) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/HU.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/HU.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-HU.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-HU.yaml) |
| 🇷🇸 塞尔维亚 (Serbia) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/RS.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/RS.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-RS.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-RS.yaml) |
| 🇩🇰 丹麦 (Denmark) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/DK.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/DK.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-DK.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-DK.yaml) |

### 🌎 美洲地区 (Americas)

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇺🇸 美国 (United States) | 1374 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/US.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/US.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-US.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-US.yaml) |
| 🇨🇦 加拿大 (Canada) | 82 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/CA.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/CA.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-CA.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-CA.yaml) |
| 🇧🇷 巴西 (Brazil) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/BR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/BR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-BR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-BR.yaml) |
| 🇦🇷 阿根廷 (Argentina) | 3 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/AR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/AR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-AR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-AR.yaml) |
| 🇨🇱 智利 (Chile) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/CL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/CL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-CL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-CL.yaml) |
| 🇨🇴 哥伦比亚 (Colombia) | 2 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/CO.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/CO.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-CO.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-CO.yaml) |
| 🇲🇽 墨西哥 (Mexico) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/MX.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/MX.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-MX.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-MX.yaml) |
| 🇵🇪 秘鲁 (Peru) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/PE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/PE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-PE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-PE.yaml) |

### 🌍 中东与非洲 (Middle East & Africa)

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇹🇷 土耳其 (Turkey) | 13 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/TR.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/TR.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-TR.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-TR.yaml) |
| 🇮🇱 以色列 (Israel) | 10 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/IL.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/IL.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-IL.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-IL.yaml) |
| 🇿🇦 南非 (South Africa) | 8 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/ZA.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/ZA.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-ZA.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-ZA.yaml) |
| 🇦🇪 阿联酋 (UAE) | 7 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/AE.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/AE.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-AE.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-AE.yaml) |
| 🇸🇨 塞舌尔 (Seychelles) | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/SC.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/SC.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-SC.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-SC.yaml) |
| 🇪🇬 埃及 (Egypt) | 5 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/EG.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/EG.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-EG.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-EG.yaml) |
| 🇸🇦 沙特 (Saudi Arabia) | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/SA.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/SA.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-SA.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-SA.yaml) |

### 🌐 其他地区 (Other)

| 地区/国家 | 节点数 | Base64 订阅 (V2RayN/小火箭) | Mihomo / Clash 专属订阅 |
| :--- | :---: | :---: | :---: |
| 🇹🇯 TJ | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/TJ.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/TJ.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-TJ.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-TJ.yaml) |
| 🇹🇲 TM | 6 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/TM.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/TM.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-TM.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-TM.yaml) |
| 🇱🇾 LY | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/LY.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/LY.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-LY.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-LY.yaml) |
| 🇲🇴 MO | 1 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/MO.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/MO.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-MO.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-MO.yaml) |
| 🌐 其他地区 (Other) | 47 | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/OTHER.txt) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/OTHER.txt) | [CDN 直链](https://cdn.jsdelivr.net/gh/krisxu23/freesub@main/output/by-country/clash-OTHER.yaml) · [Raw 直链](https://raw.githubusercontent.com/krisxu23/freesub/main/output/by-country/clash-OTHER.yaml) |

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
export default {
  async fetch(request) {
    const GITHUB_TOKEN = "ghp_你的GitHub永久访问令牌";
    const OWNER = "krisxu23";
    const REPO = "freesub";
    const BRANCH = "main";

    const url = new URL(request.url);
    const filePath = "output" + url.pathname;
    const ghUrl = "https://raw.githubusercontent.com/" + OWNER + "/" + REPO + "/" + BRANCH + "/" + filePath;

    const res = await fetch(ghUrl, {
      headers: {
        "Authorization": "token " + GITHUB_TOKEN,
        "User-Agent": "Cloudflare-Worker"
      }
    });

    if (!res.ok) {
      return new Response("Not Found", { status: 404 });
    }

    return new Response(await res.text(), {
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-cache"
      }
    });
  }
}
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

[![Star History Chart](https://api.star-history.com/svg?repos=krisxu23/freesub&type=Date)](https://star-history.com/#krisxu23/freesub&Date)

---

## 🛠️ 项目使用说明
1. **自动更新机制**：GitHub Actions 每小时全自动运行并刷新上述全部订阅与数据。
2. **测活标准**：节点必须通过 ① 端口预检 ② Mihomo 实际隧道 3 个 HTTPS generate_204 探测 ③ 真实出口 IP 穿透获取 ④ Cloudflare 2.5MB 限时下载 (吞吐 ≥ 70KB/s) ⑤ TLS 证书校验非 MITM，并附带 UDP/DNS 转发探测。
3. **客户端兼容**：Mihomo YAML（含链式 VPN Gate 专线，需 Mihomo >= 1.19.34）与标准 Base64 订阅（常规协议）。
