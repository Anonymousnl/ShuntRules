<div align="center">

# ShuntRules

**Loon / Mihomo 规则聚合与去广告插件**

234 个上游 · 45 个分类 + `GeoCN` · 30 个插件 · 每日同步

![Loon](https://img.shields.io/badge/Loon-.lsr-1f6feb?style=flat-square) ![Mihomo](https://img.shields.io/badge/Mihomo-.yaml-30a46c?style=flat-square)

</div>

## 快速开始

替换 `{owner}` 为 GitHub 账号、`{分类}` 为分类名（如 `AI`）：

| 产物 | 订阅 / 引用地址 | 规模 |
| --- | --- | ---: |
| Loon | `https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/Loon/{分类}.lsr` | 57,376 条 / 46 个文件 |
| Mihomo | `https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/Mihomo/{分类}.yaml` | 57,251 条 / 46 个文件 |
| 清单 | `https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/manifest.json` | 分类、顺序与计数 |

## 插件

```text
loon://import?plugin=https://raw.githubusercontent.com/{owner}/ShuntRules/main/Plugins/{文件名}
```

仅保留 `Loon.lcf` 引用的 30 个插件（见 `Sources/Core/plugin_utils.py` 中的 `ACTIVE_PLUGIN_FILENAMES`）；插件按上游原文镜像，同名插件沿用可莉外壳与主上游的头部和正文，脚本由本仓托管，`#!author` 统一为 `名字[链接]`，生成产物请勿手改。

已下线重复旧文件：`JD_remove_ads.lpx`、`JDWaimai_remove_ads.lpx` → 改用 `JDPure.lpx`。

## 规则

| 策略 | 分类 |
| --- | --- |
| DIRECT | Lan、Speedtest、Download、AppleCDN、AppleCN、AppleService、MicrosoftCDN、Microsoft、DownloadCDN、China、Direct；GeoCN（额外文件） |
| AI 专用策略 | AppleIntelligence、AI |
| 美国优选 | AppleMedia、Instagram、Facebook、TikTok、YouTube、Netflix、Disney、HBOMax、PrimeVideo、Spotify、PayPal、StreamUS |
| 香港优选 | Game、StreamHK |
| 其他优选 | 英国优选：StreamEU；日本优选：StreamJP；韩国优选：StreamKR；新国优选：StreamSG、Crypto；台湾优选：StreamTW |
| 兜底策略 | APNs、Google、Twitter、Reddit、Telegram、Emby、Porn、GitHub、Notion、StreamOther、CDN、Global |

Loon 优先级（本地 > 插件 > 订阅）：

```text
Lan → Speedtest → Download → AppleIntelligence → APNs → AppleMedia → AppleCDN → AppleCN → AppleService
→ StreamEU → StreamSG → Crypto → Game → MicrosoftCDN → AI → YouTube → GitHub → Notion → Telegram
→ Instagram → Facebook → Twitter → Reddit → TikTok → StreamJP → StreamKR → StreamHK → StreamTW → StreamUS
→ Netflix → Disney → HBOMax → PrimeVideo → Spotify → Microsoft → Emby → Porn
→ DownloadCDN → China → PayPal → Direct → Google → StreamOther → CDN → GeoCN → Global
```

---

规则与插件来自公开上游，仅供学习自用，请遵守各上游许可与法律。
