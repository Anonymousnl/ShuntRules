# ShuntRules

抓取多个上游规则，去重后生成 **Loon `.lsr`** 与 **Mihomo `.yaml`**；同时镜像可莉插件，并维护 **JDPure** 京东插件。

## 目录

- [快速开始](#快速开始)
- [设计约定](#设计约定)
- [JDPure 京东插件](#jdpure-京东插件)
- [分类与策略](#分类与策略)
- [规则顺序](#规则顺序)
- [跨区归属](#跨区归属)
- [上游](#上游)
- [插件镜像](#插件镜像)
- [目录结构](#目录结构)
- [GitHub Actions](#github-actions)
- [维护边界](#维护边界)

## 快速开始

把 `{owner}` 换成实际 GitHub 账号，`{分类}` 换成目标分类（如 `AI`）：

```text
https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/Loon/{分类}.lsr
https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/Mihomo/{分类}.yaml
```

当前产物：

| 客户端 | 含 `GeoCN` | 44 分类合计 |
| --- | ---: | ---: |
| Loon | 71,338 | 71,337 |
| Mihomo | 71,201 | 71,200 |

数字以 `Dist/manifest.json` 的 `grand_totals` 为准。客户端按 44 个分类 + `GeoCN` 共 **45 条引用**工作，顺序与 `Dist/manifest.json` 的 `order` 一致。

## 设计约定

- 44 个分类 + `GeoCN`，每个分类自包含，单独订阅一个分类也是完整规则。
- 分类内精确去重；跨分类冲突优先用 `exclude` 在去重前清理，宽 keyword 无法只删单个 host 时再用客户端顺序兜底，不做全局自动减法。
- 规则文件不写策略，策略由客户端引用时指定；域名规则排在 IP 规则之前，避免命中域名后触发 DNS 解析。
- Loon 与 Mihomo 分别生成；上游只有单侧文件时，另一侧跳过并记入 `Dist/manifest.json`。
- `Dist/`、hub 插件和 JDPure 都是生成物；改规则或插件时改 `Sources` 或上游，不直接手改产物。

## JDPure 京东插件

**导入链接：**

```text
loon://import?plugin=https://raw.githubusercontent.com/{owner}/ShuntRules/main/Plugins/JDPure.lpx
```

默认开启「「我的」页保留我的工具」，保留收藏、浏览记录、足迹等入口；关闭后恢复上游精简。开关在京东「我的 → 设置 → 去广告设置」，也可直接改 Loon 插件参数。

### 补丁要点

- 头部字段按可莉模板排序；`#!icon` 固定为 `Icons/App/JD.png` 的 raw URL，`#!desc` 为 `JDPure v18`。
- `keep_tools` 默认开启，只匹配 `iconToolFloor`、`actionTNFloor`、`behaviorFloor`、`jdmine_behavior_move` 及其 `TN` / `_v数字` 变体，并同时检查楼层 `mId` 和 `refId`，不做宽泛关键词匹配。
- 同步补齐 `[Argument]`、`argument=[...]`、JS `args`、`ARG_MAP` 和设置页开关，并把所有 `script-path` 改写成本仓库镜像地址。
- 仅在上游插件或 JS 变化时更新 `#!date`；`Plugins/manifest.json` 记录来源与哈希；锚点不匹配时构建显式失败。

## 分类与策略

策略名对 Loon 和 Mihomo 通用，需在客户端配置中存在；本仓库只生成规则，不生成策略组。

| 策略 | 分类 |
| --- | --- |
| DIRECT | Lan、Speedtest、Download、AppleCDN、AppleCN、AppleService、MicrosoftCDN、Microsoft、DownloadCDN、China、Direct |
| AI专用策略 | AppleIntelligence、AI |
| 美国时延优选 | AppleMedia、Instagram、Facebook、TikTok、YouTube、Netflix、Disney、HBOMax、PrimeVideo、Spotify、PayPal、StreamUS |
| 香港时延优选 | Game、StreamHK |
| 英国时延优选 | StreamEU |
| 日本时延优选 | StreamJP |
| 韩国时延优选 | StreamKR |
| 新国时延优选 | StreamSG、Crypto |
| 台湾时延优选 | StreamTW |
| 兜底后备策略 | Google、Twitter、Reddit、Telegram、Emby、Porn、GitHub、Notion、StreamOther、CDN、Global |
| DIRECT（额外） | GeoCN |

关键约定：

- 中国 `.cn` 顶层域名统一归 `China / DIRECT`；`Global` / `CDN` 兜底分类排除 `.cn`，避免 `amazon.cn`、`googlecnapps.cn` 这类域名被全球兜底接管。
- **HBO Asia 统一归 `StreamSG`**；`HBOMax` 只保留美国 HBO；`StreamUS` 不再保留日本、香港、台湾、新加坡的流媒体规则。
- `GeoCN` 使用 `GEOIP,CN`，不属于 44 个订阅分类。

## 规则顺序

分类规则本身自包含；在 Loon `[Remote Rule]` 或 Mihomo `rules` 中引用时，按“具体优先、宽泛兜底”排列：

```text
Lan → Speedtest → Download → AppleIntelligence → AppleMedia → AppleCDN → AppleCN → AppleService
→ StreamEU → StreamSG → Crypto
→ Game → MicrosoftCDN → AI → YouTube → GitHub → Notion → Telegram
→ Instagram → Facebook → Twitter → Reddit → TikTok
→ StreamJP → StreamKR → StreamHK → StreamTW → StreamUS
→ Netflix → Disney → HBOMax → PrimeVideo → Spotify → Microsoft
→ Emby → Porn → DownloadCDN → China → PayPal → Direct → Google → StreamOther → CDN → GeoCN → Global
```

几个关键位置：

- `Download` 放在 `AppleIntelligence` 之前，避免 `downloads.claude.ai`、`releases.claude.com`、`persistent.oaistatic.com` 被宽后缀截走；`DownloadCDN` 后置在 `Game` / `AI` / `GitHub` 之后，避免通用对象存储父域反吞具体子域。
- `China` 放在 `PayPal` / `Google` 之前，`Direct` 放在 `PayPal` 之后、`Google` 之前，让 `.cn` 域名和显式直连主机先命中。
- `Microsoft` 放在 Netflix、Disney、HBOMax、PrimeVideo、Spotify 之后，让 `edgesuite.net` 的具体流媒体子域先命中；`StreamJP`–`StreamTW` 放在 `StreamUS` 之前；`StreamOther` 放在 `China` / `Direct` / `Google` 之后，最后由 `FINAL` / `MATCH` 兜底。
- Loon 规则来源优先级为本地 > 插件 > 订阅；以上顺序只描述订阅规则，`Sources/Config/sources.yaml` 的 `order` 与此一致。

## 跨区归属

分类级 `exclude` 使用完整规则语法，在去重前过滤，不改变分类名、文件路径或客户端引用：

```yaml
exclude:
  - DOMAIN-SUFFIX,hulu.jp
  - DOMAIN-KEYWORD,hbo
  - USER-AGENT,TVer-Release*
```

匹配规则：

- `DOMAIN-SUFFIX,x` 会同时清掉 `DOMAIN` / `DOMAIN-SUFFIX` 中的 `x` 及其子域。
- `DOMAIN-KEYWORD,x` 会清掉所有域名值里包含 `x` 的规则。
- 其他类型按 `kind` 精确匹配；带 `*` / `?` 的值按通配符匹配。

主要归属：

- `StreamUS` / `HBOMax`：`StreamUS` 删除日本 Hulu / TVer、香港 Now TV / EncoreTVB、HBO、Asia Fox 等跨区规则；`HBOMax` 只保留美国 HBO 资产。
- `StreamSG`：HBO Asia 唯一 owner，包含 `hboasia`、`hbogoasia` 及 `.hk` / `.sg` / `.tw` 后缀。
- `StreamHK` / `StreamTW`：删除 HBO 系列，保留本地服务；`StreamTW` 另清 `fanfox.net`、`mangafox.me`、`kfs.io`。
- `TikTok`：排除 ByteDance 主站和国内 CDN，并清掉 Snapchat、Coca-Cola、Appsflyer 等误入域名。
- `AI` / `Crypto`：`AI` 排除 Vimeo、通用 CDN、支付、反爬、特征开关等共享 SaaS，`anthropic.auth0.com` 用精确规则保留；`Crypto` 排除 `qcloud.com`、`myqcloud.com` 和归因域名 `appsflyer.com`。
- `Microsoft` / `Game` / `Disney`：`edgesuite.net` 留在 Microsoft，`optimizely.com` 从 Microsoft 排除；`helpshift.com` 从 Game / Microsoft 排除；`Disney` 清掉通用营销 / 分析域；`Game` 清掉中国区游戏域名和 `epicgames` 关键词，`epicgames.com` / `.dev` / `.net` 仍归 Game。
- `AppleIntelligence`：iCloud Private Relay / 基础服务交回 `AppleService` 直连；OpenAI / Claude / Gemini 等与 `AI` 同策略的端点保留。
- `Google` / `PrimeVideo` / `PayPal`：相关 `.cn` 域名归 `China / DIRECT`；`PayPal` 的 `.cn` 域名归 China，`paypal.com`、`paypal.com.hk`、`paypal.hk`、`paypal.jp`、`paypal.com.sg` 等仍归 `PayPal`。
- `Download` / `DownloadCDN`：具体下载主机留在 `Download`；通用对象存储父域放到后置 `DownloadCDN`，其中 `cdn.ea.com`、`cdn.ubi.com`、`hf.co`、`ghcr.io`、`steamcontent.com` 在全链路中先命中具体分类，`DownloadCDN` 保留同名副本供单独订阅。
- `StreamEU`：清掉 `intercom.io`、`sentry.io`、`skygo.co.nz`、`lastfm.cn`；保留 `skygo.sky.it` 和 BBC 短链 `bbc.in`。
- `StreamKR` / `StreamSG`：`StreamKR` 增加 PandoraTV、TVING、Wavve、Watcha、Coupang Play、AfreecaTV、Kakao TV、Melon、Genie、Bugs；`StreamSG` 增加 MeWatch、StarHub、Singtel、Mediacorp、CNA、8world；Viu 仍归 `StreamHK`。
- 全局 `drop`：`7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe` 只作为上游自检标记，不进入任何分类。

## 上游

- `https://rule.kelee.one/Loon/{name}.lsr`、`.../Clash/{name}.yaml`
- `https://raw.githubusercontent.com/Moli-X/Tool/X/Loon/Rules/{name}.list`、`.../Clash/Rules/{name}.list`
- `https://raw.githubusercontent.com/Repcz/Tool/X/Loon/Rules/{name}.list`、`.../mihomo/Rules/{name}.list`
- `https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Loon/{name}/{name}.list`、`.../Clash/{name}/{name}.list`
- `https://gitlab.com/SukkaW/ruleset.skk.moe/-/raw/master/List/non_ip|ip|domainset/{name}.conf`；备用 `https://ruleset.skk.moe`
- `https://raw.githubusercontent.com/fmz200/wool_scripts/main/Loon/rule/{name}.list`、`.../ASN/{name}.list`
- `https://codeload.github.com/v2fly/domain-list-community/zip/refs/heads/master`（取 `data/geolocation-cn`，递归展开 `include:`）
- `https://raw.githubusercontent.com/byx020119/Shadowrocket-Siri/main/lists/siri3.list`、`https://raw.githubusercontent.com/Kianuni/AppleFlow/main/rules/surge/Apple-AI-All.list`、`.../clash/Apple-AI-All.yaml`
- `https://kelee.one/Tool/Loon/Lsr/REGION_SPLITTER.lsr`

各上游的具体覆盖以构建日志和 `Dist/manifest.json` 为准。抓取 UA 为 `clash.meta`（`rule.kelee.one` 只接受该 UA）；GitHub raw 超时切 jsDelivr / ghproxy，Sukka GitLab 429 时切 `ruleset.skk.moe`，实际使用的镜像记录在 `.cache/http/*.json`。

## 插件镜像

- `https://hub.kelee.one/list.json` 的全部 275 个插件原样镜像到 `Plugins/`，不修改内容。
- `Hey-sayiwanna/Surge-Modules` 的 `JDPure.plugin` 改名为 `Plugins/JDPure.lpx`，并抓取它引用的 JS。
- 自建 `Plugins/CamScanner_unlock.lpx`、`Plugins/Watermark_remove_ads.lpx` 与 `Plugins/Scripts/CamScanner.js` 作为本地文件保留，不参与 hub 插件清理。

```powershell
python -m Sources.Core.plugins --base-url https://raw.githubusercontent.com/{owner}/ShuntRules/main
```

`--base-url` 用于重写 JDPure 的 `script-path`，默认是 `https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main`；换 owner 时务必一起改。

## 目录结构

```text
Dist/
  Loon/{分类}.lsr
  Mihomo/{分类}.yaml
  manifest.json
Plugins/
  hub.json                 # hub.kelee.one/list.json 原样
  hub-manifest.json        # 插件来源、sha256、大小
  *.lpx                    # 275 个可莉插件
  JDPure.lpx               # 打过补丁的京东插件
  CamScanner_unlock.lpx
  Watermark_remove_ads.lpx
  Scripts/JDPure.v18.js
  Scripts/CamScanner.js
  manifest.json            # hub + JDPure + 本地插件汇总

Sources/
  Core/                    抓取、解析、构建、审计、插件镜像
  Config/sources.yaml      44 分类 + GeoCN 的来源与顺序
  Tests/                   单元测试
  Packaging/               打包配置
```

## GitHub Actions

`.github/workflows/sync.yml` 每天 UTC 03:17（北京时间 11:17）运行，也可手动触发。流程：安装依赖 → 测试 → 重建 `Dist/` → 镜像插件并重打 JDPure → 有变化自动提交。

首次使用时把 README 的 `{owner}` 和 JDPure 默认地址里的 `Anonymousnl` 改成实际仓库；workflow 通过 `github.repository` 取当前仓库。

## 维护边界

规则归属、顺序和分类内规则优先改 `Sources`；新增/删除分类、改分类名或插件文件名需单独评估。
