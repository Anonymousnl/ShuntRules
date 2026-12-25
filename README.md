<div align="center">

# ShuntRules

**Loon / Mihomo 规则聚合与去广告插件**

234 个上游来源 · 45 个分类 + `GeoCN` · 每日自动同步 · 5 个本地插件同仓

![Loon](https://img.shields.io/badge/Loon-.lsr-1f6feb?style=flat-square)
![Mihomo](https://img.shields.io/badge/Mihomo-.yaml-30a46c?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square)

[快速开始](#快速开始) · [插件](#插件) · [规则](#规则) · [本地开发](#本地开发) · [常见问题](#常见问题)

</div>

## 快速开始

把 `{owner}` 换成 GitHub 账号、`{分类}` 换成分类名（如 `AI`）：

| 产物 | 订阅 / 引用地址 | 规模 |
| --- | --- | ---: |
| Loon | `https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/Loon/{分类}.lsr` | 57,433 条 / 46 个文件 |
| Mihomo | `https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/Mihomo/{分类}.yaml` | 57,308 条 / 46 个文件 |
| 清单 | `https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/manifest.json` | 分类、顺序、计数与裁剪条数 |

> 条数以 `manifest.json` 的 `grand_totals` 为准（`totals` 不含 `GeoCN`），定时同步会自动刷新上表条数与文件数；加载顺序见[规则顺序](#规则顺序)。

## 插件

统一导入模板（`{文件名}` 见下表）：

```text
loon://import?plugin=https://raw.githubusercontent.com/{owner}/ShuntRules/main/Plugins/{文件名}
```

| 插件 | 文件 | 脚本（`Plugins/Scripts/`） |
| --- | --- | --- |
| 京东去广告 | `JDPure.lpx` | `JDPure.js` |
| 番茄小说去广告 | `DragonRead_remove_ads.lpx` | `DragonReadPure.js` |
| 扫描全能王解锁 | `CamScanner_unlock.lpx` | `CamScanner.js` |
| 今日水印相机去广告 | `Watermark_remove_ads.lpx` | 无（纯规则 / 重写） |
| 淘宝去广告（合并版） | `Taobao_remove_ads.lpx` | `Taobao.js`、`TaobaoBadge.js`、`TaobaoGlobal.js` |

- 脚本走 raw 主链接，不附带 `?v=` 版本参数；仍显示旧版时删除插件重新导入。
- `DragonReadPure.js` / `CamScanner.js` 正文变化自动递增 `VERSION` 并刷新 `#!date`；`JDPure.js` 的 `VERSION` 跟随上游；淘宝三个脚本按上游原文同步、不注入 `VERSION`，插件 `#!date` 取模板与上游最新提交时间中的较晚者。
- `Dist/`、`Plugins/*manifest.json`、hub 镜像、`JDPure.lpx` / `JDPure.js`、`DragonRead_remove_ads.lpx`、`Taobao_remove_ads.lpx`、`Plugins/Scripts/Taobao*.js` 均为生成物，勿手改；重建失败保留旧镜像并记 `*_error`，规则照常提交。插件不改 App 本体，接口变更后可能失效。

### 插件说明

<details>
<summary><strong>京东去广告 · JDPure</strong></summary>

- 由 `Sources/Core/jdpure.py` 从上游 `JDPure.plugin` 重建并镜像脚本，`#!desc` 沿用上游；保留「我的工具」一排，`keep_tools` 等补丁上游优先、只补本地缺失项。
- 开关在京东「我的 → 设置 → 去广告设置」；`[Rule]` 拒绝必须用 `REJECT-NO-DROP`，`REJECT` 会被 Loon 升级为 `REJECT-DROP` 导致转圈。

</details>

<details>
<summary><strong>番茄小说去广告 · DragonRead</strong></summary>

- 由 `Sources/Core/dragonread.py` 以上游优先方式合并：`[Rule]`、`[Argument]`、`[Script]`、`[Mitm]` 保留上游项与顺序并追加本地缺失项；头部除 `#!author` 追加 `Anonymous[https://github.com/Anonymousnl]`、`#!date` 由构建刷新外均沿用上游。
- `DragonReadPure.js`：
  - 穿山甲与 `ads*-normal.zijieapi.com` 的 `/api/ad/` 请求回 200 空包并兜底清空响应；`pglstatp-*toutiao*.com`、`ad-sign.byteimg.com` 走同一套 `[Mitm]` + `[Script]` 处理。
  - `ad.zijieapi.com/api/ad`（含 `/api/ad/...`）阅读流 / 底部 Banner / 开屏 / 联盟广告与 `ib.snssdk.com/api/ad/` 预加载回空列表 JSON（两者路径均排除激励视频 `inspire` / `incentive`）；`reading.snssdk.com` 与 `api*-normal*.fqnovel.com` 的章末卡 / 底部 Banner（含 `bottom_banner`、`page_bottom`、`bottom_adv`、`pageEndBanner`、`bottomBarBanner`、`ad/bottom`、`chapter/end/ad` 路径变体）/ 页脚底栏推广（含 `adv`、`sponsor`、`promoted`）/ 品牌与联盟信息流广告（含 `brand_ad`、`brand/bottom`、`commercial/bottom`、`info_flow/ad`、`infoflow`、`information_flow`、`page/bottom/banner`、`chapter/bottom/ad`、`ecommerce/ad` 等路径变体，及 `brand_splash`、`brand_interstitial`、`brand_task`、`brand_icon`、`brand_sticker`、`commerce_welfare`、`commerce_activity`、`commerce_recommend`、`ecommerce_popup`、`shop_popup`、`mall_popup`、`goods_popup`、`product_popup`、`shop_banner`、`mall_ad`、`goods_welfare`、`product_red_packet`、`shop_nav`、`mall_splash`、`goods_task`、`product_guide` 等形态）/ `download_bar` / `download_entry` / `app_download_bar` / `guide_bar` / `open_app_card` / `open_app_tab` / `open_url_guide` / `deep_link_guide` / `mini_program_card` / `app_jump_card` 等下载、打开 App 与深链引导接口，以及品牌推广浮层 / 卡片 / 模块（`brand_float`、`brand_entry`、`brand_module`、`brand_banner_info`、`brand_ad_info`、`brand_badge`、`brand_tag`）、电商推广（`commerce_ad`、`commerce_banner`、`commerce_popup`、`commerce_nav`、`commerce_red_packet`、`commercial_entry`）、信息流与阅读引导（`info_flow`、`reader_guide`、`reader_guide_bar`、`reader_download`、`bottom_guide`、`guide_bar`、`promotion_popup`）路径变体 / 推荐 / 书末推荐接口请求秒空并由响应脚本兜底清空。
  - `clean_api` 递归清理阅读接口 JSON 中的广告、推广（含 `adv`、`sponsor`、`promoted`、`brand` / `commercial` / `marketing` / 原生 / 联盟 / 信息流广告及 `ad_pos` / `ad_click` / `ad_report` 埋点）、弹窗、短剧与 AI 互动剧（含互动视频 / 视频短剧 / AI 漫剧 `manju` / 动画短剧 / `reader_`、`page_`、`bottom_` 等前缀配置键，以及抖音 / 红果 / 番茄 / 西瓜等跨端短剧入口和 `tooltip` / 红包 / 抽奖 / 福利 / 角标入口）弹窗 / 卡片 / 气泡 / 浮球 / 胶囊 / 启动器 / 入口按钮 / 组件 / 导航标签 / 小窗 / 悬浮窗 / 画中画入口 / 挂件 / 任务奖励入口、前缀短剧开关及动态开关、推荐 / 同作者 / 更多书籍、横幅、页脚 / 吸底 / 底栏 / 导航栏广告、浮球 / 胶囊 / 按钮广告、下载 / 打开 App 引导条与深链底栏、福利活动、页间 / 翻页插屏、全屏广告及元数据与动态开关（含 `ad_expose` / `ad_log` / `ad_tracking` / `ad_request_id` / `ad_click_id` 等广告埋点与追踪字段、`brand_card` / `brand_float` / `brand_btn` / `brand_tab` / `brand_splash` / `brand_interstitial` / `brand_task` / `brand_icon` / `brand_sticker` / `brand_capsule` / `brand_bubble` / `brand_toast` / `brand_notice` / `brand_badge` / `brand_tag` / `brand_label` 等品牌推广复合字段、电商 / 联盟 / 原生 / 信息流多形态推广（`commerce_nav`、`commerce_welfare`、`commerce_red_packet`、`commerce_recommend`、`ecommerce_welfare`、`ecommerce_activity`、`ecommerce_sticker`、`shop_banner`、`mall_welfare`、`goods_red_packet`、`product_guide`、`native_welfare`、`native_splash`、`union_task`、`pangle_sticker`、`gromore_task`、`infoflow`、`information_flow`、`flow_card`、`stream_card`、`business_card`、`business_nav`、`tooltip_banner`、`task_banner`、`mission_ad`、`lottery_banner`、`red_packet_ad`、`splash_banner`、`launch_banner`、`side_badge`、`corner_ball`、`sticker_ad`、`notice_popup`、`badge_banner`、`icon_ad`、`tag_banner`、`label_ad`、`task_ball`、`shop_ball`、`download_ball`）、`guide_bar` / `guide_tab` / `download_entry` / `app_download_bar` / `open_app_tab` / `open_url_guide` / `jump_app_tab` / `deep_link_guide` / `scheme_entry` / `mini_program_card` 等下载 App / 跳转引导与深链弹窗、`drama_nav` / `drama_tooltip` / `drama_welfare` / `drama_red_packet` / `drama_pendant` / `drama_sticker` / `drama_drawer` / `drama_promo_*` 与 `short_drama_*` / `short_play_*` / `mini_drama_*` / `video_drama_*` 等裸短剧推广字段，以及 AI 互动剧 / 漫剧导航 / 中心 / 蒙层 / 插屏 / 开屏 / 留存 / 互动字段、广告曝光 / 点击 / 关闭 / 播放 / 加载 / 渲染 / 重试 / 竞价与请求耗时统计（`ad_click_time`、`ad_expose_count`、`ad_play_duration`、`ad_load_count`、`ad_impression_count`、`ad_render_time`、`ad_retry_count`、`ad_show_duration`、`ad_ecpm`、`ad_bid_price` 等））；支持嵌套、空壳、根对象 / 根数组（含长章节）及下划线 / camelCase / 连字符 / 复数变体，并识别 `bottom`/`footer` 路径与 `reader_config` / `reader_setting` / `book_config` / `read_setting` / `config` / `settings` 配置接口，或响应内出现 `nav_bar_banner` 等底部配置键；跳过登录 / 鉴权主机、路径、查询参数、非 2xx 响应，保留含登录提示的弹窗与条目及登录敏感键。
- 开关：`empty_ad_sdk`（开）、`clean_api`（开）、`popup_clean`（开）、`drama_clean`（开）、`reader_clean`（开）、`debug`（关）。
- `[Mitm]` 覆盖穿山甲根域通配、`ads0/1/2/4-normal.zijieapi.com`（`ads3/5`、`minigame3/5` 由上游精确规则与本地 `-hl/-lf/-lq` 子域规则拒绝）、`pglstatp` 广告域、`ad-sign.byteimg.com`、`ad.zijieapi.com`、`ib.snssdk.com`，以及 7 个阅读主机（`api5-normal-{sinfonlinea,sinfonlineb,sinfonlinec,sinfnormal,lf,lq}.fqnovel.com` + `reading.snssdk.com`）。本地 `[Rule]` 另封 `-reading-ad.qznovelvod.com`、`-ad-sign` / `mgsdk-sign` / `luckycat` / `orange-sign` 素材域、`httpdns.bytedance.com` / `httpdns.volces.com` 与 `ad.zijieapi.com` / `ib.snssdk.com` / `reading.snssdk.com` 的 QUIC。
- 注意：`[Mitm]` 始终解密上述主机且不受开关影响；章节空白 / 转圈时先关 `clean_api`，仍异常需移除对应主机或停用插件。上游 `security.snssdk.com,REJECT` 等全局规则可能影响登录或其他字节系 App；底栏「福利」为原生控件，只能清空福利页。

</details>

<details>
<summary><strong>扫描全能王解锁 · CamScanner</strong></summary>

- `CamScanner.js` 本地维护，正文变化自动升 `VERSION` 并刷新 `#!date`；仅匹配 `query_property`、`queryProperty`、`getPrivilegeItem`、`profile`（大小写不敏感、兼容末尾斜杠）。
- 改写末尾权益接口并合并 `item`、保留服务端额外条目；`profile` 仅在 `data` / `data.ar_property` 含 `psnl_vip_property` 时合并；非目标路径、非 2xx / 非 JSON、登录 / 注册 / 鉴权路径段或查询参数直接放行，不处理支付 / 订单。

</details>

<details>
<summary><strong>今日水印相机去广告 · Watermark</strong></summary>

- 拦截 `pglstatp-toutiao.com` / `pglstatp-sdk-toutiao.com`（含 `-b`）与穿山甲素材、`ad-sign.byteimg.com` 图片及 `-ad.douyinvod.com` 视频；`[Rule]` 先拦 QUIC 再拦域名，`[Rewrite]` 覆盖 `api.sogaha.cn/ssp/ad`、穿山甲投放接口与 `*.pangle.cn` 素材路径，`[Mitm]` 覆盖 9 个穿山甲 API 主机。
- 素材规则按域名全局生效，可能误伤同 CDN 的其他 App。

</details>

<details>
<summary><strong>淘宝去广告（合并版） · Taobao</strong></summary>

- 由 `Sources/Core/taobao.py` 合并 kelee 模板 `https://kelee.one/Tool/Loon/Lpx/Taobao_remove_ads.lpx`（RuCu6）与 `xingjiu29/Taobao` 的 `Taobao.plugin`；模板头部除 `#!date` 外保持不变，`#!date` 取模板与上游插件 / 三个脚本最新提交时间中的较晚者（北京时间）。
- 模板优先：规则按身份去重并跳过冲突项，重写去重并跳过模板脚本已处理的冲突项，脚本按整行去重；保留模板脚本与本地 `REJECT` 规则，追加 xingjiu29 的 `[Argument]`、非冲突规则 / 重写 / 脚本与去重后的 `[Mitm]` 主机。
- xingjiu29 的 8 条脚本地址重写为本仓 `Taobao.js`、`TaobaoBadge.js`、`TaobaoGlobal.js` 并同步上游原文、清理旧 `Taobao*.js`。

</details>

## 规则

文件头 `# Policy:` 为策略名，与 Loon / Mihomo 策略组同名；`.lcf` 的 `[Remote Rule]` 用 `policy=` 指定，`FINAL` 走兜底策略。

| 策略 | 分类 |
| --- | --- |
| DIRECT | Lan、Speedtest、Download、AppleCDN、AppleCN、AppleService、MicrosoftCDN、Microsoft、DownloadCDN、China、Direct；GeoCN（额外文件） |
| AI专用策略 | AppleIntelligence、AI |
| 美国优选 | AppleMedia、Instagram、Facebook、TikTok、YouTube、Netflix、Disney、HBOMax、PrimeVideo、Spotify、PayPal、StreamUS |
| 香港优选 | Game、StreamHK |
| 英国优选 | StreamEU |
| 日本优选 | StreamJP |
| 韩国优选 | StreamKR |
| 新国优选 | StreamSG、Crypto |
| 台湾优选 | StreamTW |
| 兜底策略 | APNs、Google、Twitter、Reddit、Telegram、Emby、Porn、GitHub、Notion、StreamOther、CDN、Global |

`.cn` 默认由 `China` 兜底（Apple 域名先命中 `AppleCN`），两者均为 DIRECT；`Global` / `CDN` 排除 `.cn`，`Global` 不含 `GEOIP,CN`。`GeoCN` 是第 46 个文件，不计入 45 个分类。

### 规则顺序

分类规则自包含，在 Loon `[Remote Rule]` / Mihomo `rules` 中按「具体优先、宽泛兜底」排列（Loon 优先级：本地 > 插件 > 订阅）：

```text
Lan → Speedtest → Download → AppleIntelligence → APNs → AppleMedia → AppleCDN → AppleCN → AppleService
→ StreamEU → StreamSG → Crypto → Game → MicrosoftCDN → AI → YouTube → GitHub → Notion → Telegram
→ Instagram → Facebook → Twitter → Reddit → TikTok → StreamJP → StreamKR → StreamHK → StreamTW → StreamUS
→ Netflix → Disney → HBOMax → PrimeVideo → Spotify → Microsoft → Emby → Porn
→ DownloadCDN → China → PayPal → Direct → Google → StreamOther → CDN → GeoCN → Global
```

- `Download` 在 `AppleIntelligence` 前，避免下载域被宽后缀截走；`APNs` 在 `AppleIntelligence` 后、Apple 直连分类前；`DownloadCDN` 后置，避免对象存储父域反吞子域。
- `China` 在 `PayPal` / `Google` 前，`Direct` 在 `PayPal` 后；`Microsoft` 在流媒体后，让 `edgesuite.net` 子域先命中。

<details>
<summary><strong>构建与维护细节</strong>：设计约定 · 跨区归属 · 上游抓取</summary>

### 设计约定

- **先去重再裁剪**：单文件内先按规则身份去重，再删被更宽规则完全覆盖的条目（父后缀 > 子后缀 / 精确域名，关键词 > 域名，大网段 > 小网段，`X,no-resolve` 让 `X`）；选项不同不合并，条数记入 `pruned`。
- **自包含**：去重、裁剪与 `exclude` 只在单文件内比较，不引用 `RULE-SET` / `SUB-RULE`；跨分类撞域刻意保留，靠加载顺序决胜。域名规则排在 IP 前，域名转 punycode，两平台剔除各自不支持的类型（Mihomo 无 `USER-AGENT` / `URL-REGEX`，Loon 无 `DOMAIN-REGEX`）。
- **审计与自动修复**：来源空正文、解析 0 条、大分类缩水过半记入 `warnings`（`--strict` 失败）。工作流先以 `--ignore-auto-exclude` 生成原始基线并审计，再由 `repair` 全量对账 `auto-exclude.yaml`：跨分类精确重复按旧 `Dist` 判定归属，`banned` / `region-tld` / `global-drop` / 非法规则值按精确规则排除，无法解析的行或本地 curated 冲突保持失败。

### 跨区归属

`exclude` 支持 `DOMAIN-SUFFIX,x`、`DOMAIN-KEYWORD,x`、`USER-AGENT,TVer-Release*` 等，按 `kind` 匹配；更宽的 exclude 不必重复列。

- `StreamUS` 清日本 Hulu / TVer、香港 Now TV / EncoreTVB、HBO、Asia Fox；`HBOMax` 只留美国 HBO；`StreamSG` 是 HBO Asia 唯一 owner；`StreamHK` / `StreamTW` 留本地服务；`StreamKR` 补 TVING、Wavve、Watcha、Coupang Play、AfreecaTV。
- `TikTok` 排除 ByteDance 主站与国内 CDN；`AI` 排除共享 SaaS（保留 `anthropic.auth0.com`）；`Crypto` 排除 `qcloud.com`、`myqcloud.com`、`appsflyer.com`；`Disney` 清营销 / 分析域；`Game` / `Microsoft` 排除 `helpshift.com`。
- `AppleIntelligence` 覆盖 PCC 入口（`gspe1-ssl.ls.apple.com`、`mask*.icloud.com`、`mask.apple-dns.net`、`issuer/ropes/app.apple.com`、`cp4.cloudflare.com` 等）；`APNs` 仅用本地 curated 列表接管 `push.apple.com`、`push-apple.com.akadns.net` 与 5 个官方推送网段；`Google` / `PrimeVideo` / `PayPal` 的 `.cn` 域归 `China / DIRECT`（`paypal.com`、`paypal.hk`、`paypal.jp` 等仍归 `PayPal`）。
- 全局 `drop` 排除 Sukka 自检域名与 1 条被上游误当域名的 PAC 路径。

### 上游与抓取

上游包括 `rule.kelee.one`（含 `REGION_SPLITTER.lsr`）、`Moli-X/Tool`、`Repcz/Tool`、`blackmatrix7/ios_rule_script`、`SukkaW/ruleset.skk.moe`（GitLab 原文，失败切 `ruleset.skk.moe`）、`fmz200/wool_scripts`、`v2fly/domain-list-community`、`byx020119/Shadowrocket-Siri`、`Kianuni/AppleFlow`。UA 为 `clash.meta`，GitHub raw 超时切 jsDelivr / ghproxy，镜像记入 `.cache/http/*.json`；同一构建内按 URL 复用成功或失败结果并并发抓取。

</details>

## 本地开发

Python 3.10+（CI 使用 3.12），在仓库根目录执行：

```powershell
python -m pip install -e Sources/Packaging

python -m unittest discover -s Sources/Tests -v   # 全量测试（有 Node 时另跑脚本语法与行为测试）
python -m Sources.Core                             # 抓取上游并重建 Dist/
python -m Sources.Core --check                     # 只校验，不写文件（仍抓上游）
python -m Sources.Core --offline --check           # 缓存完整时离线校验
python -m Sources.Core.audit --dist Dist --strict  # 审计规则；致命问题退出 1
python -m Sources.Core.readme_counts --check      # 校验 README 条数与文件数（去掉 --check 刷新）
```

| 参数 | 作用 |
| --- | --- |
| `--check` | 对比 `Dist/`；缺失、差异或多出的旧文件都报错并退出 1（兼容 CRLF） |
| `--offline` | 只读 `.cache/http`；缓存缺源或解析为空时拒绝覆盖 `Dist/`，退出 2 |
| `--strict` | 任一 warning（来源跳过、缓存过期、解析 0 条、缩水）即退出 2；写入模式下文件已写完 |
| `--ignore-auto-exclude` | 不加载 `auto-exclude.yaml`，生成供 `repair` 对账的原始规则基线 |
| `--verbose` / `--config` / `--out` | 打印抓取细节；换配置文件 / 输出目录 |

自定义配置中的相对路径以配置文件所在目录为基准；仓库内 `Sources/Config/*.yaml` 仍以仓库根目录为基准。

<details>
<summary><strong>插件镜像</strong>：同步命令 · 生成器 · 换 owner</summary>

- hub 的 275 个插件默认原样镜像；`DragonRead_remove_ads.lpx`、`Taobao_remove_ads.lpx` 由生成器整合（`LOCAL_OVERRIDES`），`JDPure` / `CamScanner` / `Watermark` 在 `LOCAL_PLUGINS`，hub 不覆盖。`hub-manifest.json` 记 hub 清单；`manifest.json` 记 `hub_manifest` 指针与 `jdpure` / `dragonread` / `taobao` / `local` 条目（失败时含 `*_error`），哈希 / 体积按实际文件计算。
- `JDPure` 从 `Hey-sayiwanna/Surge-Modules` 重建并抓取引用 JS；`DragonRead` 从 `kelee.one` 重建并上游优先合并；`Taobao` 从 `kelee.one` 模板与 `xingjiu29/Taobao` 模板合并并同步三个脚本。`DragonReadPure.js` / `CamScanner.js` 清单另记 `version` 与 `body_sha256`。
- 重建失败保留旧镜像并记 warning；本仓库 raw `script-path` 必须存在。hub 列表或正文使用过期缓存时保留快照并返回非零。`--skip-hub` 跳过 hub 拉取但仍刷新本地插件与生成器，且不因旧快照 `stale` / `errors` 失败；`--skip-jdpure` / `--skip-dragonread` / `--skip-taobao` 跳过对应重建。

```powershell
python -m Sources.Core.plugins --base-url https://raw.githubusercontent.com/{owner}/ShuntRules/main --hub-json Plugins/hub-manifest.json
```

- `--base-url` 重写 JDPure 图标及 JDPure / DragonRead / Taobao 本地脚本地址（默认 `DEFAULT_BASE_URL`）；`--hub-json` 在 hub 列表拉取失败、格式无效、为空或条目缺 URL 时回退本地快照。
- **换 owner / fork**：改 README 示例的 `{owner}` 与 `Sources/Core/plugins.py` 的 `DEFAULT_BASE_URL`；同步 `Loon` 仓库 `Loon.lcf` 的规则 / 图标 / 插件地址、`Mihomo-Subscription.yaml` 的规则与策略组图标地址及两份 README 的仓库链接；再改 `CamScanner_unlock.lpx` / `Watermark_remove_ads.lpx` 的 `#!homepage`、`#!icon`、`#!author`（JDPure、DragonRead、Taobao 的脚本地址由 `--base-url` 生成），最后重跑完整插件同步刷新清单。

</details>

## 目录结构

```text
.cache/http/                  上游缓存（gitignored）
Dist/                         Loon/*.lsr、Mihomo/*.yaml（各 46 个）、manifest.json
Icons/{App,Policy}/*.png      插件 / 策略图标（由本地插件 #!icon、Loon.lcf 与 Mihomo 策略组引用）
Plugins/                      hub 镜像、本地插件、Scripts/、manifest
Sources/                      Core/、Config/{sources,auto-exclude}.yaml、Tests/、Packaging/
```

## 自动化

`.github/workflows/sync.yml` 每天 UTC 03:17（北京时间 11:17）运行，可手动触发，超时 40 分钟，仅需 `contents: write`：

1. 安装依赖、恢复 / 保存 `.cache/http`，运行 `Sources/Tests` 全量测试。
2. 备份旧 `Dist/`，以 `--ignore-auto-exclude --out "$RUNNER_TEMP/raw-dist"` 构建原始基线并输出 `audit --strict --json` 报告；`repair` 对照旧 `Dist` 全量对账 `auto-exclude.yaml`，再正常重建并以 `--strict` 复核；`Sources.Core.readme_counts` 刷新 README 条数与文件数。
3. 镜像 hub 插件并重建 JDPure、DragonRead、Taobao（含 `Plugins/Scripts/Taobao*.js`）；插件重建失败只告警并保留旧镜像。
4. `git add Dist Plugins Sources/Config/auto-exclude.yaml README.md`，提交信息 `chore: sync rules and plugins`；无变化不提交，推送前 `git pull --rebase`。

## 常见问题

| 现象 | 排查 |
| --- | --- |
| Loon 里还是旧版 / 脚本 404 | 删除插件重新导入；确认 raw 链接可访问、`#!date` 已更新 |
| 京东页面转圈、加载不出来 | `[Rule]` 拒绝规则必须是 `REJECT-NO-DROP`；检查 MitM 证书是否安装 |
| 番茄章节空白 / 一直转圈 / 广告位卡加载 | 先关 `clean_api`；广告位仍异常再关 `empty_ad_sdk`；仍异常移除 7 个阅读接口主机、`ad.zijieapi.com` / `ib.snssdk.com` 或停用插件 |
| 番茄仍有活动 / 更新窗、底部「推荐短剧」或页面间插页 / 底部 Banner 广告 | 确认 `empty_ad_sdk`、`clean_api`、`popup_clean`、`drama_clean`、`reader_clean` 均开启且 `[Mitm]` 含 `ad.zijieapi.com`、`ib.snssdk.com`、`reading.snssdk.com` 与 6 个 fqnovel 阅读主机；仍出现时抓包确认新增域名 / 路径 |
| Apple 智能不可用 / 一直「正在准备」 | `AppleIntelligence` 须在 `AppleService` 前加载，`gspe1-ssl` / `mask*` 走 AI 策略；节点需美国出口 |
| 扫描全能王没解锁 / 水印插件误伤 | 扫描：抓包确认三个接口仍匹配、脚本 URL 可访问；水印：注释 `pglstatp-*` / `ad-sign` / `douyinvod` 素材规则或停用插件 |

## 维护边界

| 要改什么 | 改哪里 | 验证 |
| --- | --- | --- |
| 分类规则、顺序、exclude、增删分类 | `Sources/Config/sources.yaml` | 重建 + `--check` + `audit --strict`（排查加 `--deep`），核对 `order` 与引用数 |
| 自动排除表 | `Sources/Config/auto-exclude.yaml`（`Sources.Core.repair` 维护） | 重建 + `audit --strict` |
| 抓取、解析、构建、审计逻辑 | `Sources/Core/*.py` | `python -m unittest discover -s Sources/Tests -v` |
| JDPure 补丁 / 标题 / 脚本版本 | `Sources/Core/jdpure.py` | `test_jdpure` + `plugins --skip-hub` |
| DragonRead 上游合并 / 本地整合段 | `Sources/Core/dragonread.py`、`Plugins/Scripts/DragonReadPure.js` | `test_dragonread` + `plugins --skip-hub`（正文变化自动递增 `VERSION`） |
| 淘宝模板合并 / 上游补充规则 | `Sources/Core/taobao.py` | `test_taobao` + `plugins --skip-hub`（自动刷新日期与三个脚本） |
| 扫描 / 水印插件、本地脚本与插件文件改名 | `Plugins/CamScanner_unlock.lpx`、`Plugins/Watermark_remove_ads.lpx` 与 `Plugins/Scripts/DragonReadPure.js` / `CamScanner.js`；改名同步 `plugins.py` 的 `LOCAL_PLUGINS` / `LOCAL_OVERRIDES` | `test_plugins` + `test_plugin_scripts`（含脚本行为 / `node --check`）+ 客户端重新导入 |
| 插件清单 | 自动生成 | 不手改 `Plugins/*manifest.json` |

`sources.yaml` 键名按白名单校验，拼错直接报错；provider 的 `{name}` 模板、来源名与 `order` 项在加载时校验类型与格式；`Dist/manifest.json` 的 `sources` 对 `v2ray_zip` 来源记录实际 `entry`。生成物见[插件](#插件)说明；`CamScanner_unlock.lpx`、`Watermark_remove_ads.lpx` 与 `DragonReadPure.js` / `CamScanner.js` 等本地维护文件需与 `LOCAL_PLUGINS` / `LOCAL_OVERRIDES` / 生成器常量对齐。`sha256` 按 LF 字节计算。

## 声明

规则和插件均来自公开上游，仅供个人学习与自用；请遵守各上游作者的许可和所在地法律，不要售卖或商业分发。插件版权归各上游作者所有。
