<div align="center">

# ShuntRules

**Loon / Mihomo 规则聚合与去广告插件**

234 个上游来源 · 45 个分类 + `GeoCN` · 每日自动同步 · 6 个本地插件同仓

![Loon](https://img.shields.io/badge/Loon-.lsr-1f6feb?style=flat-square)
![Mihomo](https://img.shields.io/badge/Mihomo-.yaml-30a46c?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square)

[快速开始](#快速开始) · [插件](#插件) · [规则](#规则) · [本地开发](#本地开发) · [常见问题](#常见问题)

</div>

## 快速开始

把 `{owner}` 换成 GitHub 账号、`{分类}` 换成分类名（如 `AI`）：

| 产物 | 订阅 / 引用地址 | 规模 |
| --- | --- | ---: |
| Loon | `https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/Loon/{分类}.lsr` | 57,559 条 / 46 个文件 |
| Mihomo | `https://raw.githubusercontent.com/{owner}/ShuntRules/main/Dist/Mihomo/{分类}.yaml` | 57,434 条 / 46 个文件 |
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
| 淘宝去广告（合并版） | `Taobao_remove_ads.lpx` | `Taobao.js` |
| AppleFlow Siri AI 分流 | `AppleFlow-SiriAI-CHA.lpx` | 无（纯规则） |

- 脚本走 raw 主链接，不附带 `?v=` 版本参数；仍显示旧版时删除插件重新导入。
- `DragonReadPure.js` / `CamScanner.js` 正文变化自动递增 `VERSION` 并刷新 `#!date`；`JDPure.js` 的 `VERSION` 跟随上游；淘宝脚本按上游原文同步、不注入 `VERSION`，插件 `#!date` 取模板与上游最新提交时间中的较晚者。
- `Dist/`、`Plugins/*manifest.json`、hub 镜像、`JDPure.lpx` / `JDPure.js`、`DragonRead_remove_ads.lpx`、`Taobao_remove_ads.lpx`、`AppleFlow-SiriAI-CHA.lpx`、`Plugins/Scripts/Taobao.js` 均为生成物，勿手改；上游移除的旧 `Taobao*.js` 会自动清理；重建失败保留旧镜像并记 `*_error`，规则照常提交。插件不改 App 本体，接口变更后可能失效。

### 插件说明

- 全部 `Plugins/*.lpx` 的 `#!author` 统一为 `名字[链接]`，多作者用 `, ` 分隔；同步与构建时自动规范化。`JDPure` 使用其 GitHub 仓库链接；上游未提供主页的作者统一回退 `https://hub.kelee.one`。

<details>
<summary><strong>京东去广告 · JDPure</strong></summary>

- 由 `Sources/Core/jdpure.py` 从上游 `JDPure.plugin` 重建并镜像脚本，`#!desc` 沿用上游；保留「我的工具」一排，`keep_tools` 等补丁上游优先、只补本地缺失项。
- 开关在京东「我的 → 设置 → 去广告设置」；`[Rule]` 拒绝必须用 `REJECT-NO-DROP`，`REJECT` 会被 Loon 升级为 `REJECT-DROP` 导致转圈。

</details>

<details>
<summary><strong>番茄小说去广告 · DragonRead</strong></summary>

- 由 `Sources/Core/dragonread.py` 以上游优先方式合并：`[Rule]`、`[Argument]`、`[Script]`、`[Mitm]` 保留上游项与顺序并追加本地缺失项；头部除 `#!author` 追加 `Anonymous[https://github.com/Anonymousnl]`、`#!date` 由构建刷新外均沿用上游。
- `DragonReadPure.js`：
  - 请求空包：穿山甲 / 巨量聚合、`ads*-normal.zijieapi.com`、`pglstatp-*toutiao*.com`、`ad-sign.byteimg.com` 广告请求回 200 空包；`ad.zijieapi.com` / `ib.snssdk.com` 的 `/api/ad` 预加载与阅读流 / 底部 Banner / 开屏 / 联盟广告（排除激励视频 `inspire` / `incentive`），以及 `reading.snssdk.com` 与 `api*-normal*.fqnovel.com` 的章末卡 / 横幅 / 推广 / 打开 App / 深链引导接口回空列表 JSON。新增支持 17 个裸广告位 / 容器路径段（`app_download` / `app_jump` / `bottom_banner` / `top_banner` / `sticky_banner` / `footer_banner` / `header_banner` / `side_banner` / `corner_banner` / `floating_banner` / `float_banner` / `popup_banner` / `lock_screen` / `exit_screen` / `open_screen` / `launch_screen` / `splash_screen`），保留 `app_redirect` 与 `splash-screenshot` / `*_config` 等普通路径边界。同时兼容路径分隔符连字符 / camelCase / 无分隔符变体（如 `lock-screen` / `lockScreen` / `lockscreen`、`appDownload`、`searchLinkedInAd` / `large-image-linked-in-ad` / `nativeGdtAdPopup` 等）及平台别名下划线（`linked_in` / `tik_tok` 等），保留 `app_redirect` / `appRedirect` / `splashScreenshot` / `lockScreenConfig` / `notificationLinkedIn` 等普通路径与配置边界。新增支持 <类别>_<组件> 组合路径段的连字符 / camelCase / 无分隔符变体（如下载 / 打开 App / 引导 / 阅读 / 商城 / 任务 / 福利 / 签到 / 红包 / 会员 / 金币 / 抽奖 / 游戏中心等类别搭配 banner / popup / dialog / modal / float / bar / entry / tab / page / mask / task / welfare / native / video 等组件，如 shopPopup / downloadAppCard / openAppPopup / guideFloat / taskBanner / mallWelfare / welfarePage / miAdsNative）及反向 <广告位>_popup_<平台> 组合（如 exitScreenPopupTikTok / notificationPopupLinkedIn / searchPopupAdMob / exitScreenPopupLinkedInAd），并保护 catalogList / commentList / productCard / sideButton / downloadUrl 等普通列表与卡片路径。新增支持多词类别（book_mall / live_stream / half_screen / insert_screen / brand / commercial / commerce / ecommerce / marketing / info_flow / native / union / pangle / gromore 等）与按钮类路径（welfare_button / reward_button / coin_button / sign_button / checkin_button / shop_button / product_button / gold_coin_button 等）的连字符 / camelCase / 无分隔符变体，并支持 bottom / footer 前缀的 guide_bar / guide_entry / guide_button / task_button / splash_ad 等组合，保持 sideButton / downloadButton / shareButton / feedback_button / bottomButton 等普通按钮与 productCard 等卡片路径不命中。同步补齐阅读页推广 URL 中平台别名连字符 / 下划线变体及平台+ads 复合别名（如 post-xiaomi-ads-ad / live-youku-ads-ad / meta-ads-ad-slider / top-banner-honor-ads-ad / top-banner-douyin-ads-ad / zalo-ads-guide / dou_yin-ads-guide / post-linked_in-ads-ad），脚本固定与扩展 URL 正则、Loon 规则正则保持一致，并清理弹窗格式正则中的空分支。
  - 接口净化：`clean_api` 递归清理阅读接口 JSON 中的广告、推广、弹窗、短剧 / AI 互动剧、下载引导、福利活动、统计埋点与动态开关；识别 `bottom` / `footer` 路径及阅读配置接口；跳过登录 / 鉴权主机、路径、查询参数与非 2xx 响应，保留登录提示条目和敏感键。新增兼容 camelCase 驼峰平台品牌名归一化（`searchLinkedInAd` / `showSearchTikTokAd` / `backAdLinkedIn` / `popupBannerLinkedIn` / `searchAdMobAd` / `searchInMobiAd` / `searchByteDanceAd` / `searchChartBoostAd` / `searchHarmonyOSAd` / `searchMoPubAd` 等），并将反向弹窗开关（`notification_popup_linkedin_show` / `notificationPopupLinkedInShow` 等）纳入登录提示保护，保留登录引导弹窗开关。广告条目识别同时检查 `ad` / `ads` / `adv` / `advs` / `advert` / `adverts` / `advertisement` / `advertisements` 字段，避免主字段为空时漏删次字段广告条目。新增对阅读页 / 推广 URL 路径做分隔符与平台别名归一化，并同步接入请求秒空、响应清理与阅读页上下文判定。
  - 分类开关：`popup_clean`、`drama_clean`、`reader_clean` 分别控制弹窗 / 开屏、短剧推荐、阅读页广告与推荐流清理；覆盖优量汇 / 快手 / 百度 / Sigmob / Mintegral / AppLovin MAX / LevelPlay / Unity Ads / Vungle / InMobi / Chartboost / IronSource / AdMob / Pangle / GroMore / TopOn / Meta / 华为 / 小米 / 360 / 搜狐 / 网易 / 微博 / 阿里妈妈 / Pangolin / Kwai / TaurusX / 有道 / 美图 / Mobgi / 鸿蒙 / TT / Meta Audience Network / Facebook Audience Network / TikTok / LinkedIn / Pinterest / Reddit / 抖音 / Soul / 知乎 / 哔哩哔哩 / 爱奇艺 / 优酷 / 芒果 TV / TapTap 等第三方广告平台与聚合的字段、类型、开关，并覆盖图片 / 大图 / Reels / Shorts / feed_video / out_stream / in_line / guess / immersive / drawer / floating / banner_native / banner_image / banner_text / Express / 混合 / 轮播 / 信息流视频 / 贴片 / 开屏图片 / 图文样式 / 宫格组图 / 腰封与底栏 / 试玩 / 原生视频 / 动态 / 模板 / 全屏视频 / 全屏图片 / 横屏视频 / 竖屏视频 / 原生横幅 / 横幅视频 / 信息流横幅 / 奖励视频等广告格式、广告配置与加载生命周期元数据键（含 `ad_param` / `ad_metadata` / `ad_response` / `ad_result` / `ad_policy` / `ad_error_*` / `ad_daily_*` / `ad_template_id` / `ad_network_name` / `ad_platform` / `ad_sdk_version` / `ad_cache_key` / `ad_error_detail` / `ad_cpc` / `ad_floor_price` / `ad_limit` 等及 camelCase 形态）、数字与字符串标量广告字段清理（保留登录提示值）、华为 / 荣耀 / OPPO / vivo / 小米 / 三星 / Meta / Facebook / Google / Amazon / Yandex / Snapchat / Twitter / LINE / Kakao / Naver / Zalo / 倍孜 / 腾讯等平台短别名，以及 `page/`、连字符、`*_popup_modal`、裸格式广告路径与多平台组合路径变体，并覆盖 49 个复合广告位 / 格式 token（`app_download` / `bottom_banner` / `lock_screen` / `exit_ad` / `back_ad` / `hot_ad` 等，含 `ads` 复数）及 `<基础位>_<平台>_ad` 反向组合路径（`search_linkedin_ad` / `linkedin_exit_ad` 等，`splash-screenshot` 等普通路径不命中）；信息流广告卡片字段 `feed_card_ad` / 开关 `feedCardAdEnable` 同步清理并保留 `feed_card` / `feed_card_config`，config / settings / switch 配置路径不命中阅读页推广秒空，新增支持视频横幅 / 图片横幅 / 原生卡片 / 抽屉视频格式与平台组合及裸格式广告路径，补齐 59 项广告元数据键（如 `ad_size` / `ad_width` / `ad_height` / `ad_status` / `ad_state` / `ad_debug` / `ad_token` / `ad_nonce` / `ad_template` / `ad_network` / `ad_sdk` / `ad_geo` / `ad_country` / `ad_city` / `ad_language` / `ad_orientation` / `ad_device` / `ad_model` / `ad_brand` / `ad_maker` / `ad_sdk_name` / `ad_fill_rate` / `ad_cost` / `ad_revenue` / `ad_ctr` / `ad_cvr` / `ad_expire_at` / `ad_raw` / `ad_extra_json` / `ad_media_id` / `ad_publisher_id` / `ad_user_id` / `ad_device_id` / `ad_idfa` / `ad_oaid` / `ad_ip` / `ad_ua` 等及 camelCase 形态）、加载生命周期开关（`load` / `loading` / `preload` / `preloading`）与视频横幅 / 图片横幅 / 原生卡片 / 抽屉视频格式弹窗组合，新增支持文字链 / 大图 / 小图 / 单图 / 三图 / 多图 / GIF / 试玩 / 原生视频 / 竖屏 / 横屏视频 / 横屏 / 竖屏 / 应用安装 / 深链 / 动态 / 模板格式与 short 单数形态、text_link / short 弹窗与路径（如 large_image_popup / linkedin_text_link_popup / short_ad / linkedin_short_ad / short_popup / short_ad_popup 等），补齐 ad_ 前缀及平台正反序组合（如 ad_large_image / ad_linkedin_large_image_enable / ad_large_image_linkedin 等，保留 config / settings / switch 配置键），并补充 148 项广告元数据键（如 ad_latitude / ad_longitude / ad_cpm_rate / ad_bid_amount / ad_budget / ad_cta / ad_skip_enable / ad_refresh_time / ad_response_code 等及 camelCase 形态）；新增支持平台+ad+格式组合的对象、开关、弹窗字段与阅读页路径（如 linkedin_ad_large_image / show_linkedin_ad_text_link / linkedin_ad_native_popup / large_image_linkedin_ad_popup / linkedin_ad_native_popup_enable / large_image_linkedin_ad / linkedin_ad_large_image_popup 等），并补充 159 项广告元数据键（如 ad_auto_close / ad_daily_limit / ad_frequency_limit / ad_gender / ad_cost_type / ad_pkg_name / ad_quality_score 等及 camelCase 形态）；新增支持 49 个广告位 / 广告格式复合 token（`app_download` / `bottom_banner` / `lock_screen` / `exit_ad` / `back_ad` / `hot_ad` 等，含 `ads` 复数与裸 `*_ad` / `*_ad_enable` 开关）、`<基础位>_<平台>_ad` 反向后缀对象与开关（`search_linkedin_ad` / `show_search_linkedin_ad` / `search_linkedin_ad_enable` 等）及对应 URL 路径，并保留 `splash-screenshot` 等普通路径边界保护；弹窗扩充 115 个平台 token 与 25 个类别词（共 140 项），支持平台 + 弹窗类别与 `<类别>_popup_<平台>` 反向形式（`notification_popup_linkedin` / `linkedin_ad_notification_popup` / `exit_popup_meta` / `search_popup_tiktok` 等）及对应开关。并新增支持 17 个裸广告位路径、驼峰平台品牌归一化与反向弹窗登录保护；平台弹窗开关（如 `linkedinPopupShow` / `popup_linkedin_native_show`）按 `clean_api` / `reader_clean` 既有广告开关规则清理，并受登录弹窗全局保护。新增支持 mrec / medium_rectangle / offerwall / companion / interscroller / native_display / shoppable / shopping / inpage / outpage / loading_splash / rewarded_modal / safe_area 广告格式与位置、promotion_info / promotion_obj 对象字段、ad_skip / ad_times / ad_charge_info / ad_count_down / ad_clickable / ad_ext_json 等元数据、popupMrecLinkedin / showPopupMrecLinkedin / popupMrecLinkedinShow 等 <弹窗>_<格式>_<平台> 与平台+格式组合对象 / 开关、平台+格式标量开关（保留 ad_count 与普通 promotions / promotion_card / promotion_module / book_promotion 数据）、弹窗标量开关及 enable / display / displayed / visible / active / allowed / available / loaded 状态字符串清理。本次新增登录语义键整棵子树保护（`login_popup` / `login_*` 等不清理内部广告字段，数组条目直接含登录字段同样跳过）与数字 `1` 弹窗 / 广告开关清理（保留 `popup_count` / `popup_interval` / `popup_cooldown` / `popup_wait` / `popup_limit` / `ad_count` 等计数与计时元数据），并补充页面位 / 搜索原生 / 返回重进 / 权限弹窗等广告位与弹窗类别（`home_page_ad` / `detail_page_ad` / `profile_page_banner` / `search_native` / `return_ad` / `reopen_ad` / `reenter_ad` / `reentry_ad` / `permission_popup` / `teen_mode_popup` / `activity_center_popup` / `popup_interstitial` / `popup_interstitial_ad` 等）。本次同步修复上述页面位 / 搜索原生 / 返回重进等新增 token 的 URL 路径匹配（含连字符 / camelCase 与 `_<平台>_ad` 变体），补齐 `article_ad` 与 Loon `[Script]` 请求 / 响应静态触发正则，并保持登录 / 配置 / switch 边界不命中。完整名单与行为见插件 `[Argument]` 说明。 本次补充泛化 `ad_*` 状态开关（`ad_response_status` / `ad_close_switch` / `ad_sdk_enable` / `is_show_ad` / `ad_banner_show_status` 等）、`banner_ad*` 对象与开关、标量广告字段翻转及非阅读上下文阅读接口的格式对象 / 开关清理（仍受 `reader_clean` / `popup_clean` 控制），并补齐 `ad_load_interval` / `ad_request_interval` 等生命周期元数据；本次阅读上下文新增通用 `ad_*` / `ads_*` 广告容器对象清理（如 `adTaskInfo` / `adBrandInfo` / `ad_response_info` / `adDownloadInfo` / `adCouponInfo` / `adShowConfig` 等，受 `reader_clean` 与 `popup_clean` / `drama_clean` 隔离，保留广告平台 `*_config` 配置与登录 / 账号敏感键及登录提示对象）、`ad_*` 精确元数据在阅读上下文的优先级修正（`adStatus` / `ad_state` / `adLoadStatus` / `adRefreshEnable` 等改为删除而非翻转）、计时 / 延迟 / 优先级 / 索引元数据（`adInitTimeout` / `adFillTimeout` / `adInitInterval` / `ad_load_delay` / `ad_show_priority` 等）及广告就绪 / 加载状态开关（`ad_showable` / `ad_loadable` / `ad_renderable` / `ad_initialized` / `ad_requesting` / `ad_loading` / `ad_success` 等）；本次继续补齐阅读上下文广告时间 / 重试 / 对齐元数据（如 `adInitTime` / `adCallbackTime` / `adElapsedTime` / `adDurationMs` / `adTimeoutMs` / `adMaxRetry` / `adKey` / `adPlacementId` / `adScene` / `adChannel` / `adLastShowTime` / `adFirstShowTime` / `adSkipCount` / `adDuration` / `adTimeStamp` / `adFailed` / `adStale` 等）、展示与加载事件状态（`adCanLoad` / `adHasCache` / `adShowNow` / `adRendered` / `adShown` / `adRequested` / `adImpressed` / `adClicked` / `adWatched` / `adStarted` / `adCompleted` / `adFinished` / `adDisplaying` / `adPlaying` / `adShowing` / `adDone` / `adOk` / `adCached` 等）以及 `adReports` / `adStats` / `adRecords` / `adSnapshots` / `adCollections` / `adNodes` / `adQueues` / `adTables` / `adModels` / `adDescriptors` / `adMessages` / `adAnalytics` / `adTelemetry` / `adDiagnostics` / `adLifecycle` / `adPerformance` 等广告容器变体，以及 `adDisplayCount` / `adCreateTimestamp` / `adLoadFinish` / `adIsRendering` / `adHasPlayed` / `adNeedPreload` / `adRequestFailed` / `adShowError` / `adExpireTime` / `adLastLoaded` / `adFirstLoaded` / `adCacheDuration` / `adViewDuration` 等复合计数 / 时间 / 生命周期 / 失败标志（零值与 false 元数据一并删除），并将同类元数据 / 容器 / 开关覆盖扩展到 ads / adv / advert / advertisement 前缀（如 `adsTimeoutMs` / `advInitTime` / `advertCanLoad` / `adInsights` / `adAudit` / `adBenchmarks` / `adServing` / `adManager`），新增覆盖点击 / 播放 / 请求 / 响应 / 曝光 / 超时等计数与时间、失败 / 错误标志、广告基础设施对象（如 `adsClickCount` / `advRequestTime` / `adsLoadFailed` / `adProvider` / `adRouter` / `adContext`）及平台前缀对象（如 `tencentAdManager` / `gdtAdService` / `pangleAdProvider`），并保持负向语义键（`adClosed` / `adDisabled` / `requestAdEnabled` / `adCount`）、平台配置与登录提示保护；新增覆盖拉取耗时 / 请求次数 / 无填充 / eCPM / 请求与追踪 ID / 广告位 / 场景 / 分组 / 素材 ID、请求 / 跳过 / 播放进度、失败码 / 状态信息 / 加载展示来源类型 / 更新时间 / 重试与展示点击加载刷新播放次数及时间戳、标题 / 副标题 / 描述 / 按钮与关闭文案、图标 / 图片 / Logo / 视频 / 落地页 / 深链 / 应用包名与应用下载链接等元数据，广告加载器 / 监听器 / 回调 / 渲染器 / 日志与上报器 / 观察者 / 中介与编排器 / 注册表 / 构建与驱动 / 工作线程 / 执行器 / 委托 / 解析与选择器 / 竞价器及事件总线 / 状态机 / 钩子 / 链接器 / 表面等基础设施容器，以及穿山甲简称 csj 平台前缀对象（如 csjAdManager / gdtAdLoader / pangleAdListener），并保持普通字段、负向语义键、平台配置与登录提示保护；同时为 6 个 api5 阅读主机补上 QUIC 回落规则，避免 HTTP/3 绕过脚本解密。本次继续补充广告描述 / 文案 / 按钮 / 关闭图标 / 封面与素材图 / 点击与曝光追踪 / 上报 / 落地页 / 跳转 / 深链 / 应用图标与下载信息 / 开发者与隐私权限 / 曝光点击事件等素材和归因元数据，结果 / 状态 / ID 与错误详情字段，各类加载 / 填充 / 请求 / 展示 / 点击 / 渲染 / 播放 / 完成 / 关闭 / 跳转 / 下载 / 转化 / 曝光成功次数、失败与错误计数及成功率 / 原因等 239 项名称（元数据名单增至 973 项），补充广告事件总线 adBus / adsBus 等容器及平台尾缀 bus，新增 `AD_PLATFORM_CONFIG_GUARD_KEY` 统一保护 `csjAdConfig` / `csjBannerConfig` / `csjNativeConfig` / `gdtAdConfig` / `ksAdConfig` / `pangleAdConfig` 等平台配置键（仍清理 `csjAdConfigManager` 等管理器容器与 `adConfig`），并将 `csj` 平台别名同步到全部固定 URL / 提示正则与 Loon `[Script]` 静态触发规则，使 `/reading/reader/csj`、`/csj_banner`、`/csj_native_ad`、`/csj-native-popup-modal` 等路径与 `gdt` 同规则覆盖，保留 `*_config` / 登录参数路径边界。本次继续补齐 18 类广告动作（填充 / 请求 / 展示 / 点击 / 渲染 / 播放 / 完成 / 关闭 / 跳转 / 下载 / 转化 / 曝光 / 展示曝光 / 埋点 / 上报 / 事件 / 预加载 / 拉取）的成功 / 失败 / 错误计数、成功率 / 失败率 / 错误率、失败与错误码 / 消息 / 原因共 164 项生命周期指标，以及素材名称 / 落地页 / 深链 / 应用方案 / 下载 / 转化 / 跳转 / 填充 / 事件数值与轨迹 / 上报 / 埋点标识等 54 项归因元数据（新增合计 218 项，元数据名单增至 1191 项）；修复平台弹窗 / 开屏 / 插屏 / 浮层配置键（如 `csjPopupConfig` / `gdtSplashSettings` / `ksInterstitialConfig` / `csjFloatConfig`）被弹窗对象规则误删的问题，并将配置 / 开关边界正则中的 `switches?` 修正为 `switches`，准确保护平台 `*Config` / `*Settings` / `*Switches` 配置键并保留 `*Switch` 开关清理语义。
- 开关：`empty_ad_sdk`（开）、`clean_api`（开）、`popup_clean`（开）、`drama_clean`（开）、`reader_clean`（开）、`debug`（关）。
- `[Mitm]` 覆盖穿山甲根域通配、`ads0/1/2/4-normal.zijieapi.com`（`ads3/5`、`minigame3/5` 由上游精确规则与本地 `-hl/-lf/-lq` 子域规则拒绝）、`pglstatp` 广告域、`ad-sign.byteimg.com`、`ad.zijieapi.com`、`ib.snssdk.com`，以及 7 个阅读主机（`api5-normal-{sinfonlinea,sinfonlineb,sinfonlinec,sinfnormal,lf,lq}.fqnovel.com` + `reading.snssdk.com`）。本地 `[Rule]` 另封 `-reading-ad.qznovelvod.com`、`-ad-sign` / `mgsdk-sign` / `luckycat` / `orange-sign` 素材域、`httpdns.bytedance.com` / `httpdns.volces.com` 与 `ad.zijieapi.com` / `ib.snssdk.com` / `reading.snssdk.com` 及 6 个 api5 阅读主机（`api5-normal-{sinfonlinea,sinfonlineb,sinfonlinec,sinfnormal,lf,lq}.fqnovel.com`）的 QUIC。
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

- 由 `Sources/Core/taobao.py` 合并 kelee 模板 `https://hub.kelee.one/plugins/Taobao_remove_ads.lpx`（RuCu6）与 `xingjiu29/Taobao` 的 `Taobao.plugin`；模板头部除 `#!author` 追加 xingjiu29 上游作者（带仓库链接）、`#!date` 刷新外保持不变，`#!date` 取模板与上游插件 / 上游脚本最新提交时间中的较晚者（北京时间）。
- 模板优先：规则按身份去重并跳过冲突项，重写去重并跳过模板脚本已处理的冲突项，脚本按整行去重；保留模板脚本与本地 `REJECT` 规则，追加 xingjiu29 的 `[Argument]`、非冲突规则 / 重写 / 脚本与去重后的 `[Mitm]` 主机。
- xingjiu29 的脚本地址重写为本仓 `Taobao.js` 并同步上游原文；上游已合并为单一脚本，构建时会自动清理不再引用的旧 `Taobao*.js`。

</details>

<details>
<summary><strong>AppleFlow Siri AI 分流 · AppleFlow</strong></summary>

- 由 `Sources/Core/appleflow.py` 从上游 `AppleFlow-SiriAI-CHA.sgmodule` 转换为 Loon `.lpx`：头部按可莉插件顺序（`name` / `desc` / `openUrl` / `author` / `tag` / `system` / `system_version` / `loon_version` / `homepage` / `icon` / `date`），`#!author` 沿用上游 `Kianuni`，`{{{Policy}}}` 占位统一转为 Loon 插件规则 `PROXY`。
- 仅面向非大陆简体普通话 Siri（繁体台湾 / 英文）或仅改 `RegionCode=LL` 保留 CH/A 后缀的场景；导入后在 Loon 插件配置页「策略选择」绑定支持 UDP/QUIC 的低延迟美国策略组或节点。大陆简体普通话 Siri 请改用上游标准版 `AppleFlow-Full.sgmodule`，且不要同时启用官方 `AppleFlow.plugin`。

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

上游包括 `rule.kelee.one`、`kelee.one` 的 `REGION_SPLITTER.lsr`、`Moli-X/Tool`、`Repcz/Tool`、`blackmatrix7/ios_rule_script`、`SukkaW/ruleset.skk.moe`（GitLab 原文，失败切 `ruleset.skk.moe`）、`fmz200/wool_scripts`、`v2fly/domain-list-community`、`byx020119/Shadowrocket-Siri`、`Kianuni/AppleFlow`。UA 为 `clash.meta`，GitHub raw 超时切 jsDelivr / ghproxy，镜像记入 `.cache/http/*.json`；同一构建内按 URL 复用成功或失败结果并并发抓取。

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

- hub 的 275 个插件默认原样镜像；`DragonRead_remove_ads.lpx`、`Taobao_remove_ads.lpx` 由生成器整合（`LOCAL_OVERRIDES`），`AppleFlow-SiriAI-CHA.lpx` 由 `Sources/Core/appleflow.py` 从上游 sgmodule 转换（`GENERATED_PLUGINS`），`JDPure` / `CamScanner` / `Watermark` 在 `LOCAL_PLUGINS`，hub 不覆盖。`hub-manifest.json` 记 hub 清单；`manifest.json` 记 `hub_manifest` 指针与 `jdpure` / `dragonread` / `taobao` / `appleflow` / `local` 条目（失败时含 `*_error`），哈希 / 体积按实际文件计算。
- `JDPure` 从 `Hey-sayiwanna/Surge-Modules` 重建并抓取引用 JS；`DragonRead` 从 `hub.kelee.one/plugins/` 重建并上游优先合并；`Taobao` 从 `hub.kelee.one/plugins/` 模板与 `xingjiu29/Taobao` 模板合并并同步上游引用脚本；`AppleFlow` 从 `Kianuni/AppleFlow` 的 `AppleFlow-SiriAI-CHA.sgmodule` 转换为 Loon `.lpx`（头部顺序与格式参照可莉插件）。插件与规则拉取均保留 `clash.meta` UA，兼容可莉服务器后续的 Cloudflare 检测。`DragonReadPure.js` / `CamScanner.js` 清单另记 `version` 与 `body_sha256`。
- 重建失败保留旧镜像并记 warning；本仓库 raw `script-path` 必须存在。hub 列表或正文使用过期缓存时保留快照并返回非零。`--skip-hub` 跳过 hub 拉取但仍刷新本地插件与生成器，且不因旧快照 `stale` / `errors` 失败；`--skip-jdpure` / `--skip-dragonread` / `--skip-taobao` / `--skip-appleflow` 跳过对应重建。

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
3. 镜像 hub 插件并重建 JDPure、DragonRead、Taobao（同步上游脚本并清理旧 `Taobao*.js`）与 AppleFlow；插件重建失败只告警并保留旧镜像。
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
| 淘宝模板合并 / 上游补充规则 | `Sources/Core/taobao.py` | `test_taobao` + `plugins --skip-hub`（自动刷新日期与上游脚本） |
| AppleFlow 上游转换 / 头部顺序 | `Sources/Core/appleflow.py` | `test_appleflow` + `plugins --skip-hub` |
| 扫描 / 水印插件、本地脚本与插件文件改名 | `Plugins/CamScanner_unlock.lpx`、`Plugins/Watermark_remove_ads.lpx` 与 `Plugins/Scripts/DragonReadPure.js` / `CamScanner.js`；改名同步 `plugins.py` 的 `LOCAL_PLUGINS` / `LOCAL_OVERRIDES` | `test_plugins` + `test_plugin_scripts`（含脚本行为 / `node --check`）+ 客户端重新导入 |
| 插件清单 | 自动生成 | 不手改 `Plugins/*manifest.json` |

`sources.yaml` 键名按白名单校验，拼错直接报错；provider 的 `{name}` 模板、来源名与 `order` 项在加载时校验类型与格式；`Dist/manifest.json` 的 `sources` 对 `v2ray_zip` 来源记录实际 `entry`。生成物见[插件](#插件)说明；`CamScanner_unlock.lpx`、`Watermark_remove_ads.lpx` 与 `DragonReadPure.js` / `CamScanner.js` 等本地维护文件需与 `LOCAL_PLUGINS` / `LOCAL_OVERRIDES` / 生成器常量对齐。`sha256` 按 LF 字节计算。

## 声明

规则和插件均来自公开上游，仅供个人学习与自用；请遵守各上游作者的许可和所在地法律，不要售卖或商业分发。插件版权归各上游作者所有。
