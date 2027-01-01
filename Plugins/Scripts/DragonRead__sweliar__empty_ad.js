/*
 * 番茄小说 / 红果短剧 — 广告接口空列表响应脚本（Loon）
 *
 * 在 http-request 阶段直接返回结构合规的空列表 JSON（HTTP 200），
 * 让阅读器 SDK 走正常的 "list empty" 分支，避免硬 REJECT 触发
 * defaultAd 离线假广告页 / 空白占位卡或客户端报错重试。
 */

const EMPTY_BODY = JSON.stringify({
  code: 0,
  err_no: 0,
  message: "success",
  msg: "success",
  data: {
    ad_data: [],
    ad_items: [],
    list: [],
    creatives: [],
    ads: []
  },
  ads: [],
  data_list: []
});

$done({
  response: {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    },
    body: EMPTY_BODY
  }
});
