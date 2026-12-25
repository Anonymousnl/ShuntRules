VERSION = "v140";
(function () {
function dragonreadpure() {
  const url = ((typeof $response !== "undefined" && $response && $response.url) || (typeof $request !== "undefined" && $request && $request.url) || "");
  const IS_LOON = typeof $loon !== "undefined";
  const IS_QX = !IS_LOON && (typeof $task !== "undefined" || (typeof $prefs !== "undefined" && typeof $persistentStore === "undefined"));
  const echo = (status, headers, body) => IS_QX
    ? $done({ status: "HTTP/1.1 " + status + " OK", headers: headers, body: body })
    : $done({ response: { status: status, headers: headers, body: body } });
  const args = { empty_ad_sdk: 1, clean_api: 1, popup_clean: 1, drama_clean: 1, reader_clean: 1, debug: 0 };
  const ARG_ALIAS = {
    "广告请求本地秒空": "empty_ad_sdk", empty_ad_sdk: "empty_ad_sdk",
    "净化阅读接口（进阶）": "clean_api", "净化阅读接口(进阶)": "clean_api",
    "净化阅读接口": "clean_api", clean_api: "clean_api",
    "弹窗净化": "popup_clean", popup_clean: "popup_clean",
    "短剧推荐净化": "drama_clean", drama_clean: "drama_clean",
    "阅读页广告推广净化": "reader_clean", "阅读页广告净化": "reader_clean",
    "阅读页推广净化": "reader_clean", reader_clean: "reader_clean",
    "调试日志": "debug", debug: "debug"
  };
  const applyArg = (k, v) => {
    const key = ARG_ALIAS[k];
    if (!key || v === undefined || v === null || v === "") return;
    if (typeof v === "boolean") { args[key] = v ? 1 : 0; return; }
    const s = String(v).trim().toLowerCase();
    if (!s || s.indexOf("{{{") === 0) return;
    args[key] = (s === "true" || s === "1" || s === "yes") ? 1 : 0;
  };
  const ARG_ORDER = ["empty_ad_sdk", "clean_api", "popup_clean", "drama_clean", "reader_clean", "debug"];
  if (typeof $argument !== "undefined" && Array.isArray($argument)) {
    $argument.forEach((v, i) => { if (ARG_ORDER[i]) applyArg(ARG_ORDER[i], v); });
  } else if (typeof $argument === "object" && $argument !== null) {
    for (const k of Object.keys($argument)) applyArg(k, $argument[k]);
  } else if (typeof $argument === "string" && $argument) {
    const t = $argument.trim();
    if (t.charAt(0) === "{") {
      try { const o = JSON.parse(t); for (const k of Object.keys(o)) applyArg(k, o[k]); } catch (_) {}
    } else if (t.charAt(0) === "[") {
      try {
        const list = JSON.parse(t);
        if (Array.isArray(list)) list.forEach((v, i) => { if (ARG_ORDER[i]) applyArg(ARG_ORDER[i], v); });
      } catch (_) {}
    } else {
      for (const pair of t.split("&")) {
        const i = pair.indexOf("=");
        if (i <= 0) continue;
        let k = pair.slice(0, i), v = pair.slice(i + 1);
        try { k = decodeURIComponent(k); v = decodeURIComponent(v); } catch (_) {}
        applyArg(k, v);
      }
    }
  }
  const log = (msg) => { if (!args.debug) return; try { console.log("[DragonReadPure " + VERSION + "] " + msg); } catch (_) {} };
  const hostOf = (u) => { const m = /^https?:\/\/([^\/?#]+)/i.exec(u || ""); return m ? m[1].toLowerCase().split(":")[0] : ""; };
  const pathOf = (u) => String(u || "").replace(/^https?:\/\/[^\/?#]+/i, "").split("#")[0].split("?")[0];
  const AUTH_PATH_RE = /(?:^|\/)(?:[a-z0-9_-]*(?:login|logout|signout|signin|signup|register|password|passport|oauth|captcha|sso|verify|vcode|sms[-_]?code|token|session|account|security|authorization|authorize|authentication|authenticate|auth(?!or))[a-z0-9_-]*|auth(?:[_-][a-z0-9_-]*)?|authorize(?:[_-][a-z0-9_-]*)?)(?:\/|$)/i;
  const AUTH_QUERY_KEY_RE = /^(?:login_url|login_type|login_scene|login_status|login_info|login_required|login_prompt|login_token|is_login|is_need_login|is_need_auth|need_login|must_login|one_key_login|need_auth|auth_type|auth_url|auth_info|auth_token|authorization|passport_info|passport_url|sso_url|verify_type|verify_code|verify_url|captcha_url|sms_code|vcode|login|passport|sso|captcha|verify|auth)$/i;
  const AUTH_HOST_RE = /(?:^|\.)(?:[a-z0-9-]*(?:passport|login|signin|auth|sso|account|security|captcha|verify)[a-z0-9-]*)(?:\.|$)/i;
  const READING_PATH_RE = /^\/(?:reading|bookapi|reader|api)\//i;
  const READER_URL_PATH_RE = /^\/(?:reading\/(?:reader|commerceapi|bookapi)|reader)\/[^?#]*(?:bottom|footer|page[_-]?end|end[_-]?page|chapter(?:[_-]|\/)end|reader[_-]?(?:config|setting)|reading[_-]?(?:config|setting)|book[_-]?(?:config|setting)|read[_-]?(?:config|setting)|page[_-]?(?:config|setting)|(?:^|[\/_-])(?:brands?|commerce|ecommerce|commercial|marketing|market|native|union|pangle|gromore|business|info[_-]?flow|information[_-]?flow|promo|promos|promotion|promotions|flow|stream|download|app_download|open_app|open_url|app_open|deep[_-]?link|deeplink|scheme|jump_app|launch_app|guide|mini[_-]?program|end|(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|popups?|dialogs?|modals?|floats?|entries|entry|modules?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|guides?))(?:\/|$|[-_]))[^?#]*|^\/(?:reading\/(?:reader|commerceapi|bookapi)|reader)\/(?:brands?|commerce|ecommerce|commercial|marketing|market|native|union|pangle|gromore|business|info[_-]?flow|information[_-]?flow|promo|promos|promotion|promotions|flow|stream|download|app_download|open_app|open_url|app_open|deep[_-]?link|deeplink|scheme|jump_app|launch_app|guide|mini[_-]?program|end|(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|popups?|dialogs?|modals?|floats?|entries|entry|modules?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|guides?))(?:[\/?#_-]|$)|^\/(?:reading\/(?:reader|commerceapi|bookapi)|reader)\/(?:[^?#]*\/)?(?:config|configs|setting|settings)(?:[\/?#]|$)/i;
  const AD_SDK_HOST = /^(?:(?:[a-z0-9-]+\.)?pangolin-sdk-toutiao(?:-b)?\d*\.com|(?:[a-z0-9-]+\.)?ads\d+-normal[a-z0-9-]*\.zijieapi\.com)$/i;
  const AD_DOMAIN_HOST = /^(?:(?:[a-z0-9-]+\.)?pglstatp-(?:sdk-)?toutiao(?:-b)?\.com|ad-sign\.byteimg\.com)$/i;
  const EMPTY_AD_JSON = JSON.stringify({
    code: 0, err_no: 0, errNo: 0, status_code: 0, statusCode: 0, message: "success", msg: "success",
    data: { ad_data: [], adData: [], ad_items: [], adItems: [], list: [], creatives: [], ads: [], banner_list: [], bannerList: [], recommend_list: [], recommendList: [], has_more: false, hasMore: false },
    ads: [], data_list: [], dataList: []
  });
  const FEED_AD_URL_RE = /^https?:\/\/(?:ad\.zijieapi\.com(?::\d+)?\/api\/ad(?:\/(?!(?:[^\/?#]*\/)*(?:inspire|incentive)(?:[\/?#_-]|$))[^?#]*|(?=[?#]|$))|ib\.snssdk\.com(?::\d+)?\/api\/ad(?:\/(?!(?:[^\/?#]*\/)*(?:inspire|incentive)(?:[\/?#_-]|$))[^?#]*|(?=[?#]|$)))/i;
  const READING_PROMO_URL_RE = /^https?:\/\/(?:reading\.snssdk\.com|api\d+-normal[a-z0-9-]*\.fqnovel\.com)(?::\d+)?\/reading\/(?:commerceapi\/(?:(?:ad|ads|adv|advs)(?:\/|\?|$)|(?:page(?:[_-]|\/)?)?(?:brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|promo|promos|promotion|promotions)(?:[_-]|\/)?(?:ad|ads|adv|advs|banner|banners|card|cards|popup|popups|dialog|dialogs|modal|modals|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|commercial|marketing|float|floats|entry|entries|module|modules|guide|guides|tooltip|tooltips|tab|tabs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|activities|activity|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tasks?|missions?|sign|checkin|check_in|splash(?:es)?|interstitials?|recommend(?:ation)?s?)(?:[_-]?(?:info|data|config|detail|extra|list|items?|ids?|pos|show|enable|status|flag|switch))*(?:\/|\?|$)|(?:download(?:_app)?_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|app_download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|book_download_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?)|open_app_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|open_url_(?:bars?|cards?|banners?|buttons?|btn|popups?|guides?|entries?|entry|floats?|modules?|tabs?|masks?|nav|navbars?)|app_open_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|deep[_-]?link_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|deeplink_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|scheme_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|jump_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|launch_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|app_(?:jump|redirect|launch)_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|mini_?program_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?|centers?|masks?)|reader_(?:guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?)|guides?|downloads?)|promo(?:tion)?_popup|(?:page(?:[_-]|\/))?(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|popups?|dialogs?|modals?|floats?|entries|entry|modules?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|guides?)|(?:info[_-]?flow|infoflow|information[_-]?flow))(?:\/|\?|$)|(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|banner|banners|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|(?:brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|promo|promos|promotion|promotions)(?:[_-]|\/)?(?:ad|ads|adv|advs|banner|banners|card|cards|popup|popups|dialog|dialogs|modal|modals|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|commercial|marketing|float|floats|entry|entries|module|modules|guide|guides|tooltip|tooltips|tab|tabs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|activities|activity|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tasks?|missions?|sign|checkin|check_in|splash(?:es)?|interstitials?|recommend(?:ation)?s?)(?:[_-]?(?:info|data|config|detail|extra|list|items?|ids?|pos|show|enable|status|flag|switch))*)\/(?:(?:(?:page(?:[_-]|\/)?|chapter(?:[_-]|\/)?)?(?:bottom|footer)|page[_-]?end|end[_-]?page|end|cover|catalog|comment))(?:\/|\?|$)|chapter(?:[_-]|\/)?end\/(?:resource|resources|recommend|recommendation|banner|banners|ad|ads|adv|advs|promo|promotion|sponsor|promoted|card|cards|module|modules|list|feed|slot|unit|float|floats|entry|entries|guide|guides|tooltip|tooltips|popup|popups|dialog|dialogs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|drama|manju|ai[_-]?manju|ai[_-]?drama|short[_-]?drama|short[_-]?play|(?:brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|promo|promos|promotion|promotions)(?:[_-]|\/)?(?:ad|ads|adv|advs|banner|banners|card|cards|popup|popups|dialog|dialogs|modal|modals|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|commercial|marketing|float|floats|entry|entries|module|modules|guide|guides|tooltip|tooltips|tab|tabs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|activities|activity|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tasks?|missions?|sign|checkin|check_in|splash(?:es)?|interstitials?|recommend(?:ation)?s?)(?:[_-]?(?:info|data|config|detail|extra|list|items?|ids?|pos|show|enable|status|flag|switch))*)|(?:(?:(?:page(?:[_-]|\/)?|chapter(?:[_-]|\/)?)?(?:bottom|footer)|page[_-]?end|end[_-]?page|end|cover|catalog|comment))(?:(?:\/|[_ -])?(?:bar|toolbar|dock|sticky|anchor))?(?:\/|[_ -])?(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|banner|banners|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|recommend|recommendation|card|cards|module|modules|resource|resources|list|feed|lastpage|commercial|marketing|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|(?:brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|promo|promos|promotion|promotions)(?:[_-]|\/)?(?:ad|ads|adv|advs|banner|banners|card|cards|popup|popups|dialog|dialogs|modal|modals|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|commercial|marketing|float|floats|entry|entries|module|modules|guide|guides|tooltip|tooltips|tab|tabs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|activities|activity|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tasks?|missions?|sign|checkin|check_in|splash(?:es)?|interstitials?|recommend(?:ation)?s?)(?:[_-]?(?:info|data|config|detail|extra|list|items?|ids?|pos|show|enable|status|flag|switch))*|download(?:_(?:bars?|guides?))?|open_app|open_url|guide|guides|(?:download(?:_app)?_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|app_download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|book_download_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?)|open_app_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|open_url_(?:bars?|cards?|banners?|buttons?|btn|popups?|guides?|entries?|entry|floats?|modules?|tabs?|masks?|nav|navbars?)|app_open_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|deep[_-]?link_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|deeplink_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|scheme_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|jump_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|launch_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|app_(?:jump|redirect|launch)_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|mini_?program_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?|centers?|masks?)|reader_(?:guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?)|guides?|downloads?)|promo(?:tion)?_popup|(?:page(?:[_-]|\/))?(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|popups?|dialogs?|modals?|floats?|entries|entry|modules?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|guides?)|(?:info[_-]?flow|infoflow|information[_-]?flow)))(?:\/|\?|$))|reader\/(?:banner\/mget|recommend(?:\/|\?|$)|(?:page(?:[_-]|\/)?)?(?:brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|promo|promos|promotion|promotions)(?:[_-]|\/)?(?:ad|ads|adv|advs|banner|banners|card|cards|popup|popups|dialog|dialogs|modal|modals|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|commercial|marketing|float|floats|entry|entries|module|modules|guide|guides|tooltip|tooltips|tab|tabs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|activities|activity|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tasks?|missions?|sign|checkin|check_in|splash(?:es)?|interstitials?|recommend(?:ation)?s?)(?:[_-]?(?:info|data|config|detail|extra|list|items?|ids?|pos|show|enable|status|flag|switch))*(?:\/|\?|$)|(?:download(?:_app)?_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|app_download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|book_download_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?)|open_app_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|open_url_(?:bars?|cards?|banners?|buttons?|btn|popups?|guides?|entries?|entry|floats?|modules?|tabs?|masks?|nav|navbars?)|app_open_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|deep[_-]?link_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|deeplink_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|scheme_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|jump_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|launch_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|app_(?:jump|redirect|launch)_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|mini_?program_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?|centers?|masks?)|reader_(?:guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?)|guides?|downloads?)|promo(?:tion)?_popup|(?:page(?:[_-]|\/))?(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|popups?|dialogs?|modals?|floats?|entries|entry|modules?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|guides?)|(?:info[_-]?flow|infoflow|information[_-]?flow))(?:\/|\?|$)|(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|banner|banners|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|(?:brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|promo|promos|promotion|promotions)(?:[_-]|\/)?(?:ad|ads|adv|advs|banner|banners|card|cards|popup|popups|dialog|dialogs|modal|modals|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|commercial|marketing|float|floats|entry|entries|module|modules|guide|guides|tooltip|tooltips|tab|tabs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|activities|activity|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tasks?|missions?|sign|checkin|check_in|splash(?:es)?|interstitials?|recommend(?:ation)?s?)(?:[_-]?(?:info|data|config|detail|extra|list|items?|ids?|pos|show|enable|status|flag|switch))*)\/(?:(?:(?:page(?:[_-]|\/)?|chapter(?:[_-]|\/)?)?(?:bottom|footer)|page[_-]?end|end[_-]?page|end|cover|catalog|comment))(?:\/|\?|$)|chapter(?:[_-]|\/)?end\/(?:resource|resources|recommend|recommendation|banner|banners|ad|ads|adv|advs|promo|promotion|sponsor|promoted|card|cards|module|modules|list|feed|slot|unit|float|floats|entry|entries|guide|guides|tooltip|tooltips|popup|popups|dialog|dialogs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|drama|manju|ai[_-]?manju|ai[_-]?drama|short[_-]?drama|short[_-]?play|(?:brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|promo|promos|promotion|promotions)(?:[_-]|\/)?(?:ad|ads|adv|advs|banner|banners|card|cards|popup|popups|dialog|dialogs|modal|modals|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|commercial|marketing|float|floats|entry|entries|module|modules|guide|guides|tooltip|tooltips|tab|tabs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|activities|activity|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tasks?|missions?|sign|checkin|check_in|splash(?:es)?|interstitials?|recommend(?:ation)?s?)(?:[_-]?(?:info|data|config|detail|extra|list|items?|ids?|pos|show|enable|status|flag|switch))*)|(?:(?:(?:page(?:[_-]|\/)?|chapter(?:[_-]|\/)?)?(?:bottom|footer)|page[_-]?end|end[_-]?page|end|cover|catalog|comment))(?:(?:\/|[_ -])?(?:bar|toolbar|dock|sticky|anchor))?(?:\/|[_ -])?(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|banner|banners|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|recommend|recommendation|card|cards|module|modules|resource|resources|list|feed|lastpage|commercial|marketing|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|(?:brand|brands|commercial|commerce|ecommerce|marketing|market|native|union|pangle|gromore|(?:info[_-]?flow|infoflow|information[_-]?flow)|flow|stream|business|promo|promos|promotion|promotions)(?:[_-]|\/)?(?:ad|ads|adv|advs|banner|banners|card|cards|popup|popups|dialog|dialogs|modal|modals|promo|promos|promotion|promotions|sponsor|sponsors|sponsored|promote|promotes|promoted|commercial|marketing|float|floats|entry|entries|module|modules|guide|guides|tooltip|tooltips|tab|tabs|nav|navbar|center|mask|masks|red[_-]?packets?|lotter(?:y|ies)|welfare|corner|side|activities|activity|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tasks?|missions?|sign|checkin|check_in|splash(?:es)?|interstitials?|recommend(?:ation)?s?)(?:[_-]?(?:info|data|config|detail|extra|list|items?|ids?|pos|show|enable|status|flag|switch))*|download(?:_(?:bars?|guides?))?|open_app|open_url|guide|guides|(?:download(?:_app)?_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|app_download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|book_download_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?)|open_app_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|open_url_(?:bars?|cards?|banners?|buttons?|btn|popups?|guides?|entries?|entry|floats?|modules?|tabs?|masks?|nav|navbars?)|app_open_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|deep[_-]?link_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|deeplink_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|scheme_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|jump_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|launch_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|app_(?:jump|redirect|launch)_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|mini_?program_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?|centers?|masks?)|reader_(?:guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?)|guides?|downloads?)|promo(?:tion)?_popup|(?:page(?:[_-]|\/))?(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|popups?|dialogs?|modals?|floats?|entries|entry|modules?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|guides?)|(?:info[_-]?flow|infoflow|information[_-]?flow)))(?:\/|\?|$)|book\/(?:last[_-]?page)\/(?:recommend|recommendation|books?|list|feed)(?:\/|\?|$)))/i;
  function hasAuthQuery(u) {
    const s = String(u || "").split("#")[0];
    const qi = s.indexOf("?");
    if (qi < 0) return false;
    for (const pair of s.slice(qi + 1).split("&")) {
      let key = pair;
      const eq = pair.indexOf("=");
      if (eq >= 0) key = pair.slice(0, eq);
      if (!key) continue;
      try { key = decodeURIComponent(key); } catch (_) {}
      if (AUTH_QUERY_KEY_RE.test(key) || AUTH_QUERY_KEY_RE.test(normalizeDynamicKey(key))) return true;
    }
    return false;
  }
  function isAuthPath(u) {
    return AUTH_PATH_RE.test(pathOf(u)) || hasAuthQuery(u);
  }
  function isAdSdk(u) {
    const h = hostOf(u);
    if (!h) return false;
    const p = pathOf(u);
    if (AD_SDK_HOST.test(h) && /^\/api\/ad(?:\/|$)/i.test(p)) return true;
    if (AD_DOMAIN_HOST.test(h)) return true;
    return false;
  }
  function isReadingApi(u) {
    const h = hostOf(u);
    if (!h) return false;
    if (AUTH_HOST_RE.test(h)) return false;
    if (h !== "reading.snssdk.com" && !/(?:^|\.)fqnovel\.com$/i.test(h)) return false;
    if (isAuthPath(u)) return false;
    return READING_PATH_RE.test(pathOf(u));
  }
  const AD_OBJ_KEY = /^(?:ad|ads|adv|advs|adv_info|advInfo|adv_list|advList|adv_data|advData|adv_card|advCard|adv_banner|advBanner|ad_info|adInfo|ad_infos|adInfos|ad_info_map|adInfoMap|ad_list|adList|ad_data|adData|ad_config|adConfig|ad_setting|adSetting|ad_unit|adUnit|ad_slot|adSlot|ad_position|adPosition|ad_params|adParams|ad_meta|adMeta|ad_material|adMaterial|ad_creative|adCreative|ad_json|adJson|ad_content|adContent|ad_source|adSource|ad_banner|adBanner|banner_ad|bannerAd|insert_ad|insertAd|inter_ad|interAd|interstitial_ad|interstitialAd|page_ad|pageAd|page_turn_ad|pageTurnAd|splash_ad|splashAd|reader_ad|readerAd|footer_ad|footerAd|footer_ads|footerAds|footer_banner|footerBanner|footer_ad_banner|footerAdBanner|footer_banner_ad|footerBannerAd|page_footer_ad|pageFooterAd|page_footer_banner|pageFooterBanner|reader_footer_ad|readerFooterAd|reader_footer_banner|readerFooterBanner|reading_footer_ad|readingFooterAd|reading_footer_banner|readingFooterBanner|bottom_footer_ad|bottomFooterAd|bottom_footer_banner|bottomFooterBanner|bottom_footer_bar_ad|bottomFooterBarAd|bottom_footer_bar_banner|bottomFooterBarBanner|footer_bar_ad|footerBarAd|footer_bar_banner|footerBarBanner|bottom_native_ad|bottomNativeAd|bottom_native_banner|bottomNativeBanner|bottom_float_ad|bottomFloatAd|bottom_float_banner|bottomFloatBanner|sticky_ad|stickyAd|sticky_banner|stickyBanner|sticky_footer_ad|stickyFooterAd|sticky_footer_banner|stickyFooterBanner|bottom_sticky_ad|bottomStickyAd|bottom_sticky_banner|bottomStickyBanner|dock_ad|dockAd|dock_banner|dockBanner|bottom_dock_ad|bottomDockAd|bottom_dock_banner|bottomDockBanner|bottom_bar_ad|bottomBarAd|bottom_bar_banner|bottomBarBanner|toolbar_ad|toolbarAd|bottom_toolbar_ad|bottomToolbarAd|bottom_toolbar_banner|bottomToolbarBanner|anchor_ad|anchorAd|anchor_banner|anchorBanner|bottom_anchor_ad|bottomAnchorAd|bottom_anchor_banner|bottomAnchorBanner|video_ad|videoAd|advertisement|ad_detail|adDetail|ad_item|adItem|ad_items|adItems|ad_extra|adExtra|ad_extra_info|adExtraInfo|ad_resource|adResource|ad_card|adCard|ad_tag|adTag|ad_url|adUrl|ad_link|adLink|ad_landing|adLanding|ad_pos|adPos|ad_click|adClick|ad_callback|adCallback|ad_report|adReport|ad_track|adTrack|ad_monitor|adMonitor|ad_event|adEvent|advertisement_info|advertisementInfo|advertisement_list|advertisementList|ad_info_list|adInfoList|ad_list_info|adListInfo|ad_slot_list|adSlotList|ad_unit_list|adUnitList|ad_style_info|adStyleInfo|ad_image|adImage|ad_img|adImg|ad_pic|adPic|ad_icon|adIcon|ad_badge|adBadge|ad_label|adLabel)$/;
  const AD_SWITCH_KEY = /^(?:ad|ads|adv_switch|advSwitch|has_adv|hasAdv|is_adv|isAdv|show_adv|showAdv|adv_enable|advEnable|adv_enabled|advEnabled|adv_open|advOpen|enable_adv|enableAdv|adv_show|advShow|need_adv|needAdv|has_advs|hasAdvs|show_advs|showAdvs|advs_enable|advsEnable|advs_enabled|advsEnabled|is_advs|isAdvs|adv_visible|advVisible|adv_allowed|advAllowed|adv_available|advAvailable|adv_loaded|advLoaded|load_adv|loadAdv|preload_adv|preloadAdv|ad_switch|adSwitch|has_ad|hasAd|is_ad|isAd|show_ad|showAd|ad_enable|adEnable|ad_enabled|adEnabled|ad_open|adOpen|enable_ad|enableAd|ad_show|adShow|need_ad|needAd|has_ads|hasAds|show_ads|showAds|ads_enable|adsEnable|ads_enabled|adsEnabled|is_ads|isAds|is_advert|isAdvert|ad_visible|adVisible|ad_allowed|adAllowed|ad_switch_enable|adSwitchEnable|ad_toggle|adToggle|ads_switch|adsSwitch|ads_show|adsShow|enable_ads|enableAds|has_advert|hasAdvert|has_adverts|hasAdverts|ad_available|adAvailable|ad_loaded|adLoaded|load_ad|loadAd|preload_ad|preloadAd)$/;
  const AD_META_EXTRA_SUFFIX = "title|titles|subtitle|subtitles|sub_title|sub_titles|desc|descs|description|descriptions|button|buttons|button_text|close|close_text|close_button|close_button_text|confirm|confirm_text|confirm_button|confirm_button_text|cancel|cancel_text|cancel_button|cancel_button_text|action_text|action_button|action_button_text|app_name|app_package|package_name|package|developer_name|developer|click_area|click_type|click_mode|report_type|report_mode|landing_type|landing_mode|close_mode|mode|raw_data|risk_type|strategy|strategies|priority|priorities|weight|weights|expire|expires|expire_time|expiration|duration|durations|delay|delays|countdown|countdowns|jump|jumps|jump_type|action|actions|action_type|open_type|target|targets|target_type|price|prices|bid|bids";
  const FULLSCREEN_AD_TOKEN = "(?:(?:ad_)?(?:full_screen|fullscreen)_ads?|ad_(?:full_screen|fullscreen))";
  const FULLSCREEN_AD_KEY_RE = new RegExp("(?:" + FULLSCREEN_AD_TOKEN + ")");
  const FULLSCREEN_AD_OBJ_KEY = new RegExp("^(?:" + FULLSCREEN_AD_TOKEN + "(?:_(?:info|data|config|card|module|modules|banner|content|detail|extra|item|items|resource|resources|list|slot|unit|window|layer|box|panel|view|container|wrapper|section|zone|group|block|entry|cell|frame|pane|position|tag|label|style|trace|track|monitor|metric|event|events|placement|placements|scene|scenes|exposure|exposures|creative|creatives|type|types|index|idx|id|ids|" + AD_META_EXTRA_SUFFIX + "))*)$");
  const FULLSCREEN_AD_STATUSES = "flag|display|displayed|enabled|enable|allowed|allow|visible|switch|show|open|on|status|state|active|available|loaded|toggle|toggled|is|has|need|can|should|must|will";
  const FULLSCREEN_AD_SWITCH_KEY = new RegExp(
    "^(?:" +
    "(?:(?:is|has|need|can|should|must|will)_)?" + FULLSCREEN_AD_TOKEN + "(?:_(?:" + FULLSCREEN_AD_STATUSES + "))*(?:_(?:" + FULLSCREEN_AD_STATUSES + "))" +
    "|(?:(?:is|has|need|can|should|must|will)_)*(?:(?:show|enable|allow|display|need|open|load|preload|can|should|must|will)_)+(?:(?:is|has|need|can|should|must|will)_)*" + FULLSCREEN_AD_TOKEN + "(?:_(?:" + FULLSCREEN_AD_STATUSES + "))*" +
    "|(?:(?:is|has|need|can|should|must|will)_)+" + FULLSCREEN_AD_TOKEN + "(?:_(?:" + FULLSCREEN_AD_STATUSES + "))*" +
    ")$"
  );
  const POPUP_OBJ_KEY = /^(?:popup|pop_up|popups|popup_info|popupInfo|popup_window|popupWindow|popup_list|popupList|popup_ad|popupAd|ad_popup|adPopup|popup_config|popupConfig|popup_rule|popupRule|popup_rules|popupRules|dialog|dialogs|dialog_info|dialogInfo|dialog_window|dialogWindow|dialog_list|dialogList|dialog_config|dialogConfig|modal|modal_info|modalInfo|modal_window|modalWindow|modal_config|modalConfig|float_layer|floatLayer|float_layers|floatLayers|float_window|floatWindow|float_config|floatConfig|floating_layer|floatingLayer|activity_popup|activityPopup|activity_window|activityWindow|activity_config|activityConfig|activity_dialog|activityDialog|guide_popup|guidePopup|guide_layer|guideLayer|guide_config|guideConfig|guide_dialog|guideDialog|new_user_popup|newUserPopup|new_user_guide|newUserGuide|red_packet_popup|redPacketPopup|red_packet_dialog|redPacketDialog|welfare_popup|welfarePopup|welfare_config|welfareConfig|welfare_dialog|welfareDialog|coin_popup|coinPopup|coin_config|coinConfig|coin_dialog|coinDialog|sign_popup|signPopup|sign_dialog|signDialog|checkin_popup|checkinPopup|checkin_dialog|checkinDialog|reward_popup|rewardPopup|reward_dialog|rewardDialog|invite_popup|invitePopup|invite_dialog|inviteDialog|update_popup|updatePopup|update_dialog|updateDialog|upgrade_popup|upgradePopup|upgrade_dialog|upgradeDialog|rating_popup|ratingPopup|rating_dialog|ratingDialog|splash|splash_info|splashInfo|splash_ad|splashAd|splash_config|splashConfig|open_screen|openScreen|open_screen_ad|openScreenAd|open_screen_config|openScreenConfig|launch_ad|launchAd|launch_config|launchConfig|interstitial|interstitial_ad|interstitialAd|insert_screen|insertScreen|popup_dialog|popupDialog|dialog_box|dialogBox|dialog_data|dialogData|dialog_content|dialogContent|activity_float|activityFloat|welfare_float|welfareFloat|coin_float|coinFloat|sign_float|signFloat|invite_float|inviteFloat|popup_window_info|popupWindowInfo|dialog_popup|dialogPopup|modal_dialog|modalDialog|modal_box|modalBox|float_view|floatView|float_card|floatCard|floating_window|floatingWindow|activity_layer|activityLayer|activity_card_popup|activityCardPopup|guide_window|guideWindow|welfare_window|welfareWindow|coin_window|coinWindow|sign_window|signWindow|invite_window|inviteWindow|update_window|updateWindow|upgrade_window|upgradeWindow|rating_window|ratingWindow|splash_window|splashWindow|launch_popup|launchPopup|launch_window|launchWindow|interstitial_window|interstitialWindow|insert_window|insertWindow)$/;
  const POPUP_SWITCH_KEY = /^(?:show_popup|showPopup|popup_enable|popupEnable|enable_popup|enablePopup|popup_switch|popupSwitch|has_popup|hasPopup|need_popup|needPopup|popup_show|popupShow|popup_visible|popupVisible|show_dialog|showDialog|dialog_show|dialogShow|modal_show|modalShow|float_show|floatShow|splash_enable|splashEnable|splash_show|splashShow|open_screen_enable|openScreenEnable|open_screen_show|openScreenShow|launch_ad_enable|launchAdEnable|activity_popup_enable|activityPopupEnable|welfare_popup_enable|welfarePopupEnable|coin_popup_enable|coinPopupEnable|sign_popup_enable|signPopupEnable|update_popup_enable|updatePopupEnable|dialog_enable|dialogEnable|float_enable|floatEnable|popup_dialog_enable|popupDialogEnable|popup_toggle|popupToggle|show_modal|showModal|show_float|showFloat|show_splash|showSplash|show_open_screen|showOpenScreen|enable_dialog|enableDialog|enable_float|enableFloat|enable_splash|enableSplash|enable_launch_ad|enableLaunchAd)$/;
  const POPUP_DYNAMIC_CATS = "ad|ads|ai|aigc|ai_gc|interactive|interact|interaction|real|live|human|3d|2d|comic|drama|dramas|play|plays|playlet|playlets|short|story|stories|video|videos|movie|movies|film|films|show|shows|book|books|novel|novels|detail|details|recommend|recommendation|promo|promotion|full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|start|begin|final|between|inter|interstitial|mid|middle|break|interval|gap|separator|skip|turn|transition|flip|switch|overlay|in|inline|article|content|float|welfare|activity|invite|guide|reward|coin|sign|checkin|update|upgrade|rating|launch|open|insert|splash|nav|navbar|underbar|menu|tab|tabs|read|shelf|home|discover|feed|entry|app|apps|download|downloads|deeplink|cta|brand|brands|commercial|commerce|ecommerce|shop|mall|goods|product|marketing|market|mini_program|miniprogram|app_download|app_jump|app_redirect|app_launch|native|union|pangle|gromore|info_flow|infoflow|information_flow|business|deep_link|jump_app|scheme|flow|stream|tooltip|tooltips|tip|tips|hint|hints|reminder|reminders|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|corner|corners|side|sides|sticker|stickers|capsule|capsules|bubble|bubbles|toast|toasts|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|button|buttons";
  const POPUP_DYNAMIC_TOKENS = "popups?|pop_ups?|popovers?|dialogs?|modals?|splash(?:es)?|open_screens?|interstitials?|insert_screens?|float(?:ing)?_(?:layer|window|view|card)s?|(?:tasks?|missions?|lotter(?:y|ies)|red[_-]?packets?|sign|checkin|check_in|welfare|activities|activity|invites?|rewards?|coins?|corner|side|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tooltips?|tips?|hints?|reminders?|shop|mall|goods|product|ecommerce|commerce|native|union|pangle|gromore|drama|brand|commercial|promo)_?float(?:ing)?";
  const POPUP_DYNAMIC_SUFFIXES = "list|info|data|config|card|module|modules|window|layer|box|panel|view|container|wrapper|dialog|popup|ad|ads|banner|promo|promotion|content|detail|extra|item|items|area|section|zone|group|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|views|ball|balls|orbs|orb|capsules|capsule|bubbles|bubble|pills|pill|chips|chip|stickers|sticker|badges|badge|icons|icon|tags|tag|labels|label|buttons|button";
  const POPUP_DYNAMIC_STATUSES = "flag|displayed|display|enabled|enable|allowed|allow|visible|switch|show|open|on|status|state|active|available|loaded|toggle|toggled|is|has|need|can|should|must|will";
  const POPUP_DYNAMIC_JUDGEMENTS = "is|has|need|can|should|must|will";
  const POPUP_DYNAMIC_VERBS = "show|enable|allow|display|need|open|can|should|must|will";
  const POPUP_DYNAMIC_OBJ_KEY = new RegExp("^(?:(?:" + POPUP_DYNAMIC_CATS + ")_)*(?:" + POPUP_DYNAMIC_TOKENS + ")(?:_(?:" + POPUP_DYNAMIC_SUFFIXES + "))*$", "i");
  const POPUP_DYNAMIC_SWITCH_KEY = new RegExp(
    "^(?:" +
    "(?:(?:" + POPUP_DYNAMIC_JUDGEMENTS + ")_)?(?:(?:" + POPUP_DYNAMIC_CATS + ")_)*(?:" + POPUP_DYNAMIC_TOKENS + ")(?:_(?:" + POPUP_DYNAMIC_SUFFIXES + "|" + POPUP_DYNAMIC_STATUSES + "))*(?:_(?:" + POPUP_DYNAMIC_STATUSES + "))" +
    "|" +
    "(?:(?:" + POPUP_DYNAMIC_JUDGEMENTS + ")_)?(?:(?:" + POPUP_DYNAMIC_CATS + ")_)*(?:(?:" + POPUP_DYNAMIC_VERBS + ")_)+(?:(?:" + POPUP_DYNAMIC_CATS + ")_)*(?:" + POPUP_DYNAMIC_TOKENS + ")(?:_(?:" + POPUP_DYNAMIC_SUFFIXES + "|" + POPUP_DYNAMIC_STATUSES + "))*" +
    "|" +
    "(?:(?:" + POPUP_DYNAMIC_JUDGEMENTS + ")_)+(?:(?:" + POPUP_DYNAMIC_CATS + ")_)*(?:" + POPUP_DYNAMIC_TOKENS + ")(?:_(?:" + POPUP_DYNAMIC_SUFFIXES + "|" + POPUP_DYNAMIC_STATUSES + "))*" +
    ")$",
    "i"
  );
  const POPUP_DYNAMIC_HINT = /"(?:[a-z0-9]+[_-])*(?:popups?|pop[-_]?ups?|popovers?|dialogs?|modals?|splash(?:es)?|open[-_]?screens?|interstitials?|insert[-_]?screens?|float(?:ing)?[-_]?(?:layer|window|view|card)s?)(?:[_-][a-z0-9]+)*"|(?:tasks?|missions?|lotter(?:y|ies)|red[-_]?packets?|sign|checkin|check[-_]?in|welfare|activities|activity|invites?|rewards?|coins?|corner|side|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tooltips?|tips?|hints?|reminders?|shop|mall|goods|product|ecommerce|commerce|native|union|pangle|gromore|drama|brand|commercial|promo)[-_]?float(?:ing)?/i;
  const POPUP_DYNAMIC_CAMEL_HINT = /"(?:[A-Za-z0-9]+[-_])*[A-Za-z0-9]*(?:popups?|pop[-_]?ups?|popovers?|dialogs?|modals?|splash(?:es)?|open[-_]?screens?|interstitials?|insert[-_]?screens?|float(?:ing)?[-_]?(?:layer|window|view|card)s?)[A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*"|(?:tasks?|missions?|lotter(?:y|ies)|red[-_]?packets?|sign|checkin|check[-_]?in|welfare|activities|activity|invites?|rewards?|coins?|corner|side|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|tooltips?|tips?|hints?|reminders?|shop|mall|goods|product|ecommerce|commerce|native|union|pangle|gromore|drama|brand|commercial|promo)[-_]?float(?:ing)?/i;
  const keyAlternatives = (re) => re.source.slice(4, -2).replace(/_/g, "[-_]?");
  const normalizeDynamicKey = (k) => String(k || "")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/-/g, "_")
    .toLowerCase();
  const keyMatches = (re, k) => re.test(k) || re.test(normalizeDynamicKey(k));
  const AD_CLEAN_HINT = new RegExp('"(?:' + keyAlternatives(AD_OBJ_KEY) + "|" + keyAlternatives(AD_SWITCH_KEY) + "|" + keyAlternatives(FULLSCREEN_AD_OBJ_KEY) + "|" + keyAlternatives(FULLSCREEN_AD_SWITCH_KEY) + ')"', 'i');
  const POPUP_CLEAN_HINT = new RegExp('"(?:' + keyAlternatives(POPUP_OBJ_KEY) + "|" + keyAlternatives(POPUP_SWITCH_KEY) + ')"', 'i');
  const DRAMA_OBJ_KEY = /^(?:short_play|shortplay|short_play_info|shortPlayInfo|short_play_list|shortPlayList|short_play_data|shortPlayData|shortplay_info|shortplayInfo|shortplay_list|shortplayList|short_play_card|shortPlayCard|shortplay_card|shortplayCard|playlet|playlet_info|playletInfo|playlet_list|playletList|playlet_card|playletCard|short_drama|shortDrama|short_drama_info|shortDramaInfo|short_drama_list|shortDramaList|mini_drama|miniDrama|micro_drama|microDrama|drama|dramas|drama_info|dramaInfo|drama_list|dramaList|drama_card|dramaCard|drama_recommend|dramaRecommend|recommend_drama|recommendDrama|rec_drama|recDrama|drama_module|dramaModule|reader_promotion|readerPromotion|reading_promotion|readingPromotion|promotion|promotions|promotion_card|promotionCard|promotion_module|promotionModule|bottom_recommend|bottomRecommend|bottom_recommend_info|bottomRecommendInfo|short_play_recommend|shortPlayRecommend|short_play_recommend_list|shortPlayRecommendList|short_drama_recommend|shortDramaRecommend|drama_recommend_list|dramaRecommendList|playlet_recommend|playletRecommend|novel_short_play|novelShortPlay|novel_drama|novelDrama|short_play_list_data|shortPlayListData|short_play_cards|shortPlayCards|playlet_list_data|playletListData|short_drama_cards|shortDramaCards|drama_recommend_card|dramaRecommendCard|recommend_drama_list|recommendDramaList|rec_drama_list|recDramaList|novel_playlet|novelPlaylet|novel_short_drama|novelShortDrama)$/i;
  const DRAMA_HINT = /"(?:(?:[A-Za-z0-9]+[_-])*[A-Za-z0-9]*)?(?:(?:real|live|human|short|micro|mini|video|3d|2d)[-_]?)?(?:short[-_]?play|shortplay|playlet|short[-_]?drama|mini[-_]?drama|micro[-_]?drama|short[-_]?videos?|video[-_]?drama|(?:ai(?:[-_]?gc)?|interactive|interact|interaction)[-_]?(?:(?:ai|aigc|interactive|interact|interaction|real|live|human|short|micro|mini|video|3d|2d|comic|manhua|manga|anime|animation|cartoon)[-_]?)*(?:drama|plays?|playlets?|story|stories|theater|theatre|comic|manhua|manga|series|videos?|movies?|films?|shows?|popup|dialog|card|module|entry|entrance)|(?:drama|play|playlet|story|video)[-_]?(?:ai(?:[-_]?gc)?|interactive|interact|interaction)|manjus?|(?:ai(?:[-_]?gc)?|interactive|interact|interaction)[-_]?manjus?|manjus?[-_]?(?:ai(?:[-_]?gc)?|interactive|interact|interaction)|drama|dramas|promotion|promotions|reader[-_]?promotion|bottom[-_]?recommend|recommend[-_]?drama|drama[-_]?card|promotion[-_]?card)[A-Za-z0-9_-]*"/i;
  const DRAMA_ID_KEY = /^(?:short_?play_?id|shortplayid|playlet_?id|playletid|drama_?id|dramaid|short_?drama_?id|shortdramaid|mini_?drama_?id|minidramaid|micro_?drama_?id|microdramaid|ai_?drama_?id|aidramaid|ai_?interactive_?drama_?id|aiinteractivedramaid|ai_?play_?id|aiplayid|ai_?playlet_?id|aiplayletid|ai_?short_?play_?id|aishortplayid|ai_?short_?drama_?id|aishortdramaid|ai_?story_?id|aistoryid|aigc_?drama_?id|aigcdramaid|aigc_?short_?play_?id|aigcshortplayid|interactive_?drama_?id|interactivedramaid|interactive_?play_?id|interactiveplayid|interactive_?story_?id|interactivestoryid|drama_?ai_?id|dramaaiid|play_?ai_?id|playaiid|story_?ai_?id|storyaiid|short_?video_?id|shortvideoid|ai_?video_?id|aivideoid|aigc_?video_?id|aigcvideoid|interactive_?video_?id|interactivevideoid|ai_?short_?video_?id|aishortvideoid|video_?drama_?id|videodramaid|ai_?movie_?id|aimovieid|ai_?film_?id|aifilmid|ai_?show_?id|aishowid|ai_?manju_?id|aimanjuid|manju_?id|manjuid|manju_?drama_?id|manjudramaid|aigc_?manju_?id|aigcmanjuid|interactive_?manju_?id|interactivemanjuid)$/i;
  const DRAMA_TYPE_KEY = /^(?:type|item_?type|itemType|card_?type|cardType|template|render_?type|renderType|module_?type|moduleType|sub_?type|subType|content_?type|contentType|biz_?type|bizType|scene_?type|sceneType|element_?type|elementType|material_?type|materialType)$/i;
  const DRAMA_AI_CORE = "(?:dramas?|plays?|playlets?|short[-_ ]?plays?|shortplay|short[-_ ]?dramas?|mini[-_ ]?dramas?|micro[-_ ]?dramas?|video[-_ ]?dramas?|short[-_ ]?videos?|videos?|movies?|films?|shows?|stories|story|theaters?|theatres?|manhua|manga|manju|manjus|comics?|series)";
  const DRAMA_AI_CORE_NORM = "(?:dramas?|plays?|playlets?|short_?plays?|shortplay|short_?dramas?|mini_?dramas?|micro_?dramas?|video_?dramas?|short_?videos?|videos?|movies?|films?|shows?|stories|story|theaters?|theatres?|manhua|manga|manju|manjus|comics?|series)";
  const DRAMA_AI_QUAL = "(?:ai|aigc|interactive|interact|interaction|real|live|human|short|micro|mini|video|3d|2d|comic|manhua|manga|anime|animation|cartoon)";
  const DRAMA_AI_PREFIX_QUAL = "(?:interactive|interact|interaction|real|live|human|short|micro|mini|video|3d|2d|comic|manhua|manga|anime|animation|cartoon)";
  const DRAMA_AI_PREFIX_TOKENS = "book|novel|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|start|begin|front|ad|ads|adv|advs|promo|promotion|promote|promoted|recommend|recommendation|guide|entry|popup|float|overlay|home|discover|feed|shelf|detail|details|center|side|left|right|main|inner|landing|nav|navbar|underbar|menu|tab|tabs|sidebar|corner|ball|balls|orb|orbs|capsule|capsules|fab|fabs|button|buttons|float_ball|floating_ball|float_button|floating_button|interstitial|interstitials|insert|insert_screen|splash|launch|open_screen|exit|retain|retention|task|tasks|mission|missions|reward|rewards|coin|coins|sign|checkin|check_in|bubble|bubbles|toast|toasts|tip|tips|banner|banners|widget|widgets|card|cards|module|modules|dialog|dialogs|modal|modals|popover|popovers|sheet|sheets|drawer|drawers|window|windows|half_screen|halfscreen|full_screen|fullscreen|float_window|floating_window|mini_window|mini_player|pip|suspend|suspension|adsorb|pendant|pendants|sticker|stickers|chip|chips|pill|pills|top_right|right_top|bottom_left|left_bottom|bottom_right|right_bottom|left_top|top_left|center_right|center_left|manju|manjus|douyin|hongguo|fanqie|tomato|red_fruit|redfruit|xigua|toutiao|related|similar|external|other|third_party|cross_app|app|brand|commercial|marketing";
  const DRAMA_AI_HOST_PREFIX = "(?:(?:" + DRAMA_AI_PREFIX_TOKENS + ")_)*";
  const DRAMA_AI_AFFIX = "(?:ai(?:[-_ ]?gc)?|interactive|interact|interaction)";
  const DRAMA_AI_NORM_AFFIX = "(?:ai(?:_?gc)?|interactive|interact|interaction)";
  const DRAMA_AI_TOKEN = "(?:(?:" + DRAMA_AI_PREFIX_QUAL + "[-_ ]?)?" + DRAMA_AI_AFFIX + "[-_ ]?(?:" + DRAMA_AI_QUAL + "[-_ ]?)*" + DRAMA_AI_CORE + "|" + DRAMA_AI_CORE + "[-_ ]" + DRAMA_AI_AFFIX + "|" + DRAMA_AI_AFFIX + "[-_ ]?(?:" + DRAMA_AI_QUAL + "[-_ ]?)*(?:popups?|dialogs?|cards?|modules?|entries|entry|entrances?)|" + DRAMA_AI_AFFIX + "[-_ ]?(?:interactive|interact|interaction|real|live|human))";
  const DRAMA_AI_BASE_BODY = "(?:(?:(?:" + DRAMA_AI_PREFIX_QUAL + ")_?)?" + DRAMA_AI_NORM_AFFIX + "_?(?:" + DRAMA_AI_QUAL + "_?)*" + DRAMA_AI_CORE_NORM + "|(?:" + DRAMA_AI_CORE_NORM + ")_" + DRAMA_AI_NORM_AFFIX + "|" + DRAMA_AI_NORM_AFFIX + "_?(?:interactive|interact|interaction|real|live|human)|(?:interactive|interact|interaction)_?(?:popups?|dialogs?|cards?|modules?|entries|entry|entrances?))";
  const DRAMA_PROMO_BASE_NORM = "(?:(?:" + DRAMA_AI_HOST_PREFIX + DRAMA_AI_BASE_BODY + ")|(?:(?:" + DRAMA_AI_PREFIX_TOKENS + ")_)+(?:short_?plays?|shortplay|playlets?|short_?dramas?|mini_?dramas?|micro_?dramas?|video_?dramas?|short_?videos?|dramas?)|manjus?|dramas?_(?:ads?|banners?|cards?|popups?|dialogs?|modals?|entries|entry|tooltip|tooltips|tips?|red[-_]?packets?|redpackets?|lotter(?:y|ies)|welfare|corner|side|tabs?|nav|navbar|guides?|floats?|float_ball|buttons?|btn|bubbles?|badges?|icons?|tags?|labels?|rewards?|activities|activity|tasks?|missions?|sign|invites?|splash|launch|retain|retention|open_screens?|interstitials?|full_screen|fullscreen|masks?|centers?|widgets?|notices?|toasts?|capsules?|chips?|pills?|promos?|promotions?|sponsors?|sponsored|orb|orbs|ball|balls|fab|fabs|drawer|drawers|sheet|sheets|pendant|pendants|sticker|stickers)|(?:short_?dramas?|short_?plays?|shortplay|playlets?|mini_?dramas?|micro_?dramas?|video_?dramas?)_(?:ads?|banners?|cards?|popups?|dialogs?|modals?|entries|entry|tooltip|tooltips|tips?|red[-_]?packets?|redpackets?|lotter(?:y|ies)|welfare|corner|side|tabs?|nav|navbar|guides?|floats?|float_ball|buttons?|btn|bubbles?|badges?|icons?|tags?|labels?|rewards?|activities|activity|tasks?|missions?|sign|invites?|splash|launch|retain|retention|open_screens?|interstitials?|full_screen|fullscreen|masks?|centers?|widgets?|notices?|toasts?|capsules?|chips?|pills?|promos?|promotions?|sponsors?|sponsored|orb|orbs|ball|balls|fab|fabs|drawer|drawers|sheet|sheets|pendant|pendants|sticker|stickers))";
  const DRAMA_OBJ_SUFFIX = "list|lists|info|data|config|card|cards|module|modules|window|windows|dialog|dialogs|popup|popups|pop|pops|modal|modals|layer|layers|overlay|overlays|sheet|sheets|drawer|drawers|box|boxes|panel|panels|view|views|container|containers|wrapper|wrappers|banner|banners|promo|promos|promotion|promotions|recommend|recommendations|recommendation|content|detail|details|extra|item|items|area|section|sections|zone|zones|group|groups|element|elements|block|blocks|entry|entries|entrance|entrances|cell|cells|tile|tiles|carousel|swiper|strip|ribbon|frame|pane|notice|notices|prompt|prompts|tip|tips|toast|toasts|bubble|bubbles|widget|widgets|popover|popovers|ball|balls|orb|orbs|capsule|capsules|fab|fabs|launcher|launchers|trigger|triggers|handle|handles|nudge|nudges|snackbar|snackbars|snack_bar|snack_bars|button|buttons|pill|pills|chip|chips|sticker|stickers|pendant|pendants|tab|tabs|half_screen|halfscreen|full_screen|fullscreen|float_window|floating_window|window_float|pip|mini_window|mini_windows|mini_player|mini_players|reminder|reminders|hint|hints|shelf|rail|dock|tray|channel|band|feed|slot|unit|guide|guides|activity|activities|invite|reward|rewards|coin|coins|sign|checkin|check_in|task|tasks|mission|missions|exit|exits|dismiss|dismissed|suspend|suspended|suspension|adsorb|adsorbed|float|floating|reader|reading|page|pages|bottom|top|footer|foot|sticky|toolbar|anchor|h5|webview|web|landing_page|title|subtitle|desc|description|cover|cover_url|video|video_url|play_url|author|total_episode|episode_cnt|id|ids|type|types|status|state|flag|switch|show|enable|enabled|visible|action|actions|button|buttons|landing|landing_url|jump|jump_url|scheme|url|urls|image|images|img|icon|icon_url|badge|tag|tags|label|labels|style|styles|trace|track|event|events|exposure|creative|creatives|position|scene|index|idx|sort|rank|priority|extra_info|tooltip|tooltips|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|welfare|corner|side|left|right|nav|navbar|center|centers|mask|masks|interstitial|interstitials|splash|splashes|launch|launches|open_screen|open_screens|retain|retention|interactive|interact|interaction";
  const DRAMA_SWITCH_STATUS = "flag|displayed|display|enabled|enable|allowed|allow|visible|switch|show|open|on|status|state|active|available|loaded|toggle|toggled";
  const DRAMA_DYNAMIC_OBJ_KEY = new RegExp("^(?:" + DRAMA_PROMO_BASE_NORM + ")(?:_(?:" + DRAMA_OBJ_SUFFIX + "))*$", "i");
  const DRAMA_DYNAMIC_SWITCH_KEY = new RegExp(
    "^(?:" +
    "(?:(?:(?:is|has|need|can|should|must|will)_)?(?:" + DRAMA_PROMO_BASE_NORM + ")(?:_(?:" + DRAMA_OBJ_SUFFIX + "|" + DRAMA_SWITCH_STATUS + "))*_(?:" + DRAMA_SWITCH_STATUS + "))" +
    "|(?:(?:(?:is|has|need|can|should|must|will)_)*)(?:(?:show|enable|allow|display|need|open|load|preload|can|should|must|will)_)+(?:(?:is|has|need|can|should|must|will)_)*(?:" + DRAMA_PROMO_BASE_NORM + ")(?:_(?:" + DRAMA_OBJ_SUFFIX + "|" + DRAMA_SWITCH_STATUS + "))*" +
    "|(?:(?:is|has|need|can|should|must|will)_)+(?:" + DRAMA_PROMO_BASE_NORM + ")(?:_(?:" + DRAMA_OBJ_SUFFIX + "|" + DRAMA_SWITCH_STATUS + "))*" +
    ")$",
    "i"
  );
  const DRAMA_TYPE_VALUE = new RegExp("(?:short[-_ ]?play|shortplay|playlet|short[-_ ]?drama|mini[-_ ]?drama|micro[-_ ]?drama|drama[-_ ]?card|promotion[-_ ]?drama|short[-_ ]?videos?|video[-_ ]?drama|manjus?|" + DRAMA_AI_TOKEN + ")", "i");
  const DRAMA_AI_TYPE_RE = new RegExp("^(?:(?:" + DRAMA_AI_HOST_PREFIX + DRAMA_AI_TOKEN + ")|manjus?)(?:_[a-z0-9]+)*$", "i");
  const READER_MARK_KEY = /^(?:chapter_?id|chapter_?title|chapter_?content|chapter_?data|chapter_?info|chapter_?index|chapter_?no|chapter_?num|reader_?info|reader_?data|reader_?page|paragraphs?|paragraph_?list|page_?list|next_?chapter|pre_?chapter|prev_?chapter|book_?content|content_?html|reader_?elements|reader_?blocks|content_?elements|content_?blocks|chapter_?elements|chapter_?blocks|reader_?content|reader_?text|reader_?paragraph_?list)$/i;
  const READER_BOOK_MARK_KEY = /^(?:book_?id|book_?name)$/i;
  const READER_CONTENT_MARK_KEY = /^(?:content|content_?text|html_?content|paragraphs?)$/i;
  const READER_OBJ_KEY = /^(?:ad_pos|adPos|ad_click|adClick|ad_callback|adCallback|ad_report|adReport|adv|advs|adv_info|advInfo|adv_data|advData|adv_card|advCard|adv_banner|advBanner|bottom_adv|bottomAdv|footer_adv|footerAdv|reader_adv|readerAdv|reader_bottom_adv|readerBottomAdv|page_bottom_adv|pageBottomAdv|bottom_sponsor|bottomSponsor|reader_sponsor|readerSponsor|bottom_sponsor_card|bottomSponsorCard|bottom_promote|bottomPromote|bottom_promote_card|bottomPromoteCard|reader_promote|readerPromote|bottom_sponsored|bottomSponsored|bottom_promoted|bottomPromoted|in_page_ad|inPageAd|inline_ad|inlineAd|in_article_ad|inArticleAd|in_content_ad|inContentAd|article_ad|articleAd|content_ad|contentAd|chapter_ad|chapterAd|chapter_inner_ad|chapterInnerAd|chapter_break_ad|chapterBreakAd|chapter_separator_ad|chapterSeparatorAd|chapter_bottom_ad|chapterBottomAd|chapter_end_ad|chapterEndAd|chapter_end_banner|chapterEndBanner|end_page_ad|endPageAd|end_page_banner|endPageBanner|reader_end_ad|readerEndAd|reader_end_banner|readerEndBanner|next_page_ad|nextPageAd|next_page_banner|nextPageBanner|bottom_page_ad|bottomPageAd|bottom_page_banner|bottomPageBanner|reader_page_ad|readerPageAd|reader_inner_ad|readerInnerAd|reader_bottom_ad|readerBottomAd|reader_bottom_ads|readerBottomAds|bottom_ad|bottomAd|bottom_ads|bottomAds|bottom_ad_list|bottomAdList|bottom_ad_info|bottomAdInfo|bottom_ad_data|bottomAdData|top_ad|topAd|reader_page_bottom_ad|readerPageBottomAd|chapter_bottom_ads|chapterBottomAds|chapter_page_ad|chapterPageAd|reader_top_ad|readerTopAd|reader_top_view_ad|readerTopViewAd|top_view_ad|topViewAd|page_inner_ad|pageInnerAd|page_bottom_ad|pageBottomAd|page_bottom_banner|pageBottomBanner|bottom_ad_banner|bottomAdBanner|float_ad|floatAd|bottom_float_ad|bottomFloatAd|footer_ad|footerAd|footer_ads|footerAds|footer_banner|footerBanner|footer_ad_banner|footerAdBanner|footer_banner_ad|footerBannerAd|bottom_footer_ad|bottomFooterAd|bottom_footer_banner|bottomFooterBanner|page_footer_ad|pageFooterAd|page_footer_banner|pageFooterBanner|reader_footer_ad|readerFooterAd|reader_footer_banner|readerFooterBanner|reading_footer_ad|readingFooterAd|reading_footer_banner|readingFooterBanner|chapter_footer_ad|chapterFooterAd|chapter_footer_banner|chapterFooterBanner|end_footer_ad|endFooterAd|end_footer_banner|endFooterBanner|sticky_ad|stickyAd|sticky_banner|stickyBanner|sticky_footer_ad|stickyFooterAd|sticky_footer_banner|stickyFooterBanner|bottom_sticky_ad|bottomStickyAd|bottom_sticky_banner|bottomStickyBanner|reader_sticky_ad|readerStickyAd|reader_sticky_banner|readerStickyBanner|dock_ad|dockAd|dock_banner|dockBanner|bottom_dock_ad|bottomDockAd|bottom_dock_banner|bottomDockBanner|reader_dock_ad|readerDockAd|reader_dock_banner|readerDockBanner|bottom_bar_ad|bottomBarAd|bottom_bar_banner|bottomBarBanner|reader_bar_ad|readerBarAd|reader_bar_banner|readerBarBanner|toolbar_ad|toolbarAd|toolbar_banner|toolbarBanner|bottom_toolbar_ad|bottomToolbarAd|bottom_toolbar_banner|bottomToolbarBanner|reader_toolbar_ad|readerToolbarAd|reader_toolbar_banner|readerToolbarBanner|anchor_ad|anchorAd|anchor_banner|anchorBanner|bottom_anchor_ad|bottomAnchorAd|bottom_anchor_banner|bottomAnchorBanner|reader_anchor_ad|readerAnchorAd|reader_anchor_banner|readerAnchorBanner|middle_ad|middleAd|paragraph_ad|paragraphAd|ad_paragraph|adParagraph|ad_block|adBlock|ad_element|adElement|text_link_ad|textLinkAd|link_ad|linkAd|word_ad|wordAd|rich_text_ad|richTextAd|feed_ad|feedAd|native_ad|nativeAd|banner|banner_list|bannerList|banner_info|bannerInfo|bottom_banner_list|bottomBannerList|bottom_banner_info|bottomBannerInfo|banner_config|bannerConfig|banner_card|bannerCard|banner_module|bannerModule|banner_box|bannerBox|bottom_banner|bottomBanner|reader_banner|readerBanner|reader_bottom_banner|readerBottomBanner|page_front_ad|pageFrontAd|reader_text_link_ad|readerTextLinkAd|reader_disconnected_ad|readerDisconnectedAd|reader_ad_for_sati|readerAdForSati|top_banner|topBanner|reader_top_banner|readerTopBanner|promo|promotion|promo_banner|promoBanner|reader_promo_banner|readerPromoBanner|float_banner|floatBanner|image_banner|imageBanner|native_banner|nativeBanner|video_banner|videoBanner|invite_card|inviteCard|invite_banner|inviteBanner|invite_bar|inviteBar|bottom_invite|bottomInvite|welfare_banner|welfareBanner|activity_banner|activityBanner|welfare_card|welfareCard|activity_card|activityCard|bottom_download|bottomDownload|download_card|downloadCard|download_banner|downloadBanner|app_download_card|appDownloadCard|app_download_banner|appDownloadBanner|open_app_card|openAppCard|open_app_banner|openAppBanner|deeplink_card|deeplinkCard|deeplink_banner|deeplinkBanner|cta_card|ctaCard|cta_banner|ctaBanner|guide_card|guideCard|guide_banner|guideBanner|reader_download|readerDownload|reader_guide|readerGuide|bottom_promo|bottomPromo|bottom_promotion|bottomPromotion|reader_promo|readerPromo|reader_promotion|readerPromotion|reading_promo|readingPromo|reading_promotion|readingPromotion|chapter_promo|chapterPromo|chapter_promotion|chapterPromotion|page_promo|pagePromo|page_promotion|pagePromotion|promo_card|promoCard|promo_module|promoModule|promo_list|promoList|reader_promo_card|readerPromoCard|reader_promo_list|readerPromoList|bottom_promo_card|bottomPromoCard|bottom_promo_list|bottomPromoList|promo_banner_list|promoBannerList|bottom_module|bottomModule|bottom_modules|bottomModules|reader_bottom_modules|readerBottomModules|recommend|recommendation|recommendation_list|recommendationList|recommendation_info|recommendationInfo|recommendation_data|recommendationData|recommendation_card|recommendationCard|recommendation_module|recommendationModule|recommend_list|recommendList|recommend_info|recommendInfo|recommend_data|recommendData|more_recommend|moreRecommend|more_recommend_list|moreRecommendList|related_recommend|relatedRecommend|related_recommend_list|relatedRecommendList|related_recommend_books|relatedRecommendBooks|related_books|relatedBooks|related_book|relatedBook|related_book_list|relatedBookList|reader_related_books|readerRelatedBooks|reader_related_book|readerRelatedBook|similar_books|similarBooks|similar_book|similarBook|similar_book_list|similarBookList|same_author|sameAuthor|same_author_books|sameAuthorBooks|same_category|sameCategory|same_category_books|sameCategoryBooks|author_recommend|authorRecommend|author_recommend_books|authorRecommendBooks|category_recommend|categoryRecommend|category_recommend_books|categoryRecommendBooks|bottom_recommend|bottomRecommend|bottom_recommend_card|bottomRecommendCard|bottom_recommend_books|bottomRecommendBooks|bottom_recommend_list|bottomRecommendList|bottom_recommend_info|bottomRecommendInfo|bottom_recommend_data|bottomRecommendData|bottom_recommend_module|bottomRecommendModule|bottom_book|bottomBook|bottom_books|bottomBooks|bottom_book_list|bottomBookList|bottom_book_recommend|bottomBookRecommend|page_bottom_recommend|pageBottomRecommend|page_bottom_recommend_list|pageBottomRecommendList|page_bottom_recommend_info|pageBottomRecommendInfo|page_bottom_books|pageBottomBooks|more_books|moreBooks|more_book_list|moreBookList|reader_bottom_recommend|readerBottomRecommend|reader_bottom_recommend_list|readerBottomRecommendList|reader_bottom_recommend_info|readerBottomRecommendInfo|reading_bottom_recommend|readingBottomRecommend|reader_recommend|readerRecommend|reader_recommend_list|readerRecommendList|reading_recommend|readingRecommend|chapter_end_recommend|chapterEndRecommend|chapter_end_recommend_books|chapterEndRecommendBooks|chapter_end_module|chapterEndModule|chapter_recommend|chapterRecommend|end_recommend|endRecommend|end_page_recommend|endPageRecommend|end_page_recommend_books|endPageRecommendBooks|next_recommend|nextRecommend|book_recommend|bookRecommend|recommend_book|recommendBook|recommend_books|recommendBooks|book_recommend_list|bookRecommendList|recommend_book_list|recommendBookList|guess_like|guessLike|guess_like_list|guessLikeList|you_may_like|youMayLike|hot_recommend|hotRecommend|page_recommend|pageRecommend|bottom_feed|bottomFeed|reader_feed|readerFeed|end_feed|endFeed|recommend_card|recommendCard|recommend_module|recommendModule|end_card|endCard|chapter_end_card|chapterEndCard|short_drama_banner|shortDramaBanner|drama_banner|dramaBanner|reader_short_drama|readerShortDrama|short_play_banner|shortPlayBanner)$/;
  const READER_SWITCH_KEY = /^(?:reader_ad_show|readerAdShow|show_reader_ad|showReaderAd|reader_ad_enable|readerAdEnable|enable_reader_ad|enableReaderAd|reader_ad_switch|readerAdSwitch|reader_ad_visible|readerAdVisible|bottom_ad_show|bottomAdShow|show_bottom_ad|showBottomAd|bottom_ad_enable|bottomAdEnable|enable_bottom_ad|enableBottomAd|bottom_ad_switch|bottomAdSwitch|bottom_ad_visible|bottomAdVisible|page_ad_show|pageAdShow|show_page_ad|showPageAd|page_ad_enable|pageAdEnable|page_ad_switch|pageAdSwitch|page_turn_ad_show|pageTurnAdShow|show_page_turn_ad|showPageTurnAd|page_turn_ad_enable|pageTurnAdEnable|in_page_ad_show|inPageAdShow|show_in_page_ad|showInPageAd|in_page_ad_enable|inPageAdEnable|in_page_ad_switch|inPageAdSwitch|chapter_ad_show|chapterAdShow|show_chapter_ad|showChapterAd|chapter_ad_enable|chapterAdEnable|chapter_ad_switch|chapterAdSwitch|reader_promo_show|readerPromoShow|show_reader_promo|showReaderPromo|reader_promo_enable|readerPromoEnable|enable_reader_promo|enableReaderPromo|reader_promo_switch|readerPromoSwitch|bottom_promo_show|bottomPromoShow|show_bottom_promo|showBottomPromo|bottom_promo_enable|bottomPromoEnable|bottom_promo_switch|bottomPromoSwitch|bottom_recommend_show|bottomRecommendShow|show_bottom_recommend|showBottomRecommend|bottom_recommend_enable|bottomRecommendEnable|enable_bottom_recommend|enableBottomRecommend|bottom_recommend_switch|bottomRecommendSwitch|reader_recommend_show|readerRecommendShow|show_reader_recommend|showReaderRecommend|reader_recommend_enable|readerRecommendEnable|enable_reader_recommend|enableReaderRecommend|reader_recommend_switch|readerRecommendSwitch|related_books_show|relatedBooksShow|related_books_enable|relatedBooksEnable|similar_books_show|similarBooksShow|similar_books_enable|similarBooksEnable|same_author_show|sameAuthorShow|same_author_enable|sameAuthorEnable|same_author_switch|sameAuthorSwitch|same_category_show|sameCategoryShow|page_bottom_ad_show|pageBottomAdShow|show_page_bottom_ad|showPageBottomAd|page_bottom_ad_enable|pageBottomAdEnable|page_bottom_banner_show|pageBottomBannerShow|show_page_bottom_banner|showPageBottomBanner|page_bottom_banner_enable|pageBottomBannerEnable|reader_bottom_banner_show|readerBottomBannerShow|show_reader_bottom_banner|showReaderBottomBanner|reader_bottom_banner_enable|readerBottomBannerEnable|chapter_banner_show|chapterBannerShow|show_chapter_banner|showChapterBanner|chapter_banner_enable|chapterBannerEnable|end_page_ad_show|endPageAdShow|show_end_page_ad|showEndPageAd|end_page_ad_enable|endPageAdEnable|reader_end_ad_show|readerEndAdShow|show_reader_end_ad|showReaderEndAd|reader_end_ad_enable|readerEndAdEnable|bottom_books_show|bottomBooksShow|show_bottom_books|showBottomBooks|bottom_books_enable|bottomBooksEnable|related_books_visible|relatedBooksVisible|related_books_switch|relatedBooksSwitch|reader_related_books_show|readerRelatedBooksShow|reader_related_books_enable|readerRelatedBooksEnable|bottom_download_show|bottomDownloadShow|show_bottom_download|showBottomDownload|bottom_download_enable|bottomDownloadEnable|download_card_show|downloadCardShow|show_download_card|showDownloadCard|download_card_enable|downloadCardEnable|download_banner_show|downloadBannerShow|show_download_banner|showDownloadBanner|download_banner_enable|downloadBannerEnable|open_app_card_show|openAppCardShow|show_open_app_card|showOpenAppCard|open_app_card_enable|openAppCardEnable|open_app_banner_show|openAppBannerShow|show_open_app_banner|showOpenAppBanner|open_app_banner_enable|openAppBannerEnable|deeplink_card_show|deeplinkCardShow|show_deeplink_card|showDeeplinkCard|deeplink_card_enable|deeplinkCardEnable|deeplink_banner_show|deeplinkBannerShow|show_deeplink_banner|showDeeplinkBanner|deeplink_banner_enable|deeplinkBannerEnable|cta_card_show|ctaCardShow|show_cta_card|showCtaCard|cta_card_enable|ctaCardEnable|cta_banner_show|ctaBannerShow|show_cta_banner|showCtaBanner|cta_banner_enable|ctaBannerEnable|guide_card_show|guideCardShow|show_guide_card|showGuideCard|guide_card_enable|guideCardEnable|guide_banner_show|guideBannerShow|show_guide_banner|showGuideBanner|guide_banner_enable|guideBannerEnable|bottom_ad_list_show|bottomAdListShow|bottom_banner_list_show|bottomBannerListShow|bottom_recommend_list_show|bottomRecommendListShow|bottom_recommend_card_show|bottomRecommendCardShow|page_bottom_recommend_show|pageBottomRecommendShow|page_bottom_recommend_enable|pageBottomRecommendEnable|end_page_recommend_show|endPageRecommendShow|end_page_recommend_enable|endPageRecommendEnable|chapter_end_recommend_show|chapterEndRecommendShow|chapter_end_recommend_enable|chapterEndRecommendEnable|reader_bottom_modules_show|readerBottomModulesShow|reader_bottom_modules_enable|readerBottomModulesEnable|reader_related_show|readerRelatedShow|banner_ad_show|bannerAdShow|bottom_banner_enable|bottomBannerEnable|bottom_banner_show|bottomBannerShow|show_bottom_banner|showBottomBanner|reader_banner_enable|readerBannerEnable|reader_banner_show|readerBannerShow|show_reader_banner|showReaderBanner)$/;
  const READER_FLAG_KEY = /^(?:is_promo|isPromo|is_promotion|isPromotion|is_recommend|isRecommend|is_recommend_ad|isRecommendAd|is_promo_ad|isPromoAd|is_reader_ad|isReaderAd|is_reader_promo|isReaderPromo|is_banner_ad|isBannerAd|is_guess_like|isGuessLike|is_related|isRelated|is_related_book|isRelatedBook|is_same_author|isSameAuthor|has_promo|hasPromo|has_recommend|hasRecommend)$/;
  const READER_PROMO_ID_KEY = /^(?:promo_id|promoId|promotion_id|promotionId|recommend_id|recommendId|recommend_card_id|recommendCardId|rec_id|recId|recommend_book_id|recommendBookId|related_book_id|relatedBookId|similar_book_id|similarBookId)$/;
  const READER_AD_PERF_META_KEY = /^(?:ad_show_count|ad_play_count|ad_show_time|ad_show_timestamp|ad_show_interval|ad_click_time|ad_click_count|ad_click_timestamp|ad_close_time|ad_expose_time|ad_expose_count|ad_expose_timestamp|ad_interval|ad_cooldown|ad_frequency(?:_control)?|ad_load_timeout|ad_load_failed|ad_fail_count|ad_request_time|ad_response_time|ad_wait_time|ad_retry|ad_max_count|ad_ecpm|ad_cpm|ad_bid_price|ad_bidfloor|ad_bid_floor|ad_plan|ad_close_timestamp|ad_show_duration|ad_play_duration|ad_play_time|ad_impression_count|ad_impression_time|ad_impression_timestamp|ad_load_count|ad_load_time|ad_load_duration|ad_load_timestamp|ad_request_count|ad_render_time|ad_render_duration|ad_fetch_time|ad_fill_time|ad_timeout|ad_timeout_count|ad_retry_count|ad_retry_time|ad_show_gap|ad_show_position|ad_show_index|ad_click_ratio|ad_show_ratio|ad_refresh_count|ad_refresh_interval)$/i;
  const READER_TYPE_KEY = /^(?:type|item_?type|card_?type|template|render_?type|style_?type|element_?type|paragraph_?type|block_?type|component_?type|view_?type|node_?type|module_?type|sub_?type|content_?type)$/i;
  const READER_AD_TYPE_RE = /^(?:ad|ads|adv|advs|advert|advertisement|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?)(?:[_-][a-z0-9]+)*$|^(?:[a-z0-9]+[_-])*(?:banner_ad|native_ad|feed_ad|inline_ad|video_ad|page_ad|page_turn_ad|chapter_ad|chapter_break_ad|reader_ad|promo_ad|promotion_ad|text_link_ad|link_ad|word_ad|rich_text_ad|ad_banner|ad_card|ad_block|ad_paragraph|ad_element)(?:[_-][a-z0-9]+)*$/i;
  const READER_PROMO_TYPE_RE = /^(?:promo|promotion|promote|promoted|sponsor|sponsored|advertorial|recommend|recommendation|banner)(?:[_-][a-z0-9]+)*$|^(?:[a-z0-9]+[_-])*(?:bottom_banner|bottom_promo|bottom_promotion|bottom_recommend|bottom_recommend_book|bottom_recommend_books|bottom_recommend_card|bottom_recommend_list|page_bottom_recommend_book|reader_bottom_recommend_list|end_page_recommend|chapter_end_recommend|bottom_module|bottom_modules|bottom_book|bottom_books|bottom_book_recommend|reader_bottom_modules|reader_banner|reader_promo|reader_promotion|reader_recommend|reader_related_book|reader_related_books|book_recommend|recommend_book|recommend_card|recommend_module|related_book|related_books|related_recommend|similar_book|similar_books|same_author|same_author_books|same_category|same_category_books|author_recommend|category_recommend|more_recommend|guess_like|you_may_like|hot_recommend|chapter_end_banner|reader_end_banner|end_page_ad|end_page_banner|bottom_download|download_card|download_banner|app_download_card|app_download_banner|open_app_card|open_app_banner|deeplink_card|deeplink_banner|cta_card|cta_banner|guide_card|guide_banner|reader_download|reader_guide|short_drama_banner|drama_banner|short_play_banner|welfare_card|activity_card|welfare_banner|activity_banner|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|more_book|more_books|page_bottom_book|page_bottom_books)(?:[_-][a-z0-9]+)*$|^(?:[a-z0-9]+[_-])*(?:guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?|centers?|masks?|cards?|banners?|popups?|dialogs?|modals?|tooltips?|tips?)|(?:bottom|top|page|footer|end)_guides?|download_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?)|(?:download_app|app_download|book_download)_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?)|open_app|open_url|app_open|deep_?link|deeplink|scheme|jump_app|launch_app|app_jump|app_redirect|app_launch|mini_?program)(?:[_-][a-z0-9]+)*$/i;
  const READER_AD_TYPE_TOKENS = new Set(["ad", "ads", "adv", "advs", "advert", "advertisement"]);
  const READER_PROMO_TYPE_TOKENS = new Set(["promo", "promotion", "promote", "promoted", "sponsor", "sponsored", "advertorial", "recommend", "recommendation", "banner", "invite"]);
  const hasReaderTypeToken = (value, tokens) => {
    const normalized = normalizeDynamicKey(value).replace(/^_+|_+$/g, "");
    return !!normalized && normalized.split("_").some((part) => tokens.has(part));
  };
  const READER_CLEAN_HINT = new RegExp('"(?:' + keyAlternatives(READER_OBJ_KEY) + "|" + keyAlternatives(READER_SWITCH_KEY) + "|" + keyAlternatives(READER_FLAG_KEY) + "|" + keyAlternatives(READER_PROMO_ID_KEY) + '|adverts?|advertisements?|advs?|sponsors?|sponsored|promotes?|promoted|advertorials?|banners?|promos?|promotions?|recommendations?)"', 'i');
  const READER_DYNAMIC_OBJ_KEY = /^(?:(?:(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|read|under|underbar|navbar|nav|menu|tab|tabs|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|real|live|human|3d|2d|comic|ai|aigc|interactive|interact|interaction|drama|short|play|shortplay|playlet|video|splash|splashes|launch|launches|open_screen|open_screens|tooltip|tooltips|tip|tips|hint|hints|reminder|reminders|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|corner|corners|side|sides|sticker|stickers|capsule|capsules|bubble|bubbles|toast|toasts|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|button|buttons|url|urls|link|links)_)+(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)|(?:book|novel)_(?:ad|ads|adv|advs|advert|advertisement|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?))(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views))*|(?:banner|promo|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views))*|(?:ad|ads|adv|advs|advert|advertisement|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?)(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views))+)$/i;
  const READER_DYNAMIC_SWITCH_KEY = /^(?:(?:(?:(?:is|has|need|can|should|must|will)_)?(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|read|under|underbar|navbar|nav|menu|tab|tabs|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|real|live|human|3d|2d|comic|ai|aigc|interactive|interact|interaction|drama|short|play|shortplay|playlet|video|splash|splashes|launch|launches|open_screen|open_screens|tooltip|tooltips|tip|tips|hint|hints|reminder|reminders|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|corner|corners|side|sides|sticker|stickers|capsule|capsules|bubble|bubbles|toast|toasts|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|button|buttons|url|urls|link|links)_)*(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views))*_(?:flag|displayed|display|enabled|enable|allowed|allow|visible|switch|show|open|on|status|state|active|available|loaded|toggle|toggled))|(?:(?:book|novel)_)?(?:(?:is|has|need|can|should|must|will)_)?(?:(?:show|enable|allow|display|need|open|can|should|must|will)_)+(?:(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|read|under|underbar|navbar|nav|menu|tab|tabs|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|real|live|human|3d|2d|comic|ai|aigc|interactive|interact|interaction|drama|short|play|shortplay|playlet|video|splash|splashes|launch|launches|open_screen|open_screens|tooltip|tooltips|tip|tips|hint|hints|reminder|reminders|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|corner|corners|side|sides|sticker|stickers|capsule|capsules|bubble|bubbles|toast|toasts|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|button|buttons|url|urls|link|links)_)*)?(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views|flag|displayed|display|enabled|enable|allowed|allow|visible|switch|show|open|on|status|state|active|available|loaded|toggle|toggled))*)$/i;
  const READER_DYNAMIC_FLAG_KEY = /^(?:(?:(?:(?:book|novel)_)?(?:is|has|need)_(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|read|under|underbar|navbar|nav|menu|tab|tabs|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|real|live|human|3d|2d|comic|ai|aigc|interactive|interact|interaction|drama|short|play|shortplay|playlet|video|splash|splashes|launch|launches|open_screen|open_screens|tooltip|tooltips|tip|tips|hint|hints|reminder|reminders|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|corner|corners|side|sides|sticker|stickers|capsule|capsules|bubble|bubbles|toast|toasts|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|button|buttons|url|urls|link|links)_)*(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)|(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|read|under|underbar|navbar|nav|menu|tab|tabs|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|real|live|human|3d|2d|comic|ai|aigc|interactive|interact|interaction|drama|short|play|shortplay|playlet|video|splash|splashes|launch|launches|open_screen|open_screens|tooltip|tooltips|tip|tips|hint|hints|reminder|reminders|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|corner|corners|side|sides|sticker|stickers|capsule|capsules|bubble|bubbles|toast|toasts|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|button|buttons|url|urls|link|links)_)+(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?))(?:_(?:flag|enabled|visible|show|status|state|active|available|loaded|toggle|toggled))?|(?:book|novel)_(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)_(?:flag|enabled|visible|show|status|state|active|available|loaded|toggle|toggled)|(?:ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)_(?:flag|enabled|visible|show|status|state|active|available|loaded|toggle|toggled))$/i;
  const READER_DYNAMIC_RESOURCE_KEY = /^(?:(?:(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|read|under|underbar|navbar|nav|menu|tab|tabs|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|real|live|human|3d|2d|comic|ai|aigc|interactive|interact|interaction|drama|short|play|shortplay|playlet|video|splash|splashes|launch|launches|open_screen|open_screens|tooltip|tooltips|tip|tips|hint|hints|reminder|reminders|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|corner|corners|side|sides|sticker|stickers|capsule|capsules|bubble|bubbles|toast|toasts|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|button|buttons|url|urls|link|links)_)+)?(?:interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like(?:_list)?|you_may_like(?:_list)?|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)|(?:book|novel)_(?:interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like(?:_list)?|you_may_like(?:_list)?|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|ad|ads|adv|advs|advert|advertisement|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?))_(?:[a-z0-9]+_)*(?:urls|url|uris|uri|images|image|imgs|img|pics|pic|pictures|picture|icons|icon|logos|logo|avatars|avatar|portraits|portrait|links|link|landings|landing|schemes|scheme|deeplinks|deeplink|jumps|jump|covers|cover|srcs|src|paths|path|bgs|bg|backgrounds|background|sources|source|resources|resource|htmls|html|webviews|webview|h5|pages|page|texts|text|descriptions|description|desc|copies|copy|contents|content)$/i;
  const READER_DYNAMIC_PROMO_ID_KEY = /^(?:(?:(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|read|under|underbar|navbar|nav|menu|tab|tabs|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|real|live|human|3d|2d|comic|ai|aigc|interactive|interact|interaction|drama|short|play|shortplay|playlet|video|splash|splashes|launch|launches|open_screen|open_screens|tooltip|tooltips|tip|tips|hint|hints|reminder|reminders|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|corner|corners|side|sides|sticker|stickers|capsule|capsules|bubble|bubbles|toast|toasts|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|button|buttons|url|urls|link|links)_)+)?(?:interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like(?:_list)?|you_may_like(?:_list)?|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|promo|promotion|recommend|recommendation|banner|ad|ads|adv|advs|advert|advertisement|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)|(?:book|novel)_(?:interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like(?:_list)?|you_may_like(?:_list)?|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|ad|ads|adv|advs|advert|advertisement|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?))_(?:id|card_id|book_id|item_id|slot_id|creative_id|unit_id|template_id|position_id|material_id|plan_id)$/i;
  const READER_LOGIN_KEY = /(?:^|_)(?:login|logout|signin|signup|register|password|passport|auth|authorization|authenticate|authentication|oauth|token|session|sso|captcha|verify|account|security)(?:_|$)/i;
  const READER_DYNAMIC_HINT = /"(?:[a-z0-9]+[_-])*(?:ad|ads|adv|advs|adverts?|advertisements?|adlogs?|sponsors?|sponsored|promotes?|promoted|advertorials?|banners?|invite|promos?|promotions?|recommendations?|brands?|commercial|commerce|ecommerce|shop|mall|goods|product|marketing|market|native|union|pangle|gromore|info[_-]?flow|information[_-]?flow|flow|stream|business|download[-_]?(?:app|bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav)|app[-_]?download|app[-_]?jump|app[-_]?redirect|app[-_]?launch|open[-_]?app|app[-_]?open|open[-_]?url|deep[-_]?link|deeplink|scheme|jump[-_]?app|launch[-_]?app|guides?|mini[-_]?program|tooltip|red[-_]?packets?|lotter(?:y|ies)|tooltips?|tips?|hints?|reminders?|tasks?|missions?|splash(?:es)?|launch(?:es)?|corner|side|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|labels?|interstitials?|insert[-_]?screens?|open[-_]?screens?|related[-_]?books?|similar[-_]?books?|same[-_]?author(?:[-_]?books?)?|same[-_]?category(?:[-_]?books?)?|guess[-_]?(?:you[-_]?)?like|you[-_]?may[-_]?like|more[-_]?books?|page[-_]?bottom[-_]?books?|bottom[-_]?books?|reader[-_]?download|reader[-_]?guide|bottom[-_]?feed|reader[-_]?feed|end[-_]?feed|end[-_]?card|chapter[-_]?end[-_]?card|chapter[-_]?end[-_]?module|bottom[-_]?modules?|download[-_]?cards?|guide[-_]?cards?|welfare[-_]?cards?|activity[-_]?cards?|invite[-_]?cards?|open[-_]?app[-_]?cards?|deeplink[-_]?cards?|cta[-_]?cards?)(?:[_-][a-z0-9]+)*"/i;
  const READER_DYNAMIC_CAMEL_HINT = /"(?:[A-Za-z0-9]+[-_])*[A-Za-z0-9]*(?:[Aa]dvertisement|[Aa]dvertorials?|[Aa]dvert|[Aa]ds|[Aa]dvs?|[Aa]d|[Bb]rand|[Aa]pp[-_]?[Oo]pen|[Jj]ump[-_]?[Aa]pp|[Ll]aunch[-_]?[Aa]pp|[Cc]ommercial|[Cc]ommerce|[Ee]commerce|[Ss]hop|[Mm]all|[Gg]oods|[Pp]roduct|[Nn]ative|[Uu]nion|[Pp]angle|[Gg]romore|[Ff]low|[Ss]tream|[Bb]usiness|[Mm]arketing|[Ii]nfo[-_]?[Ff]low|[Ii]nformation[-_]?[Ff]low|[Ii]nfoflow|[Dd]ownload|[Oo]pen[-_]?[Aa]pp|[Oo]pen[-_]?[Uu]rl|[Dd]eep[-_]?[Ll]ink|[Dd]eeplink|[Ss]cheme|[Gg]uide|[Mm]ini[-_]?[Pp]rogram|[Aa]pp[-_]?[Dd]ownload|[Tt]ooltip|[Rr]ed[-_]?[Pp]acket|[Ll]otter(?:y|ies)|[Ss]plash(?:es)?|[Ll]aunch(?:es)?|[Tt]asks?|[Mm]issions?|[Cc]orner|[Ss]ides?|[Ss]tickers?|[Cc]apsules?|[Bb]ubbles?|[Tt]oasts?|[Nn]otices?|[Bb]adges?|[Ii]cons?|[Ll]abels?|[Tt]ips?|[Hh]ints?|[Rr]eminders?|[Ss]ponsor|[Pp]romot|[Bb]anner|[Ii]nvite|[Pp]romotion|[Pp]romo|[Rr]ecommendation|[Rr]ecommend|interstitials?|insert[-_]?screens?|open[-_]?screens?|[Rr]elated[-_]?[Bb]ooks?|[Ss]imilar[-_]?[Bb]ooks?|[Ss]ame[-_]?[Aa]uthor(?:[-_]?[Bb]ooks?)?|[Ss]ame[-_]?[Cc]ategory(?:[-_]?[Bb]ooks?)?|[Gg]uess[-_]?(?:[Yy]ou[-_]?)?[Ll]ike|[Yy]ou[-_]?[Mm]ay[-_]?[Ll]ike|[Mm]ore[-_]?[Bb]ooks?|[Pp]age[-_]?[Bb]ottom[-_]?[Bb]ooks?|[Bb]ottom[-_]?[Bb]ooks?|[Rr]eader[-_]?[Dd]ownload|[Rr]eader[-_]?[Gg]uide|[Bb]ottom[-_]?[Ff]eed|[Rr]eader[-_]?[Ff]eed|[Ee]nd[-_]?[Ff]eed|[Ee]nd[-_]?[Cc]ard|[Cc]hapter[-_]?[Ee]nd[-_]?[Cc]ard|[Cc]hapter[-_]?[Ee]nd[-_]?[Mm]odule|[Bb]ottom[-_]?[Mm]odules?|download[-_]?cards?|guide[-_]?cards?|welfare[-_]?cards?|activity[-_]?cards?|invite[-_]?cards?|open[-_]?app[-_]?cards?|deeplink[-_]?cards?|cta[-_]?cards?)[A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*"/i;
  const READER_CONFIG_HINT = /"(?:bottom[-_]?bar[-_]?banner(?:[-_]?config)?|nav[-_]?bar[-_]?banner|read[-_]?bottom[-_]?(?:ad|ads|adv|advs)|ad[-_]?footer(?:[-_]?show)?|(?:bottom|footer|page|reader|reading)[-_]?(?:ad|ads|adv|advs|banner|banners|bar|sponsor|sponsors|sponsored|promote|promoted|promo|promotion)[-_]?(?:config|configs|setting|settings|switch)|(?:adv|advs|sponsor|sponsored|promoted|promote)[-_]?(?:config|configs|setting|settings|switch))"/i;
  const READER_EXTRA_PREFIX = "tooltip|tooltips|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|task|tasks|mission|missions|launch|launches|splash|splashes|open_screen|open_screens|corner|corners|side|sides|sticker|stickers|notice|notices|badge|badges|icon|icons|tag|tags|label|labels|url|urls|link|links|full|fullscreen|screen|reader|reading|page|pages|bottom|top|footer|foot|sticky|dock|bar|toolbar|anchor|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|read|under|underbar|navbar|nav|menu|tab|tabs|interstitial|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|real|live|human|3d|2d|comic|ai|aigc|interactive|interact|interaction|drama|short|play|shortplay|playlet|video|tip|tips|toast|bubble|hint|reminder|reward|rewards|coin|coins|sign|checkin|check_in|update|upgrade|rating|ball|balls|orb|orbs|capsule|capsules|button|buttons|fab|fabs|brand|brands|commercial|marketing|native|union|pangle|gromore|info_flow|infoflow|information_flow|flow|stream|business|commerce|market|ecommerce|shop|mall|goods|product";
  const READER_EXTRA_BASE = "ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|promotion|promotions|recommend|recommendation|recommendations|interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like|you_may_like|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?|commercial|marketing|(?:native|union|pangle|gromore)_(?:ads?|advs?|banners?|cards?|entries|entry|modules?|floats?|guides?|tabs?|nav|navbars?|centers?|masks?|splash(?:es)?|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?)|download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|download_app_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|app_download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|book_download_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?)|open_app_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|open_url_(?:bars?|cards?|banners?|buttons?|btn|popups?|guides?|entries?|entry|floats?|modules?|tabs?|masks?|nav|navbars?)|app_open_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|deep[_-]?link_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|deeplink_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|scheme_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|jump_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|launch_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|app_(?:jump|redirect|launch)_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|mini_?program_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?|centers?|masks?|cards?|banners?|popups?|dialogs?|modals?|tooltips?|tips?)|(?:bottom|top|page|footer|end)_guides?|brands?_(?:cards?|popups?|dialogs?|modals?|entries|entry|bars?|floats?|modules?|content|guides?|tooltips?|tips?|activities|activity|welfare|lotter(?:y|ies)|buttons?|btn|links?|urls?|recommend(?:ation)?s?|banners?|promos?|promotions?|sponsors?|ads?|advs?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|red[_-]?packets?|tasks?|missions?|sign|checkin|check_in|corner|side|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?)|info_flow|infoflow|information_flow|commerce_(?:ads?|banners?|popups?|dialogs?|modals?|entries|entry|modules?|tabs?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|floats?|guides?|nav|navbars?|centers?|masks?|splash|interstitials?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|buttons?|btn|links?|urls?|stickers?|capsules?)|ecommerce_(?:ads?|banners?|popups?|dialogs?|modals?|entries|entry|modules?|tabs?|nav|navbars?|guides?|floats?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?|masks?|centers?|splash|interstitials?)|(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|entries|entry|modules?|tabs?|nav|navbars?|guides?|floats?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?|masks?|centers?|splash|interstitials?)|(?:business|flow|stream)_(?:ads?|advs?|banners?|cards?|entries|entry|modules?|tabs?|floats?|splash(?:es)?|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|guides?|nav|navbars?|centers?|masks?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?)|adlogs?|(?:rewards?|welfare|activities|activity|invites?|coins?|red[_-]?packets?|lotter(?:y|ies)|tasks?|missions?|sign|checkin|check_in|shop|mall|goods|product|ecommerce|commerce|native|union|pangle|gromore|brand|download|guide)_?(?:bubbles?|balls?|orbs?|capsules?|pills?|chips?|stickers?|badges?|icons?|tags?|labels?)|(?:side|corner)_?(?:bubbles?|balls?|orbs?|capsules?|pills?|chips?|stickers?|badges?|icons?|tags?|labels?)";
  const READER_EXTRA_OBJ_BASE = "ad|ads|adv|advs|advert|adverts|advertisement|advertisements|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|banners|promo|promos|recommend|recommendation|recommendations|interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like|you_may_like|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?|commercial|marketing|(?:native|union|pangle|gromore)_(?:ads?|advs?|banners?|cards?|entries|entry|modules?|floats?|guides?|tabs?|nav|navbars?|centers?|masks?|splash(?:es)?|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?)|download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|download_app_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|app_download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|book_download_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?)|open_app_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|open_url_(?:bars?|cards?|banners?|buttons?|btn|popups?|guides?|entries?|entry|floats?|modules?|tabs?|masks?|nav|navbars?)|app_open_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|deep[_-]?link_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|deeplink_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|scheme_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|jump_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|launch_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|app_(?:jump|redirect|launch)_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|mini_?program_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?|centers?|masks?|cards?|banners?|popups?|dialogs?|modals?|tooltips?|tips?)|(?:bottom|top|page|footer|end)_guides?|brands?_(?:cards?|popups?|dialogs?|modals?|entries|entry|bars?|floats?|modules?|content|guides?|tooltips?|tips?|activities|activity|welfare|lotter(?:y|ies)|buttons?|btn|links?|urls?|recommend(?:ation)?s?|banners?|promos?|promotions?|sponsors?|ads?|advs?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|red[_-]?packets?|tasks?|missions?|sign|checkin|check_in|corner|side|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?)|info_flow|infoflow|information_flow|commerce_(?:ads?|banners?|popups?|dialogs?|modals?|entries|entry|modules?|tabs?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|floats?|guides?|nav|navbars?|centers?|masks?|splash|interstitials?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|buttons?|btn|links?|urls?|stickers?|capsules?)|ecommerce_(?:ads?|banners?|popups?|dialogs?|modals?|entries|entry|modules?|tabs?|nav|navbars?|guides?|floats?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?|masks?|centers?|splash|interstitials?)|(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|entries|entry|modules?|tabs?|nav|navbars?|guides?|floats?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?|masks?|centers?|splash|interstitials?)|(?:business|flow|stream)_(?:ads?|advs?|banners?|cards?|entries|entry|modules?|tabs?|floats?|splash(?:es)?|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|guides?|nav|navbars?|centers?|masks?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?)|adlogs?|(?:rewards?|welfare|activities|activity|invites?|coins?|red[_-]?packets?|lotter(?:y|ies)|tasks?|missions?|sign|checkin|check_in|shop|mall|goods|product|ecommerce|commerce|native|union|pangle|gromore|brand|download|guide)_?(?:bubbles?|balls?|orbs?|capsules?|pills?|chips?|stickers?|badges?|icons?|tags?|labels?)|(?:side|corner)_?(?:bubbles?|balls?|orbs?|capsules?|pills?|chips?|stickers?|badges?|icons?|tags?|labels?)";
  const READER_EXTRA_BOOK_BASE = "ad|ads|adv|advs|advert|advertisement|sponsor|sponsors|sponsored|promote|promotes|promoted|advertorials?|banner|recommend|recommendation|interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like|you_may_like|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?|commercial|marketing|(?:native|union|pangle|gromore)_(?:ads?|advs?|banners?|cards?|entries|entry|modules?|floats?|guides?|tabs?|nav|navbars?|centers?|masks?|splash(?:es)?|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?)|download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|download_app_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|app_download_(?:bars?|guides?|cards?|banners?|floats?|popups?|entries?|entry|buttons?|btn|tabs?|masks?|modules?|nav|navbars?)|book_download_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?)|open_app_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|open_url_(?:bars?|cards?|banners?|buttons?|btn|popups?|guides?|entries?|entry|floats?|modules?|tabs?|masks?|nav|navbars?)|app_open_(?:bars?|guides?|cards?|banners?|entries?|entry|buttons?|btn|floats?|popups?|tabs?|masks?|modules?|nav|navbars?|pages?)|deep[_-]?link_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|deeplink_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|scheme_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|floats?|buttons?|btn|modules?|tabs?)|jump_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|launch_app_(?:bars?|cards?|banners?|popups?|buttons?|btn|guides?|entries?|entry|floats?|tabs?|masks?|modules?|nav|navbars?|float_ball)|app_(?:jump|redirect|launch)_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|mini_?program_(?:bars?|cards?|banners?|popups?|guides?|entries?|entry|buttons?|btn|floats?|modules?|tabs?)|guide_(?:bars?|entries?|entry|buttons?|btn|floats?|tabs?|modules?|nav|navbars?|centers?|masks?|cards?|banners?|popups?|dialogs?|modals?|tooltips?|tips?)|(?:bottom|top|page|footer|end)_guides?|brands?_(?:cards?|popups?|dialogs?|modals?|entries|entry|bars?|floats?|modules?|content|guides?|tooltips?|tips?|activities|activity|welfare|lotter(?:y|ies)|buttons?|btn|links?|urls?|recommend(?:ation)?s?|banners?|promos?|promotions?|sponsors?|ads?|advs?|tabs?|nav|navbars?|centers?|masks?|splash|interstitials?|red[_-]?packets?|tasks?|missions?|sign|checkin|check_in|corner|side|stickers?|capsules?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?)|info_flow|infoflow|information_flow|commerce_(?:ads?|banners?|popups?|dialogs?|modals?|entries|entry|modules?|tabs?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|floats?|guides?|nav|navbars?|centers?|masks?|splash|interstitials?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|buttons?|btn|links?|urls?|stickers?|capsules?)|ecommerce_(?:ads?|banners?|popups?|dialogs?|modals?|entries|entry|modules?|tabs?|nav|navbars?|guides?|floats?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?|masks?|centers?|splash|interstitials?)|(?:shop|mall|goods|product)_(?:ads?|advs?|banners?|entries|entry|modules?|tabs?|nav|navbars?|guides?|floats?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?|masks?|centers?|splash|interstitials?)|(?:business|flow|stream)_(?:ads?|advs?|banners?|cards?|entries|entry|modules?|tabs?|floats?|splash(?:es)?|interstitials?|welfare|activities|activity|lotter(?:y|ies)|red[_-]?packets?|redpackets?|tasks?|missions?|sign|checkin|check_in|recommend(?:ation)?s?|corner|side|guides?|nav|navbars?|centers?|masks?|bubbles?|toasts?|notices?|badges?|icons?|tags?|labels?|buttons?|btn|links?|urls?|stickers?|capsules?)|adlogs?|(?:rewards?|welfare|activities|activity|invites?|coins?|red[_-]?packets?|lotter(?:y|ies)|tasks?|missions?|sign|checkin|check_in|shop|mall|goods|product|ecommerce|commerce|native|union|pangle|gromore|brand|download|guide)_?(?:bubbles?|balls?|orbs?|capsules?|pills?|chips?|stickers?|badges?|icons?|tags?|labels?)|(?:side|corner)_?(?:bubbles?|balls?|orbs?|capsules?|pills?|chips?|stickers?|badges?|icons?|tags?|labels?)";
  const READER_EXTRA_SUFFIX = "list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|footer|foot|sticky|toolbar|anchor|bottom|top|nav|navbar|menu|tab|tabs|underbar|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views|position|positions|tag|tags|label|labels|style|styles|trace|traces|track|tracks|monitor|monitors|metric|metrics|event|events|placement|placements|scene|scenes|exposure|exposures|creative|creatives|type|types|index|idx|id|ids|full_screen|fullscreen|tip|tips|toast|bubble|hint|reminder|overlay|overlays|float|floats|mask|masks|ball|balls|capsule|capsules|orb|orbs|button|buttons|pill|pills|chip|chips|badge|badges|sticker|stickers|pendant|pendants|suspend|suspended|suspension|adsorb|adsorbed|commercial|marketing|tooltip|tooltips|red_packet|red_packets|redpacket|redpackets|lottery|lotteries|tasks?|missions?|activities|activity|sign|checkin|check_in|welfare|corner|nav|navbar|guide|guides|content|btn|btns|link|links|url|urls|uri|uris|pos|click|clicks|expose|exposes|log|logs|request|requests|req|tracking|trackid|clickid|requestid|exposeid|source|sources|material|materials|plan|plans";
  const READER_EXTRA_STATUS = "flag|displayed|display|enabled|enable|allowed|allow|visible|switch|show|open|on|status|state|active|available|loaded|toggle|toggled|is|has|need|can|should|must|will";
  const READER_EXTRA_JUDGEMENTS = "is|has|need|can|should|must|will";
  const READER_EXTRA_VERBS = "show|enable|allow|display|need|open|load|preload|can|should|must|will";
  const READER_DYNAMIC_SWITCH_EXTRA_KEY = new RegExp(
    "^(?:" +
    "(?:(?:" + READER_EXTRA_JUDGEMENTS + ")_)?(?:(?:book|novel)_)?(?:(?:" + READER_EXTRA_PREFIX + ")_)*(?:" + READER_EXTRA_BASE + ")(?:_(?:" + READER_EXTRA_SUFFIX + "|" + READER_EXTRA_STATUS + "))*_(?:" + READER_EXTRA_STATUS + ")" +
    "|(?:(?:" + READER_EXTRA_JUDGEMENTS + ")_)*(?:(?:" + READER_EXTRA_VERBS + ")_)+(?:(?:" + READER_EXTRA_JUDGEMENTS + ")_)*(?:(?:book|novel)_)?(?:(?:" + READER_EXTRA_PREFIX + ")_)*(?:" + READER_EXTRA_BASE + ")(?:_(?:" + READER_EXTRA_SUFFIX + "|" + READER_EXTRA_STATUS + "))*" +
    "|(?:" + READER_EXTRA_JUDGEMENTS + ")_+(?:(?:book|novel)_)?(?:(?:" + READER_EXTRA_PREFIX + ")_)*(?:" + READER_EXTRA_BASE + ")(?:_(?:" + READER_EXTRA_SUFFIX + "|" + READER_EXTRA_STATUS + "))*" +
    ")$",
    "i"
  );
  const READER_DYNAMIC_OBJ_EXTRA_KEY = new RegExp("^(?:(?:(?:book|novel)_(?:(?:" + READER_EXTRA_PREFIX + ")_)*(?:" + READER_EXTRA_BOOK_BASE + ")|(?:(?:" + READER_EXTRA_PREFIX + ")_)*(?:" + READER_EXTRA_OBJ_BASE + "))(?:_(?:" + READER_EXTRA_SUFFIX + "|" + AD_META_EXTRA_SUFFIX + "))*)$", "i");
  let readerContext = false;
  function isEmpty(v) {
    if (Array.isArray(v)) return v.length === 0;
    if (v && typeof v === "object") return Object.keys(v).length === 0;
    return false;
  }
  function isTrueFlag(v) {
    if (v === true || v === 1) return true;
    if (typeof v === "string") {
      const s = v.trim().toLowerCase();
      return s === "true" || s === "1" || s === "yes" || s === "on" || s === "open" || s === "show" || s === "enabled";
    }
    return false;
  }
  function switchValue(v) {
    if (typeof v === "boolean") return false;
    if (typeof v === "number") return 0;
    if (typeof v === "string") {
      const s = v.trim().toLowerCase();
      if (s === "true") return "false";
      if (s === "1") return "0";
      if (s === "yes") return "no";
      if (s === "on") return "off";
      if (s === "open") return "close";
      if (s === "show") return "hide";
      if (s === "enabled") return "disabled";
    }
    return undefined;
  }
  function isAdItem(it) {
    if (!it || typeof it !== "object" || Array.isArray(it)) return false;
    for (const k of ["is_ad", "isAd", "is_ads", "isAds", "is_advert", "isAdvert", "is_advertisement", "isAdvertisement"]) {
      if (isTrueFlag(it[k])) return true;
    }
    const generic = it.ad !== undefined ? it.ad : it.ads;
    if (isTrueFlag(generic)) return true;
    if (generic && typeof generic === "object" && !isEmpty(generic)) return true;
    if (it.ad_info || it.adInfo || it.ad_id || it.adId) return true;
    for (const k of Object.keys(it)) {
      const dk = normalizeDynamicKey(k);
      if ((dk === "ad" || dk === "ads") && k !== "ad" && k !== "ads") {
        const gv = it[k];
        if (isTrueFlag(gv) || (gv && typeof gv === "object" && !isEmpty(gv))) return true;
      }
      if ((dk === "is_ad" || dk === "is_ads" || dk === "is_advert" || dk === "is_advertisement") && isTrueFlag(it[k])) return true;
      if ((dk === "ad_info" || dk === "ad_id") && it[k]) return true;
    }
    let typeVal = it.type || it.itemType || it.cardType || it.template || it.renderType || "";
    if (!typeVal) {
      for (const k of Object.keys(it)) {
        if (typeof it[k] !== "string") continue;
        const dk = normalizeDynamicKey(k);
        if (dk === "type" || dk === "item_type" || dk === "card_type" || dk === "template" || dk === "render_type") { typeVal = it[k]; break; }
      }
    }
    const t = normalizeDynamicKey(typeVal);
    return READER_AD_TYPE_RE.test(t) || hasReaderTypeToken(t, READER_AD_TYPE_TOKENS);
  }
  function hasKeyValue(v) {
    if (typeof v === "string") return v.trim() !== "";
    return typeof v === "number" && isFinite(v);
  }
  function hasPromoIdValue(v) {
    if (typeof v === "number") return isFinite(v) && v > 0;
    if (typeof v === "string") {
      const s = v.trim().toLowerCase();
      return !(s === "" || s === "0" || s === "-1" || s === "false" || s === "no" || s === "none" || s === "null" || s === "undefined");
    }
    return false;
  }
  function hasBookGuard(v) {
    if (hasKeyValue(v.book_id) || hasKeyValue(v.bookId) || hasKeyValue(v.book_name) ||
      hasKeyValue(v.bookName) || hasKeyValue(v.chapter_id) || hasKeyValue(v.chapterId)) return true;
    for (const k of Object.keys(v)) {
      const dk = normalizeDynamicKey(k);
      if ((dk === "book_id" || dk === "book_name" || dk === "chapter_id") && hasKeyValue(v[k])) return true;
    }
    return false;
  }
  const LOGIN_KEY = /^(?:login|logout|signout|signin|signup|register|passport|auth|oauth|token|session|sso|captcha|verify|v[-_]?code|verify_code|verifyCode|sms_code|smsCode|authentication|authenticate|authorize|one_key_login|oneKeyLogin|login_url|loginUrl|login_type|loginType|login_scene|loginScene|login_status|loginStatus|login_info|loginInfo|login_required|loginRequired|login_prompt|loginPrompt|login_token|loginToken|is_login|isLogin|is_need_login|isNeedLogin|is_need_auth|isNeedAuth|need_login|needLogin|must_login|mustLogin|need_auth|needAuth|auth_info|authInfo|auth_url|authUrl|auth_token|authToken|auth_type|authType|passport_info|passportInfo|passport_url|passportUrl|sso_url|ssoUrl|verify_url|verifyUrl|captcha_url|captchaUrl|phone_number|phoneNumber|mobile|phone)$/i;
  const LOGIN_HINT_KEY = /^(?:login|logout|signin|signup|register|password|passport|oauth|sso|captcha|verify|auth)_(?:title|titles|title_text|subtitle|sub_title|text|texts|subtext|sub_text|content|desc|description|message|msg|tip|tips|tip_text|hint|hints|hint_text|prompt|label|label_text|button|button_text|button_label|button_title|btn|btn_text|action|actions|action_text|action_label|action_button|url|link|path|page|page_url|redirect|redirect_url|info|data|config|method|methods|way|ways|channel|channels|provider|providers|icon|logo|image|img|avatar|close|close_text|close_button|cancel|cancel_text|agreement|agreements|agreement_url|agreement_link|privacy|privacy_url|protocol|protocols|protocol_url|switch|entry|entries|entry_text)$/i;
  const LOGIN_STATE_KEY = /^(?:need_login|need_auth|is_need_login|is_need_auth|is_login|is_login_required|login_required|must_login|require_login|requires_login|one_key_login|login_status|login_type|login_scene)$/i;
  const LOGIN_VALUE_RE = /登录|登陆|(?:^|[\s"'=:/?&._-])(?:login|logout|signout|signin|signup|register|passport|oauth|sso|captcha|verify|vcode|authentication|authenticate|authorize|auth)(?:[/?#&._=-]|$)/i;
  function hasLoginValue(v, depth) {
    if (typeof v === "string") return LOGIN_VALUE_RE.test(v);
    if (!v || typeof v !== "object") return false;
    const level = depth || 0;
    if (level > 2) return false;
    if (Array.isArray(v)) {
      const limit = Math.min(v.length, 10);
      for (let i = 0; i < limit; i++) if (hasLoginValue(v[i], level + 1)) return true;
      return false;
    }
    const keys = Object.keys(v);
    const limit = Math.min(keys.length, 20);
    for (let i = 0; i < limit; i++) {
      if (hasLoginValue(v[keys[i]], level + 1)) return true;
    }
    return false;
  }
  function hasLoginHint(v, depth) {
    if (!v) return false;
    const level = depth || 0;
    if (level > 4) return false;
    if (typeof v === "string") {
      if (hasLoginValue(v, 0)) return true;
      if (level >= 4) return false;
      const s = v.trim();
      if (s.length > 1 && (s.charAt(0) === "{" || s.charAt(0) === "[")) {
        try { return hasLoginHint(JSON.parse(s), level + 1); } catch (_) { return false; }
      }
      return false;
    }
    if (typeof v !== "object") return false;
    if (Array.isArray(v)) {
      const limit = Math.min(v.length, 20);
      for (let i = 0; i < limit; i++) if (hasLoginHint(v[i], level + 1)) return true;
      return false;
    }
    const keys = Object.keys(v);
    const limit = Math.min(keys.length, 80);
    for (let i = 0; i < limit; i++) {
      const k = keys[i];
      const nk = normalizeDynamicKey(k);
      if (LOGIN_KEY.test(k) || LOGIN_KEY.test(nk) || READER_LOGIN_KEY.test(nk)) return true;
      const val = v[k];
      if (hasLoginValue(val, 0)) return true;
      if (hasLoginHint(val, level + 1)) return true;
    }
    return false;
  }
  let loginScanSeen = 0;
  function hasActiveLoginSwitch(v) {
    const keys = Object.keys(v);
    const limit = Math.min(keys.length, 100);
    for (let i = 0; i < limit; i++) {
      const k = keys[i];
      if (!isTrueFlag(v[k])) continue;
      const nk = normalizeDynamicKey(k);
      if (keyMatches(POPUP_SWITCH_KEY, k) || POPUP_DYNAMIC_SWITCH_KEY.test(nk) || FULLSCREEN_AD_SWITCH_KEY.test(nk)) return true;
    }
    return false;
  }
  function hasPopupSwitchLoginHint(v) {
    const keys = Object.keys(v);
    const readerRoot = keys.some((k) => READER_MARK_KEY.test(normalizeDynamicKey(k)));
    const limit = Math.min(keys.length, 100);
    for (let i = 0; i < limit; i++) {
      const k = keys[i];
      const nk = normalizeDynamicKey(k);
      if (keyMatches(POPUP_SWITCH_KEY, k) || POPUP_DYNAMIC_SWITCH_KEY.test(nk) || FULLSCREEN_AD_SWITCH_KEY.test(nk)) continue;
      if (readerRoot && (READER_MARK_KEY.test(nk) || READER_CONTENT_MARK_KEY.test(nk) || nk === "elements" || nk === "paragraphs")) continue;
      if (keyMatches(AD_OBJ_KEY, k) || FULLSCREEN_AD_OBJ_KEY.test(nk)) continue;
      if (LOGIN_HINT_KEY.test(nk) || LOGIN_STATE_KEY.test(nk)) return true;
      if (hasLoginHint(v[k])) return true;
    }
    return false;
  }
  function hasLoginPopup(v, depth) {
    if (!v || typeof v !== "object") return false;
    if (++loginScanSeen > 10000) return false;
    const level = depth || 0;
    if (level > 8) return false;
    if (Array.isArray(v)) {
      const limit = Math.min(v.length, 100);
      for (let i = 0; i < limit; i++) if (hasLoginPopup(v[i], level + 1)) return true;
      return false;
    }
    if (hasActiveLoginSwitch(v) && hasPopupSwitchLoginHint(v)) return true;
    const keys = Object.keys(v);
    const limit = Math.min(keys.length, 100);
    for (let i = 0; i < limit; i++) {
      const k = keys[i];
      const val = v[k];
      if ((keyMatches(POPUP_OBJ_KEY, k) || /(?:popup|dialog|modal|float|layer|splash|window|guide|login|auth|passport|sso|captcha|verify|full[-_]?screen|fullscreen)/i.test(k)) && !isEmpty(val) && hasLoginHint(val)) return true;
      if (val && typeof val === "object" && hasLoginPopup(val, level + 1)) return true;
    }
    return false;
  }
  function isDramaItem(it) {
    if (!it || typeof it !== "object" || Array.isArray(it)) return false;
    if (hasBookGuard(it)) return false;
    let hasId = false;
    for (const k of Object.keys(it)) {
      const v = it[k];
      if (keyMatches(DRAMA_ID_KEY, k) && hasKeyValue(v)) { hasId = true; break; }
    }
    if (!hasId) return false;
    let hasShow = false;
    for (const k of Object.keys(it)) {
      if (!it[k]) continue;
      const dk = normalizeDynamicKey(k);
      if (dk === "title" || dk === "name" || dk === "book_name" || dk === "cover" || dk === "cover_url" ||
        dk === "video" || dk === "video_url" || dk === "play_url" ||
        dk === "total_episode" || dk === "episode_cnt" || dk === "author" ||
        dk === "image" || dk === "image_url" || dk === "icon" || dk === "icon_url" ||
        dk === "jump_url" || dk === "landing_url" || dk === "desc" || dk === "description") { hasShow = true; break; }
    }
    return hasShow;
  }
  function isDramaAiTypeValue(val) {
    return typeof val === "string" && (DRAMA_AI_TYPE_RE.test(val) || DRAMA_AI_TYPE_RE.test(normalizeDynamicKey(val)));
  }
  function isDramaPromo(v) {
    if (!v || typeof v !== "object" || Array.isArray(v)) return false;
    for (const k of Object.keys(v)) {
      const val = v[k];
      if (val === undefined || val === null || val === "") continue;
      if (keyMatches(DRAMA_TYPE_KEY, k) && isDramaAiTypeValue(val)) return true;
    }
    if (hasBookGuard(v) || v.item_id || v.itemId) return false;
    let hasId = false, hasShow = false;
    for (const k of Object.keys(v)) {
      const val = v[k];
      if (val === undefined || val === null || val === "") continue;
      const dk = normalizeDynamicKey(k);
      if (dk === "item_id" && hasKeyValue(val)) return false;
      if (keyMatches(DRAMA_ID_KEY, k) && hasKeyValue(val)) hasId = true;
      if (typeof val === "string" && keyMatches(DRAMA_TYPE_KEY, k) && (DRAMA_TYPE_VALUE.test(val) || DRAMA_TYPE_VALUE.test(normalizeDynamicKey(val)) || DRAMA_DYNAMIC_OBJ_KEY.test(normalizeDynamicKey(val)))) return true;
      if (dk === "title" || dk === "name" || dk === "cover" || dk === "cover_url" ||
        dk === "video" || dk === "video_url" || dk === "play_url" ||
        dk === "total_episode" || dk === "episode_cnt" || dk === "author" ||
        dk === "image" || dk === "image_url" || dk === "icon" || dk === "icon_url" ||
        dk === "jump_url" || dk === "landing_url" || dk === "desc" || dk === "description") hasShow = true;
    }
    return hasId && hasShow;
  }
  function isDramaContainer(v, depth) {
    if (!v || typeof v !== "object") return false;
    const level = depth || 0;
    if (level > 4) return false;
    if (Array.isArray(v)) {
      return v.some((it) => it && typeof it === "object" && !Array.isArray(it) && (isDramaItem(it) || isDramaPromo(it)));
    }
    const keys = Object.keys(v);
    if (!keys.length) return false;
    if (hasBookGuard(v)) return false;
    if (isDramaPromo(v)) return true;
    return keys.some((k) => {
      const val = v[k];
      if (val === undefined || val === null || val === "") return false;
      if (keyMatches(DRAMA_ID_KEY, k) && hasKeyValue(val)) return true;
      if (typeof val === "string" && keyMatches(DRAMA_TYPE_KEY, k) && (DRAMA_TYPE_VALUE.test(val) || DRAMA_TYPE_VALUE.test(normalizeDynamicKey(val)) || DRAMA_DYNAMIC_OBJ_KEY.test(normalizeDynamicKey(val)))) return true;
      if (typeof val !== "object") return false;
      if (Array.isArray(val)) {
        return val.some((it) => it && typeof it === "object" && !Array.isArray(it) && (isDramaItem(it) || isDramaPromo(it)));
      }
      return isDramaContainer(val, level + 1);
    });
  }
  let readerScanSeen = 0;
  function isReaderElementArray(arr, allowShort) {
    if (!Array.isArray(arr) || arr.length < (allowShort ? 2 : 3)) return false;
    let paragraphCount = 0, adOrPromoCount = 0, matchedCount = 0, unmatchedCount = 0;
    const inspect = (it) => {
      if (!it || typeof it !== "object" || Array.isArray(it)) {
        unmatchedCount++;
        return false;
      }
      let typeVal = "";
      for (const k of Object.keys(it)) {
        const val = it[k];
        if (READER_TYPE_KEY.test(normalizeDynamicKey(k)) && typeof val === "string") { typeVal = val.trim(); break; }
      }
      let matched = false;
      if (/^(?:[a-z0-9]+_)*(?:paragraph|text|content|sentence|line)(?:_[a-z0-9]+)*$/i.test(normalizeDynamicKey(typeVal))) {
        paragraphCount++;
        matched = true;
      }
      if (isAdItem(it) || isReaderAdLikeItem(it) || isReaderPromoLikeItem(it)) {
        adOrPromoCount++;
        matched = true;
      }
      if (matched) matchedCount++; else unmatchedCount++;
      return paragraphCount >= 2 && adOrPromoCount >= 1;
    };
    for (let i = 0; i < arr.length; i++) if (inspect(arr[i])) return true;
    return !!allowShort && paragraphCount >= 1 && adOrPromoCount >= 1 && matchedCount >= 2 && unmatchedCount === 0;
  }
  function isReaderPayload(v, depth) {
    if (!v || typeof v !== "object") return false;
    const level = depth || 0;
    if (level > 4 || ++readerScanSeen > 2000) return false;
    if (Array.isArray(v)) {
      if (isReaderElementArray(v, level === 0)) return true;
      const limit = Math.min(v.length, 30);
      for (let i = 0; i < limit; i++) if (isReaderPayload(v[i], level + 1)) return true;
      return false;
    }
    const keys = Object.keys(v);
    let hasBook = false, hasContent = false;
    for (const k of keys) {
      const dk = normalizeDynamicKey(k);
      if (READER_MARK_KEY.test(dk)) return true;
      if (READER_BOOK_MARK_KEY.test(dk)) hasBook = true;
      if (READER_CONTENT_MARK_KEY.test(dk)) hasContent = true;
    }
    if (hasBook && hasContent) return true;
    const limit = Math.min(keys.length, 40);
    for (let i = 0; i < limit; i++) {
      const val = v[keys[i]];
      if (val && typeof val === "object" && isReaderPayload(val, level + 1)) return true;
    }
    return false;
  }
  function isAdMarkerValue(v) {
    if (v === false || v === 0) return false;
    if (typeof v === "number") return isFinite(v) && v !== 0;
    if (typeof v === "string") {
      const s = v.trim().toLowerCase();
      return s !== "" && s !== "0" && s !== "false" && s !== "none" && s !== "normal" && s !== "no";
    }
    return v !== null && v !== undefined;
  }
  function isReaderAdLikeItem(it) {
    if (!it || typeof it !== "object" || Array.isArray(it)) return false;
    for (const k of Object.keys(it)) {
      const val = it[k];
      const dk = normalizeDynamicKey(k);
      if (/(?:^|_)(?:ad_type|ad_creative_id|ad_source|ad_material|ad_slot_id)$/.test(dk) && isAdMarkerValue(val)) return true;
      if (READER_TYPE_KEY.test(dk) && typeof val === "string" && (READER_AD_TYPE_RE.test(val.trim()) || hasReaderTypeToken(val, READER_AD_TYPE_TOKENS))) return true;
    }
    return false;
  }
  function isStructuredPromoValue(v) {
    if (v && typeof v === "object" && !Array.isArray(v)) return !isEmpty(v);
    if (Array.isArray(v)) return v.some((it) => it && typeof it === "object" && !Array.isArray(it) && !isEmpty(it));
    return false;
  }
  function hasReaderPromoValue(v, depth) {
    if (v === false || v === 0 || v === null || v === undefined) return false;
    const level = depth || 0;
    if (level > 3) return true;
    if (typeof v === "string") {
      const s = v.trim().toLowerCase();
      return !(s === "" || s === "0" || s === "-1" || s === "false" || s === "no" || s === "none" || s === "null" || s === "undefined" || s === "{}" || s === "[]");
    }
    if (Array.isArray(v)) {
      const limit = Math.min(v.length, 20);
      for (let i = 0; i < limit; i++) if (hasReaderPromoValue(v[i], level + 1)) return true;
      return false;
    }
    if (typeof v === "object") {
      const keys = Object.keys(v);
      const limit = Math.min(keys.length, 40);
      for (let i = 0; i < limit; i++) if (hasReaderPromoValue(v[keys[i]], level + 1)) return true;
      return false;
    }
    return true;
  }
  function isReaderParagraphItem(it) {
    if (!it || typeof it !== "object" || Array.isArray(it)) return false;
    let paragraphType = false, hasText = false;
    for (const k of Object.keys(it)) {
      const val = it[k];
      const dk = normalizeDynamicKey(k);
      if (READER_TYPE_KEY.test(dk) && typeof val === "string" &&
        /^(?:[a-z0-9]+_)*(?:paragraph|text|content|sentence|line)(?:_[a-z0-9]+)*$/i.test(normalizeDynamicKey(val.trim()))) paragraphType = true;
      if (/^(?:text|content|tx|txt|paragraph|sentence|line)$/.test(dk) && typeof val === "string" && val.trim() !== "") hasText = true;
    }
    return paragraphType && hasText;
  }
  function isReaderPromoLikeItem(it) {
    if (!it || typeof it !== "object" || Array.isArray(it)) return false;
    if (isReaderParagraphItem(it)) {
      let hasPromoId = false;
      for (const k of Object.keys(it)) {
        const dk = normalizeDynamicKey(k);
        const dynamicAllowed = !READER_LOGIN_KEY.test(dk);
        if ((keyMatches(READER_PROMO_ID_KEY, k) || (dynamicAllowed && READER_DYNAMIC_PROMO_ID_KEY.test(dk))) && hasPromoIdValue(it[k])) {
          hasPromoId = true;
          break;
        }
      }
      if (!hasPromoId) return false;
    }
    for (const k of Object.keys(it)) {
      const val = it[k];
      const dk = normalizeDynamicKey(k);
      const dynamicAllowed = !READER_LOGIN_KEY.test(dk);
      if ((keyMatches(READER_FLAG_KEY, k) || (dynamicAllowed && (READER_DYNAMIC_FLAG_KEY.test(dk) || READER_DYNAMIC_SWITCH_EXTRA_KEY.test(dk)))) && isTrueFlag(val)) return true;
      if ((keyMatches(READER_PROMO_ID_KEY, k) || (dynamicAllowed && READER_DYNAMIC_PROMO_ID_KEY.test(dk))) && hasPromoIdValue(val)) return true;
      if ((keyMatches(READER_OBJ_KEY, k) || keyMatches(AD_OBJ_KEY, k) || FULLSCREEN_AD_OBJ_KEY.test(dk) || (dynamicAllowed && (READER_DYNAMIC_OBJ_KEY.test(dk) || READER_DYNAMIC_OBJ_EXTRA_KEY.test(dk) || READER_DYNAMIC_RESOURCE_KEY.test(dk)))) &&
        ((dk !== "promo" && dk !== "promotion") || isStructuredPromoValue(val)) && hasReaderPromoValue(val)) return true;
      if (READER_TYPE_KEY.test(dk) && typeof val === "string") {
        const t = val.trim();
        const nt = normalizeDynamicKey(t);
        if (READER_PROMO_TYPE_RE.test(t) || READER_PROMO_TYPE_RE.test(nt) || hasReaderTypeToken(t, READER_PROMO_TYPE_TOKENS) || READER_DYNAMIC_OBJ_KEY.test(nt) || READER_DYNAMIC_OBJ_EXTRA_KEY.test(nt) || DRAMA_AI_TYPE_RE.test(nt) || (DRAMA_DYNAMIC_OBJ_KEY.test(nt) && !hasBookGuard(it) && !it.item_id && !it.itemId)) return true;
      }
    }
    return false;
  }
  function isReaderAdItem(it) {
    return !!args.reader_clean && !!readerContext && isReaderAdLikeItem(it);
  }
  function isReaderPromoItem(it) {
    return !!args.reader_clean && !!readerContext && isReaderPromoLikeItem(it);
  }
  let seen = 0;
  let truncated = false;
  let protectLoginPopups = false;
  function cleanNode(node, hits, depth) {
    if (!node || typeof node !== "object") return false;
    if (depth > 10 || ++seen > 30000) { truncated = true; return false; }
    let ch = false;
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        const it = node[i];
        const itemIsAd = it && typeof it === "object" && !Array.isArray(it) && (isAdItem(it) || isReaderAdItem(it));
        const itemIsDrama = args.drama_clean && (isDramaItem(it) || isDramaPromo(it));
        const itemIsPromo = args.reader_clean && isReaderPromoItem(it);
        if ((itemIsAd || itemIsDrama || itemIsPromo) && hasLoginHint(it)) continue;
        if (itemIsAd) { node.splice(i, 1); hits.push("[]"); ch = true; continue; }
        if (itemIsDrama) { node.splice(i, 1); hits.push("短剧[]"); ch = true; continue; }
        if (itemIsPromo) { node.splice(i, 1); hits.push("阅读页推广[]"); ch = true; continue; }
        if (cleanNode(it, hits, depth + 1)) ch = true;
      }
      return ch;
    }
    for (const k of Object.keys(node)) {
      const v = node[k];
      if (v === null || v === undefined) continue;
      let preserveSubtree = false;
      const dramaDynamicKey = args.drama_clean ? normalizeDynamicKey(k) : "";
      const dramaDynamicAllowed = !!dramaDynamicKey && !READER_LOGIN_KEY.test(dramaDynamicKey);
      const popupDynamicKey = args.popup_clean ? normalizeDynamicKey(k) : "";
      const popupDynamicAllowed = !!popupDynamicKey && !READER_LOGIN_KEY.test(popupDynamicKey);
      if (args.popup_clean && (keyMatches(POPUP_SWITCH_KEY, k) || (popupDynamicAllowed && POPUP_DYNAMIC_SWITCH_KEY.test(popupDynamicKey)))) {
        if (protectLoginPopups) continue;
        const nv = switchValue(v);
        if (nv !== undefined) {
          if (v !== nv) { node[k] = nv; hits.push(k); ch = true; }
        } else if (typeof v === "object" && !isEmpty(v)) {
          delete node[k]; hits.push(k); ch = true;
        }
        continue;
      }
      if (args.popup_clean && (keyMatches(POPUP_OBJ_KEY, k) || (popupDynamicAllowed && POPUP_DYNAMIC_OBJ_KEY.test(popupDynamicKey))) && !isEmpty(v)) {
        if (hasLoginHint(v)) continue;
        if (typeof v === "object") { delete node[k]; hits.push("弹窗:" + k); ch = true; continue; }
        if (typeof v === "string" && v.length > 1 && (v.charAt(0) === "{" || v.charAt(0) === "[")) { delete node[k]; hits.push("弹窗:" + k); ch = true; continue; }
      }
      if (args.drama_clean && keyMatches(DRAMA_OBJ_KEY, k) && isDramaContainer(v)) {
        if (hasLoginHint(v)) continue;
        delete node[k]; hits.push("短剧:" + k); ch = true; continue;
      }
      if (args.drama_clean && typeof v === "object" && !Array.isArray(v) && isDramaPromo(v)) {
        if (hasLoginHint(v)) continue;
        delete node[k]; hits.push("短剧:" + k); ch = true; continue;
      }
      if (args.drama_clean && dramaDynamicAllowed && DRAMA_DYNAMIC_SWITCH_KEY.test(dramaDynamicKey)) {
        if (hasLoginHint(v) || (protectLoginPopups && (keyMatches(POPUP_SWITCH_KEY, k) || POPUP_DYNAMIC_SWITCH_KEY.test(dramaDynamicKey)))) {
          if (hasLoginHint(v)) preserveSubtree = true;
          continue;
        }
        const nv = switchValue(v);
        if (nv !== undefined) {
          if (v !== nv) { node[k] = nv; hits.push("短剧开关:" + k); ch = true; }
          continue;
        }
        if (typeof v === "object" && !isEmpty(v)) {
          delete node[k]; hits.push("短剧开关:" + k); ch = true; continue;
        }
      }
      if (args.drama_clean && dramaDynamicAllowed && DRAMA_DYNAMIC_OBJ_KEY.test(dramaDynamicKey) && hasReaderPromoValue(v)) {
        if (hasLoginHint(v)) { preserveSubtree = true; continue; }
        if (typeof v === "object" || (typeof v === "string" && v.trim() !== "")) {
          delete node[k]; hits.push("短剧:" + k); ch = true; continue;
        }
        const nv = switchValue(v);
        if (nv !== undefined) {
          if (v !== nv) { node[k] = nv; hits.push("短剧:" + k); ch = true; }
          continue;
        }
      }
      const readerKeyAllowed = args.reader_clean && readerContext;
      const readerDynamicKey = readerKeyAllowed ? normalizeDynamicKey(k) : "";
      const readerDynamicAllowed = readerKeyAllowed && !READER_LOGIN_KEY.test(readerDynamicKey);
      const readerSwitchMatched = readerKeyAllowed && (keyMatches(READER_SWITCH_KEY, k) ||
        (readerDynamicAllowed && !keyMatches(READER_FLAG_KEY, k) && (READER_DYNAMIC_SWITCH_KEY.test(readerDynamicKey) || READER_DYNAMIC_SWITCH_EXTRA_KEY.test(readerDynamicKey))));
      if (readerSwitchMatched) {
        if (hasLoginHint(v) || (protectLoginPopups && (FULLSCREEN_AD_KEY_RE.test(readerDynamicKey) || keyMatches(POPUP_SWITCH_KEY, k) || POPUP_DYNAMIC_SWITCH_KEY.test(readerDynamicKey)))) continue;
        const nv = switchValue(v);
        if (nv !== undefined) {
          if (v !== nv) { node[k] = nv; hits.push("阅读页开关:" + k); ch = true; }
          continue;
        }
        if (typeof v === "object" && !isEmpty(v)) {
          delete node[k]; hits.push("阅读页开关:" + k); ch = true; continue;
        }
      }
      const readerPromoIdMatched = readerKeyAllowed && (keyMatches(READER_PROMO_ID_KEY, k) ||
        (readerDynamicAllowed && READER_DYNAMIC_PROMO_ID_KEY.test(readerDynamicKey)));
      if (readerPromoIdMatched && hasPromoIdValue(v)) {
        if (hasLoginHint(v)) continue;
        delete node[k]; hits.push("阅读页:" + k); ch = true; continue;
      }
      const readerAdPerfMetaMatched = readerKeyAllowed && READER_AD_PERF_META_KEY.test(readerDynamicKey);
      if (readerAdPerfMetaMatched) {
        if (hasLoginHint(v)) continue;
        if (typeof v === "object" || (typeof v === "string" && v.trim() !== "") || isAdMarkerValue(v)) {
          delete node[k]; hits.push("阅读页:" + k); ch = true; continue;
        }
      }
      const readerObjMatched = readerKeyAllowed && (keyMatches(READER_OBJ_KEY, k) ||
        (readerDynamicAllowed && (READER_DYNAMIC_OBJ_KEY.test(readerDynamicKey) || READER_DYNAMIC_OBJ_EXTRA_KEY.test(readerDynamicKey) || READER_DYNAMIC_RESOURCE_KEY.test(readerDynamicKey))));
      const readerBarePromo = readerDynamicKey === "promo" || readerDynamicKey === "promotion";
      if (readerObjMatched && (!readerBarePromo || isStructuredPromoValue(v)) && hasReaderPromoValue(v)) {
        if (hasLoginHint(v)) continue;
        if (typeof v === "object" || (typeof v === "string" && v.trim() !== "")) {
          delete node[k]; hits.push("阅读页:" + k); ch = true; continue;
        }
        const nv = switchValue(v);
        if (nv !== undefined) {
          if (v !== nv) { node[k] = nv; hits.push("阅读页:" + k); ch = true; }
          continue;
        }
      }
      const readerFlagMatched = readerKeyAllowed && (keyMatches(READER_FLAG_KEY, k) ||
        (readerDynamicAllowed && READER_DYNAMIC_FLAG_KEY.test(readerDynamicKey)));
      if (readerFlagMatched) {
        if (hasLoginHint(v)) continue;
        const nv = switchValue(v);
        if (nv !== undefined) {
          if (v !== nv) { node[k] = nv; hits.push("阅读页标记:" + k); ch = true; }
          continue;
        }
        if (typeof v === "object" && !isEmpty(v)) {
          delete node[k]; hits.push("阅读页标记:" + k); ch = true; continue;
        }
      }
      if (keyMatches(AD_SWITCH_KEY, k) || FULLSCREEN_AD_SWITCH_KEY.test(normalizeDynamicKey(k))) {
        if (hasLoginHint(v) || (protectLoginPopups && FULLSCREEN_AD_KEY_RE.test(normalizeDynamicKey(k)))) continue;
        const nv = switchValue(v);
        if (nv !== undefined) {
          if (v !== nv) { node[k] = nv; hits.push(k); ch = true; }
          continue;
        }
        if (typeof v === "object" && !isEmpty(v)) {
          delete node[k]; hits.push(k); ch = true; continue;
        }
        if (normalizeDynamicKey(k) !== "ad" && normalizeDynamicKey(k) !== "ads") continue;
      }
      if ((keyMatches(AD_OBJ_KEY, k) || FULLSCREEN_AD_OBJ_KEY.test(normalizeDynamicKey(k))) && !isEmpty(v)) {
        if (hasLoginHint(v)) continue;
        if (typeof v === "object") { delete node[k]; hits.push(k); ch = true; continue; }
        if (typeof v === "string" && v.length > 1 && (v.charAt(0) === "{" || v.charAt(0) === "[")) { delete node[k]; hits.push(k); ch = true; continue; }
      }
      if (!preserveSubtree && typeof v === "object" && cleanNode(v, hits, depth + 1)) ch = true;
    }
    return ch;
  }
  if (AUTH_HOST_RE.test(hostOf(url)) || isAuthPath(url)) return $done({});
  if (typeof $response === "undefined") {
    const feedAd = FEED_AD_URL_RE.test(url);
    const readingPromo = !feedAd && READING_PROMO_URL_RE.test(url);
    if (!isAdSdk(url) && !feedAd && !readingPromo) return $done({});
    if (!args.empty_ad_sdk) { log("放行广告请求（开关已关）：" + url); return $done({}); }
    if (feedAd || readingPromo) {
      log((feedAd ? "阅读流广告请求本地秒空：" : "阅读页推广请求本地秒空：") + url);
      return echo(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }, EMPTY_AD_JSON);
    }
    log("广告请求本地秒空：" + url);
    return echo(200, { "Content-Type": "application/octet-stream", "Content-Length": "0", "Cache-Control": "no-store" }, "");
  }
  function decodeBytes(raw) {
    if (typeof raw === "string") return raw;
    if (!raw || typeof raw !== "object") return "";
    try {
      const view = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
      if (typeof TextDecoder !== "undefined") return new TextDecoder("utf-8").decode(view);
      let s = "";
      for (let i = 0; i < view.length; i++) s += String.fromCharCode(view[i]);
      try { return decodeURIComponent(escape(s)); } catch (_) { return s; }
    } catch (_) { return ""; }
  }
  function bodyText() {
    if (!$response) return "";
    const first = decodeBytes($response.body);
    if (first) return first;
    const second = decodeBytes($response.bodyBytes);
    return second || "";
  }
  function isOkResponse() {
    if (typeof $response === "undefined" || !$response) return false;
    const status = $response.status !== undefined ? $response.status : $response.statusCode;
    if (status === undefined || status === null || status === "") return true;
    if (typeof status === "number") return status >= 200 && status < 300;
    const text = String(status).trim();
    if (/^\d+$/.test(text)) {
      const code = Number(text);
      return code >= 200 && code < 300;
    }
    const match = /(?:^|\s)(\d{3})(?:\s|$)/.exec(text);
    if (!match) return true;
    const code = Number(match[1]);
    return code >= 200 && code < 300;
  }
  if (isAdSdk(url)) {
    if (!args.empty_ad_sdk || !isOkResponse() || bodyText() === "") return $done({});
    log("广告响应清空：" + url);
    return $done({ body: "" });
  }
  if (FEED_AD_URL_RE.test(url)) {
    if (!args.empty_ad_sdk || !isOkResponse() || bodyText() === "") return $done({});
    log("阅读流广告响应清空：" + url);
    return $done({ body: EMPTY_AD_JSON });
  }
  if (READING_PROMO_URL_RE.test(url) && args.empty_ad_sdk) {
    if (!isOkResponse() || bodyText() === "") return $done({});
    log("阅读页推广响应清空：" + url);
    return $done({ body: EMPTY_AD_JSON });
  }
  if (!args.clean_api || !isReadingApi(url) || !isOkResponse()) return $done({});
  const body = (() => {
    const text = bodyText();
    return text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
  })();
  const firstChar = body.trimStart().charAt(0);
  if (firstChar !== "{" && firstChar !== "[") return $done({});
  if (!AD_CLEAN_HINT.test(body)
    && !(args.popup_clean && (POPUP_CLEAN_HINT.test(body) || POPUP_DYNAMIC_HINT.test(body) || POPUP_DYNAMIC_CAMEL_HINT.test(body)))
    && !(args.drama_clean && DRAMA_HINT.test(body))
    && !(args.reader_clean && (READER_CLEAN_HINT.test(body) || READER_DYNAMIC_HINT.test(body) || READER_DYNAMIC_CAMEL_HINT.test(body)))) return $done({});
  let obj;
  try { obj = JSON.parse(body); } catch (_) { return $done({}); }
  if (!obj || typeof obj !== "object") return $done({});
  protectLoginPopups = false;
  loginScanSeen = 0;
  protectLoginPopups = hasLoginPopup(obj, 0);
  readerContext = false;
  if (args.reader_clean) {
    readerScanSeen = 0;
    readerContext = isReaderPayload(obj, 0) || (isReadingApi(url) && (READER_URL_PATH_RE.test(pathOf(url)) || READER_CONFIG_HINT.test(body)));
  }
  const hits = [];
  seen = 0;
  truncated = false;
  let changed = false;
  try { changed = cleanNode(obj, hits, 0); } catch (_) { changed = false; }
  if (truncated) log("清理遍历达到上限（深度 10 / 节点 30000），部分内容未扫描：" + url);
  if (!changed) return $done({});
  log("清理广告 / 弹窗 / 短剧字段及阅读页推广 " + hits.length + " 处：" + url + " → " + hits.slice(0, 10).join(","));
  return $done({ body: JSON.stringify(obj) });
}
try { dragonreadpure(); } catch (_) { $done({}); }
})();
