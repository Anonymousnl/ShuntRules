VERSION = "v117";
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
  const AD_SDK_HOST = /^(?:(?:[a-z0-9-]+\.)?pangolin-sdk-toutiao(?:-b)?\d*\.com|(?:[a-z0-9-]+\.)?ads\d+-normal[a-z0-9-]*\.zijieapi\.com)$/i;
  const AD_DOMAIN_HOST = /^(?:(?:[a-z0-9-]+\.)?pglstatp-(?:sdk-)?toutiao(?:-b)?\.com|ad-sign\.byteimg\.com)$/i;
  const EMPTY_AD_JSON = JSON.stringify({
    code: 0, err_no: 0, errNo: 0, status_code: 0, statusCode: 0, message: "success", msg: "success",
    data: { ad_data: [], adData: [], ad_items: [], adItems: [], list: [], creatives: [], ads: [], banner_list: [], bannerList: [], recommend_list: [], recommendList: [], has_more: false, hasMore: false },
    ads: [], data_list: [], dataList: []
  });
  const FEED_AD_URL_RE = /^https?:\/\/(?:ad\.zijieapi\.com(?::\d+)?\/api\/ad\/(?:v1\/(?:banner|patch|aggregate|recall_ads|byte_union|live_cmm)|splash(?:\/|\?|$)|v2\/ack\/splash|union\/sdk\/get_ads)|ib\.snssdk\.com(?::\d+)?\/api\/ad\/(?!(?:[^\/?#]*\/)*(?:inspire|incentive)(?:[\/?#_-]|$))[^?#]*)/i;
  const READING_PROMO_URL_RE = /^https?:\/\/reading\.snssdk\.com(?::\d+)?\/reading\/(?:commerceapi\/(?:ad(?:\/|\?|$)|chapter_end\/resource)|reader\/(?:banner\/mget|recommend(?:\/|\?|$)|book\/lastpage\/recommend))/i;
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
  const AD_OBJ_KEY = /^(?:ad|ads|ad_info|adInfo|ad_infos|adInfos|ad_info_map|adInfoMap|ad_list|adList|ad_data|adData|ad_config|adConfig|ad_setting|adSetting|ad_unit|adUnit|ad_slot|adSlot|ad_position|adPosition|ad_params|adParams|ad_meta|adMeta|ad_material|adMaterial|ad_creative|adCreative|ad_json|adJson|ad_content|adContent|ad_source|adSource|ad_banner|adBanner|banner_ad|bannerAd|insert_ad|insertAd|inter_ad|interAd|interstitial_ad|interstitialAd|page_ad|pageAd|page_turn_ad|pageTurnAd|splash_ad|splashAd|reader_ad|readerAd|video_ad|videoAd|advertisement|ad_detail|adDetail|ad_item|adItem|ad_items|adItems|ad_extra|adExtra|ad_extra_info|adExtraInfo|ad_resource|adResource|ad_card|adCard|ad_tag|adTag|ad_url|adUrl|ad_link|adLink|ad_landing|adLanding|ad_track|adTrack|ad_monitor|adMonitor|ad_event|adEvent|advertisement_info|advertisementInfo|advertisement_list|advertisementList|ad_info_list|adInfoList|ad_list_info|adListInfo|ad_slot_list|adSlotList|ad_unit_list|adUnitList|ad_style_info|adStyleInfo|ad_image|adImage|ad_img|adImg|ad_pic|adPic|ad_icon|adIcon|ad_badge|adBadge|ad_label|adLabel)$/;
  const AD_SWITCH_KEY = /^(?:ad|ads|ad_switch|adSwitch|has_ad|hasAd|is_ad|isAd|show_ad|showAd|ad_enable|adEnable|ad_enabled|adEnabled|ad_open|adOpen|enable_ad|enableAd|ad_show|adShow|need_ad|needAd|has_ads|hasAds|show_ads|showAds|ads_enable|adsEnable|ads_enabled|adsEnabled|is_ads|isAds|is_advert|isAdvert|ad_visible|adVisible|ad_allowed|adAllowed|ad_switch_enable|adSwitchEnable|ad_toggle|adToggle|ads_switch|adsSwitch|ads_show|adsShow|enable_ads|enableAds|has_advert|hasAdvert|has_adverts|hasAdverts|ad_available|adAvailable|ad_loaded|adLoaded|load_ad|loadAd|preload_ad|preloadAd)$/;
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
  const POPUP_DYNAMIC_CATS = "ad|ads|promo|promotion|full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|start|begin|final|between|inter|interstitial|mid|middle|break|interval|gap|separator|skip|turn|transition|flip|switch|overlay|in|inline|article|content|float|welfare|activity|invite|guide|reward|coin|sign|checkin|update|upgrade|rating|launch|open|insert|splash";
  const POPUP_DYNAMIC_TOKENS = "popups?|pop_ups?|dialogs?|modals?|splash(?:es)?|open_screens?|interstitials?|insert_screens?|float(?:ing)?_(?:layer|window|view|card)s?";
  const POPUP_DYNAMIC_SUFFIXES = "list|info|data|config|card|module|modules|window|layer|box|panel|view|container|wrapper|dialog|popup|ad|ads|banner|promo|promotion|content|detail|extra|item|items|area|section|zone|group|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|views";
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
  const POPUP_DYNAMIC_HINT = /"(?:[a-z0-9]+[_-])*(?:popups?|pop[-_]?ups?|dialogs?|modals?|splash(?:es)?|open[-_]?screens?|interstitials?|insert[-_]?screens?|float(?:ing)?[-_]?(?:layer|window|view|card)s?)(?:[_-][a-z0-9]+)*"/i;
  const POPUP_DYNAMIC_CAMEL_HINT = /"(?:[A-Za-z0-9]+[-_])*[A-Za-z0-9]*(?:popups?|pop[-_]?ups?|dialogs?|modals?|splash(?:es)?|open[-_]?screens?|interstitials?|insert[-_]?screens?|float(?:ing)?[-_]?(?:layer|window|view|card)s?)[A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*"/i;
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
  const DRAMA_HINT = /"(?:short[-_]?play|shortplay|playlet|short[-_]?drama|mini[-_]?drama|micro[-_]?drama|video[-_]?drama|drama|dramas|promotion|promotions|reader[-_]?promotion|bottom[-_]?recommend|recommend[-_]?drama|drama[-_]?card|promotion[-_]?card)[a-zA-Z0-9_-]*"/i;
  const DRAMA_ID_KEY = /^(?:short_?play_?id|shortplayid|playlet_?id|playletid|drama_?id|dramaid|short_?drama_?id|shortdramaid|mini_?drama_?id|minidramaid|micro_?drama_?id|microdramaid)$/i;
  const DRAMA_TYPE_KEY = /^(?:type|item_?type|itemType|card_?type|cardType|template|render_?type|renderType|module_?type|moduleType|sub_?type|subType|content_?type|contentType)$/i;
  const DRAMA_TYPE_VALUE = /(?:short[-_ ]?play|shortplay|playlet|short[-_ ]?drama|mini[-_ ]?drama|micro[-_ ]?drama|drama[-_ ]?card|promotion[-_ ]?drama|video[-_ ]?drama)/i;
  const READER_MARK_KEY = /^(?:chapter_?id|chapter_?title|chapter_?content|chapter_?data|chapter_?info|chapter_?index|chapter_?no|chapter_?num|reader_?info|reader_?data|reader_?page|paragraphs?|paragraph_?list|page_?list|next_?chapter|pre_?chapter|prev_?chapter|book_?content|content_?html|reader_?elements|reader_?blocks|content_?elements|content_?blocks|chapter_?elements|chapter_?blocks|reader_?content|reader_?text|reader_?paragraph_?list)$/i;
  const READER_BOOK_MARK_KEY = /^(?:book_?id|book_?name)$/i;
  const READER_CONTENT_MARK_KEY = /^(?:content|content_?text|html_?content|paragraphs?)$/i;
  const READER_OBJ_KEY = /^(?:in_page_ad|inPageAd|inline_ad|inlineAd|in_article_ad|inArticleAd|in_content_ad|inContentAd|article_ad|articleAd|content_ad|contentAd|chapter_ad|chapterAd|chapter_inner_ad|chapterInnerAd|chapter_break_ad|chapterBreakAd|chapter_separator_ad|chapterSeparatorAd|chapter_bottom_ad|chapterBottomAd|chapter_end_ad|chapterEndAd|chapter_end_banner|chapterEndBanner|end_page_ad|endPageAd|end_page_banner|endPageBanner|reader_end_ad|readerEndAd|reader_end_banner|readerEndBanner|next_page_ad|nextPageAd|next_page_banner|nextPageBanner|bottom_page_ad|bottomPageAd|bottom_page_banner|bottomPageBanner|reader_page_ad|readerPageAd|reader_inner_ad|readerInnerAd|reader_bottom_ad|readerBottomAd|reader_bottom_ads|readerBottomAds|bottom_ad|bottomAd|bottom_ads|bottomAds|bottom_ad_list|bottomAdList|bottom_ad_info|bottomAdInfo|bottom_ad_data|bottomAdData|top_ad|topAd|reader_page_bottom_ad|readerPageBottomAd|chapter_bottom_ads|chapterBottomAds|chapter_page_ad|chapterPageAd|reader_top_ad|readerTopAd|reader_top_view_ad|readerTopViewAd|top_view_ad|topViewAd|page_inner_ad|pageInnerAd|page_bottom_ad|pageBottomAd|page_bottom_banner|pageBottomBanner|bottom_ad_banner|bottomAdBanner|float_ad|floatAd|bottom_float_ad|bottomFloatAd|middle_ad|middleAd|paragraph_ad|paragraphAd|ad_paragraph|adParagraph|ad_block|adBlock|ad_element|adElement|text_link_ad|textLinkAd|link_ad|linkAd|word_ad|wordAd|rich_text_ad|richTextAd|feed_ad|feedAd|native_ad|nativeAd|banner|banner_list|bannerList|banner_info|bannerInfo|bottom_banner_list|bottomBannerList|bottom_banner_info|bottomBannerInfo|banner_config|bannerConfig|banner_card|bannerCard|banner_module|bannerModule|banner_box|bannerBox|bottom_banner|bottomBanner|reader_banner|readerBanner|reader_bottom_banner|readerBottomBanner|page_front_ad|pageFrontAd|reader_text_link_ad|readerTextLinkAd|reader_disconnected_ad|readerDisconnectedAd|reader_ad_for_sati|readerAdForSati|top_banner|topBanner|reader_top_banner|readerTopBanner|promo|promotion|promo_banner|promoBanner|reader_promo_banner|readerPromoBanner|float_banner|floatBanner|image_banner|imageBanner|native_banner|nativeBanner|video_banner|videoBanner|invite_card|inviteCard|invite_banner|inviteBanner|invite_bar|inviteBar|bottom_invite|bottomInvite|welfare_banner|welfareBanner|activity_banner|activityBanner|welfare_card|welfareCard|activity_card|activityCard|bottom_download|bottomDownload|download_card|downloadCard|download_banner|downloadBanner|app_download_card|appDownloadCard|app_download_banner|appDownloadBanner|open_app_card|openAppCard|open_app_banner|openAppBanner|deeplink_card|deeplinkCard|deeplink_banner|deeplinkBanner|cta_card|ctaCard|cta_banner|ctaBanner|guide_card|guideCard|guide_banner|guideBanner|reader_download|readerDownload|reader_guide|readerGuide|bottom_promo|bottomPromo|bottom_promotion|bottomPromotion|reader_promo|readerPromo|reader_promotion|readerPromotion|reading_promo|readingPromo|reading_promotion|readingPromotion|chapter_promo|chapterPromo|chapter_promotion|chapterPromotion|page_promo|pagePromo|page_promotion|pagePromotion|promo_card|promoCard|promo_module|promoModule|promo_list|promoList|reader_promo_card|readerPromoCard|reader_promo_list|readerPromoList|bottom_promo_card|bottomPromoCard|bottom_promo_list|bottomPromoList|promo_banner_list|promoBannerList|bottom_module|bottomModule|bottom_modules|bottomModules|reader_bottom_modules|readerBottomModules|recommend|recommendation|recommendation_list|recommendationList|recommendation_info|recommendationInfo|recommendation_data|recommendationData|recommendation_card|recommendationCard|recommendation_module|recommendationModule|recommend_list|recommendList|recommend_info|recommendInfo|recommend_data|recommendData|more_recommend|moreRecommend|more_recommend_list|moreRecommendList|related_recommend|relatedRecommend|related_recommend_list|relatedRecommendList|related_recommend_books|relatedRecommendBooks|related_books|relatedBooks|related_book|relatedBook|related_book_list|relatedBookList|reader_related_books|readerRelatedBooks|reader_related_book|readerRelatedBook|similar_books|similarBooks|similar_book|similarBook|similar_book_list|similarBookList|same_author|sameAuthor|same_author_books|sameAuthorBooks|same_category|sameCategory|same_category_books|sameCategoryBooks|author_recommend|authorRecommend|author_recommend_books|authorRecommendBooks|category_recommend|categoryRecommend|category_recommend_books|categoryRecommendBooks|bottom_recommend|bottomRecommend|bottom_recommend_card|bottomRecommendCard|bottom_recommend_books|bottomRecommendBooks|bottom_recommend_list|bottomRecommendList|bottom_recommend_info|bottomRecommendInfo|bottom_recommend_data|bottomRecommendData|bottom_recommend_module|bottomRecommendModule|bottom_book|bottomBook|bottom_books|bottomBooks|bottom_book_list|bottomBookList|bottom_book_recommend|bottomBookRecommend|page_bottom_recommend|pageBottomRecommend|page_bottom_recommend_list|pageBottomRecommendList|page_bottom_recommend_info|pageBottomRecommendInfo|page_bottom_books|pageBottomBooks|more_books|moreBooks|more_book_list|moreBookList|reader_bottom_recommend|readerBottomRecommend|reader_bottom_recommend_list|readerBottomRecommendList|reader_bottom_recommend_info|readerBottomRecommendInfo|reading_bottom_recommend|readingBottomRecommend|reader_recommend|readerRecommend|reader_recommend_list|readerRecommendList|reading_recommend|readingRecommend|chapter_end_recommend|chapterEndRecommend|chapter_end_recommend_books|chapterEndRecommendBooks|chapter_end_module|chapterEndModule|chapter_recommend|chapterRecommend|end_recommend|endRecommend|end_page_recommend|endPageRecommend|end_page_recommend_books|endPageRecommendBooks|next_recommend|nextRecommend|book_recommend|bookRecommend|recommend_book|recommendBook|recommend_books|recommendBooks|book_recommend_list|bookRecommendList|recommend_book_list|recommendBookList|guess_like|guessLike|guess_like_list|guessLikeList|you_may_like|youMayLike|hot_recommend|hotRecommend|page_recommend|pageRecommend|bottom_feed|bottomFeed|reader_feed|readerFeed|end_feed|endFeed|recommend_card|recommendCard|recommend_module|recommendModule|end_card|endCard|chapter_end_card|chapterEndCard|short_drama_banner|shortDramaBanner|drama_banner|dramaBanner|reader_short_drama|readerShortDrama|short_play_banner|shortPlayBanner)$/;
  const READER_SWITCH_KEY = /^(?:reader_ad_show|readerAdShow|show_reader_ad|showReaderAd|reader_ad_enable|readerAdEnable|enable_reader_ad|enableReaderAd|reader_ad_switch|readerAdSwitch|reader_ad_visible|readerAdVisible|bottom_ad_show|bottomAdShow|show_bottom_ad|showBottomAd|bottom_ad_enable|bottomAdEnable|enable_bottom_ad|enableBottomAd|bottom_ad_switch|bottomAdSwitch|bottom_ad_visible|bottomAdVisible|page_ad_show|pageAdShow|show_page_ad|showPageAd|page_ad_enable|pageAdEnable|page_ad_switch|pageAdSwitch|page_turn_ad_show|pageTurnAdShow|show_page_turn_ad|showPageTurnAd|page_turn_ad_enable|pageTurnAdEnable|in_page_ad_show|inPageAdShow|show_in_page_ad|showInPageAd|in_page_ad_enable|inPageAdEnable|in_page_ad_switch|inPageAdSwitch|chapter_ad_show|chapterAdShow|show_chapter_ad|showChapterAd|chapter_ad_enable|chapterAdEnable|chapter_ad_switch|chapterAdSwitch|reader_promo_show|readerPromoShow|show_reader_promo|showReaderPromo|reader_promo_enable|readerPromoEnable|enable_reader_promo|enableReaderPromo|reader_promo_switch|readerPromoSwitch|bottom_promo_show|bottomPromoShow|show_bottom_promo|showBottomPromo|bottom_promo_enable|bottomPromoEnable|bottom_promo_switch|bottomPromoSwitch|bottom_recommend_show|bottomRecommendShow|show_bottom_recommend|showBottomRecommend|bottom_recommend_enable|bottomRecommendEnable|enable_bottom_recommend|enableBottomRecommend|bottom_recommend_switch|bottomRecommendSwitch|reader_recommend_show|readerRecommendShow|show_reader_recommend|showReaderRecommend|reader_recommend_enable|readerRecommendEnable|enable_reader_recommend|enableReaderRecommend|reader_recommend_switch|readerRecommendSwitch|related_books_show|relatedBooksShow|related_books_enable|relatedBooksEnable|similar_books_show|similarBooksShow|similar_books_enable|similarBooksEnable|same_author_show|sameAuthorShow|same_author_enable|sameAuthorEnable|same_author_switch|sameAuthorSwitch|same_category_show|sameCategoryShow|page_bottom_ad_show|pageBottomAdShow|show_page_bottom_ad|showPageBottomAd|page_bottom_ad_enable|pageBottomAdEnable|page_bottom_banner_show|pageBottomBannerShow|show_page_bottom_banner|showPageBottomBanner|page_bottom_banner_enable|pageBottomBannerEnable|reader_bottom_banner_show|readerBottomBannerShow|show_reader_bottom_banner|showReaderBottomBanner|reader_bottom_banner_enable|readerBottomBannerEnable|chapter_banner_show|chapterBannerShow|show_chapter_banner|showChapterBanner|chapter_banner_enable|chapterBannerEnable|end_page_ad_show|endPageAdShow|show_end_page_ad|showEndPageAd|end_page_ad_enable|endPageAdEnable|reader_end_ad_show|readerEndAdShow|show_reader_end_ad|showReaderEndAd|reader_end_ad_enable|readerEndAdEnable|bottom_books_show|bottomBooksShow|show_bottom_books|showBottomBooks|bottom_books_enable|bottomBooksEnable|related_books_visible|relatedBooksVisible|related_books_switch|relatedBooksSwitch|reader_related_books_show|readerRelatedBooksShow|reader_related_books_enable|readerRelatedBooksEnable|bottom_download_show|bottomDownloadShow|show_bottom_download|showBottomDownload|bottom_download_enable|bottomDownloadEnable|download_card_show|downloadCardShow|show_download_card|showDownloadCard|download_card_enable|downloadCardEnable|download_banner_show|downloadBannerShow|show_download_banner|showDownloadBanner|download_banner_enable|downloadBannerEnable|open_app_card_show|openAppCardShow|show_open_app_card|showOpenAppCard|open_app_card_enable|openAppCardEnable|open_app_banner_show|openAppBannerShow|show_open_app_banner|showOpenAppBanner|open_app_banner_enable|openAppBannerEnable|deeplink_card_show|deeplinkCardShow|show_deeplink_card|showDeeplinkCard|deeplink_card_enable|deeplinkCardEnable|deeplink_banner_show|deeplinkBannerShow|show_deeplink_banner|showDeeplinkBanner|deeplink_banner_enable|deeplinkBannerEnable|cta_card_show|ctaCardShow|show_cta_card|showCtaCard|cta_card_enable|ctaCardEnable|cta_banner_show|ctaBannerShow|show_cta_banner|showCtaBanner|cta_banner_enable|ctaBannerEnable|guide_card_show|guideCardShow|show_guide_card|showGuideCard|guide_card_enable|guideCardEnable|guide_banner_show|guideBannerShow|show_guide_banner|showGuideBanner|guide_banner_enable|guideBannerEnable|bottom_ad_list_show|bottomAdListShow|bottom_banner_list_show|bottomBannerListShow|bottom_recommend_list_show|bottomRecommendListShow|bottom_recommend_card_show|bottomRecommendCardShow|page_bottom_recommend_show|pageBottomRecommendShow|page_bottom_recommend_enable|pageBottomRecommendEnable|end_page_recommend_show|endPageRecommendShow|end_page_recommend_enable|endPageRecommendEnable|chapter_end_recommend_show|chapterEndRecommendShow|chapter_end_recommend_enable|chapterEndRecommendEnable|reader_bottom_modules_show|readerBottomModulesShow|reader_bottom_modules_enable|readerBottomModulesEnable|reader_related_show|readerRelatedShow|banner_ad_show|bannerAdShow|bottom_banner_enable|bottomBannerEnable|bottom_banner_show|bottomBannerShow|show_bottom_banner|showBottomBanner|reader_banner_enable|readerBannerEnable|reader_banner_show|readerBannerShow|show_reader_banner|showReaderBanner)$/;
  const READER_FLAG_KEY = /^(?:is_promo|isPromo|is_promotion|isPromotion|is_recommend|isRecommend|is_recommend_ad|isRecommendAd|is_promo_ad|isPromoAd|is_reader_ad|isReaderAd|is_reader_promo|isReaderPromo|is_banner_ad|isBannerAd|is_guess_like|isGuessLike|is_related|isRelated|is_related_book|isRelatedBook|is_same_author|isSameAuthor|has_promo|hasPromo|has_recommend|hasRecommend)$/;
  const READER_PROMO_ID_KEY = /^(?:promo_id|promoId|promotion_id|promotionId|recommend_id|recommendId|recommend_card_id|recommendCardId|rec_id|recId|recommend_book_id|recommendBookId|related_book_id|relatedBookId|similar_book_id|similarBookId)$/;
  const READER_TYPE_KEY = /^(?:type|item_?type|card_?type|template|render_?type|style_?type|element_?type|paragraph_?type|block_?type|component_?type|view_?type|node_?type|module_?type|sub_?type|content_?type)$/i;
  const READER_AD_TYPE_RE = /^(?:ad|ads|advert|advertisement)(?:[_-][a-z0-9]+)*$|^(?:[a-z0-9]+[_-])*(?:banner_ad|native_ad|feed_ad|inline_ad|video_ad|page_ad|page_turn_ad|chapter_ad|chapter_break_ad|reader_ad|promo_ad|promotion_ad|text_link_ad|link_ad|word_ad|rich_text_ad|ad_banner|ad_card|ad_block|ad_paragraph|ad_element)(?:[_-][a-z0-9]+)*$/i;
  const READER_PROMO_TYPE_RE = /^(?:promo|promotion|recommend|recommendation|banner)(?:[_-][a-z0-9]+)*$|^(?:[a-z0-9]+[_-])*(?:bottom_banner|bottom_promo|bottom_promotion|bottom_recommend|bottom_recommend_book|bottom_recommend_books|bottom_recommend_card|bottom_recommend_list|page_bottom_recommend_book|reader_bottom_recommend_list|end_page_recommend|chapter_end_recommend|bottom_module|bottom_modules|bottom_book|bottom_books|bottom_book_recommend|reader_bottom_modules|reader_banner|reader_promo|reader_promotion|reader_recommend|reader_related_book|reader_related_books|book_recommend|recommend_book|recommend_card|recommend_module|related_book|related_books|related_recommend|similar_book|similar_books|same_author|same_author_books|same_category|same_category_books|author_recommend|category_recommend|more_recommend|guess_like|you_may_like|hot_recommend|chapter_end_banner|reader_end_banner|end_page_ad|end_page_banner|bottom_download|download_card|download_banner|app_download_card|app_download_banner|open_app_card|open_app_banner|deeplink_card|deeplink_banner|cta_card|cta_banner|guide_card|guide_banner|reader_download|reader_guide|short_drama_banner|drama_banner|short_play_banner|welfare_card|activity_card|welfare_banner|activity_banner|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|more_book|more_books|page_bottom_book|page_bottom_books)(?:[_-][a-z0-9]+)*$/i;
  const READER_AD_TYPE_TOKENS = new Set(["ad", "ads", "advert", "advertisement"]);
  const READER_PROMO_TYPE_TOKENS = new Set(["promo", "promotion", "recommend", "recommendation", "banner", "invite"]);
  const hasReaderTypeToken = (value, tokens) => {
    const normalized = normalizeDynamicKey(value).replace(/^_+|_+$/g, "");
    return !!normalized && normalized.split("_").some((part) => tokens.has(part));
  };
  const READER_CLEAN_HINT = new RegExp('"(?:' + keyAlternatives(READER_OBJ_KEY) + "|" + keyAlternatives(READER_SWITCH_KEY) + "|" + keyAlternatives(READER_FLAG_KEY) + "|" + keyAlternatives(READER_PROMO_ID_KEY) + '|promo|promotion|recommend|banner)"', 'i');
  const READER_DYNAMIC_OBJ_KEY = /^(?:(?:(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|drama|short|play|shortplay|playlet|video)_)+(?:ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)|(?:book|novel)_(?:ad|ads|advert|advertisement|banner|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?))(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views))*|(?:banner|promo|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views))*|(?:ad|ads|advert|advertisement)(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views))+)$/i;
  const READER_DYNAMIC_SWITCH_KEY = /^(?:(?:(?:(?:is|has|need|can|should|must|will)_)?(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|drama|short|play|shortplay|playlet|video)_)*(?:ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views))*_(?:flag|displayed|display|enabled|enable|allowed|allow|visible|switch|show|open|on|status|state|active|available|loaded|toggle|toggled))|(?:(?:book|novel)_)?(?:(?:is|has|need|can|should|must|will)_)?(?:(?:show|enable|allow|display|need|open|can|should|must|will)_)+(?:(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|drama|short|play|shortplay|playlet|video)_)*)?(?:ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)(?:_(?:list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views|flag|displayed|display|enabled|enable|allowed|allow|visible|switch|show|open|on|status|state|active|available|loaded|toggle|toggled))*)$/i;
  const READER_DYNAMIC_FLAG_KEY = /^(?:(?:(?:(?:book|novel)_)?(?:is|has|need)_(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|drama|short|play|shortplay|playlet|video)_)*(?:ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)|(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|drama|short|play|shortplay|playlet|video)_)+(?:ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?))(?:_(?:flag|enabled|visible|show|status|state|active|available|loaded|toggle|toggled))?|(?:book|novel)_(?:ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)_(?:flag|enabled|visible|show|status|state|active|available|loaded|toggle|toggled)|(?:ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)_(?:flag|enabled|visible|show|status|state|active|available|loaded|toggle|toggled))$/i;
  const READER_DYNAMIC_RESOURCE_KEY = /^(?:(?:(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|drama|short|play|shortplay|playlet|video)_)+)?(?:interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like(?:_list)?|you_may_like(?:_list)?|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)|(?:book|novel)_(?:interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like(?:_list)?|you_may_like(?:_list)?|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|ad|ads|advert|advertisement|banner|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?))_(?:[a-z0-9]+_)*(?:urls|url|uris|uri|images|image|imgs|img|pics|pic|pictures|picture|icons|icon|logos|logo|avatars|avatar|portraits|portrait|links|link|landings|landing|schemes|scheme|deeplinks|deeplink|jumps|jump|covers|cover|srcs|src|paths|path|bgs|bg|backgrounds|background|sources|source|resources|resource|htmls|html|webviews|webview|h5|pages|page|texts|text|descriptions|description|desc|copies|copy|contents|content)$/i;
  const READER_DYNAMIC_PROMO_ID_KEY = /^(?:(?:(?:(?:book|novel)_)?(?:(?:full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|interstitial|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|drama|short|play|shortplay|playlet|video)_)+)?(?:interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like(?:_list)?|you_may_like(?:_list)?|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|promo|promotion|recommend|recommendation|banner|ad|ads|advert|advertisement|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?)|(?:book|novel)_(?:interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like(?:_list)?|you_may_like(?:_list)?|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|ad|ads|advert|advertisement|banner|recommend|recommendation|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?))_(?:id|card_id|book_id|item_id|slot_id|creative_id|unit_id|template_id|position_id|material_id|plan_id)$/i;
  const READER_LOGIN_KEY = /(?:^|_)(?:login|logout|signin|signup|register|password|passport|auth|authorization|authenticate|authentication|oauth|token|session|sso|captcha|verify|account|security)(?:_|$)/i;
  const READER_DYNAMIC_HINT = /"(?:[a-z0-9]+[_-])*(?:ad|ads|advert|advertisement|banner|invite|promo|promotion|recommend|recommendation|interstitials?|insert[-_]?screens?|open[-_]?screens?|related[-_]?books?|similar[-_]?books?|same[-_]?author(?:[-_]?books?)?|same[-_]?category(?:[-_]?books?)?|guess[-_]?(?:you[-_]?)?like|you[-_]?may[-_]?like|more[-_]?books?|page[-_]?bottom[-_]?books?|bottom[-_]?books?|reader[-_]?download|reader[-_]?guide|bottom[-_]?feed|reader[-_]?feed|end[-_]?feed|end[-_]?card|chapter[-_]?end[-_]?card|chapter[-_]?end[-_]?module|bottom[-_]?modules?|download[-_]?cards?|guide[-_]?cards?|welfare[-_]?cards?|activity[-_]?cards?|invite[-_]?cards?|open[-_]?app[-_]?cards?|deeplink[-_]?cards?|cta[-_]?cards?)(?:[_-][a-z0-9]+)*"/i;
  const READER_DYNAMIC_CAMEL_HINT = /"(?:[A-Za-z0-9]+[-_])*[A-Za-z0-9]*(?:[Aa]dvertisement|[Aa]dvert|[Aa]ds|[Aa]d|[Bb]anner|[Ii]nvite|[Pp]romotion|[Pp]romo|[Rr]ecommendation|[Rr]ecommend|interstitials?|insert[-_]?screens?|open[-_]?screens?|[Rr]elated[-_]?[Bb]ooks?|[Ss]imilar[-_]?[Bb]ooks?|[Ss]ame[-_]?[Aa]uthor(?:[-_]?[Bb]ooks?)?|[Ss]ame[-_]?[Cc]ategory(?:[-_]?[Bb]ooks?)?|[Gg]uess[-_]?(?:[Yy]ou[-_]?)?[Ll]ike|[Yy]ou[-_]?[Mm]ay[-_]?[Ll]ike|[Mm]ore[-_]?[Bb]ooks?|[Pp]age[-_]?[Bb]ottom[-_]?[Bb]ooks?|[Bb]ottom[-_]?[Bb]ooks?|[Rr]eader[-_]?[Dd]ownload|[Rr]eader[-_]?[Gg]uide|[Bb]ottom[-_]?[Ff]eed|[Rr]eader[-_]?[Ff]eed|[Ee]nd[-_]?[Ff]eed|[Ee]nd[-_]?[Cc]ard|[Cc]hapter[-_]?[Ee]nd[-_]?[Cc]ard|[Cc]hapter[-_]?[Ee]nd[-_]?[Mm]odule|[Bb]ottom[-_]?[Mm]odules?|download[-_]?cards?|guide[-_]?cards?|welfare[-_]?cards?|activity[-_]?cards?|invite[-_]?cards?|open[-_]?app[-_]?cards?|deeplink[-_]?cards?|cta[-_]?cards?)[A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*"/i;
  const READER_EXTRA_PREFIX = "full|fullscreen|screen|reader|reading|page|pages|bottom|top|chapter|end|next|prev|previous|last|first|front|start|begin|final|between|inter|mid|middle|break|disconnected|sati|text_link|interval|gap|separator|skip|transition|flip|switch|overlay|insert|interstitial|in|inline|article|content|related|similar|same|author|category|more|hot|guide|download|app|open|deeplink|cta|entry|exit|turn|float|welfare|activity|invite|drama|short|play|shortplay|playlet|video";
  const READER_EXTRA_BASE = "ad|ads|advert|advertisement|banner|promo|promotion|recommend|recommendation|interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like|you_may_like|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?";
  const READER_EXTRA_OBJ_BASE = "ad|ads|advert|advertisement|banner|promo|recommend|recommendation|interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like|you_may_like|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?";
  const READER_EXTRA_BOOK_BASE = "ad|ads|advert|advertisement|banner|recommend|recommendation|interstitial|interstitials|insert_screen|insert_screens|open_screen|open_screens|related_books?|similar_books?|same_author(?:_books?)?|same_category(?:_books?)?|author_recommend(?:_books?)?|category_recommend(?:_books?)?|guess_like(?:_list)?|guess_you_like|you_may_like|more_books?|bottom_books?|page_bottom_books?|reader_related_books?|reader_bottom_books?|reader_download|reader_guide|bottom_download|download_banner|guide_banner|hot_recommend(?:_books?)?|bottom_feed|reader_feed|end_feed|end_card|chapter_end_card|chapter_end_module|bottom_modules?|reader_bottom_modules?|download_cards?|guide_cards?|welfare_cards?|activity_cards?|invite_cards?|open_app_cards?|deeplink_cards?|cta_cards?";
  const READER_EXTRA_SUFFIX = "list|info|data|config|card|module|modules|book|books|item|items|detail|extra|bar|feed|slot|unit|ad|ads|banner|promo|promotion|recommend|recommendation|area|section|zone|group|wrapper|container|box|panel|view|element|elements|block|blocks|entry|entries|cell|tile|carousel|swiper|drawer|strip|ribbon|layer|popup|dialog|window|widget|widgets|component|components|layout|layouts|frame|frames|pane|panes|notice|notices|prompt|prompts|shelf|shelves|rail|rails|dock|docks|tray|trays|channel|channels|band|bands|cards|panels|boxes|containers|wrappers|sections|zones|groups|layers|popups|dialogs|windows|lists|banners|promos|promotions|recommendations|views|position|positions|tag|tags|label|labels|style|styles|trace|traces|track|tracks|monitor|monitors|metric|metrics|event|events|placement|placements|scene|scenes|exposure|exposures|creative|creatives|type|types|index|idx|id|ids|full_screen|fullscreen";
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
        dk === "total_episode" || dk === "episode_cnt" || dk === "author") { hasShow = true; break; }
    }
    return hasShow;
  }
  function isDramaPromo(v) {
    if (!v || typeof v !== "object" || Array.isArray(v)) return false;
    if (hasBookGuard(v) || v.item_id || v.itemId) return false;
    let hasId = false, hasShow = false;
    for (const k of Object.keys(v)) {
      const val = v[k];
      if (val === undefined || val === null || val === "") continue;
      const dk = normalizeDynamicKey(k);
      if (dk === "item_id" && hasKeyValue(val)) return false;
      if (keyMatches(DRAMA_ID_KEY, k) && hasKeyValue(val)) hasId = true;
      if (typeof val === "string" && keyMatches(DRAMA_TYPE_KEY, k) && DRAMA_TYPE_VALUE.test(val)) return true;
      if (dk === "title" || dk === "name" || dk === "cover" || dk === "cover_url" ||
        dk === "video" || dk === "video_url" || dk === "play_url" ||
        dk === "total_episode" || dk === "episode_cnt" || dk === "author") hasShow = true;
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
      if (typeof val === "string" && keyMatches(DRAMA_TYPE_KEY, k) && DRAMA_TYPE_VALUE.test(val)) return true;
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
        if (READER_PROMO_TYPE_RE.test(t) || READER_PROMO_TYPE_RE.test(nt) || hasReaderTypeToken(t, READER_PROMO_TYPE_TOKENS) || READER_DYNAMIC_OBJ_KEY.test(nt) || READER_DYNAMIC_OBJ_EXTRA_KEY.test(nt)) return true;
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
      if (typeof v === "object" && cleanNode(v, hits, depth + 1)) ch = true;
    }
    return ch;
  }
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
    readerContext = isReaderPayload(obj, 0);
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
