import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from Sources.Core.dragonread import (
    AUTHOR_ADDITION,
    LOCAL_RULES,
    LOCAL_SCRIPT_TEMPLATES,
    PLUGIN_FILE,
    PLUGIN_URL,
    SCRIPT_FILE,
    build_dragonread,
    build_dragonread_mirror,
    patch_plugin,
    write_dragonread,
)
from Sources.Core.jdpure import HEADER_ORDER, parse_header
from Sources.Core.plugins import DEFAULT_BASE_URL, HUB_URL, main as plugins_main
from Sources.Core.script_version import version_fields

REPO_ROOT = Path(__file__).resolve().parents[2]

UPSTREAM = """#!name=旧标题
#!desc=可莉原版
#!openUrl=https://apps.apple.com/app/id1468454200
#!author=可莉🅥[https://github.com/luestr/ProxyResource/blob/main/README.md]
#!tag=去广告
#!system=
#!system_version=
#!loon_version=3.5.1(998)
#!homepage=https://hub.kelee.one
#!icon=https://raw.githubusercontent.com/luestr/IconResource/main/App_icon/120px/DragonRead.png
#!date=2026-10-02 13:57:49

[Rule]
DOMAIN, zlink.ugsdk.cn, REJECT
DOMAIN, example.com, REJECT
"""

SCRIPT = b'VERSION = "v2";\nconsole.log(\'dragonread\');\n'


class _Result:
    def __init__(self, data: bytes, stale: bool = False):
        self.data = data
        self.stale = stale


class _Cache:
    def __init__(self, data: bytes, stale: bool = False):
        self.data = data
        self.stale = stale

    def fetch(self, url: str) -> _Result:
        assert url == PLUGIN_URL, url
        return _Result(self.data, self.stale)


class _HubCache(_Cache):
    workers = 1

    def __init__(self, plugin_data: bytes):
        super().__init__(plugin_data)
        self.hub = json.dumps({
            "lists": [{
                "name": "番茄小说去广告",
                "url": PLUGIN_URL,
                "date": "2026-10-02 13:57:49",
            }],
            "notice": [],
            "banners": [],
        }).encode()

    def fetch(self, url: str) -> _Result:
        if url == HUB_URL:
            return _Result(self.hub)
        return super().fetch(url)


class DragonReadTests(unittest.TestCase):
    def test_patch_plugin_keeps_upstream_rules_only_and_adds_local_sections(self):
        patched = patch_plugin(
            UPSTREAM, base_url="https://example.com/repo/", date="2026-12-18 10:00:00"
        )
        header, body = parse_header(patched)
        self.assertEqual(list(header), HEADER_ORDER)
        self.assertEqual(header["name"], "旧标题")
        self.assertEqual(header["desc"], "可莉原版")
        self.assertEqual(
            header["author"],
            "可莉🅥[https://github.com/luestr/ProxyResource/blob/main/README.md], "
            + AUTHOR_ADDITION,
        )
        self.assertEqual(header["tag"], "去广告")
        self.assertEqual(header["system"], "")
        self.assertEqual(header["system_version"], "")
        self.assertEqual(header["openUrl"], "https://apps.apple.com/app/id1468454200")
        self.assertEqual(header["homepage"], "https://hub.kelee.one")
        self.assertEqual(
            header["icon"],
            "https://raw.githubusercontent.com/luestr/IconResource/main/App_icon/120px/DragonRead.png",
        )
        self.assertEqual(header["loon_version"], "3.5.1(998)")
        self.assertEqual(header["date"], "2026-12-18 10:00:00")

        rules = body.split("[Rule]\n", 1)[1].split("\n\n", 1)[0].splitlines()
        self.assertEqual(
            rules,
            ["DOMAIN, zlink.ugsdk.cn, REJECT", "DOMAIN, example.com, REJECT", *LOCAL_RULES],
        )
        for local_rule in (
            "AND,((DOMAIN-SUFFIX,zijieapi.com),(PROTOCOL,QUIC)),REJECT-NO-DROP",
            "DOMAIN-KEYWORD,ads0-normal,REJECT",
            "DOMAIN-KEYWORD,ad-sign.byteimg.com,REJECT",
            "DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT",
            "DOMAIN, mcs.snssdk.com, REJECT-DICT",
        ):
            self.assertNotIn(local_rule, body)

        declared = re.findall(r"(?m)^([a-z_]+) = switch,", body)
        self.assertEqual(
            declared,
            ["empty_ad_sdk", "clean_api", "popup_clean", "drama_clean", "reader_clean", "debug"],
        )
        script_targets = re.findall(r'then script\("([^"]+)"', body)
        self.assertEqual(
            script_targets,
            ["https://example.com/repo/Plugins/Scripts/DragonReadPure.js"] * 10,
        )
        self.assertEqual(body.count("requires_body=true"), 6)
        self.assertEqual(body.count("enable=${clean_api}"), 2)
        self.assertEqual(body.count("enable=${empty_ad_sdk}"), 8)
        self.assertEqual(body.count("(?!(?:.*\\/)?(?:[a-z0-9_-]*(?:login|logout"), 2)
        response_patterns = re.findall(r"(?m)^response if \$\{url\} ~= /(.+)/i then script", body)
        self.assertEqual(len(response_patterns), 6)
        request_patterns = re.findall(r"(?m)^request if \$\{url\} ~= /(.+)/i then script", body)
        self.assertEqual(len(request_patterns), 4)
        ad_response = re.compile(response_patterns[0].replace("\\/", "/"), re.IGNORECASE)
        self.assertTrue(ad_response.search("https://api-access.pangolin-sdk-toutiao.com/api/ad/get_ads"))
        self.assertTrue(ad_response.search("https://gromore.pangolin-sdk-toutiao1.com/api/ad?x=1"))
        self.assertTrue(ad_response.search("https://ads0-normal.zijieapi.com/api/ad/get_ads"))
        self.assertTrue(ad_response.search("https://ads4-normal-hl.zijieapi.com:8443/api/ad?x=1"))
        self.assertTrue(ad_response.search("https://sub.ads1-normal.zijieapi.com/api/ad"))
        self.assertFalse(ad_response.search("https://api-access.pangolin-sdk-toutiao.com/api/other"))
        self.assertFalse(ad_response.search("https://ads3-normal.example.com/api/ad/get_ads"))
        self.assertFalse(ad_response.search("https://ads-normal.zijieapi.com/api/ad/get_ads"))
        self.assertFalse(ad_response.search("https://ads3-normal.zijieapi.com/api/other"))
        ad_domain_response = re.compile(response_patterns[1].replace("\\/", "/"), re.IGNORECASE)
        for url in (
            "https://pglstatp-toutiao.com/",
            "https://api-access.pglstatp-toutiao.com/collect",
            "https://pglstatp-toutiao-b.com:8443/api/ad/get_ads",
            "https://sub.pglstatp-sdk-toutiao.com/x",
            "https://ad-sign.byteimg.com/sign?x=1",
        ):
            self.assertTrue(ad_domain_response.search(url), url)
        for url in (
            "https://pglstatp-toutiao.example.com/x",
            "https://ad-sign.byteimg.com.example.com/sign",
            "https://pglstatp-toutiao.com.evil.test/",
            "https://example.com/x",
        ):
            self.assertFalse(ad_domain_response.search(url), url)
        feed_response = re.compile(response_patterns[2].replace("\\/", "/"), re.IGNORECASE)
        self.assertEqual(request_patterns[2], response_patterns[2])
        for url in (
            "https://ad.zijieapi.com/api/ad/v1/banner/",
            "https://ad.zijieapi.com:8443/api/ad/v1/recall_ads/banner/?x=1",
            "https://ad.zijieapi.com/api/ad/v1/patch/",
            "https://ad.zijieapi.com/api/ad/v1/aggregate/",
            "https://ad.zijieapi.com/api/ad/v1/byte_union/",
            "https://ad.zijieapi.com/api/ad/v1/live_cmm/",
            "https://ad.zijieapi.com/api/ad/splash/",
            "https://ad.zijieapi.com/api/ad/splash",
            "https://ad.zijieapi.com/api/ad/splash?x=1",
            "https://ad.zijieapi.com/api/ad/v2/ack/splash",
            "https://ad.zijieapi.com/api/ad/union/sdk/get_ads",
            "https://ad.zijieapi.com/api/ad/v1/other",
            "https://ad.zijieapi.com/api/ad/reader/bottom",
            "https://ad.zijieapi.com/api/ad",
            "https://ad.zijieapi.com/api/ad?x=1",
            "https://ib.snssdk.com/api/ad/preload",
            "https://ib.snssdk.com/api/ad?x=1",
            "https://ib.snssdk.com:8443/api/ad/",
        ):
            self.assertTrue(feed_response.search(url), url)
        for url in (
            "https://ad.zijieapi.com/api/ad/v1/inspire",
            "https://ad.zijieapi.com/api/ad/v1/inspire_preload",
            "https://ad.zijieapi.com/api/ad/v1/inspire_send",
            "https://ad.zijieapi.com/api/incentive/reward",
            "https://ad.zijieapi.com/api/ad/v1/inspire_other",
            "https://ad.zijieapi.com/api/adfoo",
            "https://ib.snssdk.com/api/ad/inspire",
            "https://ib.snssdk.com/api/ad/v1/inspire_preload",
            "https://ib.snssdk.com/api/ad/incentive/reward",
            "https://ib.snssdk.com/api/other",
            "https://ib.snssdk.com/apix/ad/",
            "https://example.com/api/ad/v1/banner/",
        ):
            self.assertFalse(feed_response.search(url), url)
        reading_promo_request = re.compile(request_patterns[3].replace("\\/", "/"), re.IGNORECASE)
        reading_promo_response = re.compile(response_patterns[3].replace("\\/", "/"), re.IGNORECASE)
        self.assertEqual(request_patterns[3], response_patterns[3])
        for url in (
            "https://reading.snssdk.com/reading/commerceapi/ad/",
            "https://reading.snssdk.com/reading/commerceapi/ad",
            "https://reading.snssdk.com/reading/commerceapi/ad?x=1",
            "https://reading.snssdk.com/reading/commerceapi/ad/mix_game",
            "https://reading.snssdk.com/reading/commerceapi/chapter_end/resource",
            "https://reading.snssdk.com/reading/reader/banner/mget?x=1",
            "https://reading.snssdk.com/reading/reader/recommend",
            "https://reading.snssdk.com/reading/reader/recommend/item/v1",
            "https://reading.snssdk.com/reading/reader/book/lastpage/recommend",
            "https://reading.snssdk.com/reading/reader/book/last_page/recommend",
            "https://reading.snssdk.com/reading/commerceapi/chapter_end/recommend",
            "https://reading.snssdk.com/reading/commerceapi/chapter_end/banner",
            "https://reading.snssdk.com/reading/reader/chapter_end/recommend",
            "https://api5-normal-lf.fqnovel.com/reading/reader/chapterEnd/card",
            "https://reading.snssdk.com/reading/reader/bottom/banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/footer/ad/mix_game",
            "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/banner?x=1",
            "https://api5-normal-lf.fqnovel.com/reading/reader/bottom_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page_bottom/banner?x=1",
            "https://api5-normal-lf.fqnovel.com/reading/reader/pageBottomBanner?x=1",
            "https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer_ad?x=1",
            "https://api5-normal-lf.fqnovel.com/reading/commerceapi/footer/ad/mix_game",
            "https://reading.snssdk.com:8443/reading/reader/banner/mget?x=1",
            "https://reading.snssdk.com/reading/reader/bottom_adv?x=1",
            "https://api5-normal-lf.fqnovel.com/reading/reader/footer_adv",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page_bottom_adv?x=1",
            "https://reading.snssdk.com/reading/reader/ad/bottom",
            "https://reading.snssdk.com/reading/reader/banners/bottom",
            "https://reading.snssdk.com/reading/reader/page_end_banner",
            "https://api5-normal-lf.fqnovel.com/reading/reader/pageEndBanner?x=1",
            "https://reading.snssdk.com/reading/reader/endPageBanner",
            "https://reading.snssdk.com/reading/reader/bottomBarBanner",
            "https://reading.snssdk.com/reading/reader/bottom/bar/banner",
            "https://reading.snssdk.com/reading/reader/chapter/end/ad",
            "https://reading.snssdk.com/reading/commerceapi/adv",
            "https://api5-normal-lf.fqnovel.com/reading/commerceapi/bottom/sponsored",
            "https://reading.snssdk.com/reading/reader/bottom/promoted",
            "https://reading.snssdk.com/reading/reader/brand_ad",
            "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/brand_ad",
            "https://reading.snssdk.com/reading/reader/brand/bottom",
            "https://reading.snssdk.com/reading/commerceapi/brand/ad",
            "https://reading.snssdk.com/reading/commerceapi/ad/brand",
            "https://api5-normal-lf.fqnovel.com/reading/reader/info_flow/ad",
            "https://reading.snssdk.com/reading/reader/native/ad",
            "https://reading.snssdk.com/reading/reader/mrec_ad?x=1",
            "https://reading.snssdk.com/reading/reader/linkedin_mrec_ad",
            "https://reading.snssdk.com/reading/reader/offerwall_ad",
            "https://reading.snssdk.com/reading/reader/safe_area_ad",
            "https://reading.snssdk.com/reading/reader/loading_splash_ad",
            "https://reading.snssdk.com/reading/reader/rewardedModalAd",
            "https://reading.snssdk.com/reading/reader/native_display_ad",
            "https://reading.snssdk.com/reading/reader/union/ad",
            "https://reading.snssdk.com/reading/reader/pangle/ad",
            "https://reading.snssdk.com/reading/reader/gromore/ad",
            "https://reading.snssdk.com/reading/reader/bottom/download_bar",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page_bottom/download",
            "https://reading.snssdk.com/reading/reader/open_app_card",
            "https://reading.snssdk.com/reading/reader/bottom/open_app",
            "https://reading.snssdk.com/reading/reader/footer/banner",
            "https://reading.snssdk.com/reading/reader/page/bottom/banner",
            "https://api5-normal-lf.fqnovel.com/reading/reader/page/footer/banner",
            "https://reading.snssdk.com/reading/reader/chapter/bottom/ad",
            "https://reading.snssdk.com/reading/reader/end/banner",
            "https://reading.snssdk.com/reading/reader/end/ad",
            "https://reading.snssdk.com/reading/reader/ad/end",
            "https://reading.snssdk.com/reading/reader/bottom/commercial",
            "https://reading.snssdk.com/reading/reader/bottom/marketing",
            "https://reading.snssdk.com/reading/reader/commercial/bottom",
            "https://reading.snssdk.com/reading/commerceapi/commercial/ad",
            "https://reading.snssdk.com/reading/commerceapi/brand/bottom",
            "https://reading.snssdk.com/reading/reader/cover/ad",
            "https://reading.snssdk.com/reading/reader/catalog/ad",
            "https://reading.snssdk.com/reading/reader/comment/ad",
            "https://reading.snssdk.com/reading/reader/page/bottom/ad",
            "https://reading.snssdk.com/reading/reader/brand_float?x=1",
            "https://reading.snssdk.com/reading/reader/brand_entry?x=1",
            "https://reading.snssdk.com/reading/reader/brand_module?x=1",
            "https://reading.snssdk.com/reading/reader/brand_banner_info?x=1",
            "https://reading.snssdk.com/reading/reader/brand_ad_info?x=1",
            "https://reading.snssdk.com/reading/commerceapi/commercial_entry?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_ad?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_banner?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_popup?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_entry?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_module?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_tab?x=1",
            "https://reading.snssdk.com/reading/reader/info_flow?x=1",
            "https://reading.snssdk.com/reading/reader/info_flow_card?x=1",
            "https://reading.snssdk.com/reading/reader/info_flow_nav?x=1",
            "https://reading.snssdk.com/reading/reader/download_app_card?x=1",
            "https://reading.snssdk.com/reading/reader/download_app_banner?x=1",
            "https://reading.snssdk.com/reading/reader/open_app_entry?x=1",
            "https://reading.snssdk.com/reading/reader/open_app_popup?x=1",
            "https://reading.snssdk.com/reading/reader/open_app_float?x=1",
            "https://reading.snssdk.com/reading/reader/open_url_popup?x=1",
            "https://reading.snssdk.com/reading/reader/deep_link_popup?x=1",
            "https://reading.snssdk.com/reading/reader/deeplink_popup?x=1",
            "https://reading.snssdk.com/reading/reader/scheme_popup?x=1",
            "https://reading.snssdk.com/reading/reader/jump_app_popup?x=1",
            "https://reading.snssdk.com/reading/reader/jump_app_card?x=1",
            "https://reading.snssdk.com/reading/reader/launch_app_popup?x=1",
            "https://reading.snssdk.com/reading/reader/reader_guide?x=1",
            "https://reading.snssdk.com/reading/reader/reader_download?x=1",
            "https://reading.snssdk.com/reading/reader/bottom_guide?x=1",
            "https://reading.snssdk.com/reading/reader/promotion_popup?x=1",
            "https://reading.snssdk.com/reading/reader/promo_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/commercial_card?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom/download_app_card?x=1",
            "https://reading.snssdk.com/reading/reader/chapter/end/brand_card?x=1",
            "https://reading.snssdk.com/reading/reader/chapter_end/brand_card?x=1",
            "https://reading.snssdk.com/reading/reader/brand_splash?x=1",
            "https://reading.snssdk.com/reading/reader/brand_interstitial?x=1",
            "https://reading.snssdk.com/reading/reader/brand_task?x=1",
            "https://reading.snssdk.com/reading/reader/brand_icon?x=1",
            "https://reading.snssdk.com/reading/reader/brand_sticker?x=1",
            "https://reading.snssdk.com/reading/reader/brand_capsule?x=1",
            "https://reading.snssdk.com/reading/reader/brand_bubble?x=1",
            "https://reading.snssdk.com/reading/reader/brand_toast?x=1",
            "https://reading.snssdk.com/reading/reader/brand_notice?x=1",
            "https://reading.snssdk.com/reading/reader/brand_badge?x=1",
            "https://reading.snssdk.com/reading/reader/brand_tag?x=1",
            "https://reading.snssdk.com/reading/reader/brand_label?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_activity?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_recommend?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_nav?x=1",
            "https://reading.snssdk.com/reading/reader/commerce_red_packet?x=1",
            "https://reading.snssdk.com/reading/reader/ecommerce/ad?x=1",
            "https://reading.snssdk.com/reading/reader/ecommerce_popup?x=1",
            "https://reading.snssdk.com/reading/reader/ecommerce_banner?x=1",
            "https://reading.snssdk.com/reading/reader/shop_popup?x=1",
            "https://reading.snssdk.com/reading/reader/mall_popup?x=1",
            "https://reading.snssdk.com/reading/reader/goods_popup?x=1",
            "https://reading.snssdk.com/reading/reader/product_popup?x=1",
            "https://reading.snssdk.com/reading/reader/shop_banner?x=1",
            "https://reading.snssdk.com/reading/reader/mall_ad?x=1",
            "https://reading.snssdk.com/reading/reader/goods_welfare?x=1",
            "https://reading.snssdk.com/reading/reader/product_red_packet?x=1",
            "https://reading.snssdk.com/reading/reader/shop_sticker?x=1",
            "https://reading.snssdk.com/reading/reader/mall_splash?x=1",
            "https://reading.snssdk.com/reading/reader/goods_task?x=1",
            "https://reading.snssdk.com/reading/reader/product_guide?x=1",
            "https://reading.snssdk.com/reading/reader/shop_nav?x=1",
            "https://reading.snssdk.com/reading/reader/mall_masks?x=1",
            "https://reading.snssdk.com/reading/reader/goods_activity?x=1",
            "https://reading.snssdk.com/reading/reader/product_dialog?x=1",
            "https://reading.snssdk.com/reading/reader/shop_entries?x=1",
            "https://reading.snssdk.com/reading/reader/mall_modules?x=1",
            "https://reading.snssdk.com/reading/reader/goods_tabs?x=1",
            "https://reading.snssdk.com/reading/reader/product_links?x=1",
            "https://reading.snssdk.com/reading/reader/shop_btn?x=1",
            "https://reading.snssdk.com/reading/reader/mall_urls?x=1",
            "https://reading.snssdk.com/reading/reader/goods_tags?x=1",
            "https://reading.snssdk.com/reading/reader/product_labels?x=1",
            "https://reading.snssdk.com/reading/reader/shop_icons?x=1",
            "https://reading.snssdk.com/reading/reader/mall_badges?x=1",
            "https://reading.snssdk.com/reading/reader/goods_toasts?x=1",
            "https://reading.snssdk.com/reading/reader/product_notices?x=1",
            "https://reading.snssdk.com/reading/reader/page/shop_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/mall_welfare?x=1",
            "https://reading.snssdk.com/reading/reader/task_banner?x=1",
            "https://reading.snssdk.com/reading/reader/mission_banner?x=1",
            "https://reading.snssdk.com/reading/reader/lottery_banner?x=1",
            "https://reading.snssdk.com/reading/reader/red_packet_banner?x=1",
            "https://reading.snssdk.com/reading/reader/tooltip_banner?x=1",
            "https://reading.snssdk.com/reading/reader/sticker_banner?x=1",
            "https://reading.snssdk.com/reading/reader/capsule_banner?x=1",
            "https://reading.snssdk.com/reading/reader/bubble_banner?x=1",
            "https://reading.snssdk.com/reading/reader/toast_banner?x=1",
            "https://reading.snssdk.com/reading/reader/notice_banner?x=1",
            "https://reading.snssdk.com/reading/reader/badge_banner?x=1",
            "https://reading.snssdk.com/reading/reader/icon_banner?x=1",
            "https://reading.snssdk.com/reading/reader/tag_banner?x=1",
            "https://reading.snssdk.com/reading/reader/label_banner?x=1",
            "https://reading.snssdk.com/reading/reader/corner_banner?x=1",
            "https://reading.snssdk.com/reading/reader/side_banner?x=1",
            "https://reading.snssdk.com/reading/reader/shake_banner?x=1",
            "https://reading.snssdk.com/reading/reader/splash_banner?x=1",
            "https://reading.snssdk.com/reading/reader/splash_screen_banner?x=1",
            "https://reading.snssdk.com/reading/reader/cold_start_banner?x=1",
            "https://reading.snssdk.com/reading/reader/launch_banner?x=1",
            "https://reading.snssdk.com/reading/reader/launch_screen_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/task_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/lottery_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/side_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/corner_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/task_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/lottery_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/splash_screen_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/launch_screen_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/vip_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/coupon_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/cold_start_banner?x=1",
            "https://reading.snssdk.com/reading/reader/infoflow?x=1",
            "https://reading.snssdk.com/reading/reader/information_flow?x=1",
            "https://reading.snssdk.com/reading/reader/infoflow_card?x=1",
            "https://reading.snssdk.com/reading/reader/guide_bar?x=1",
            "https://reading.snssdk.com/reading/reader/guide_entry?x=1",
            "https://reading.snssdk.com/reading/reader/guide_btn?x=1",
            "https://reading.snssdk.com/reading/reader/guide_float?x=1",
            "https://reading.snssdk.com/reading/reader/guide_tab?x=1",
            "https://reading.snssdk.com/reading/reader/guide_module?x=1",
            "https://reading.snssdk.com/reading/reader/reader_guide_bar?x=1",
            "https://reading.snssdk.com/reading/reader/download_entry?x=1",
            "https://reading.snssdk.com/reading/reader/download_btn?x=1",
            "https://reading.snssdk.com/reading/reader/download_tab?x=1",
            "https://reading.snssdk.com/reading/reader/download_mask?x=1",
            "https://reading.snssdk.com/reading/reader/app_download_bar?x=1",
            "https://reading.snssdk.com/reading/reader/app_download_btn?x=1",
            "https://reading.snssdk.com/reading/bookapi/app_download?x=1",
            "https://reading.snssdk.com/reading/reader/page/app_download?x=1",
            "https://reading.snssdk.com/reading/reader/page/app_jump?x=1",
            "https://reading.snssdk.com/reading/reader/page/top_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/sticky_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/header_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/lock_screen?x=1",
            "https://reading.snssdk.com/reading/reader/page/exit_screen?x=1",
            "https://reading.snssdk.com/reading/reader/book_download_entry?x=1",
            "https://reading.snssdk.com/reading/reader/open_url_guide?x=1",
            "https://reading.snssdk.com/reading/reader/open_url_entry?x=1",
            "https://reading.snssdk.com/reading/reader/open_url_float?x=1",
            "https://reading.snssdk.com/reading/reader/open_url_tab?x=1",
            "https://reading.snssdk.com/reading/reader/open_app_tab?x=1",
            "https://reading.snssdk.com/reading/reader/open_app_mask?x=1",
            "https://reading.snssdk.com/reading/reader/open_app_module?x=1",
            "https://reading.snssdk.com/reading/reader/open_app_page?x=1",
            "https://reading.snssdk.com/reading/reader/jump_app_tab?x=1",
            "https://reading.snssdk.com/reading/reader/jump_app_mask?x=1",
            "https://reading.snssdk.com/reading/reader/deep_link_guide?x=1",
            "https://reading.snssdk.com/reading/reader/deep_link_entry?x=1",
            "https://reading.snssdk.com/reading/reader/deeplink_guide?x=1",
            "https://reading.snssdk.com/reading/reader/scheme_guide?x=1",
            "https://reading.snssdk.com/reading/reader/scheme_float?x=1",
            "https://reading.snssdk.com/reading/reader/mini_program_card?x=1",
            "https://reading.snssdk.com/reading/reader/mini_program_popup?x=1",
            "https://reading.snssdk.com/reading/reader/miniprogram_card?x=1",
            "https://reading.snssdk.com/reading/reader/app_jump_card?x=1",
            "https://reading.snssdk.com/reading/reader/app_redirect_card?x=1",
            "https://reading.snssdk.com/reading/reader/app_launch_card?x=1",
            "https://reading.snssdk.com/reading/reader/member_banner?x=1",
            "https://reading.snssdk.com/reading/reader/member_popup?x=1",
            "https://reading.snssdk.com/reading/reader/gold_banner?x=1",
            "https://reading.snssdk.com/reading/reader/gold_button?x=1",
            "https://reading.snssdk.com/reading/reader/red_envelope_banner?x=1",
            "https://reading.snssdk.com/reading/reader/redenvelope_ball?x=1",
            "https://reading.snssdk.com/reading/reader/hongbao_banner?x=1",
            "https://reading.snssdk.com/reading/reader/voucher_banner?x=1",
            "https://reading.snssdk.com/reading/reader/wheel_popup?x=1",
            "https://reading.snssdk.com/reading/reader/game_center_banner?x=1",
            "https://reading.snssdk.com/reading/reader/preroll_ad?x=1",
            "https://reading.snssdk.com/reading/reader/midroll_banner?x=1",
            "https://reading.snssdk.com/reading/reader/warm_start_banner?x=1",
            "https://reading.snssdk.com/reading/reader/landing_page_banner?x=1",
            "https://reading.snssdk.com/reading/reader/new_user_banner?x=1",
            "https://reading.snssdk.com/reading/reader/daily_banner?x=1",
            "https://reading.snssdk.com/reading/reader/task_center?x=1",
            "https://reading.snssdk.com/reading/reader/welfare_center?x=1",
            "https://reading.snssdk.com/reading/reader/welfare_page?x=1",
            "https://reading.snssdk.com/reading/reader/welfare_banner?x=1",
            "https://reading.snssdk.com/reading/reader/invite_banner?x=1",
            "https://reading.snssdk.com/reading/reader/reward_banner?x=1",
            "https://reading.snssdk.com/reading/reader/coin_banner?x=1",
            "https://reading.snssdk.com/reading/reader/sign_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/member_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfare_page?x=1",
            "https://reading.snssdk.com/reading/reader/page/red_envelope_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/member_popup?x=1",
            "https://reading.snssdk.com/reading/commerceapi/voucher_ball?x=1",
            "https://reading.snssdk.com/reading/commerceapi/welfare_center?x=1",
            "https://reading.snssdk.com/reading/reader/listen_banner?x=1",
            "https://reading.snssdk.com/reading/reader/audio_popup?x=1",
            "https://reading.snssdk.com/reading/reader/tts_ball?x=1",
            "https://reading.snssdk.com/reading/reader/voice_float?x=1",
            "https://reading.snssdk.com/reading/reader/player_banner?x=1",
            "https://reading.snssdk.com/reading/reader/audiobook_ad?x=1",
            "https://reading.snssdk.com/reading/reader/share_popup?x=1",
            "https://reading.snssdk.com/reading/reader/audioBookBanner?x=1",
            "https://reading.snssdk.com/reading/reader/listenBanner?x=1",
            "https://reading.snssdk.com/reading/reader/page/listen_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/share_banner?x=1",
            "https://reading.snssdk.com/reading/reader/search_banner?x=1",
            "https://reading.snssdk.com/reading/reader/hot_search_ad?x=1",
            "https://reading.snssdk.com/reading/reader/search_suggest_popup?x=1",
            "https://reading.snssdk.com/reading/reader/bookshelf_float?x=1",
            "https://reading.snssdk.com/reading/reader/shelf_popup?x=1",
            "https://reading.snssdk.com/reading/reader/bookstore_banner?x=1",
            "https://reading.snssdk.com/reading/reader/book_mall_popup?x=1",
            "https://reading.snssdk.com/reading/reader/ranking_ad?x=1",
            "https://reading.snssdk.com/reading/reader/book_detail_banner?x=1",
            "https://reading.snssdk.com/reading/reader/comment_popup?x=1",
            "https://reading.snssdk.com/reading/reader/review_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/search_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/bookstore_popup?x=1",
            "https://reading.snssdk.com/reading/reader/discover_banner?x=1",
            "https://reading.snssdk.com/reading/reader/feed_float?x=1",
            "https://reading.snssdk.com/reading/reader/home_popup?x=1",
            "https://reading.snssdk.com/reading/reader/profile_popup?x=1",
            "https://reading.snssdk.com/reading/reader/mine_banner?x=1",
            "https://reading.snssdk.com/reading/reader/personal_banner?x=1",
            "https://reading.snssdk.com/reading/reader/message_ad?x=1",
            "https://reading.snssdk.com/reading/reader/notification_banner?x=1",
            "https://reading.snssdk.com/reading/reader/push_popup?x=1",
            "https://reading.snssdk.com/reading/reader/video_popup?x=1",
            "https://reading.snssdk.com/reading/reader/live_banner?x=1",
            "https://reading.snssdk.com/reading/reader/live_stream_ad?x=1",
            "https://reading.snssdk.com/reading/reader/broadcast_banner?x=1",
            "https://reading.snssdk.com/reading/reader/short_video_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/discover_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/message_popup?x=1",
            "https://reading.snssdk.com/reading/reader/campaign_banner?x=1",
            "https://reading.snssdk.com/reading/reader/operation_popup?x=1",
            "https://reading.snssdk.com/reading/reader/event_float?x=1",
            "https://reading.snssdk.com/reading/reader/festival_ad?x=1",
            "https://reading.snssdk.com/reading/reader/annual_report_popup?x=1",
            "https://reading.snssdk.com/reading/reader/reading_report_banner?x=1",
            "https://reading.snssdk.com/reading/reader/speech_popup?x=1",
            "https://reading.snssdk.com/reading/reader/read_aloud_float?x=1",
            "https://reading.snssdk.com/reading/reader/translate_ad?x=1",
            "https://reading.snssdk.com/reading/reader/dictionary_banner?x=1",
            "https://reading.snssdk.com/reading/reader/bookmark_popup?x=1",
            "https://reading.snssdk.com/reading/reader/offline_float?x=1",
            "https://reading.snssdk.com/reading/reader/cache_ad?x=1",
            "https://reading.snssdk.com/reading/reader/widget_banner?x=1",
            "https://reading.snssdk.com/reading/reader/launcher_ad?x=1",
            "https://reading.snssdk.com/reading/reader/author_popup?x=1",
            "https://reading.snssdk.com/reading/reader/writer_banner?x=1",
            "https://reading.snssdk.com/reading/reader/book_info_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/campaign_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/event_popup?x=1",
            "https://reading.snssdk.com/reading/reader/teen_banner?x=1",
            "https://reading.snssdk.com/reading/reader/minor_popup?x=1",
            "https://reading.snssdk.com/reading/reader/setting_ad?x=1",
            "https://reading.snssdk.com/reading/reader/service_float?x=1",
            "https://reading.snssdk.com/reading/reader/update_popup?x=1",
            "https://reading.snssdk.com/reading/reader/webview_banner?x=1",
            "https://reading.snssdk.com/reading/reader/mini_program_popup?x=1",
            "https://reading.snssdk.com/reading/reader/theater_ad?x=1",
            "https://reading.snssdk.com/reading/reader/movie_popup?x=1",
            "https://reading.snssdk.com/reading/reader/episode_float?x=1",
            "https://reading.snssdk.com/reading/reader/category_banner?x=1",
            "https://reading.snssdk.com/reading/reader/tab_popup?x=1",
            "https://reading.snssdk.com/reading/reader/shortcut_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/teen_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/category_popup?x=1",
            "https://reading.snssdk.com/reading/reader/shake_banner?x=1",
            "https://reading.snssdk.com/reading/reader/insert_screen_popup?x=1",
            "https://reading.snssdk.com/reading/reader/half_screen_popup?x=1",
            "https://reading.snssdk.com/reading/reader/mini_player_float?x=1",
            "https://reading.snssdk.com/reading/reader/floating_button_banner?x=1",
            "https://reading.snssdk.com/reading/reader/theme_ad?x=1",
            "https://reading.snssdk.com/reading/reader/font_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page_turn_banner?x=1",
            "https://reading.snssdk.com/reading/reader/chapter_comment_popup?x=1",
            "https://reading.snssdk.com/reading/reader/paragraph_comment_float?x=1",
            "https://reading.snssdk.com/reading/reader/ai_assistant_banner?x=1",
            "https://reading.snssdk.com/reading/reader/ai_chat_popup?x=1",
            "https://reading.snssdk.com/reading/reader/music_popup?x=1",
            "https://reading.snssdk.com/reading/reader/comic_banner?x=1",
            "https://reading.snssdk.com/reading/reader/story_popup?x=1",
            "https://reading.snssdk.com/reading/reader/game_banner?x=1",
            "https://reading.snssdk.com/reading/reader/mini_game_popup?x=1",
            "https://reading.snssdk.com/reading/reader/kids_popup?x=1",
            "https://reading.snssdk.com/reading/reader/sports_banner?x=1",
            "https://reading.snssdk.com/reading/reader/study_popup?x=1",
            "https://reading.snssdk.com/reading/reader/plugin_banner?x=1",
            "https://reading.snssdk.com/reading/reader/education_float?x=1",
            "https://reading.snssdk.com/reading/reader/page/shake_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/music_popup?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_banner?x=1",
            "https://reading.snssdk.com/reading/reader/ks_popup?x=1",
            "https://reading.snssdk.com/reading/reader/baidu_float?x=1",
            "https://reading.snssdk.com/reading/reader/mobads_ad?x=1",
            "https://reading.snssdk.com/reading/reader/mob_ads_popup?x=1",
            "https://reading.snssdk.com/reading/reader/sigmob_popup?x=1",
            "https://reading.snssdk.com/reading/reader/mintegral_banner?x=1",
            "https://reading.snssdk.com/reading/reader/applovin_float?x=1",
            "https://reading.snssdk.com/reading/reader/app_lovin_popup?x=1",
            "https://reading.snssdk.com/reading/reader/unityads_popup?x=1",
            "https://reading.snssdk.com/reading/reader/unity_ads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/vungle_ad?x=1",
            "https://reading.snssdk.com/reading/reader/inmobi_banner?x=1",
            "https://reading.snssdk.com/reading/reader/chartboost_popup?x=1",
            "https://reading.snssdk.com/reading/reader/ironsource_float?x=1",
            "https://reading.snssdk.com/reading/reader/iron_source_banner?x=1",
            "https://reading.snssdk.com/reading/reader/fyber_popup?x=1",
            "https://reading.snssdk.com/reading/reader/adcolony_banner?x=1",
            "https://reading.snssdk.com/reading/reader/tapjoy_ad?x=1",
            "https://reading.snssdk.com/reading/reader/admob_popup?x=1",
            "https://reading.snssdk.com/reading/reader/doubleclick_banner?x=1",
            "https://reading.snssdk.com/reading/reader/double_click_ad?x=1",
            "https://reading.snssdk.com/reading/reader/adsense_ad?x=1",
            "https://reading.snssdk.com/reading/reader/ad_sense_popup?x=1",
            "https://reading.snssdk.com/reading/reader/admanager_popup?x=1",
            "https://reading.snssdk.com/reading/reader/ad_manager_float?x=1",
            "https://reading.snssdk.com/reading/reader/adx_banner?x=1",
            "https://reading.snssdk.com/reading/reader/ssp_popup?x=1",
            "https://reading.snssdk.com/reading/reader/dsp_float?x=1",
            "https://reading.snssdk.com/reading/reader/rtb_popup?x=1",
            "https://reading.snssdk.com/reading/reader/mediation_popup?x=1",
            "https://reading.snssdk.com/reading/reader/waterfall_ad?x=1",
            "https://reading.snssdk.com/reading/reader/bidding_popup?x=1",
            "https://reading.snssdk.com/reading/reader/adnetwork_banner?x=1",
            "https://reading.snssdk.com/reading/reader/ad_network_popup?x=1",
            "https://reading.snssdk.com/reading/reader/ad_channel_banner?x=1",
            "https://reading.snssdk.com/reading/reader/bytedance_banner?x=1",
            "https://reading.snssdk.com/reading/reader/toutiao_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/gdt_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/ks_popup?x=1",
            "https://reading.snssdk.com/reading/reader/pangle_banner?x=1",
            "https://reading.snssdk.com/reading/reader/gromore_ad?x=1",
            "https://reading.snssdk.com/reading/reader/topon_banner?x=1",
            "https://reading.snssdk.com/reading/reader/taku_task?x=1",
            "https://reading.snssdk.com/reading/reader/anythink_float?x=1",
            "https://reading.snssdk.com/reading/reader/mbridge_banner?x=1",
            "https://reading.snssdk.com/reading/reader/mobvista_popup?x=1",
            "https://reading.snssdk.com/reading/reader/klevin_ad?x=1",
            "https://reading.snssdk.com/reading/reader/mobtech_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/topon_banner?x=1",
            "https://reading.snssdk.com/reading/commerceapi/gromore_popup?x=1",
            "https://reading.snssdk.com/reading/reader/appodeal_banner?x=1",
            "https://reading.snssdk.com/reading/reader/pubmatic_native?x=1",
            "https://reading.snssdk.com/reading/reader/criteo_reward_video?x=1",
            "https://reading.snssdk.com/reading/reader/taboola_fullscreen?x=1",
            "https://reading.snssdk.com/reading/reader/outbrain_banner?x=1",
            "https://reading.snssdk.com/reading/reader/loopme_ad?x=1",
            "https://reading.snssdk.com/reading/reader/smaato_native?x=1",
            "https://reading.snssdk.com/reading/reader/teads_video?x=1",
            "https://reading.snssdk.com/reading/reader/xandr_banner?x=1",
            "https://reading.snssdk.com/reading/reader/appnexus_rewarded?x=1",
            "https://reading.snssdk.com/reading/reader/magnite_ad?x=1",
            "https://reading.snssdk.com/reading/reader/sharethrough_video?x=1",
            "https://reading.snssdk.com/reading/reader/startio_banner?x=1",
            "https://reading.snssdk.com/reading/reader/bidmachine_native?x=1",
            "https://reading.snssdk.com/reading/reader/smartyads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/huawei_ads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/huaweiads_native?x=1",
            "https://reading.snssdk.com/reading/reader/honorads_native?x=1",
            "https://reading.snssdk.com/reading/reader/oppoads_reward_video?x=1",
            "https://reading.snssdk.com/reading/reader/vivoads_fullscreen?x=1",
            "https://reading.snssdk.com/reading/reader/xiaomiads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/mi_ads_native?x=1",
            "https://reading.snssdk.com/reading/reader/samsungads_rewarded?x=1",
            "https://reading.snssdk.com/reading/reader/amazonads_video?x=1",
            "https://reading.snssdk.com/reading/reader/yandex_ads_fullscreen?x=1",
            "https://reading.snssdk.com/reading/reader/popup_topon?x=1",
            "https://reading.snssdk.com/reading/commerceapi/dialog_criteo?x=1",
            "https://reading.snssdk.com/reading/reader/native_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/reward_video_topon?x=1",
            "https://reading.snssdk.com/reading/reader/fullscreen_huawei_ads?x=1",
            "https://reading.snssdk.com/reading/reader/banner_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/card_criteo?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_gdt?x=1",
            "https://reading.snssdk.com/reading/commerceapi/reward_video_topon?x=1",
            "https://reading.snssdk.com/reading/reader/meta_ads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/facebookads_native?x=1",
            "https://reading.snssdk.com/reading/reader/moloco_video?x=1",
            "https://reading.snssdk.com/reading/reader/digitalturbine_fullscreen?x=1",
            "https://reading.snssdk.com/reading/reader/dt_exchange_native?x=1",
            "https://reading.snssdk.com/reading/reader/snapchat_ads_video?x=1",
            "https://reading.snssdk.com/reading/reader/twitter_ads_banner?x=1",
            "https://reading.snssdk.com/reading/reader/x_ads_native?x=1",
            "https://reading.snssdk.com/reading/reader/kakao_ads_reward_video?x=1",
            "https://reading.snssdk.com/reading/reader/adform_banner?x=1",
            "https://reading.snssdk.com/reading/reader/flurry_banner?x=1",
            "https://reading.snssdk.com/reading/reader/adfit_banner?x=1",
            "https://reading.snssdk.com/reading/reader/verizon_ads_video?x=1",
            "https://reading.snssdk.com/reading/reader/yahoo_ads_native?x=1",
            "https://reading.snssdk.com/reading/reader/appier_reward_video?x=1",
            "https://reading.snssdk.com/reading/reader/zucks_banner?x=1",
            "https://reading.snssdk.com/reading/reader/popup_meta_ads?x=1",
            "https://reading.snssdk.com/reading/reader/moloco_popup?x=1",
            "https://reading.snssdk.com/reading/reader/native_meta_ads?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_feed?x=1",
            "https://reading.snssdk.com/reading/reader/feed_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/topon_draw_feed?x=1",
            "https://reading.snssdk.com/reading/reader/draw_feed_topon?x=1",
            "https://reading.snssdk.com/reading/reader/pangle_infeed?x=1",
            "https://reading.snssdk.com/reading/reader/infeed_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/moloco_stream?x=1",
            "https://reading.snssdk.com/reading/reader/stream_moloco?x=1",
            "https://reading.snssdk.com/reading/reader/page/meta_ads_native?x=1",
            "https://reading.snssdk.com/reading/commerceapi/feed_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/native_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/banner_ad_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded_video_ad_topon?x=1",
            "https://reading.snssdk.com/reading/reader/feed_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_native_ad?x=1",
            "https://reading.snssdk.com/reading/reader/meta_ads_native_ad?x=1",
            "https://reading.snssdk.com/reading/reader/pangle_feed_ad?x=1",
            "https://reading.snssdk.com/reading/reader/topon_draw_feed_ad?x=1",
            "https://reading.snssdk.com/reading/reader/native_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/native_meta_ads_popup?x=1",
            "https://reading.snssdk.com/reading/reader/banner_popup_meta_ads?x=1",
            "https://reading.snssdk.com/reading/reader/native_ad_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/commerceapi/banner_ad_pangle?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_native_ad_popup?x=1",
            "https://reading.snssdk.com/reading/reader/meta_ads_feed_ad_popup?x=1",
            "https://reading.snssdk.com/reading/reader/pangle_banner_ad_splash?x=1",
            "https://reading.snssdk.com/reading/reader/topon_video_ad_modal?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_popup_native?x=1",
            "https://reading.snssdk.com/reading/reader/popup_native_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/popup_gdt_native?x=1",
            "https://reading.snssdk.com/reading/reader/popup_native_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/splash_gdt_native?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial_native_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/floating_banner_meta_ads?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_ad_gdt_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page_gdt_native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/gdt_native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/native-ad-gdt?x=1",
            "https://reading.snssdk.com/reading/reader/banner-ad-pangle?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-native-ad?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-native-popup?x=1",
            "https://reading.snssdk.com/reading/reader/native-ad-gdt-popup?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_open_screen?x=1",
            "https://reading.snssdk.com/reading/reader/open_screen_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_launch_ad?x=1",
            "https://reading.snssdk.com/reading/reader/launch_ad_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/gdt_floating_banner?x=1",
            "https://reading.snssdk.com/reading/reader/floating_banner_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/native_floating_banner_gdt?x=1",
            "https://reading.snssdk.com/reading/commerceapi/gdt_native_ad_popup?x=1",
            "https://reading.snssdk.com/reading/bookapi/popup_native_gdt?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded-video-ad-topon?x=1",
            "https://reading.snssdk.com/reading/reader/in-feed-gdt?x=1",
            "https://reading.snssdk.com/reading/reader/banner-popup-meta-ads?x=1",
            "https://reading.snssdk.com/reading/reader/meta-ads-feed-ad-popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/popup-native-gdt?x=1",
            "https://reading.snssdk.com/reading/reader/launch_screen?x=1",
            "https://reading.snssdk.com/reading/reader/launch_ad?x=1",
            "https://reading.snssdk.com/reading/reader/floating_banner?x=1",
            "https://reading.snssdk.com/reading/reader/open_screen?x=1",
            "https://reading.snssdk.com/reading/reader/popup_native?x=1",
            "https://reading.snssdk.com/reading/reader/native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/banner_popup?x=1",
            "https://reading.snssdk.com/reading/reader/float_banner?x=1",
            "https://reading.snssdk.com/reading/reader/launch_screen_ad?x=1",
            "https://reading.snssdk.com/reading/reader/splash_ad?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/launch_screen?x=1",
            "https://reading.snssdk.com/reading/reader/page/floating_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/popup_native?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page_banner_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page_popup_native?x=1",
            "https://reading.snssdk.com/reading/reader/page-banner_popup?x=1",
            "https://reading.snssdk.com/reading/commerceapi/page/launch_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/native_popup_modal?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/native_popup_modal?x=1",
            "https://reading.snssdk.com/reading/bookapi/native_popup_log?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/splash_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/warm_launch_screen?x=1",
            "https://reading.snssdk.com/reading/reader/hot_splash?x=1",
            "https://reading.snssdk.com/reading/reader/pre_splash?x=1",
            "https://reading.snssdk.com/reading/reader/post_splash?x=1",
            "https://reading.snssdk.com/reading/reader/page/hot_splash?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/hot-splash-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/warm-launch-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/native-popup-modal?x=1",
            "https://reading.snssdk.com/reading/bookapi/native-popup-log?x=1",
            "https://reading.snssdk.com/reading/bookapi/splashscreen?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/splash-screen?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-native-popup-modal?x=1",
            "https://reading.snssdk.com/reading/reader/splash-screen-ad?x=1",
            "https://reading.snssdk.com/reading/bookapi/insert-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial_ad_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/interstitial-screen-ad?x=1",
            "https://reading.snssdk.com/reading/bookapi/popover?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-screen-popup?x=1",
            "https://reading.snssdk.com/reading/bookapi/page/splash-screen-popup?x=1",
            "https://reading.snssdk.com/reading/bookapi/native-popup-dialog?x=1",
            "https://reading.snssdk.com/reading/bookapi/cold-start-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/start_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/boot-screen?x=1",
            "https://reading.snssdk.com/reading/reader/hot-start-screen?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial_screen?x=1",
            "https://reading.snssdk.com/reading/reader/gdt-interstitial-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/ad-screen?x=1",
            "https://reading.snssdk.com/reading/reader/ad_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/ads-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-ad-screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/launch_ad_screen?x=1",
            "https://reading.snssdk.com/reading/bookapi/open-ad-screen?x=1",
            "https://reading.snssdk.com/reading/reader/reward-screen?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded_screen?x=1",
            "https://reading.snssdk.com/reading/reader/reward-video-screen?x=1",
            "https://reading.snssdk.com/reading/reader/rewarded_video_screen?x=1",
            "https://reading.snssdk.com/reading/reader/video-ad-screen?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial-video-screen?x=1",
            "https://reading.snssdk.com/reading/reader/interstitial-video-ad-screen?x=1",
            "https://reading.snssdk.com/reading/reader/open-ad?x=1",
            "https://reading.snssdk.com/reading/bookapi/open_ads?x=1",
            "https://reading.snssdk.com/reading/reader/cold-start-ad?x=1",
            "https://reading.snssdk.com/reading/bookapi/cold-start-splash?x=1",
            "https://reading.snssdk.com/reading/bookapi/reward-ad-screen-log?x=1",
            "https://reading.snssdk.com/reading/bookapi/splash-ad-screen-popup?x=1",
            "https://reading.snssdk.com/reading/reader/gdt",
            "https://reading.snssdk.com/reading/reader/pangle",
            "https://reading.snssdk.com/reading/reader/topon",
            "https://reading.snssdk.com/reading/reader/page/gdt",
            "https://reading.snssdk.com/reading/bookapi/page/pangle",
            "https://reading.snssdk.com/reading/commerceapi/topon",
            "https://reading.snssdk.com/reading/reader/meta-ads",
            "https://reading.snssdk.com/reading/reader/page/mi-ads",
            "https://reading.snssdk.com/reading/reader/digital_turbine",
            "https://reading.snssdk.com/reading/reader/gdt?x=1",
        ):
            self.assertTrue(reading_promo_request.search(url), url)
            self.assertTrue(reading_promo_response.search(url), url)
        for token in (
            "app_download",
            "app_jump",
            "top_banner",
            "sticky_banner",
            "header_banner",
            "side_banner",
            "corner_banner",
            "lock_screen",
            "exit_screen",
        ):
            parts = token.split("_")
            camel = parts[0] + "".join(part.capitalize() for part in parts[1:])
            for variant in (token.replace("_", "-"), camel, token.replace("_", "")):
                url = f"https://reading.snssdk.com/reading/reader/page/{variant}?x=1"
                self.assertTrue(reading_promo_request.search(url), url)
                self.assertTrue(reading_promo_response.search(url), url)
        for url in (
            "https://reading.snssdk.com/reading/reader/page/largeImageLinkedInAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/large_image_linked_in_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/large-image-linked-in-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/linkedinAdLargeImage?x=1",
            "https://reading.snssdk.com/reading/reader/page/linkedin-ad-large-image?x=1",
            "https://reading.snssdk.com/reading/reader/page/linkedinadlargeimage?x=1",
            "https://reading.snssdk.com/reading/reader/page/nativeGdtAdPopup?x=1",
            "https://reading.snssdk.com/reading/reader/page/native_gdt_ad_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/native-gdt-ad-popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchLinkedInAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/search_linked_in_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/search-linkedin-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchlinkedinad?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottomBannerLinkedInAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom_banner_linked_in_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom-banner-linkedin-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/lockScreenLinkedInAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/lock_screen_linked_in_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/lock-screen-linked-in-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchByteDanceAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/search_byte_dance_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/search-byte-dance-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchNetEaseAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchHarmonyOSAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchMoPubAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchChartBoostAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchTapJoyAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchSnapChatAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchKuaiShouAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchYouDaoAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchDouYinAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchTouTiaoAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/notificationPopupByteDance?x=1",
            "https://reading.snssdk.com/reading/reader/page/appDownloadAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/app-download-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/lockScreenAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/backAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/hot-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/shop_popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/shop-popup?x=1",
            "https://reading.snssdk.com/reading/reader/page/shopPopup?x=1",
            "https://reading.snssdk.com/reading/reader/page/shoppopup?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadAppCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadappcard?x=1",
            "https://reading.snssdk.com/reading/reader/bottom/downloadBar",
            "https://reading.snssdk.com/reading/reader/bottom/downloadbar",
            "https://reading.snssdk.com/reading/reader/page/bottom/downloadAppCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom/downloadappcard?x=1",
            "https://reading.snssdk.com/reading/reader/page/openAppPopup?x=1",
            "https://reading.snssdk.com/reading/reader/page/guideFloat?x=1",
            "https://reading.snssdk.com/reading/reader/page/taskBanner?x=1",
            "https://reading.snssdk.com/reading/reader/page/mallWelfare?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfarePage?x=1",
            "https://reading.snssdk.com/reading/reader/page/miAdsNative?x=1",
            "https://reading.snssdk.com/reading/reader/page/exitScreenPopupTikTok?x=1",
            "https://reading.snssdk.com/reading/reader/page/exit-screen-popup-tiktok?x=1",
            "https://reading.snssdk.com/reading/reader/page/exitScreenPopupLinkedIn?x=1",
            "https://reading.snssdk.com/reading/reader/page/notificationPopupLinkedIn?x=1",
            "https://reading.snssdk.com/reading/reader/page/notification-popup-linkedin?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchPopupTikTok?x=1",
            "https://reading.snssdk.com/reading/reader/page/searchPopupAdMob?x=1",
            "https://reading.snssdk.com/reading/reader/page/exitScreenPopupLinkedInAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/book_mall_ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/book-mall-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/bookMallAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/bookmallad?x=1",
            "https://reading.snssdk.com/reading/reader/page/live-stream-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/liveStreamBanner?x=1",
            "https://reading.snssdk.com/reading/reader/page/half-screen-banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/halfScreenFloat?x=1",
            "https://reading.snssdk.com/reading/reader/page/insert-screen-float?x=1",
            "https://reading.snssdk.com/reading/reader/page/insertScreenGuides?x=1",
            "https://reading.snssdk.com/reading/reader/page/brand-check-in?x=1",
            "https://reading.snssdk.com/reading/reader/page/infoFlowCheckIn?x=1",
            "https://reading.snssdk.com/reading/reader/page/pangle-check-in?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfare-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/welfareButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/shopButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/product-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/gold_coin_button?x=1",
            "https://reading.snssdk.com/reading/reader/page/goldCoinButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom-guide-bar?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottomGuideBar?x=1",
            "https://reading.snssdk.com/reading/reader/page/footerTaskButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom-welfare-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottomSplashAd?x=1",
            "https://reading.snssdk.com/reading/reader/page/footer-guide-button?x=1",
            "https://reading.snssdk.com/reading/commerceapi/page/post-xiaomi-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/live-youku-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/meta-ads-ad-slider?x=1",
            "https://reading.snssdk.com/reading/commerceapi/page/top-banner-honor-ads-ad?x=1",
            "https://reading.snssdk.com/reading/commerceapi/page/top-banner-douyin-ads-ad?x=1",
            "https://api5-normal.fqnovel.com:8080/reading/reader/zalo-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/dou_yin-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/dou-yin-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/i_qiyi-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/linked_in-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/snap_chat-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/tap_tap-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/tik_tok-ads-guide?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-dou_yin-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-i_qiyi-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-linked_in-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-snap_chat-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-tap_tap-ads-ad?x=1",
            "https://reading.snssdk.com/reading/reader/page/post-tik_tok-ads-ad?x=1",
        ):
            self.assertTrue(reading_promo_request.search(url), url)
            self.assertTrue(reading_promo_response.search(url), url)
        for url in (
            "https://reading.snssdk.com/reading/reader/banner",
            "https://reading.snssdk.com/reading/reader/bonus/",
            "https://reading.snssdk.com/reading/commerceapi/game_center/",
            "https://reading.snssdk.com/reading/reader/paragraph",
            "https://reading.snssdk.com/reading/reader/recommended",
            "https://api5-normal-lf.fqnovel.com/reading/reader/bottom/paragraph",
            "https://api5-normal-lf.fqnovel.com/reading/reader/chapter_end/paragraph",
            "https://reading.snssdk.com/reading/reader/advance",
            "https://reading.snssdk.com/reading/reader/advice",
            "https://reading.snssdk.com/reading/reader/bottom/bar/paragraph",
            "https://reading.snssdk.com/reading/reader/chapter/end/paragraph",
            "https://api5-normal-lf.fqnovel.com/reading/bookapi/get",
            "https://example.com/reading/reader/banner/mget",
            "https://reading.snssdk.com/reading/reader/brand",
            "https://reading.snssdk.com/reading/reader/bottom/brand",
            "https://reading.snssdk.com/reading/reader/end/paragraph",
            "https://reading.snssdk.com/reading/reader/page/bottom/paragraph",
            "https://reading.snssdk.com/reading/reader/cover/paragraph",
            "https://reading.snssdk.com/reading/reader/download",
            "https://reading.snssdk.com/reading/reader/open_app",
            "https://reading.snssdk.com/reading/reader/ad/paragraph",
            "https://reading.snssdk.com/reading/commerceapi/brand",
            "https://reading.snssdk.com/reading/reader/bottom/brand_card_placeholder",
            "https://reading.snssdk.com/reading/reader/brand_card_placeholder",
            "https://reading.snssdk.com/reading/reader/info_flow_placeholder",
            "https://reading.snssdk.com/reading/reader/brand/name",
            "https://reading.snssdk.com/reading/reader/commerce/order",
            "https://reading.snssdk.com/reading/commerceapi/info_flow_placeholder",
            "https://reading.snssdk.com/reading/reader/download_url",
            "https://reading.snssdk.com/reading/reader/guide_config",
            "https://reading.snssdk.com/reading/reader/brand_placeholder",
            "https://reading.snssdk.com/reading/reader/brand_tag_placeholder",
            "https://reading.snssdk.com/reading/reader/mini_program",
            "https://reading.snssdk.com/reading/reader/app_redirect",
            "https://reading.snssdk.com/reading/reader/commerce_order",
            "https://reading.snssdk.com/reading/reader/product_card",
            "https://reading.snssdk.com/reading/reader/shop_card",
            "https://reading.snssdk.com/reading/reader/mall_card",
            "https://reading.snssdk.com/reading/reader/goods_card",
            "https://reading.snssdk.com/reading/reader/brand_type",
            "https://reading.snssdk.com/reading/reader/ecommerce_cart",
            "https://reading.snssdk.com/reading/reader/shop_order",
            "https://reading.snssdk.com/reading/reader/product_detail",
            "https://reading.snssdk.com/reading/reader/shop_cart",
            "https://reading.snssdk.com/reading/reader/mall_detail",
            "https://reading.snssdk.com/reading/reader/goods_order",
            "https://reading.snssdk.com/reading/reader/shop_item_list",
            "https://reading.snssdk.com/reading/reader/product_sku",
            "https://reading.snssdk.com/reading/reader/task_card",
            "https://reading.snssdk.com/reading/reader/task_detail",
            "https://reading.snssdk.com/reading/reader/task_config",
            "https://reading.snssdk.com/reading/reader/side_button",
            "https://reading.snssdk.com/reading/reader/corner_info",
            "https://reading.snssdk.com/reading/reader/label_config",
            "https://reading.snssdk.com/reading/reader/splash_config",
            "https://reading.snssdk.com/reading/reader/shake_call",
            "https://reading.snssdk.com/reading/reader/splash_call",
            "https://reading.snssdk.com/reading/reader/vip_card",
            "https://reading.snssdk.com/reading/reader/coupon_config",
            "https://reading.snssdk.com/reading/reader/stay_card",
            "https://reading.snssdk.com/reading/reader/retention_detail",
            "https://reading.snssdk.com/reading/reader/cold_start_config",
            "https://reading.snssdk.com/reading/reader/listen_config",
            "https://reading.snssdk.com/reading/reader/listen_page",
            "https://reading.snssdk.com/reading/reader/listen_card",
            "https://reading.snssdk.com/reading/reader/audio_config",
            "https://reading.snssdk.com/reading/reader/player_config",
            "https://reading.snssdk.com/reading/reader/voice_config",
            "https://reading.snssdk.com/reading/reader/share_config",
            "https://reading.snssdk.com/reading/reader/share_card",
            "https://reading.snssdk.com/reading/reader/invite_friend",
            "https://reading.snssdk.com/reading/reader/search_config",
            "https://reading.snssdk.com/reading/reader/search_page",
            "https://reading.snssdk.com/reading/reader/search_card",
            "https://reading.snssdk.com/reading/reader/search_word",
            "https://reading.snssdk.com/reading/reader/shelf_book",
            "https://reading.snssdk.com/reading/reader/bookshelf_config",
            "https://reading.snssdk.com/reading/reader/bookstore_config",
            "https://reading.snssdk.com/reading/reader/store_config",
            "https://reading.snssdk.com/reading/reader/rank_config",
            "https://reading.snssdk.com/reading/reader/rank_list",
            "https://reading.snssdk.com/reading/reader/book_detail",
            "https://reading.snssdk.com/reading/reader/detail_config",
            "https://reading.snssdk.com/reading/reader/comment_config",
            "https://reading.snssdk.com/reading/reader/review_list",
            "https://reading.snssdk.com/reading/reader/discover_config",
            "https://reading.snssdk.com/reading/reader/discover_page",
            "https://reading.snssdk.com/reading/reader/discover_card",
            "https://reading.snssdk.com/reading/reader/feed_list",
            "https://reading.snssdk.com/reading/reader/home_config",
            "https://reading.snssdk.com/reading/reader/profile_config",
            "https://reading.snssdk.com/reading/reader/mine_info",
            "https://reading.snssdk.com/reading/reader/user_profile",
            "https://reading.snssdk.com/reading/reader/message_list",
            "https://reading.snssdk.com/reading/reader/notification_config",
            "https://reading.snssdk.com/reading/reader/push_token",
            "https://reading.snssdk.com/reading/reader/inbox_list",
            "https://reading.snssdk.com/reading/reader/system_message",
            "https://reading.snssdk.com/reading/reader/video_config",
            "https://reading.snssdk.com/reading/reader/live_room",
            "https://reading.snssdk.com/reading/reader/live_stream",
            "https://reading.snssdk.com/reading/reader/activity_center",
            "https://reading.snssdk.com/reading/reader/search_config",
            "https://reading.snssdk.com/reading/reader/book_detail",
            "https://reading.snssdk.com/reading/commerceapi/game_center/list",
            "https://reading.snssdk.com/reading/reader/activity_center",
            "https://reading.snssdk.com/reading/reader/member_card",
            "https://reading.snssdk.com/reading/reader/member_info",
            "https://reading.snssdk.com/reading/reader/gold_balance",
            "https://reading.snssdk.com/reading/reader/red_envelope_amount",
            "https://reading.snssdk.com/reading/reader/voucher_card",
            "https://reading.snssdk.com/reading/reader/wheel_card",
            "https://reading.snssdk.com/reading/reader/campaign_config",
            "https://reading.snssdk.com/reading/reader/campaign_list",
            "https://reading.snssdk.com/reading/reader/operation_config",
            "https://reading.snssdk.com/reading/reader/event_list",
            "https://reading.snssdk.com/reading/reader/festival_config",
            "https://reading.snssdk.com/reading/reader/annual_report_config",
            "https://reading.snssdk.com/reading/reader/reading_report_config",
            "https://reading.snssdk.com/reading/reader/speech_config",
            "https://reading.snssdk.com/reading/reader/translate_config",
            "https://reading.snssdk.com/reading/reader/dictionary_config",
            "https://reading.snssdk.com/reading/reader/note_list",
            "https://reading.snssdk.com/reading/reader/bookmark_list",
            "https://reading.snssdk.com/reading/reader/highlight_list",
            "https://reading.snssdk.com/reading/reader/annotation_list",
            "https://reading.snssdk.com/reading/reader/catalog_list",
            "https://reading.snssdk.com/reading/reader/contents_list",
            "https://reading.snssdk.com/reading/reader/offline_config",
            "https://reading.snssdk.com/reading/reader/cache_config",
            "https://reading.snssdk.com/reading/reader/preload_config",
            "https://reading.snssdk.com/reading/reader/widget_config",
            "https://reading.snssdk.com/reading/reader/launcher_config",
            "https://reading.snssdk.com/reading/reader/desktop_config",
            "https://reading.snssdk.com/reading/reader/calendar_list",
            "https://reading.snssdk.com/reading/reader/author_info",
            "https://reading.snssdk.com/reading/reader/author_page",
            "https://reading.snssdk.com/reading/reader/writer_info",
            "https://reading.snssdk.com/reading/reader/book_info",
            "https://reading.snssdk.com/reading/reader/comment_list",
            "https://reading.snssdk.com/reading/reader/teen_config",
            "https://reading.snssdk.com/reading/reader/teen_mode",
            "https://reading.snssdk.com/reading/reader/teen_mode_config",
            "https://reading.snssdk.com/reading/reader/minor_config",
            "https://reading.snssdk.com/reading/reader/student_info",
            "https://reading.snssdk.com/reading/reader/parent_info",
            "https://reading.snssdk.com/reading/reader/guardian_info",
            "https://reading.snssdk.com/reading/reader/setting_config",
            "https://reading.snssdk.com/reading/reader/settings_config",
            "https://reading.snssdk.com/reading/reader/feedback_config",
            "https://reading.snssdk.com/reading/reader/service_config",
            "https://reading.snssdk.com/reading/reader/service_page",
            "https://reading.snssdk.com/reading/reader/customer_config",
            "https://reading.snssdk.com/reading/reader/help_config",
            "https://reading.snssdk.com/reading/reader/help_page",
            "https://reading.snssdk.com/reading/reader/about_config",
            "https://reading.snssdk.com/reading/reader/about_page",
            "https://reading.snssdk.com/reading/reader/contact_config",
            "https://reading.snssdk.com/reading/reader/update_config",
            "https://reading.snssdk.com/reading/reader/update_info",
            "https://reading.snssdk.com/reading/reader/upgrade_config",
            "https://reading.snssdk.com/reading/reader/rating_config",
            "https://reading.snssdk.com/reading/reader/webview_config",
            "https://reading.snssdk.com/reading/reader/web_view_config",
            "https://reading.snssdk.com/reading/reader/h5_config",
            "https://reading.snssdk.com/reading/reader/browser_config",
            "https://reading.snssdk.com/reading/reader/external_config",
            "https://reading.snssdk.com/reading/reader/sdk_config",
            "https://reading.snssdk.com/reading/reader/mini_program_config",
            "https://reading.snssdk.com/reading/reader/miniprogram_config",
            "https://reading.snssdk.com/reading/reader/interactive_config",
            "https://reading.snssdk.com/reading/reader/full_screen_config",
            "https://reading.snssdk.com/reading/reader/theater_config",
            "https://reading.snssdk.com/reading/reader/cinema_config",
            "https://reading.snssdk.com/reading/reader/movie_config",
            "https://reading.snssdk.com/reading/reader/film_config",
            "https://reading.snssdk.com/reading/reader/tv_config",
            "https://reading.snssdk.com/reading/reader/episode_list",
            "https://reading.snssdk.com/reading/reader/series_list",
            "https://reading.snssdk.com/reading/reader/playlet_config",
            "https://reading.snssdk.com/reading/reader/category_list",
            "https://reading.snssdk.com/reading/reader/category_config",
            "https://reading.snssdk.com/reading/reader/channel_list",
            "https://reading.snssdk.com/reading/reader/channel_config",
            "https://reading.snssdk.com/reading/reader/tab_list",
            "https://reading.snssdk.com/reading/reader/tab_config",
            "https://reading.snssdk.com/reading/reader/nav_list",
            "https://reading.snssdk.com/reading/reader/nav_config",
            "https://reading.snssdk.com/reading/reader/navigation_list",
            "https://reading.snssdk.com/reading/reader/menu_list",
            "https://reading.snssdk.com/reading/reader/menu_config",
            "https://reading.snssdk.com/reading/reader/keyword_config",
            "https://reading.snssdk.com/reading/reader/keyword_list",
            "https://reading.snssdk.com/reading/reader/query_config",
            "https://reading.snssdk.com/reading/reader/shortcut_list",
            "https://reading.snssdk.com/reading/reader/shortcut_config",
            "https://reading.snssdk.com/reading/reader/app_icon_config",
            "https://reading.snssdk.com/reading/reader/icon_badge_config",
            "https://reading.snssdk.com/reading/reader/pay_config",
            "https://reading.snssdk.com/reading/reader/payment_config",
            "https://reading.snssdk.com/reading/reader/order_list",
            "https://reading.snssdk.com/reading/reader/wallet_config",
            "https://reading.snssdk.com/reading/reader/recharge_config",
            "https://reading.snssdk.com/reading/reader/cashier_config",
            "https://reading.snssdk.com/reading/reader/subscription_config",
            "https://reading.snssdk.com/reading/reader/shake_config",
            "https://reading.snssdk.com/reading/reader/sensor_config",
            "https://reading.snssdk.com/reading/reader/half_screen_config",
            "https://reading.snssdk.com/reading/reader/pip_config",
            "https://reading.snssdk.com/reading/reader/mini_player_config",
            "https://reading.snssdk.com/reading/reader/floating_button_config",
            "https://reading.snssdk.com/reading/reader/font_config",
            "https://reading.snssdk.com/reading/reader/fonts_config",
            "https://reading.snssdk.com/reading/reader/theme_config",
            "https://reading.snssdk.com/reading/reader/theme_list",
            "https://reading.snssdk.com/reading/reader/skin_config",
            "https://reading.snssdk.com/reading/reader/background_config",
            "https://reading.snssdk.com/reading/reader/brightness_config",
            "https://reading.snssdk.com/reading/reader/night_mode_config",
            "https://reading.snssdk.com/reading/reader/eye_care_config",
            "https://reading.snssdk.com/reading/reader/page_turn_config",
            "https://reading.snssdk.com/reading/reader/chapter_comment_config",
            "https://reading.snssdk.com/reading/reader/paragraph_comment_config",
            "https://reading.snssdk.com/reading/reader/chapter_comment_list",
            "https://reading.snssdk.com/reading/reader/paragraph_comment_list",
            "https://reading.snssdk.com/reading/reader/ai_config",
            "https://reading.snssdk.com/reading/reader/ai_assistant_config",
            "https://reading.snssdk.com/reading/reader/ai_chat_config",
            "https://reading.snssdk.com/reading/reader/ai_summary_config",
            "https://reading.snssdk.com/reading/reader/ai_search_config",
            "https://reading.snssdk.com/reading/reader/ai_voice_config",
            "https://reading.snssdk.com/reading/reader/ai_writer_config",
            "https://reading.snssdk.com/reading/reader/music_config",
            "https://reading.snssdk.com/reading/reader/music_list",
            "https://reading.snssdk.com/reading/reader/song_list",
            "https://reading.snssdk.com/reading/reader/playlist_config",
            "https://reading.snssdk.com/reading/reader/album_list",
            "https://reading.snssdk.com/reading/reader/comic_config",
            "https://reading.snssdk.com/reading/reader/comics_config",
            "https://reading.snssdk.com/reading/reader/manhua_config",
            "https://reading.snssdk.com/reading/reader/story_config",
            "https://reading.snssdk.com/reading/reader/story_list",
            "https://reading.snssdk.com/reading/reader/game_config",
            "https://reading.snssdk.com/reading/reader/mini_game_config",
            "https://reading.snssdk.com/reading/reader/cloud_game_config",
            "https://reading.snssdk.com/reading/reader/kids_config",
            "https://reading.snssdk.com/reading/reader/elder_config",
            "https://reading.snssdk.com/reading/reader/sports_config",
            "https://reading.snssdk.com/reading/reader/news_config",
            "https://reading.snssdk.com/reading/reader/education_config",
            "https://reading.snssdk.com/reading/reader/course_list",
            "https://reading.snssdk.com/reading/reader/class_list",
            "https://reading.snssdk.com/reading/reader/study_config",
            "https://reading.snssdk.com/reading/reader/plugin_config",
            "https://reading.snssdk.com/reading/reader/extension_config",
            "https://reading.snssdk.com/reading/reader/gdt_config",
            "https://reading.snssdk.com/reading/reader/ks_config",
            "https://reading.snssdk.com/reading/reader/kuaishou_config",
            "https://reading.snssdk.com/reading/reader/baidu_config",
            "https://reading.snssdk.com/reading/reader/mobads_config",
            "https://reading.snssdk.com/reading/reader/mob_ads_config",
            "https://reading.snssdk.com/reading/reader/sigmob_config",
            "https://reading.snssdk.com/reading/reader/mintegral_config",
            "https://reading.snssdk.com/reading/reader/applovin_config",
            "https://reading.snssdk.com/reading/reader/app_lovin_config",
            "https://reading.snssdk.com/reading/reader/unity_config",
            "https://reading.snssdk.com/reading/reader/unityads_config",
            "https://reading.snssdk.com/reading/reader/vungle_config",
            "https://reading.snssdk.com/reading/reader/inmobi_config",
            "https://reading.snssdk.com/reading/reader/chartboost_config",
            "https://reading.snssdk.com/reading/reader/ironsource_config",
            "https://reading.snssdk.com/reading/reader/iron_source_config",
            "https://reading.snssdk.com/reading/reader/fyber_config",
            "https://reading.snssdk.com/reading/reader/adcolony_config",
            "https://reading.snssdk.com/reading/reader/tapjoy_config",
            "https://reading.snssdk.com/reading/reader/admob_config",
            "https://reading.snssdk.com/reading/reader/doubleclick_config",
            "https://reading.snssdk.com/reading/reader/double_click_config",
            "https://reading.snssdk.com/reading/reader/adsense_config",
            "https://reading.snssdk.com/reading/reader/ad_sense_config",
            "https://reading.snssdk.com/reading/reader/admanager_config",
            "https://reading.snssdk.com/reading/reader/ad_manager_config",
            "https://reading.snssdk.com/reading/reader/adx_config",
            "https://reading.snssdk.com/reading/reader/ssp_config",
            "https://reading.snssdk.com/reading/reader/dsp_config",
            "https://reading.snssdk.com/reading/reader/rtb_config",
            "https://reading.snssdk.com/reading/reader/mediation_config",
            "https://reading.snssdk.com/reading/reader/waterfall_config",
            "https://reading.snssdk.com/reading/reader/bidding_config",
            "https://reading.snssdk.com/reading/reader/adnetwork_config",
            "https://reading.snssdk.com/reading/reader/ad_network_config",
            "https://reading.snssdk.com/reading/reader/bytedance_config",
            "https://reading.snssdk.com/reading/reader/toutiao_config",
            "https://reading.snssdk.com/reading/reader/pangle_config",
            "https://reading.snssdk.com/reading/reader/gromore_config",
            "https://reading.snssdk.com/reading/reader/topon_config",
            "https://reading.snssdk.com/reading/reader/taku_config",
            "https://reading.snssdk.com/reading/reader/anythink_config",
            "https://reading.snssdk.com/reading/reader/mbridge_config",
            "https://reading.snssdk.com/reading/reader/mobvista_config",
            "https://reading.snssdk.com/reading/reader/klevin_config",
            "https://reading.snssdk.com/reading/reader/mobtech_config",
            "https://reading.snssdk.com/reading/reader/appodeal_config",
            "https://reading.snssdk.com/reading/reader/pubmatic_config",
            "https://reading.snssdk.com/reading/reader/criteo_native_config",
            "https://reading.snssdk.com/reading/reader/huawei_account_config",
            "https://reading.snssdk.com/reading/reader/vivo_pay_config",
            "https://reading.snssdk.com/reading/reader/xiaomi_login_config",
            "https://reading.snssdk.com/reading/reader/amazon_order_config",
            "https://reading.snssdk.com/reading/reader/yandex_auth_config",
            "https://reading.snssdk.com/reading/reader/samsung_config",
            "https://reading.snssdk.com/reading/reader/mi_ads_config",
            "https://reading.snssdk.com/reading/reader/native_config",
            "https://reading.snssdk.com/reading/reader/native_gdt_config",
            "https://reading.snssdk.com/reading/reader/gdt_config",
            "https://reading.snssdk.com/reading/reader/banner_placeholder",
            "https://reading.snssdk.com/reading/reader/native_paragraph",
            "https://reading.snssdk.com/reading/reader/native_gdt_placeholder",
            "https://reading.snssdk.com/reading/reader/meta_ads_config",
            "https://reading.snssdk.com/reading/reader/meta_account_config",
            "https://reading.snssdk.com/reading/reader/facebook_login_config",
            "https://reading.snssdk.com/reading/reader/twitter_auth_config",
            "https://reading.snssdk.com/reading/reader/line_pay_config",
            "https://reading.snssdk.com/reading/reader/snapchat_config",
            "https://reading.snssdk.com/reading/reader/x_ads_config",
            "https://reading.snssdk.com/reading/reader/feed_config",
            "https://reading.snssdk.com/reading/reader/draw_config",
            "https://reading.snssdk.com/reading/reader/infeed_config",
            "https://reading.snssdk.com/reading/reader/mopub_config",
            "https://reading.snssdk.com/reading/reader/moloco_config",
            "https://reading.snssdk.com/reading/reader/liftoff_config",
            "https://reading.snssdk.com/reading/reader/appier_config",
            "https://reading.snssdk.com/reading/reader/zucks_config",
            "https://reading.snssdk.com/reading/reader/banner_popup_meta_ads_config",
            "https://reading.snssdk.com/reading/reader/native_ad_gdt_config",
            "https://reading.snssdk.com/reading/reader/gdt_native_config",
            "https://reading.snssdk.com/reading/reader/native_ad_gdt_placeholder",
            "https://reading.snssdk.com/reading/reader/banner_popup_meta_ads_placeholder",
            "https://reading.snssdk.com/reading/reader/gdt_native_popup_config",
            "https://reading.snssdk.com/reading/reader/meta_ads_feed_ad_popup_config",
            "https://reading.snssdk.com/reading/reader/popup_native_gdt_config",
            "https://reading.snssdk.com/reading/reader/gdt_launch_config",
            "https://reading.snssdk.com/reading/reader/floating_banner_config",
            "https://reading.snssdk.com/reading/reader/open_screen_gdt_config",
            "https://reading.snssdk.com/reading/reader/native-ad-gdt_config",
            "https://reading.snssdk.com/reading/reader/gdt-native-ad-config",
            "https://reading.snssdk.com/reading/reader/page/native_gdt_popup_config",
            "https://reading.snssdk.com/reading/reader/gdt_native_popup_placeholder",
            "https://reading.snssdk.com/reading/reader/rewarded-video-ad-topon-config",
            "https://reading.snssdk.com/reading/reader/in-feed-gdt_placeholder",
            "https://reading.snssdk.com/reading/reader/banner-popup-meta-ads_config",
            "https://reading.snssdk.com/reading/reader/meta-ads-feed-ad-popup-config",
            "https://reading.snssdk.com/reading/reader/launch_screen_config",
            "https://reading.snssdk.com/reading/reader/launch_ad_config",
            "https://reading.snssdk.com/reading/reader/open_screen_config",
            "https://reading.snssdk.com/reading/reader/popup_native_config",
            "https://reading.snssdk.com/reading/reader/banner_popup_config",
            "https://reading.snssdk.com/reading/reader/launch_placeholder",
            "https://reading.snssdk.com/reading/reader/floating_placeholder",
            "https://reading.snssdk.com/reading/reader/page/launch_screen_config",
            "https://reading.snssdk.com/reading/bookapi/page/native_popup_config",
            "https://reading.snssdk.com/reading/bookapi/splash_screen_config",
            "https://reading.snssdk.com/reading/bookapi/hot_splash_config",
            "https://reading.snssdk.com/reading/reader/pre_splash_config",
            "https://reading.snssdk.com/reading/bookapi/native_popup_modal_config",
            "https://reading.snssdk.com/reading/bookapi/splash-screen-config",
            "https://reading.snssdk.com/reading/bookapi/splashscreen_config",
            "https://reading.snssdk.com/reading/bookapi/native-popup-modal-config",
            "https://reading.snssdk.com/reading/bookapi/splash-screenshot",
            "https://reading.snssdk.com/reading/bookapi/interstitial-screen-config",
            "https://reading.snssdk.com/reading/bookapi/interstitial_screen_config",
            "https://reading.snssdk.com/reading/bookapi/popover-config",
            "https://reading.snssdk.com/reading/bookapi/start_screen_config",
            "https://reading.snssdk.com/reading/bookapi/cold-start-screen-config",
            "https://reading.snssdk.com/reading/bookapi/splash-screen-popup-config",
            "https://reading.snssdk.com/reading/bookapi/interstitial-screen-placeholder",
            "https://reading.snssdk.com/reading/bookapi/ad-screenshot",
            "https://reading.snssdk.com/reading/bookapi/ad-screen-config",
            "https://reading.snssdk.com/reading/bookapi/splash-ad-screen-config",
            "https://reading.snssdk.com/reading/bookapi/open-ad-config",
            "https://reading.snssdk.com/reading/bookapi/reward-screen-config",
            "https://reading.snssdk.com/reading/reader/video-screen",
            "https://reading.snssdk.com/reading/bookapi/launch-ad-config",
            "https://reading.snssdk.com/reading/bookapi/cold-start-ad-config",
            "https://reading.snssdk.com/reading/bookapi/splash-screen-duration-config",
            "https://reading.snssdk.com/reading/reader/gdt/config",
            "https://reading.snssdk.com/reading/reader/gdt_config",
            "https://reading.snssdk.com/reading/reader/pangle-placeholder",
            "https://reading.snssdk.com/reading/reader/gdt-screenshot",
            "https://reading.snssdk.com/reading/reader/video",
            "https://reading.snssdk.com/reading/bookapi/gdt/extra",
            "https://reading.snssdk.com/reading/reader/gdt?login=1",
            "https://reading.snssdk.com/reading/reader/gdt?authorization=abc",
            "https://reading.snssdk.com/reading/reader/gdt?authToken=abc",
            "https://reading.snssdk.com/reading/reader/gdt?verifyCode=123",
            "https://reading.snssdk.com/reading/reader/gdt?foo=1&login_type=2",
            "https://reading.snssdk.com/reading/reader/gdt?need_login=1",
            "https://reading.snssdk.com/reading/reader/gdt?isNeedLogin=1",
            "https://reading.snssdk.com/reading/reader/gdt?login-token=abc",
            "https://reading.snssdk.com/reading/reader/page/floating_banner_config",
            "https://reading.snssdk.com/reading/reader/page/banner_popup_config",
            "https://reading.snssdk.com/reading/reader/page_popup_native_config",
            "https://reading.snssdk.com/reading/reader/page/appRedirect?x=1",
            "https://reading.snssdk.com/reading/reader/page/app-redirect?x=1",
            "https://reading.snssdk.com/reading/reader/page/lockScreenConfig?x=1",
            "https://reading.snssdk.com/reading/reader/page/lock-screen-config?x=1",
            "https://reading.snssdk.com/reading/reader/page/appDownloadConfig?x=1",
            "https://reading.snssdk.com/reading/reader/page/app-download-config?x=1",
            "https://reading.snssdk.com/reading/reader/page/splashScreenshot?x=1",
            "https://reading.snssdk.com/reading/reader/page/splash-screenshot?x=1",
            "https://reading.snssdk.com/reading/reader/page/notificationLinkedIn?x=1",
            "https://reading.snssdk.com/reading/reader/page/notification-linkedin?x=1",
            "https://reading.snssdk.com/reading/reader/page/backAdConfig?x=1",
            "https://reading.snssdk.com/reading/reader/page/hot-ad-config?x=1",
            "https://reading.snssdk.com/reading/reader/catalogList",
            "https://reading.snssdk.com/reading/reader/cataloglist",
            "https://reading.snssdk.com/reading/reader/commentList",
            "https://reading.snssdk.com/reading/reader/commentlist",
            "https://reading.snssdk.com/reading/reader/page/productCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/productcard?x=1",
            "https://reading.snssdk.com/reading/reader/page/shopCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/mallCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/goodsCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/taskCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/sideButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/vipCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/stayCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/memberCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/voucherCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/wheelCard?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadUrl?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadurl?x=1",
            "https://reading.snssdk.com/reading/reader/page/exitScreenPopupConfig?x=1",
            "https://reading.snssdk.com/reading/reader/page/sideButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/side-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/downloadButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/shareButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/feedbackButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/search-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/settingButton?x=1",
            "https://reading.snssdk.com/reading/reader/page/bottom-button?x=1",
            "https://reading.snssdk.com/reading/reader/page/footerShareButton?x=1",
        ):
            self.assertFalse(reading_promo_request.search(url), url)
            self.assertFalse(reading_promo_response.search(url), url)
        for raw in response_patterns[4:]:
            compiled = re.compile(raw.replace("\\/", "/"), re.IGNORECASE)
            host = "reading.snssdk.com" if "reading\\.snssdk" in raw else "api5-normal-lf.fqnovel.com"
            self.assertTrue(compiled.search(f"https://{host}/reading/bookapi/get"))
            self.assertTrue(compiled.search(f"https://{host}/reader/author"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/login"))
            self.assertFalse(compiled.search(f"https://{host}/reader/loginCheck"))
            self.assertFalse(compiled.search(f"https://{host}/api/passportLogin"))
            self.assertFalse(compiled.search(f"https://{host}/reading/passport/auth"))
            self.assertFalse(compiled.search(f"https://{host}/reader/authenticate"))
            self.assertFalse(compiled.search(f"https://{host}/reading/authentication"))
            self.assertFalse(compiled.search(f"https://{host}/api/signout"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?authorization=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?login=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/authInfo/config"))
            self.assertFalse(compiled.search(f"https://{host}/reader/needAuth"))
            self.assertFalse(compiled.search(f"https://{host}/reading/needAuthorize"))
            self.assertFalse(compiled.search(f"https://{host}/reading/sms-code/check"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?isLogin=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?needLogin=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?loginUrl=https%3A%2F%2Fexample.com%2Flogin"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?authToken=abc"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?verifyCode=123"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?is-login=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?foo=1&login_type=2"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?need_login=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?verify_code=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?isNeedLogin=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?isNeedAuth=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?loginRequired=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?loginPrompt=1"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?loginToken=abc"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?login-token=abc"))
            self.assertFalse(compiled.search(f"https://{host}/reading/bookapi/get?author=1&isNeedLogin=1"))
            self.assertFalse(compiled.search("https://passport.fqnovel.com/reading/bookapi/get"))
            self.assertFalse(compiled.search("https://login.fqnovel.com/reading/bookapi/get"))
            self.assertFalse(compiled.search("https://auth.fqnovel.com/reading/bookapi/get"))
            self.assertFalse(compiled.search("https://sso.fqnovel.com/reading/bookapi/get"))
            self.assertFalse(compiled.search("https://account.fqnovel.com/api/get"))
            self.assertFalse(compiled.search("https://security.fqnovel.com/api/get"))
            self.assertFalse(compiled.search("https://captcha.fqnovel.com/api/get"))
            self.assertFalse(compiled.search("https://verify.fqnovel.com/api/get"))
            self.assertTrue(compiled.search(f"https://{host}/reading/bookapi/get?author=1"))
            self.assertTrue(compiled.search(f"https://{host}/reading/bookapi/get?authorInfo=1"))
            self.assertTrue(compiled.search(f"https://{host}/reading/bookapi/get?access_token=1"))
        self.assertIn("clean_api = switch,true,", body)
        self.assertIn("支持根对象与根数组响应，并跳过登录 / 鉴权相关接口", body)
        self.assertIn("新增支持裸平台广告接口路径（/reading/reader/gdt", body)
        self.assertIn("并覆盖裸平台广告接口路径（/reader/gdt", body)
        self.assertIn("相关推荐 / 同作者推荐及下载 / 打开 App / 跳转引导模块", body)
        self.assertIn("页脚 / 吸底 / 底栏 / 导航栏", body)
        self.assertIn("AI 互动剧（含互动视频 / 视频短剧", body)
        self.assertIn("adv / sponsor / promoted", body)
        self.assertIn("悬浮窗 / 画中画入口 / 挂件 / 任务奖励入口", body)
        self.assertIn("AI 漫剧 manju", body)
        self.assertIn("抖音 / 红果 / 番茄 / 西瓜等跨端短剧入口", body)
        self.assertIn("brand / commercial / marketing", body)
        self.assertIn("ad_pos / ad_click / ad_report", body)
        self.assertIn("下载 / 打开 App 引导条", body)
        self.assertIn("splash / interstitial / task / icon / sticker / recommendation", body)
        self.assertIn("guide_bar、download_entry、app_download", body)
        self.assertIn("ecommerce / shop / mall / goods / product", body)
        self.assertIn("short_drama / short_play / playlet", body)
        self.assertIn("广告曝光 / 点击 / 关闭 / 播放 / 加载 / 渲染 / 重试 / 请求耗时 / 竞价与追踪埋点", body)
        self.assertIn("ecommerce / shop / mall / goods / product 形态", body)
        self.assertIn("tooltip / task / mission / lottery / red_packet", body)
        self.assertIn("启动 / 摇一摇 / 扭一扭 / 旋转 / 陀螺仪 / 滑动 / 返现 / 提现 / 会员 / 优惠券 / 留存", body)
        self.assertIn("任务福利按钮、容器类挂件及对应推广路径", body)
        self.assertIn(
            "红包 / 会员 / 金币 / 积分 / 优惠券 / 折扣 / 秒杀 / 拼团 / 抽奖转盘 / 游戏中心 / 视频前中后贴 / 热启动 / 落地页 / 新用户 / 每日 / 订阅续费",
            body,
        )
        self.assertIn("福利任务中心 / 页面字段", body)
        self.assertIn("听书 / 音频 / 播放器 / 语音朗读 / 分享推广路径", body)
        self.assertIn("搜索 / 书架 / 书城 / 榜单 / 书籍详情 / 评论评价推广路径", body)
        self.assertIn("发现页 / 我的页面 / 消息通知 / 视频直播推广路径", body)
        self.assertIn("发现页 / 我的页面 / 消息通知 / 视频直播弹窗与浮层类别", body)
        self.assertIn(
            "发现页 / 我的页面 / 消息通知 / 视频直播推广字段、开关及路径",
            body,
        )
        self.assertIn("运营活动 / 阅读工具 / 系统入口 / 作者书籍推广路径", body)
        self.assertIn("运营活动 / 阅读工具 / 系统入口 / 作者书籍弹窗与浮层类别", body)
        self.assertIn(
            "运营活动 / 阅读工具 / 系统入口 / 作者书籍推广字段、开关及路径",
            body,
        )
        self.assertIn("青少年模式 / 应用服务与设置 / 外部跳转 / 文娱内容推广路径", body)
        self.assertIn(
            "青少年模式 / 应用服务与设置 / 外部跳转 / 文娱内容弹窗与浮层类别",
            body,
        )
        self.assertIn(
            "青少年模式 / 应用服务与设置 / 外部跳转 / 文娱内容推广字段、开关及路径",
            body,
        )
        self.assertIn("互动悬浮 / 阅读设置与评论 / AI 助手 / 文娱内容 / 游戏与内容频道推广路径", body)
        self.assertIn(
            "互动悬浮 / 阅读设置与评论 / AI 助手 / 文娱内容 / 游戏与内容频道弹窗与浮层类别",
            body,
        )
        self.assertIn(
            "互动悬浮 / 阅读设置与评论 / AI 助手 / 文娱内容 / 游戏与内容频道推广字段、开关及路径",
            body,
        )
        self.assertIn("第三方广告平台与聚合推广路径", body)
        self.assertIn("第三方广告平台与聚合", body)
        self.assertIn(
            "第三方广告平台与聚合推广字段、开关及路径",
            body,
        )
        self.assertIn(
            "非阅读上下文阅读接口中第三方广告平台与聚合字段、开关兜底清理",
            body,
        )
        self.assertIn(
            "第三方广告平台与聚合推广条目（按 type / itemType / cardType 等类型字段清理）",
            body,
        )
        self.assertIn(
            "新增覆盖穿山甲聚合（pangle / gromore）与 TopOn / Taku / AnyThink / MBridge / Mobvista / Klevin / MobTech 等聚合平台及其扩展类型字段（elementType / moduleType / contentType 等）",
            body,
        )
        self.assertIn(
            "新增覆盖 Appodeal / PubMatic / Criteo / Taboola / Outbrain / LoopMe / Smaato / Teads / Xandr / AppNexus / Magnite / Sharethrough / Start.io / BidMachine / SmartyAds 等聚合与交易平台，华为 / 荣耀 / OPPO / vivo / 小米 / 三星 / 亚马逊 / Yandex 广告 SDK，以及 native / reward video / fullscreen 等广告类型，并补齐新平台在弹窗动态键与提示中的同步覆盖",
            body,
        )
        self.assertIn(
            "修复 popup_clean=0 时含 _ads 后缀平台（huawei_ads / mi_ads 等）的弹窗数组条目被通用 ads 类型误删的问题",
            body,
        )
        self.assertIn(
            "新增识别格式前缀 + 平台组合的弹窗类型（如 native_gdt_popup / banner_gdt_popup）",
            body,
        )
        self.assertIn(
            "新增支持广告格式前缀 + 平台 token 反序组合（native_gdt / reward_video_topon / fullscreen_huawei_ads / banner_pangle / ad_gdt 等）的字段、类型、开关与路径匹配，并兼容 native_gdt_popup 等格式前缀弹窗条目",
            body,
        )
        self.assertIn(
            "新增支持 Meta Audience Network / MoPub / Moloco / Liftoff / Digital Turbine / Snapchat Ads / Twitter Ads / Line / Kakao / Naver / Zalo / AdForm / Flurry / AdFit / Verizon / Yahoo / Appier / Zucks 等平台弹窗",
            body,
        )
        self.assertIn(
            "新增覆盖 Meta Audience Network / Facebook Ads / MoPub / Moloco / Liftoff / Digital Turbine / Snapchat Ads / Twitter Ads / Line Ads / Kakao Ads / Naver Ads / Zalo Ads / AdForm / Flurry / AdFit / Verizon Ads / Yahoo Ads / Appier / Zucks 等平台，以及 feed / in-feed / draw / draw feed / stream 等广告类型",
            body,
        )
        self.assertIn(
            "新增支持广告格式 / ad 后缀与平台组合的弹窗字段、类型、开关（native_gdt_popup / native_meta_ads_popup / banner_popup_meta_ads / native_ad_gdt_popup / popup_meta_ads_enable / banner_popup_meta_ads_enable 等）",
            body,
        )
        self.assertIn(
            "新增覆盖广告格式与 ad 后缀组合的字段、类型、开关与路径（native_ad_gdt / banner_ad_pangle / rewarded_video_ad_topon / feed_ad_gdt / gdt_native_ad / meta_ads_native_ad / pangle_feed_ad / topon_draw_feed_ad / native_gdt_popup / banner_popup_meta_ads / native_ad_gdt_popup 等）",
            body,
        )
        self.assertIn(
            "新增支持平台、格式与弹窗的任意前后排列、连字符 ad 后缀及 open_screen / launch_ad / launch_screen / floating_banner 形态（gdt_native_popup / meta_ads_feed_ad_popup / pangle_banner_ad_splash / popup_native_gdt / popup_gdt_native / gdt_launch_ad / floating_banner_meta_ads 等）",
            body,
        )
        self.assertIn(
            "新增支持平台、广告格式与弹窗的任意前后排列路径与字段/开关（gdt_native_popup / gdt_native_ad_popup / meta_ads_feed_ad_popup / popup_native_gdt / interstitial_native_ad_gdt / page/native_gdt_popup / native-ad-gdt / gdt_launch_ad / floating_banner_meta_ads 等）",
            body,
        )
        self.assertIn(
            "并兼容 rewarded-video-ad-topon / in-feed-gdt / banner-popup-meta-ads / meta-ads-feed-ad-popup 等格式或平台内部连字符路径",
            body,
        )
        self.assertIn("新增支持无平台形态的 launch_screen", body)
        self.assertIn("字段、开关、数组类型与 URL（launch_screen_config", body)
        self.assertIn("字段、开关及路径（launch_screen_config", body)
        self.assertIn("新增支持无平台弹窗的 page / page_ / page- 前缀路径", body)
        self.assertIn("以及 *_popup_modal / *_popup_log 形态字段、开关与数组类型", body)
        self.assertIn("新增支持无平台弹窗的 page 前缀路径与 *_popup_modal / *_popup_log 字段、开关", body)
        self.assertIn("开屏形态与 _popup_modal / _popup_log 路径后缀", body)
        self.assertIn("并兼容开屏/弹窗路径的连字符与无分隔符变体", body)
        self.assertIn("ad_fullscreen_reward_video", body)
        self.assertIn(
            "interstitial_screen / interstitial_ad_screen / start_screen / boot_screen / cold_start_screen 与 splash-screen-popup / popover 形态路径",
            body,
        )
        self.assertIn(
            "reward_ad_video / reward_ad_video_config / reward_ad_video_enable 等 reward 前缀奖励视频字段与开关键",
            body,
        )
        self.assertIn("rewarded_ad_video_is_open / has_rewarded_ad_video", body)
        self.assertIn(
            "ad_screen / ads_screen / splash_ad_screen / launch_ad_screen / open_ad_screen / video_ad_screen / reward_screen / rewarded_screen / interstitial_video_ad_screen 等广告屏形态",
            body,
        )
        self.assertIn("splash_screen_interval / launch_screen_duration / splash_wait_time / splash_timeout", body)
        self.assertIn("新增覆盖激励视频 / 全屏奖励视频 / 全屏视频广告与 draw 广告动态字段及开关", body)
        self.assertIn("搜索 / 书架 / 书城 / 榜单 / 书籍详情 / 评论评价弹窗与浮层类别", body)
        self.assertIn(
            "搜索 / 书架 / 书城 / 榜单 / 书籍详情 / 评论评价推广字段、开关及路径",
            body,
        )
        self.assertIn("听书 / 音频 / 播放器 / 分享弹窗与浮层类别", body)
        self.assertIn(
            "听书 / 音频 / 播放器 / 语音朗读 / 分享推广字段、开关及路径",
            body,
        )
        self.assertIn("splash / launch / interstitial / tooltip", body)
        self.assertIn("含阅读元素根数组", body)
        self.assertIn("3 个穿山甲根域通配主机", body)
        self.assertIn("ads0/1/2/4-normal.zijieapi.com", body)
        self.assertIn("pglstatp-*toutiao*.com", body)
        self.assertIn("ad-sign.byteimg.com", body)
        self.assertIn("清空的广告响应", body)
        self.assertIn('tag="番茄阅读接口净化（fqnovel）"', body)
        self.assertIn('tag="番茄广告响应兜底清空"', body)
        self.assertIn('tag="番茄广告域名响应兜底清空"', body)
        self.assertIn('tag="番茄阅读流广告请求空列表"', body)
        self.assertIn('tag="番茄阅读流广告响应兜底清空"', body)
        self.assertIn('tag="番茄阅读页推广请求空列表"', body)
        self.assertIn('tag="番茄阅读页推广响应兜底清空"', body)
        self.assertIn("ad.zijieapi.com", body)
        self.assertIn("ib.snssdk.com/api/ad/", body)
        self.assertIn("不含激励视频 inspire / incentive", body)
        self.assertIn("7 个阅读主机", body)
        self.assertIn("/api\\/ad(?:\\/|\\?|$)/i", body)
        self.assertNotIn("api5-normal[^", body)
        self.assertNotIn("Anonymousnl", body)
        hostnames = re.search(r"(?m)^hostname = (.+)$", body).group(1).split(", ")
        self.assertEqual(
            hostnames,
            [
                "*.pangolin-sdk-toutiao.com",
                "*.pangolin-sdk-toutiao1.com",
                "*.pangolin-sdk-toutiao-b.com",
                "ads0-normal.zijieapi.com",
                "ads1-normal.zijieapi.com",
                "ads2-normal.zijieapi.com",
                "ads4-normal.zijieapi.com",
                "pglstatp-toutiao.com",
                "*.pglstatp-toutiao.com",
                "pglstatp-toutiao-b.com",
                "*.pglstatp-toutiao-b.com",
                "pglstatp-sdk-toutiao.com",
                "*.pglstatp-sdk-toutiao.com",
                "pglstatp-sdk-toutiao-b.com",
                "*.pglstatp-sdk-toutiao-b.com",
                "ad-sign.byteimg.com",
                "ad.zijieapi.com",
                "ib.snssdk.com",
                "api5-normal-sinfonlineb.fqnovel.com",
                "api5-normal-sinfonlinea.fqnovel.com",
                "api5-normal-sinfonlinec.fqnovel.com",
                "api5-normal-sinfnormal.fqnovel.com",
                "api5-normal-lf.fqnovel.com",
                "api5-normal-lq.fqnovel.com",
                "reading.snssdk.com",
            ],
        )

    def test_patch_plugin_accepts_casefold_section_names(self):
        upstream = (
            UPSTREAM.replace("[Rule]", "[rule]")
            + "\n[argument]\n"
            "upstream_switch = switch,true,tag=上游开关\n"
            "\n[mitm]\n"
            "hostname = upstream.example.com\n"
            "extra-line = keep-me\n"
            "\n[script]\n"
            "http-request ^https://upstream.example.com script-path=https://upstream.example.com/a.js\n"
        )
        patched = patch_plugin(
            upstream, base_url="https://example.com/repo", date="2026-12-18 10:00:00"
        )
        _, body = parse_header(patched)
        self.assertIn("[Rule]\nDOMAIN, zlink.ugsdk.cn, REJECT", body)
        self.assertIn("upstream_switch = switch,true,tag=上游开关", body)
        self.assertIn("hostname = upstream.example.com, ", body)
        self.assertIn("extra-line = keep-me", body)
        self.assertIn("https://upstream.example.com/a.js", body)
        for folded in ("[rule]", "[argument]", "[mitm]", "[script]"):
            self.assertNotIn(folded, body)

    def test_patch_plugin_keeps_upstream_header_fields_and_extra_sections(self):
        upstream = (
            UPSTREAM.replace("loon_version=3.5.1(998)", "loon_version=3.6.0(1)")
            .replace("https://hub.kelee.one", "https://hub.example.com")
            .replace(
                "#!author=可莉🅥[https://github.com/luestr/ProxyResource/blob/main/README.md]",
                "#!author=新作者",
            )
            + "\n[Mitm]\nhostname = example.com, api-access.pangolin-sdk-toutiao.com\n"
            + "\n[Rewrite]\n^https://example.com/ - reject\n"
        )
        patched = patch_plugin(
            upstream, base_url="https://example.com/repo", date="2026-12-18 10:00:00"
        )
        header, body = parse_header(patched)
        self.assertEqual(header["name"], "旧标题")
        self.assertEqual(header["desc"], "可莉原版")
        self.assertEqual(header["loon_version"], "3.6.0(1)")
        self.assertEqual(header["homepage"], "https://hub.example.com")
        self.assertEqual(header["author"].count(AUTHOR_ADDITION), 1)
        self.assertEqual(
            header["author"],
            "新作者[https://hub.kelee.one], " + AUTHOR_ADDITION,
        )
        self.assertIn(
            "hostname = example.com, api-access.pangolin-sdk-toutiao.com, "
            "*.pangolin-sdk-toutiao.com, *.pangolin-sdk-toutiao1.com, "
            "*.pangolin-sdk-toutiao-b.com, "
            "ads0-normal.zijieapi.com, ads1-normal.zijieapi.com, "
            "ads2-normal.zijieapi.com, ads4-normal.zijieapi.com, "
            "pglstatp-toutiao.com, *.pglstatp-toutiao.com, "
            "pglstatp-toutiao-b.com, *.pglstatp-toutiao-b.com, "
            "pglstatp-sdk-toutiao.com, *.pglstatp-sdk-toutiao.com, "
            "pglstatp-sdk-toutiao-b.com, *.pglstatp-sdk-toutiao-b.com, "
            "ad-sign.byteimg.com, ad.zijieapi.com, ib.snssdk.com, "
            "api5-normal-sinfonlineb.fqnovel.com, api5-normal-sinfonlinea.fqnovel.com, "
            "api5-normal-sinfonlinec.fqnovel.com, api5-normal-sinfnormal.fqnovel.com, "
            "api5-normal-lf.fqnovel.com, api5-normal-lq.fqnovel.com, "
            "reading.snssdk.com",
            body,
        )
        self.assertIn("[Rewrite]\n^https://example.com/ - reject", body)

    def test_patch_plugin_deduplicates_mitm_hosts_case_insensitively(self):
        upstream = (
            UPSTREAM
            + "\n[Mitm]\nhostname = *.PANGOLIN-SDK-TOUTIAO.COM, "
            "API-ACCESS.pangolin-sdk-toutiao.com, NewHost.Example\n"
        )
        patched = patch_plugin(
            upstream, base_url="https://example.com/repo", date="2026-12-18 10:00:00"
        )
        hostnames = re.search(r"(?m)^hostname = (.+)$", patched).group(1).split(", ")
        self.assertEqual(
            hostnames,
            [
                "*.PANGOLIN-SDK-TOUTIAO.COM",
                "API-ACCESS.pangolin-sdk-toutiao.com",
                "NewHost.Example",
                "*.pangolin-sdk-toutiao1.com",
                "*.pangolin-sdk-toutiao-b.com",
                "ads0-normal.zijieapi.com",
                "ads1-normal.zijieapi.com",
                "ads2-normal.zijieapi.com",
                "ads4-normal.zijieapi.com",
                "pglstatp-toutiao.com",
                "*.pglstatp-toutiao.com",
                "pglstatp-toutiao-b.com",
                "*.pglstatp-toutiao-b.com",
                "pglstatp-sdk-toutiao.com",
                "*.pglstatp-sdk-toutiao.com",
                "pglstatp-sdk-toutiao-b.com",
                "*.pglstatp-sdk-toutiao-b.com",
                "ad-sign.byteimg.com",
                "ad.zijieapi.com",
                "ib.snssdk.com",
                "api5-normal-sinfonlineb.fqnovel.com",
                "api5-normal-sinfonlinea.fqnovel.com",
                "api5-normal-sinfonlinec.fqnovel.com",
                "api5-normal-sinfnormal.fqnovel.com",
                "api5-normal-lf.fqnovel.com",
                "api5-normal-lq.fqnovel.com",
                "reading.snssdk.com",
            ],
        )

    def test_patch_plugin_preserves_non_hostname_mitm_directives(self):
        upstream = (
            UPSTREAM
            + "\n[Mitm]\nhostname = example.com\n"
            "hostname-suffix = .corp.example\n"
        )
        patched = patch_plugin(
            upstream, base_url="https://example.com/repo", date="2026-12-18 10:00:00"
        )
        hostnames = re.search(r"(?m)^hostname = (.+)$", patched).group(1).split(", ")
        self.assertIn("example.com", hostnames)
        self.assertNotIn(".corp.example", hostnames)
        self.assertIn("hostname-suffix = .corp.example", patched)

    def test_patch_plugin_is_idempotent_and_rejects_bad_sections(self):
        base_url = "https://example.com/repo"
        once = patch_plugin(UPSTREAM, base_url=base_url, date="2026-12-18 10:00:00")
        twice = patch_plugin(once, base_url=base_url, date="2026-12-18 10:00:00")
        self.assertEqual(twice, once)
        self.assertEqual(once.count("[Argument]\n"), 1)
        self.assertEqual(len(re.findall(r"(?m)^\[Script\]$", once)), 1)
        self.assertEqual(len(re.findall(r"(?m)^\[Mitm\]$", once)), 1)
        self.assertEqual(once.count("then script("), 10)
        self.assertEqual(once.count("script-path="), 0)

        with self.assertRaisesRegex(ValueError, r"\[Rule\] section missing"):
            patch_plugin(
                UPSTREAM.replace("[Rule]\n", ""),
                base_url=base_url,
                date="2026-12-18 10:00:00",
            )
        with self.assertRaisesRegex(ValueError, r"\[Rule\] section empty"):
            patch_plugin(
                UPSTREAM.split("[Rule]")[0] + "[Rule]\n",
                base_url=base_url,
                date="2026-12-18 10:00:00",
            )
        with self.assertRaisesRegex(ValueError, "plugin header missing"):
            patch_plugin(
                "[Rule]\nDOMAIN,example.com,REJECT\n",
                base_url=base_url,
                date="2026-12-18 10:00:00",
            )

    def test_patch_plugin_preserves_upstream_only_arguments(self):
        upstream = UPSTREAM.replace(
            "[Rule]",
            "[Argument]\n"
            "upstream_only = switch,false,tag=上游新开关\n"
            "clean_api = switch,false,tag=与本地冲突\n\n"
            "[Rule]",
        )
        base_url = "https://example.com/repo"
        patched = patch_plugin(
            upstream, base_url=base_url, date="2026-12-18 10:00:00"
        )
        self.assertEqual(patched.count("upstream_only = switch,false,tag=上游新开关"), 1)
        self.assertEqual(patched.count("clean_api = switch,false,tag=与本地冲突"), 1)
        self.assertEqual(patched.count("clean_api = switch"), 1)
        self.assertNotIn("clean_api = switch,true", patched)
        self.assertEqual(patched.count("empty_ad_sdk = switch,true"), 1)
        self.assertEqual(
            patch_plugin(patched, base_url=base_url, date="2026-12-18 10:00:00"),
            patched,
        )

    def test_patch_plugin_preserves_upstream_rules_without_local_additions(self):
        upstream_rules = [
            "DOMAIN, example.com, REJECT",
            "DOMAIN, mcs.snssdk.com, REJECT-DICT",
            "AND, ((DOMAIN-SUFFIX, zijieapi.com), (PROTOCOL, QUIC)), REJECT-NO-DROP",
            "DOMAIN-KEYWORD, ads0-normal, REJECT",
        ]
        upstream = UPSTREAM.replace(
            "DOMAIN, example.com, REJECT\n",
            "\n".join(upstream_rules) + "\n",
        )
        patched = patch_plugin(
            upstream, base_url="https://example.com/repo", date="2026-12-18 10:00:00"
        )
        body = patched.split("[Rule]\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(
            body.splitlines(),
            ["DOMAIN, zlink.ugsdk.cn, REJECT", *upstream_rules, *LOCAL_RULES],
        )
        self.assertEqual(patched.count("DOMAIN, mcs.snssdk.com, REJECT-DICT"), 1)
        self.assertEqual(
            patched.count(
                "AND, ((DOMAIN-SUFFIX, zijieapi.com), (PROTOCOL, QUIC)), REJECT-NO-DROP"
            ),
            1,
        )
        self.assertEqual(patched.count("DOMAIN-KEYWORD, ads0-normal, REJECT"), 1)
        self.assertNotIn("AND,((DOMAIN-SUFFIX,zijieapi.com),(PROTOCOL,QUIC)),REJECT-NO-DROP", body)
        self.assertNotIn("DOMAIN-KEYWORD,ads0-normal,REJECT", body)
        self.assertEqual(
            patch_plugin(patched, base_url="https://example.com/repo", date="2026-12-18 10:00:00"),
            patched,
        )

    def test_patch_plugin_keeps_upstream_scripts_over_local_duplicates(self):
        duplicate_request = (
            'request if ${url} ~= /^https?:\\/\\/(?:(?:[a-z0-9-]+\\.)?'
            'pangolin-sdk-toutiao(?:-b)?\\d*\\.com|(?:[a-z0-9-]+\\.)?'
            'ads\\d+-normal[a-z0-9-]*\\.zijieapi\\.com)'
            '(?::\\d+)?\\/api\\/ad(?:\\/|\\?|$)/i '
            'then script("https://upstream.example/up.js", {${empty_ad_sdk}}) '
            'with enable=${empty_ad_sdk}, tag="上游广告脚本"'
        )
        upstream = (
            UPSTREAM
            + "\n[Script]\n"
            + duplicate_request
            + "\n"
        )
        patched = patch_plugin(
            upstream, base_url="https://example.com/repo", date="2026-12-18 10:00:00"
        )
        self.assertEqual(patched.count("https://upstream.example/up.js"), 1)
        self.assertEqual(patched.count("DragonReadPure.js"), 9)
        self.assertEqual(patched.count("then script("), 10)
        self.assertEqual(
            patch_plugin(patched, base_url="https://example.com/repo", date="2026-12-18 10:00:00"),
            patched,
        )

    def test_patch_plugin_keeps_upstream_scripts_before_local_block(self):
        upstream = (
            UPSTREAM
            + "\n[Script]\n"
            "http-request ^https://upstream\\.example/ script-path=https://example.com/up.js, requires-body=false\n"
        )
        base_url = "https://example.com/repo"
        patched = patch_plugin(
            upstream, base_url=base_url, date="2026-12-18 10:00:00"
        )
        self.assertIn(
            "script-path=https://example.com/up.js, requires-body=false",
            patched,
        )
        self.assertEqual(patched.count("then script("), 10)
        self.assertEqual(
            patch_plugin(patched, base_url=base_url, date="2026-12-18 10:00:00"),
            patched,
        )

    def test_unchanged_content_keeps_date(self):
        first = build_dragonread(
            UPSTREAM,
            base_url="https://example.com/repo",
            script_sha256="a" * 64,
            date="2026-12-12 10:00:00",
        )
        second = build_dragonread(
            UPSTREAM,
            base_url="https://example.com/repo",
            script_sha256="a" * 64,
            previous_script_sha256="a" * 64,
            local_plugin=first.plugin.decode(),
            date="2026-12-13 10:00:00",
        )
        self.assertFalse(second.changed)
        self.assertEqual(second.date, "2026-12-12 10:00:00")
        self.assertEqual(second.plugin, first.plugin)

        crlf = first.plugin.decode().replace("\n", "\r\n")
        normalized = build_dragonread(
            UPSTREAM,
            base_url="https://example.com/repo",
            script_sha256="a" * 64,
            previous_script_sha256="a" * 64,
            local_plugin=crlf,
            date="2026-12-13 10:00:00",
        )
        self.assertFalse(normalized.changed)
        self.assertEqual(normalized.date, "2026-12-12 10:00:00")
        self.assertEqual(normalized.plugin, first.plugin)

    def test_upstream_change_updates_date(self):
        first = build_dragonread(
            UPSTREAM,
            base_url="https://example.com/repo",
            script_sha256="a" * 64,
            date="2026-12-12 10:00:00",
        )
        changed = UPSTREAM.rstrip() + "\nDOMAIN, new.example, REJECT\n"
        second = build_dragonread(
            changed,
            base_url="https://example.com/repo",
            script_sha256="a" * 64,
            previous_script_sha256="a" * 64,
            local_plugin=first.plugin.decode(),
            date="2026-12-13 10:00:00",
        )
        self.assertTrue(second.changed)
        self.assertEqual(second.date, "2026-12-13 10:00:00")
        self.assertIn("DOMAIN, new.example, REJECT", second.plugin.decode())
        self.assertIn("#!date=2026-12-13 10:00:00", second.plugin.decode())

    def test_script_change_updates_date(self):
        first = build_dragonread(
            UPSTREAM,
            base_url="https://example.com/repo",
            script_sha256="a" * 64,
            date="2026-12-12 10:00:00",
        )
        second = build_dragonread(
            UPSTREAM,
            base_url="https://example.com/repo",
            script_sha256="b" * 64,
            previous_script_sha256="a" * 64,
            local_plugin=first.plugin.decode(),
            date="2026-12-13 10:00:00",
        )
        self.assertTrue(second.changed)
        self.assertEqual(second.date, "2026-12-13 10:00:00")
        self.assertIn("#!date=2026-12-13 10:00:00", second.plugin.decode())

    def test_missing_previous_script_hash_updates_date(self):
        first = build_dragonread(
            UPSTREAM,
            base_url="https://example.com/repo",
            script_sha256="a" * 64,
            date="2026-12-12 10:00:00",
        )
        second = build_dragonread(
            UPSTREAM,
            base_url="https://example.com/repo",
            script_sha256="a" * 64,
            previous_script_sha256=None,
            local_plugin=first.plugin.decode(),
            date="2026-12-13 10:00:00",
        )
        self.assertTrue(second.changed)
        self.assertEqual(second.date, "2026-12-13 10:00:00")
        self.assertIn("#!date=2026-12-13 10:00:00", second.plugin.decode())

    def test_write_dragonread_metadata_and_missing_script_keeps_plugin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(SCRIPT)
            result = build_dragonread(
                UPSTREAM,
                base_url="https://example.com/repo",
                script_sha256=hashlib.sha256(SCRIPT).hexdigest(),
                date="2026-12-12 10:00:00",
            )
            metadata = write_dragonread(root, result, SCRIPT)

            plugin_path = root / PLUGIN_FILE
            self.assertEqual(plugin_path.read_bytes(), result.plugin)
            self.assertNotIn(b"\r", plugin_path.read_bytes())
            self.assertEqual(list(root.rglob("*.tmp")), [])
            self.assertEqual(metadata, {
                "name": "DragonRead",
                "plugin": PLUGIN_FILE,
                "plugin_source": PLUGIN_URL,
                "date": "2026-12-12 10:00:00",
                "changed": True,
                "sha256": hashlib.sha256(result.plugin).hexdigest(),
                "size": len(result.plugin),
                "scripts": [{
                    "file": SCRIPT_FILE,
                    **version_fields(SCRIPT.decode("utf-8")),
                    "sha256": hashlib.sha256(SCRIPT).hexdigest(),
                    "size": len(SCRIPT),
                }],
            })

            with mock.patch.object(
                Path, "write_bytes", side_effect=AssertionError("unchanged plugin rewritten")
            ):
                again = write_dragonread(root, result, SCRIPT)
            self.assertEqual(again, metadata)

            script_path.unlink()
            with self.assertRaisesRegex(RuntimeError, "local script missing"):
                write_dragonread(root, result, SCRIPT)
            self.assertEqual(plugin_path.read_bytes(), result.plugin)

    def test_write_dragonread_replace_failure_cleans_temp_and_keeps_plugin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(SCRIPT)
            plugin_path = root / PLUGIN_FILE
            plugin_path.write_bytes(b"#!name=\xe6\x97\xa7\xe7\x89\x88\n")
            result = build_dragonread(
                UPSTREAM,
                base_url="https://example.com/repo",
                script_sha256=hashlib.sha256(SCRIPT).hexdigest(),
                date="2026-12-12 10:00:00",
            )

            with mock.patch.object(Path, "replace", side_effect=OSError("locked")):
                with self.assertRaisesRegex(OSError, "locked"):
                    write_dragonread(root, result, SCRIPT)

            self.assertEqual(plugin_path.read_bytes(), "#!name=旧版\n".encode())
            self.assertEqual(list(root.rglob("*.tmp")), [])

    def test_write_dragonread_pair_failure_restores_script_and_plugin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            old_script = SCRIPT
            script_path.write_bytes(old_script)
            plugin_path = root / PLUGIN_FILE
            old_plugin = "#!name=旧版\n".encode()
            plugin_path.write_bytes(old_plugin)
            new_script = b'VERSION = "v3";\nconsole.log("new");\n'
            result = build_dragonread(
                UPSTREAM,
                base_url="https://example.com/repo",
                script_sha256=hashlib.sha256(new_script).hexdigest(),
                date="2026-12-12 10:00:00",
            )
            original_replace = Path.replace
            calls = {"count": 0}

            def flaky_replace(self, target):
                calls["count"] += 1
                if calls["count"] == 2:
                    raise OSError("locked")
                return original_replace(self, target)

            with mock.patch.object(Path, "replace", flaky_replace):
                with self.assertRaisesRegex(OSError, "locked"):
                    write_dragonread(root, result, new_script, update_script=True)

            self.assertEqual(script_path.read_bytes(), old_script)
            self.assertEqual(plugin_path.read_bytes(), old_plugin)
            self.assertEqual(list(root.rglob("*.tmp")), [])

    def test_write_dragonread_pair_write_failure_cleans_temps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            old_script = SCRIPT
            script_path.write_bytes(old_script)
            plugin_path = root / PLUGIN_FILE
            old_plugin = "#!name=旧版\n".encode()
            plugin_path.write_bytes(old_plugin)
            new_script = b'VERSION = "v3";\nconsole.log("new");\n'
            result = build_dragonread(
                UPSTREAM,
                base_url="https://example.com/repo",
                script_sha256=hashlib.sha256(new_script).hexdigest(),
                date="2026-12-12 10:00:00",
            )
            original_write = Path.write_bytes
            temp_writes = {"count": 0}

            def flaky_write(self, data):
                if self.name.endswith(".tmp"):
                    temp_writes["count"] += 1
                    if temp_writes["count"] == 2:
                        raise OSError("disk full")
                return original_write(self, data)

            with mock.patch.object(Path, "write_bytes", flaky_write):
                with self.assertRaisesRegex(OSError, "disk full"):
                    write_dragonread(root, result, new_script, update_script=True)

            self.assertEqual(script_path.read_bytes(), old_script)
            self.assertEqual(plugin_path.read_bytes(), old_plugin)
            self.assertEqual(list(root.rglob("*.tmp")), [])

    def test_build_mirror_preserves_date_and_tracks_script_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(SCRIPT)
            cache = _Cache(UPSTREAM.encode())

            with mock.patch(
                "Sources.Core.dragonread.now_beijing", return_value="2026-12-12 10:00:00"
            ):
                first = build_dragonread_mirror(root, cache, "https://example.com/repo")
            self.assertTrue(first["changed"])
            self.assertEqual(first["date"], "2026-12-12 10:00:00")
            first_plugin = (root / PLUGIN_FILE).read_bytes()
            manifest_path = root / "Plugins" / "manifest.json"
            manifest_path.write_text(
                json.dumps({"dragonread": first}, ensure_ascii=False), encoding="utf-8"
            )

            with mock.patch(
                "Sources.Core.dragonread.now_beijing", return_value="2026-12-13 10:00:00"
            ):
                second = build_dragonread_mirror(root, cache, "https://example.com/repo")
            self.assertFalse(second["changed"])
            self.assertEqual(second["date"], "2026-12-12 10:00:00")
            self.assertEqual((root / PLUGIN_FILE).read_bytes(), first_plugin)

            changed_body = b"console.log('dragonread');\n// changed\n"
            changed_script = SCRIPT + b"// changed\n"
            expected_script = b'VERSION = "v3";\n' + changed_body
            script_path.write_bytes(changed_script)
            manifest_path.write_text(
                json.dumps({"dragonread": second}, ensure_ascii=False), encoding="utf-8"
            )
            with mock.patch(
                "Sources.Core.dragonread.now_beijing", return_value="2026-12-14 10:00:00"
            ):
                third = build_dragonread_mirror(root, cache, "https://example.com/repo")
            self.assertTrue(third["changed"])
            self.assertEqual(third["date"], "2026-12-14 10:00:00")
            self.assertEqual(script_path.read_bytes(), expected_script)
            self.assertEqual(
                third["scripts"],
                [{
                    "file": SCRIPT_FILE,
                    "version": "v3",
                    "body_sha256": hashlib.sha256(changed_body).hexdigest(),
                    "sha256": hashlib.sha256(expected_script).hexdigest(),
                    "size": len(expected_script),
                }],
            )

            manifest_path.write_text(
                json.dumps({"dragonread": third}, ensure_ascii=False), encoding="utf-8"
            )
            with mock.patch(
                "Sources.Core.dragonread.now_beijing", return_value="2026-12-15 10:00:00"
            ):
                fourth = build_dragonread_mirror(root, cache, "https://example.com/repo")
            self.assertFalse(fourth["changed"])
            self.assertEqual(fourth["date"], "2026-12-14 10:00:00")
            self.assertEqual(fourth["scripts"][0]["version"], "v3")
            self.assertEqual(script_path.read_bytes(), expected_script)

    def test_build_mirror_strips_utf8_bom_from_upstream_and_local_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(b"\xef\xbb\xbf" + SCRIPT)
            cache = _Cache(b"\xef\xbb\xbf" + UPSTREAM.encode())

            metadata = build_dragonread_mirror(root, cache, "https://example.com/repo")

            self.assertEqual(script_path.read_bytes(), SCRIPT)
            self.assertEqual(metadata["scripts"][0]["version"], "v2")
            self.assertEqual(
                metadata["scripts"][0]["sha256"], hashlib.sha256(SCRIPT).hexdigest()
            )
            plugin = (root / PLUGIN_FILE).read_text(encoding="utf-8")
            self.assertFalse(plugin.startswith("\ufeff"))

    def test_build_mirror_rejects_bad_upstream_and_missing_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_path = root / PLUGIN_FILE
            plugin_path.parent.mkdir(parents=True)
            plugin_path.write_text("#!name=旧版\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "local script missing"):
                build_dragonread_mirror(root, _Cache(UPSTREAM.encode()), "https://example.com/repo")
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")

            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(SCRIPT)
            with self.assertRaisesRegex(RuntimeError, "not UTF-8"):
                build_dragonread_mirror(root, _Cache(b"#!name=\xff\n"), "https://example.com/repo")
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")

            with self.assertRaisesRegex(RuntimeError, "stale"):
                build_dragonread_mirror(
                    root, _Cache(UPSTREAM.encode(), stale=True), "https://example.com/repo"
                )
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")

    def test_build_mirror_rejects_script_without_version_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_text("console.log('no version');\n", encoding="utf-8")
            plugin_path = root / PLUGIN_FILE
            plugin_path.write_text("#!name=旧版\n", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "start with VERSION"):
                build_dragonread_mirror(
                    root, _Cache(UPSTREAM.encode()), "https://example.com/repo"
                )

            self.assertEqual(script_path.read_text(encoding="utf-8"), "console.log('no version');\n")
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")

    def test_build_mirror_build_failure_keeps_script_and_plugin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(SCRIPT)
            plugin_path = root / PLUGIN_FILE
            plugin_path.write_text("#!name=旧版\n", encoding="utf-8")
            manifest_path = root / "Plugins" / "manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "dragonread": {
                        "scripts": [{
                            "file": SCRIPT_FILE,
                            "version": "v2",
                            "body_sha256": version_fields(SCRIPT.decode())["body_sha256"],
                            "sha256": hashlib.sha256(SCRIPT).hexdigest(),
                        }]
                    }
                }, ensure_ascii=False),
                encoding="utf-8",
            )
            changed = SCRIPT + b"// changed\n"
            script_path.write_bytes(changed)
            bad_upstream = UPSTREAM.replace("[Rule]\n", "").encode()

            with self.assertRaisesRegex(ValueError, r"\[Rule\] section missing"):
                build_dragonread_mirror(root, _Cache(bad_upstream), "https://example.com/repo")

            self.assertEqual(script_path.read_bytes(), changed)
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")

    def test_cli_builds_dragonread_and_refreshes_manifests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(SCRIPT)
            cache = _HubCache(UPSTREAM.encode())

            with mock.patch(
                "Sources.Core.plugins.HttpCache", return_value=cache
            ), mock.patch(
                "Sources.Core.dragonread.now_beijing", return_value="2026-12-12 10:00:00"
            ):
                code = plugins_main([
                    "--root", tmp, "--skip-jdpure", "--skip-taobao", "--skip-appleflow",
                ])
            self.assertEqual(code, 0)

            manifest = json.loads((root / "Plugins" / "manifest.json").read_text(encoding="utf-8"))
            self.assertNotIn("dragonread_error", manifest)
            dragonread = manifest["dragonread"]
            self.assertEqual(dragonread["name"], "DragonRead")
            self.assertEqual(dragonread["plugin"], PLUGIN_FILE)
            self.assertTrue(dragonread["changed"])
            self.assertEqual(dragonread["date"], "2026-12-12 10:00:00")
            plugin = root / PLUGIN_FILE
            expected = patch_plugin(
                UPSTREAM, base_url=DEFAULT_BASE_URL, date="2026-12-12 10:00:00"
            ).encode()
            self.assertEqual(plugin.read_bytes(), expected)
            self.assertEqual(dragonread["sha256"], hashlib.sha256(expected).hexdigest())

            snapshot = json.loads(
                (root / "Plugins" / "hub-manifest.json").read_text(encoding="utf-8")
            )
            row = snapshot["plugins"][0]
            self.assertEqual(row["file"], PLUGIN_FILE)
            self.assertEqual(row["sha256"], dragonread["sha256"])
            self.assertEqual(row["date"], dragonread["date"])
            self.assertEqual(row["date"], "2026-12-12 10:00:00")
            self.assertEqual(row["scripts"][0]["file"], SCRIPT_FILE)

            with mock.patch(
                "Sources.Core.plugins.HttpCache", return_value=cache
            ), mock.patch(
                "Sources.Core.dragonread.now_beijing", return_value="2026-12-13 10:00:00"
            ):
                code = plugins_main([
                    "--root", tmp, "--skip-jdpure", "--skip-taobao", "--skip-appleflow",
                ])
            self.assertEqual(code, 0)
            manifest = json.loads((root / "Plugins" / "manifest.json").read_text(encoding="utf-8"))
            self.assertFalse(manifest["dragonread"]["changed"])
            self.assertEqual(manifest["dragonread"]["date"], "2026-12-12 10:00:00")
            self.assertEqual(plugin.read_bytes(), expected)

    def test_cli_dragonread_failure_and_skip_keep_previous_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(SCRIPT)
            plugin_path = root / PLUGIN_FILE
            plugin_path.write_text("#!name=旧版\n", encoding="utf-8")
            previous = {
                "hub_manifest": "Plugins/hub-manifest.json",
                "jdpure": None,
                "dragonread": {
                    "name": "DragonRead",
                    "date": "2026-12-14 11:24:39",
                },
                "local": [],
            }
            (plugin_dir / "manifest.json").write_text(
                json.dumps(previous, ensure_ascii=False), encoding="utf-8"
            )

            with mock.patch(
                "Sources.Core.plugins.build_dragonread_mirror",
                side_effect=ValueError("DragonRead: [Rule] section missing"),
            ):
                code = plugins_main([
                    "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-taobao", "--skip-appleflow",
                ])
            self.assertEqual(code, 0)
            manifest = json.loads((plugin_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["dragonread"], previous["dragonread"])
            self.assertIn("section missing", manifest["dragonread_error"])
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")

            code = plugins_main([
                "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-taobao", "--skip-appleflow", "--skip-dragonread",
            ])
            self.assertEqual(code, 0)
            manifest = json.loads((plugin_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["dragonread"], previous["dragonread"])
            self.assertNotIn("dragonread_error", manifest)
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")

    def test_cli_dragonread_stale_cache_keeps_previous_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            script_path = root / SCRIPT_FILE
            script_path.parent.mkdir(parents=True)
            script_path.write_bytes(SCRIPT)
            plugin_path = root / PLUGIN_FILE
            plugin_path.write_text("#!name=旧版\n", encoding="utf-8")
            previous = {
                "hub_manifest": "Plugins/hub-manifest.json",
                "jdpure": None,
                "dragonread": {
                    "name": "DragonRead",
                    "date": "2026-12-14 11:24:39",
                },
                "local": [],
            }
            (plugin_dir / "manifest.json").write_text(
                json.dumps(previous, ensure_ascii=False), encoding="utf-8"
            )
            cache = _Cache(UPSTREAM.encode(), stale=True)

            with mock.patch("Sources.Core.plugins.HttpCache", return_value=cache):
                code = plugins_main([
                    "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-taobao", "--skip-appleflow",
                ])

            self.assertEqual(code, 0)
            manifest = json.loads(
                (plugin_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["dragonread"], previous["dragonread"])
            self.assertIn("stale", manifest["dragonread_error"])
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")


class RepoDragonReadTests(unittest.TestCase):
    def test_repo_dragonread_plugin_and_manifest_match_builder(self):
        manifest = json.loads(
            (REPO_ROOT / "Plugins" / "manifest.json").read_text(encoding="utf-8")
        )
        row = manifest["dragonread"]
        self.assertEqual(row["name"], "DragonRead")
        self.assertEqual(row["plugin"], PLUGIN_FILE)
        self.assertEqual(row["plugin_source"], PLUGIN_URL)

        plugin_path = REPO_ROOT / PLUGIN_FILE
        payload = plugin_path.read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(row["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(row["size"], len(payload))
        text = payload.decode("utf-8")
        header, _ = parse_header(text)
        self.assertEqual(header["date"], row["date"])
        self.assertEqual(
            patch_plugin(text, base_url=DEFAULT_BASE_URL, date=header["date"]), text
        )

        script_path = REPO_ROOT / SCRIPT_FILE
        script_payload = script_path.read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(row["scripts"], [{
            "file": SCRIPT_FILE,
            **version_fields(script_payload.decode("utf-8")),
            "sha256": hashlib.sha256(script_payload).hexdigest(),
            "size": len(script_payload),
        }])

    def test_promo_script_patterns_cover_page_placement_and_reader_popup_urls(self):
        positive = [
            "https://reading.snssdk.com/reading/reader/page/home_page_ad",
            "https://reading.snssdk.com/reading/reader/page/home_page_banner",
            "https://reading.snssdk.com/reading/reader/page/detail_page_ad",
            "https://reading.snssdk.com/reading/reader/page/profile_page_banner",
            "https://reading.snssdk.com/reading/reader/page/search_page_banner",
            "https://reading.snssdk.com/reading/reader/page/search_native",
            "https://reading.snssdk.com/reading/reader/page/search_native_ad",
            "https://reading.snssdk.com/reading/reader/page/home_page_gdt_ad",
            "https://reading.snssdk.com/reading/reader/page/profile_page_banner_tiktok",
            "https://reading.snssdk.com/reading/reader/page/home_page_banner_gdt",
            "https://reading.snssdk.com/reading/reader/page/permission_popup",
            "https://reading.snssdk.com/reading/reader/page/teen_mode_popup",
            "https://reading.snssdk.com/reading/reader/page/activity_center_popup",
            "https://reading.snssdk.com/reading/reader/page/popup_interstitial",
            "https://reading.snssdk.com/reading/reader/page/popup_interstitial_ad",
            "https://reading.snssdk.com/reading/reader/page/homePageBanner",
            "https://reading.snssdk.com/reading/reader/page/permission-popup",
            "https://reading.snssdk.com/reading/reader/page/popup-interstitial-ad",
            "https://reading.snssdk.com/reading/reader/page/article_ad",
            "https://reading.snssdk.com/reading/reader/article_ad",
            "https://reading.snssdk.com/reading/reader/csj_banner?x=1",
            "https://reading.snssdk.com/reading/reader/page/csj_banner?x=1",
            "https://reading.snssdk.com/reading/reader/csj_feed?x=1",
            "https://reading.snssdk.com/reading/reader/csj_native_ad?x=1",
            "https://reading.snssdk.com/reading/reader/csj_native_popup?x=1",
            "https://reading.snssdk.com/reading/reader/csj-native-popup-modal?x=1",
            "https://reading.snssdk.com/reading/reader/csj-interstitial-screen?x=1",
            "https://reading.snssdk.com/reading/reader/csj?x=1",
            "https://reading.snssdk.com/reading/reader/page/csj?x=1",
        ]
        negative = [
            "https://reading.snssdk.com/reading/reader/page/search_page",
            "https://reading.snssdk.com/reading/reader/page/home_page",
            "https://reading.snssdk.com/reading/reader/page/profile",
            "https://reading.snssdk.com/reading/reader/page/permission",
            "https://reading.snssdk.com/reading/reader/page/search_history",
            "https://reading.snssdk.com/reading/reader/page/home_page_config",
            "https://reading.snssdk.com/reading/reader/page/downloadUrlConfig",
            "https://reading.snssdk.com/reading/reader/page/popup_config",
            "https://reading.snssdk.com/reading/reader/page/permission_request",
            "https://reading.snssdk.com/reading/reader/page/content",
            "https://reading.snssdk.com/reading/reader/page/home_page_ad_config",
            "https://reading.snssdk.com/reading/reader/page/home_page_ad?login_url=x",
            "https://reading.snssdk.com/reading/reader/page/home_page_ad?need_login=1",
            "https://reading.snssdk.com/reading/reader/csj_config?x=1",
            "https://reading.snssdk.com/reading/reader/csj_banner/config",
            "https://reading.snssdk.com/reading/reader/csj?login=1",
            "https://reading.snssdk.com/reading/reader/csj?need_login=1",
            "https://reading.snssdk.com/reading/reader/csjLogin",
        ]
        patterns = []
        for tag in ("番茄阅读页推广请求空列表", "番茄阅读页推广响应兜底清空"):
            template = next(
                line for line in LOCAL_SCRIPT_TEMPLATES if tag in line
            )
            pattern = re.search(r"\$\{url\} ~= /(.*)/i then", template).group(1)
            compiled = re.compile(pattern, re.I)
            patterns.append(pattern)
            for url in positive:
                self.assertRegex(url, compiled, (tag, url))
            for url in negative:
                self.assertNotRegex(url, compiled, (tag, url))
        self.assertEqual(patterns[0], patterns[1])

    def test_reading_hosts_have_quic_reject_rules(self):
        hosts = [
            "api5-normal-sinfonlineb.fqnovel.com",
            "api5-normal-sinfonlinea.fqnovel.com",
            "api5-normal-sinfonlinec.fqnovel.com",
            "api5-normal-sinfnormal.fqnovel.com",
            "api5-normal-lf.fqnovel.com",
            "api5-normal-lq.fqnovel.com",
            "reading.snssdk.com",
        ]
        plugin = (REPO_ROOT / PLUGIN_FILE).read_text(encoding="utf-8-sig")
        for host in hosts:
            rule = f"AND,((DOMAIN,{host}),(PROTOCOL,QUIC)),REJECT-NO-DROP"
            self.assertIn(rule, LOCAL_RULES)
            self.assertIn(rule, plugin)


if __name__ == "__main__":
    unittest.main()
