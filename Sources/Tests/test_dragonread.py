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
        self.assertEqual(header["author"], "新作者, " + AUTHOR_ADDITION)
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
                    "--root", tmp, "--skip-jdpure",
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
                    "--root", tmp, "--skip-jdpure",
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
                    "--root", tmp, "--skip-hub", "--skip-jdpure",
                ])
            self.assertEqual(code, 0)
            manifest = json.loads((plugin_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["dragonread"], previous["dragonread"])
            self.assertIn("section missing", manifest["dragonread_error"])
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), "#!name=旧版\n")

            code = plugins_main([
                "--root", tmp, "--skip-hub", "--skip-jdpure", "--skip-dragonread",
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
                    "--root", tmp, "--skip-hub", "--skip-jdpure",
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


if __name__ == "__main__":
    unittest.main()
