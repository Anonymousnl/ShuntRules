import hashlib
import json
import shutil
import unittest
from pathlib import Path

from Sources.Core import plugin_merge as pm
from Sources.Core.plugin_scripts import UNIFIED_SCRIPT_NAME_RE
from Sources.Tests.test_plugin_scripts import _done, run_script

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGINS_DIR = REPO_ROOT / "Plugins"
SCRIPTS_DIR = PLUGINS_DIR / "Scripts"
PLUGIN_NAME = "DragonRead_remove_ads.lpx"
SCRIPT_NAME = "DragonRead__sweliar__empty_ad.js"
PRIMARY_URL = "https://raw.githubusercontent.com/sweliar/loon-fanqie-adblock/main/FanqieNovel_AdBlock_Pro.lpx"
TEMPLATE_URL = "https://hub.kelee.one/plugins/DragonRead_remove_ads.lpx"
SCRIPT_SOURCE_URL = (
    "https://raw.githubusercontent.com/sweliar/loon-fanqie-adblock/main/scripts/empty_ad.js"
)
BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
PRO_DESC = (
    "在标准稳定版基础上，额外对 reading.snssdk.com 商业化软广路径（章末商品卡/游戏卡/底部 Banner/书末推荐）"
    "与 fqnovelpic.com 广告图路径做精确 MITM 净化，并全部提供独立开关。注意：与标准版二选一，切勿同时启用；"
    "如遇正文加载异常请先关闭「商业化软广」开关或换回标准版。"
)


def _lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


class DragonReadMergedPluginTests(unittest.TestCase):
    def test_header_uses_sweliar_pro_primary_and_kelee_shell(self):
        text = (PLUGINS_DIR / PLUGIN_NAME).read_text(encoding="utf-8")
        header = pm.parse_plugin(text).header
        self.assertEqual(header["name"], "番茄小说去广告")
        self.assertEqual(header["desc"], PRO_DESC)
        self.assertEqual(
            header["author"],
            "sweliar[https://github.com/sweliar/loon-fanqie-adblock]",
        )
        self.assertEqual(
            header["homepage"], "https://github.com/sweliar/loon-fanqie-adblock"
        )
        self.assertEqual(header["icon"], "https://hub.kelee.one/icons/app/DragonRead.png")
        self.assertEqual(header["openUrl"], "https://apps.apple.com/app/id1468454200")
        self.assertEqual(header["tag"], "去广告")
        self.assertEqual(header["system"], "iOS")
        self.assertEqual(header["system_version"], "15")
        self.assertEqual(header["loon_version"], "3.2.0")
        self.assertRegex(header["date"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertNotIn("可莉", header["author"])

    def test_body_keeps_sweliar_pro_sections_and_localizes_script(self):
        text = (PLUGINS_DIR / PLUGIN_NAME).read_text(encoding="utf-8")
        doc = pm.parse_plugin(text)
        self.assertEqual(
            pm._clean_lines(doc.sections["Argument"]),
            [
                "block_commerce = switch, true, tag=拦截章末卡与底部Banner, "
                "desc=精确拦截 reading.snssdk.com 商业化软广路径（不碰正文接口）；若正文异常请关闭此项",
                "block_recommend = switch, true, tag=拦截书末猜你喜欢, "
                "desc=拦截章末/书末的推荐书籍与卡片",
                "block_inspire = switch, false, tag=拦截激励视频接口, "
                "desc=关闭时放行 ad.zijieapi.com 激励视频/领时长接口；开启则一并拦截",
            ],
        )
        self.assertEqual(len(pm._clean_lines(doc.sections["Rule"])), 125)
        self.assertEqual(len(pm._clean_lines(doc.sections["Rewrite"])), 11)
        self.assertEqual(len(pm._clean_lines(doc.sections["Script"])), 8)

        local_script_url = f"{BASE_URL}/Plugins/Scripts/{SCRIPT_NAME}"
        self.assertEqual(text.count(local_script_url), 8)
        self.assertNotIn("raw.githubusercontent.com/sweliar", text)
        self.assertNotIn("DragonRead__suzuki__fanqie_filter.js", text)
        self.assertNotIn("%APPEND%", text)
        self.assertRegex(SCRIPT_NAME, UNIFIED_SCRIPT_NAME_RE)
        self.assertTrue((SCRIPTS_DIR / SCRIPT_NAME).is_file())
        self.assertFalse((SCRIPTS_DIR / "DragonRead__suzuki__fanqie_filter.js").exists())

        mitm = " ".join(pm._clean_lines(doc.sections["Mitm"]))
        for host in (
            "ad.zijieapi.com",
            "ib.snssdk.com",
            "reading.snssdk.com",
            "fqnovelpic.com",
            "*.fqnovelpic.com",
            "ads3-normal*.zijieapi.com",
            "ads5-normal*.zijieapi.com",
            "*-ad-sign.byteimg.com",
            "*mgsdk-sign.byteimg.com",
            "*luckycat.byteimg.com",
            "dailygn.com",
            "*.dailygn.com",
            "*.pglstatp-toutiao.com",
            "*.pangolin-sdk-toutiao.com",
            "*.pangolin-sdk-toutiao-b.com",
            "api-access.pangolin-sdk-toutiao1.com",
            "api-access.pangolin-sdk-toutiao2.com",
            "api-access.pangolin-sdk-toutiao3.com",
            "api-access.pangolin-sdk-toutiao4.com",
            "api-access.pangolin-sdk-toutiao5.com",
            "*-reading-ad.qznovelvod.com",
        ):
            self.assertIn(host, mitm)

    def test_body_excludes_douyin_live_and_mall_shared_domains_without_local_patch(self):
        text = (PLUGINS_DIR / PLUGIN_NAME).read_text(encoding="utf-8")
        for shared in (
            "ecombdapi.com",
            "ecombdimg.com",
            "bytemaimg.com",
            "aweme.snssdk.com",
            "frontier-aweme.snssdk.com",
            "webcast",
            "bytegecko.com",
            "DOMAIN-KEYWORD,gecko,REJECT",
        ):
            self.assertNotIn(shared, text)
        # sweliar Pro explicitly keeps shared ByteDance domains and reading/cover hosts out of REJECT.
        for whitelist in (
            "DOMAIN-SUFFIX,reading.snssdk.com,DIRECT",
            "DOMAIN-SUFFIX,gecko.snssdk.com,DIRECT",
            "DOMAIN-SUFFIX,fqnovelpic.com,DIRECT",
            "DOMAIN-SUFFIX,fqnovelvod.com,DIRECT",
        ):
            self.assertIn(whitelist, text)
        # No local rule-exclusion/description/body patch mechanism remains.
        self.assertFalse(hasattr(pm, "DRAGONREAD_DOUYIN_ALLOW_RULES"))
        for field in ("desc_override", "rule_exclusions", "body_replacements"):
            self.assertNotIn(field, pm.AppSpec.__dataclass_fields__)

    def test_manifest_report_and_hub_snapshot_record_sweliar_primary(self):
        manifest = json.loads((PLUGINS_DIR / "manifest.json").read_text(encoding="utf-8"))
        self.assertNotIn("dragonread", manifest)
        self.assertNotIn("dragonread_error", manifest)
        row = next(
            item for item in manifest["merged"]
            if item["file"] == f"Plugins/{PLUGIN_NAME}"
        )
        self.assertEqual(row["name"], "番茄小说去广告")
        self.assertEqual(row["kind"], "merged")
        self.assertEqual(row["primary"], PRIMARY_URL)
        self.assertEqual(row["templates"], [TEMPLATE_URL])
        plugin_payload = _lf_bytes(PLUGINS_DIR / PLUGIN_NAME)
        self.assertEqual(row["sha256"], hashlib.sha256(plugin_payload).hexdigest())
        self.assertEqual(row["size"], len(plugin_payload))
        self.assertEqual(
            [script["file"] for script in row["scripts"]],
            [f"Plugins/Scripts/{SCRIPT_NAME}"],
        )
        script_row = row["scripts"][0]
        script_payload = _lf_bytes(SCRIPTS_DIR / SCRIPT_NAME)
        self.assertEqual(script_row["source"], SCRIPT_SOURCE_URL)
        self.assertEqual(script_row["sha256"], hashlib.sha256(script_payload).hexdigest())
        self.assertEqual(script_row["size"], len(script_payload))
        self.assertNotIn("version", script_row)

        report = json.loads(
            (PLUGINS_DIR / "merge-report.json").read_text(encoding="utf-8")
        )
        self.assertEqual(report["errors"], {})
        self.assertEqual(
            report["upstreams"]["sweliar"],
            "https://github.com/sweliar/loon-fanqie-adblock",
        )
        self.assertNotIn("suzuki", report["upstreams"])
        app = report["apps"][PLUGIN_NAME]
        self.assertEqual(app["kind"], "merged")
        self.assertEqual(app["primary"], PRIMARY_URL)
        self.assertEqual(app["templates"], [TEMPLATE_URL])
        self.assertEqual(
            [(source["tag"], source["kind"]) for source in app["sources"]],
            [("sweliar", "primary"), ("keli", "template")],
        )
        self.assertEqual(app["kept"], {"primary": 148, "template": 0})
        self.assertEqual(app["dropped"], {})
        self.assertEqual(app["warnings"], [])
        self.assertEqual(app["scripts"], [f"Plugins/Scripts/{SCRIPT_NAME}"])
        self.assertEqual(app["date"], pm.parse_plugin(plugin_payload.decode("utf-8")).header["date"])
        self.assertIn("不再添加本地放行补丁", app["notes"])

        snapshot = json.loads(
            (PLUGINS_DIR / "hub-manifest.json").read_text(encoding="utf-8")
        )
        hub_row = next(
            item for item in snapshot["plugins"]
            if item["file"] == f"Plugins/{PLUGIN_NAME}"
        )
        self.assertEqual(hub_row["sha256"], row["sha256"])
        self.assertEqual(hub_row["size"], row["size"])
        self.assertEqual(
            hub_row["author"],
            [
                {
                    "name": "sweliar",
                    "homepage": "https://github.com/sweliar/loon-fanqie-adblock",
                }
            ],
        )
        self.assertEqual(
            [script["file"] for script in hub_row["scripts"]],
            [f"Plugins/Scripts/{SCRIPT_NAME}"],
        )
        self.assertEqual(hub_row["scripts"][0]["sha256"], script_row["sha256"])


class DragonReadEmptyAdScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")

    def test_request_returns_structured_empty_list_response(self):
        scenarios = [
            {
                "request": {"url": "https://ad.zijieapi.com/api/ad/splash/"},
                "loon": True,
            },
            {
                "request": {"url": "https://reading.snssdk.com/reading/commerceapi/ad/"},
                "loon": True,
            },
        ]
        for result in run_script(SCRIPT_NAME, scenarios):
            done = _done(result)
            response = done["response"]
            self.assertEqual(response["status"], 200)
            self.assertIn("application/json", response["headers"]["Content-Type"])
            body = json.loads(response["body"])
            self.assertEqual(body["code"], 0)
            self.assertEqual(body["err_no"], 0)
            for key in ("ad_data", "ad_items", "list", "creatives", "ads"):
                self.assertEqual(body["data"][key], [])
            self.assertEqual(body["ads"], [])
            self.assertEqual(body["data_list"], [])


if __name__ == "__main__":
    unittest.main()
