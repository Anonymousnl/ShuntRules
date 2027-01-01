import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from Sources.Core.jdpure import (
    HEADER_ORDER,
    PLUGIN_ICON_URL,
    PLUGIN_NAME,
    PLUGIN_URL,
    build_jdpure,
    local_script_name,
    parse_header,
    patch_js,
    patch_plugin,
    script_version,
    write_jdpure,
)
from Sources.Core.script_version import version_fields

REPO_ROOT = Path(__file__).resolve().parents[2]

PLUGIN = """#!name = JDPure
#!desc = JDPure v19
#!author = Hey-sayiwanna
#!homepage = https://github.com/Hey-sayiwanna/Surge-Modules
#!system = iOS,iPadOS
#!loon_version = 3.2.1(734)
#!date = 2026-12-07
#!tag = 去广告

[Argument]
top_keep_tejia = switch,true,tag=首页顶栏保留「特价」
top_keep_new = switch,false,tag=首页顶栏保留「新品」
keep_wallet = switch,false,tag=「我的」页保留钱包

[Script]
http-request ^https://pro\\.m\\.jd\\.com/ script-path=https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/JD/JDPure.v18.js, argument=[{top_keep_tejia},{top_keep_new},{keep_wallet}], tag=test
"""

PLUGIN_V24 = """#!name = JDPure
#!desc = JDPure v24
#!author = Hey-sayiwanna
#!homepage = https://github.com/Hey-sayiwanna/Surge-Modules
#!system = iOS,iPadOS
#!loon_version = 3.2.1(734)
#!date = 2026-12-07
#!tag = 去广告

[Script]
http-request ^https://pro\\.m\\.jd\\.com/ script-path=https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/JD/JDPure.v24.js, tag=test
"""

JS = """const args = { top_keep_tejia: 1, top_keep_new: 0, keep_wallet: 0 };
const ARG_MAP = { "顶栏保留特价": "top_keep_tejia", "顶栏保留新品": "top_keep_new", top_keep_tejia: "top_keep_tejia", top_keep_new: "top_keep_new", "我的保留钱包": "keep_wallet", keep_wallet: "keep_wallet" };
const applyArgVal = (rawK, rawV) => {
  const s = String(rawV).trim();
  if (!s || s.startsWith("{{{")) return;
};
function personinfo(obj) {
  const DROP = new Set(["bigSaleFloor", "behaviorFloor", "iconToolFloor", "actionTNFloor"]);
  const clean = (floors) => {
    const out = [];
    for (const f of floors) {
      if (!f || typeof f !== "object") continue;
      if (DROP.has(String(f.mId || ""))) continue;
      out.push(f);
    }
    return out;
  };
  return clean(obj.floors || []);
}
const ITEMS = [
  { k: "top_keep_tejia", n: "首页顶栏保留「特价」", d: "关掉就没有特价页" },
  { k: "keep_wallet", n: "「我的」页保留钱包", d: "钱包栏" }
];
"""


class JDPureTests(unittest.TestCase):
    def test_plugin_patch(self):
        patched = patch_plugin(PLUGIN, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        header = [line for line in patched.splitlines() if line.startswith("#!")]
        self.assertEqual(
            [line.split("=", 1)[0] for line in header],
            ["#!name", "#!desc", "#!openUrl", "#!author", "#!tag", "#!system", "#!system_version", "#!loon_version", "#!homepage", "#!icon", "#!date"],
        )
        self.assertIn("keep_tools = switch,true", patched)
        self.assertIn("{keep_wallet},{keep_tools}", patched)
        self.assertIn("https://example.com/repo/Plugins/Scripts/JDPure__hey__JDPure.js", patched)
        self.assertNotIn("raw.githubusercontent.com/Hey-sayiwanna", patched)
        self.assertIn(f"#!icon={PLUGIN_ICON_URL}", patched)
        self.assertIn("#!name=京东去广告", patched)
        self.assertIn("#!openUrl=https://apps.apple.com/app/id414245413", patched)
        self.assertIn("#!desc=JDPure v19", patched)
        self.assertNotIn("Surge 模块", patched)
        self.assertIn("#!date=2026-12-12 10:00:00", patched)

    def test_plugin_header_with_utf8_bom_is_parsed_and_rewritten(self):
        parsed, _ = parse_header("\ufeff" + PLUGIN)
        patched = patch_plugin("\ufeff" + PLUGIN, base_url="https://example.com/repo", date="2026-12-12 10:00:00")

        self.assertEqual(parsed["name"], "JDPure")
        self.assertTrue(patched.startswith("#!name=京东去广告"))
        self.assertNotIn("\ufeff", patched)
        self.assertIn(
            "#!author=Hey-sayiwanna[https://github.com/Hey-sayiwanna/Surge-Modules]",
            patched,
        )
        self.assertIn("#!tag=去广告", patched)
        self.assertEqual(patched.count("[Argument]"), 1)

    def test_plugin_unknown_author_falls_back_to_hub_link(self):
        source = PLUGIN.replace(
            "#!author = Hey-sayiwanna\n", "#!author = UnknownAuthor\n"
        ).replace(
            "#!homepage = https://github.com/Hey-sayiwanna/Surge-Modules\n",
            "#!homepage = https://example.com/upstream\n",
        )
        header, _ = parse_header(
            patch_plugin(source, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        )
        self.assertEqual(
            header["author"], "UnknownAuthor[https://hub.kelee.one]"
        )
        self.assertEqual(header["homepage"], "https://example.com/upstream")

    def test_plugin_missing_date_falls_back_to_full_beijing_timestamp(self):
        source = PLUGIN.replace("#!date = 2026-12-07\n", "")
        with mock.patch("Sources.Core.jdpure.now_beijing", return_value="2026-12-24 12:34:56"):
            patched = patch_plugin(source, base_url="https://example.com/repo")
        header, _ = parse_header(patched)
        self.assertEqual(header["date"], "2026-12-24 12:34:56")
        self.assertIn("#!date=2026-12-24 12:34:56", patched)

    def test_plugin_version_follows_upstream_script(self):
        upgraded = self.plugin_with_script("JDPure.v20.js")
        patched = patch_plugin(upgraded, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        self.assertIn("#!desc=JDPure v19", patched)
        self.assertNotIn("Surge 模块", patched)
        self.assertIn("Plugins/Scripts/JDPure__hey__JDPure.js", patched)
        self.assertIn('VERSION = "v20";', patch_js(JS, version="v20"))

        result = build_jdpure(
            upgraded,
            {"JDPure.v20.js": JS},
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        result_header, _ = parse_header(result.plugin.decode())
        self.assertEqual(result_header["desc"], "JDPure v19")
        self.assertEqual(
            result.scripts["JDPure__hey__JDPure.js"].decode().splitlines()[0],
            'VERSION = "v20";',
        )

    def test_upstream_script_names_map_to_one_stable_file(self):
        self.assertEqual(script_version("JDPure.v24.js"), "v24")
        self.assertEqual(local_script_name("JDPure.v24.js"), "JDPure__hey__JDPure.js")
        self.assertEqual(local_script_name("JDPure__hey__JDPure.js"), "JDPure__hey__JDPure.js")
        self.assertEqual(local_script_name("JDPure-latest.js"), "JDPure__hey__JDPure.js")
        self.assertEqual(local_script_name("main.js"), "JDPure__hey__JDPure.js")

    def test_unversioned_upstream_script_matches_rewritten_plugin_path(self):
        upgraded = self.plugin_with_script("JDPure-latest.js")
        result = build_jdpure(
            upgraded,
            {"JDPure-latest.js": JS},
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        plugin = result.plugin.decode()
        self.assertIn("Plugins/Scripts/JDPure__hey__JDPure.js", plugin)
        self.assertEqual(set(result.scripts), {"JDPure__hey__JDPure.js"})
        self.assertEqual(
            result.scripts["JDPure__hey__JDPure.js"].decode().splitlines()[0],
            'VERSION = "v24";',
        )

    @staticmethod
    def plugin_with_script(name: str) -> str:
        return PLUGIN.replace("JDPure.v18.js", name)

    def test_js_patch_and_idempotence(self):
        patched = patch_js(JS)
        self.assertTrue(patched.startswith('VERSION = "v24";\n'))
        self.assertIn("const args = {", patched)
        self.assertIn("keep_tools: 1", patched)
        self.assertIn("KEEP_TOOLS_FLOOR", patched)
        self.assertIn("KEEP_TOOLS_HIT", patched)
        self.assertIn("jdmine_", patched)
        self.assertIn("actionTNFloor", patched)
        self.assertIn("out.push(f); continue;", patched)
        self.assertIn("!args.keep_tools", patched)
        self.assertIn("KEEP_TOOLS_FLOOR.test(String(f.mId", patched)
        self.assertIn("KEEP_TOOLS_FLOOR.test(String(f.refId", patched)
        self.assertIn('s.startsWith("{{{")', patched)
        self.assertIn('{ k: "keep_tools"', patched)
        self.assertEqual(patch_js(patched), patched)

    def test_js_patch_preserves_upstream_keep_tools_implementation(self):
        upstream_js = """const args = { top_keep_tejia: 1, keep_wallet: 0, keep_tools: 0 };
const ARG_MAP = { "我的工具": "keep_tools", keep_wallet: "keep_wallet" };
const applyArgVal = (rawK, rawV) => {};
function personinfo(obj) {
  const clean = (floors) => {
    const out = [];
    for (const f of floors) {
      if (!f || typeof f !== "object") continue;
      const KEEP_TOOLS_FLOOR = /^upstream-floor$/;
      if (args.keep_tools && KEEP_TOOLS_FLOOR.test(String(f.mId || ""))) { out.push(f); continue; }
      out.push(f);
    }
    return out;
  };
  return clean(obj.floors || []);
}
const ITEMS = [
  { k: "keep_wallet", n: "「我的」页保留钱包", d: "钱包栏" },
  { k: "keep_tools", n: "「我的」页保留我的工具", d: "上游实现" }
];
"""
        patched = patch_js(upstream_js, version="v24")
        self.assertIn("keep_wallet: 0, keep_tools: 0", patched)
        self.assertNotIn("keep_tools: 1", patched)
        self.assertEqual(patched.count("const KEEP_TOOLS_FLOOR"), 1)
        self.assertIn("const KEEP_TOOLS_FLOOR = /^upstream-floor$/;", patched)
        self.assertNotIn("jdmine_", patched)
        self.assertEqual(patched.count('k: "keep_tools"'), 1)
        self.assertIn('d: "上游实现"', patched)
        self.assertEqual(patch_js(patched, version="v24"), patched)

    def test_js_and_plugin_patch_accept_v24_without_arg_map_or_argument(self):
        js_v24 = re.sub(r"const ARG_MAP = \{[^\n]*\};", "", JS)
        patched_js = patch_js(js_v24, version="v24")
        self.assertTrue(patched_js.startswith('VERSION = "v24";\n'))
        self.assertIn("keep_wallet: 0, keep_tools: 1", patched_js)
        self.assertIn('{ k: "keep_tools"', patched_js)
        self.assertNotIn("ARG_MAP", patched_js)
        self.assertEqual(patch_js(patched_js, version="v24"), patched_js)

        patched_plugin = patch_plugin(
            PLUGIN_V24,
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        self.assertNotIn("[Argument]", patched_plugin)
        self.assertNotIn("keep_tools", patched_plugin)
        self.assertNotIn("argument=[", patched_plugin)
        self.assertIn(
            "https://example.com/repo/Plugins/Scripts/JDPure__hey__JDPure.js",
            patched_plugin,
        )
        self.assertEqual(
            patch_plugin(
                patched_plugin,
                base_url="https://example.com/repo",
                date="2026-12-12 10:00:00",
            ),
            patched_plugin,
        )

    def test_plugin_patch_preserves_upstream_keep_tools_argument(self):
        upstream = PLUGIN.replace(
            "[Argument]\n",
            "[Argument]\n"
            "keep_tools = switch,false,tag=上游保留工具\n",
        ).replace(
            "{keep_wallet}]",
            "{keep_wallet},{keep_tools}]",
        )
        patched = patch_plugin(
            upstream,
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        self.assertEqual(
            patched.count("keep_tools = switch,false,tag=上游保留工具"),
            1,
        )
        self.assertNotIn("keep_tools = switch,true", patched)
        self.assertEqual(patched.count("{keep_tools}"), 1)

    def test_plugin_output_ends_with_single_newline(self):
        kwargs = {"base_url": "https://example.com/repo", "date": "2026-12-12 10:00:00"}
        patched = patch_plugin(PLUGIN, **kwargs)
        self.assertTrue(patched.endswith("\n"))
        self.assertFalse(patched.endswith("\n\n"))
        self.assertNotIn("\r", patched)
        self.assertEqual(patch_plugin(patched + "\n\n", **kwargs), patched)

    def test_js_patch_strips_leading_comments_only(self):
        raw = "// header line\n/* block comment\n   second line */\n\n" + JS + "\n// trailing comment\n"
        patched = patch_js(raw)
        self.assertTrue(patched.startswith('VERSION = "v24";\n'))
        self.assertIn("const args = ", patched)
        self.assertNotIn("header line", patched)
        self.assertNotIn("block comment", patched)
        self.assertNotIn("// KEEP_TOOLS_FLOOR", patched)
        self.assertIn("const KEEP_TOOLS_FLOOR", patched)
        self.assertIn("// trailing comment", patched)
        self.assertEqual(patch_js(patched), patched)

    def test_js_patch_accepts_new_args_and_trailing_comma(self):
        js = """const args = {
  top_keep_tejia: 1,
  top_keep_new: 0,
  keep_wallet: 1,
  ms_keep_ziti: 0,
  ms_keep_butie: 0
};
const ARG_MAP = { "顶栏保留特价": "top_keep_tejia", "顶栏保留新品": "top_keep_new", top_keep_tejia: "top_keep_tejia", top_keep_new: "top_keep_new", "我的保留钱包": "keep_wallet", keep_wallet: "keep_wallet" };
function personinfo(obj) {
  const clean = (floors) => {
    const out = [];
    for (const f of floors) {
      if (!f || typeof f !== "object") continue;
      out.push(f);
    }
    return out;
  };
}
const ITEMS = [
  { k: "keep_wallet", n: "「我的」页保留钱包", d: "钱包栏" },
  { k: "ms_keep_ziti", n: "秒送 · 保留顶部两排按钮", d: "秒送" }
];
"""
        patched = patch_js(js)
        self.assertIn(
            "keep_wallet: 1, keep_tools: 1,\n  ms_keep_ziti: 0",
            patched,
        )
        self.assertIn('{ k: "keep_tools"', patched)
        self.assertIn('{ k: "ms_keep_ziti"', patched)
        self.assertEqual(patch_js(patched), patched)

    def test_comments_do_not_skip_argument_or_args_injection(self):
        commented_plugin = PLUGIN.replace(
            "[Argument]\n", "[Argument]\n# keep_tools = switch,false\n"
        )
        patched_plugin = patch_plugin(
            commented_plugin,
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        self.assertEqual(patched_plugin.count("\nkeep_tools = switch,true"), 1)

        prefixed_wallet = PLUGIN.replace(
            "keep_wallet = switch",
            "keep_wallet_extra = switch,false,tag=extra\nkeep_wallet = switch",
        )
        prefixed_patch = patch_plugin(
            prefixed_wallet,
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        lines = prefixed_patch.splitlines()
        wallet_at = lines.index(
            "keep_wallet = switch,false,tag=「我的」页保留钱包"
        )
        tools_at = next(i for i, line in enumerate(lines) if line.startswith("keep_tools = switch,true"))
        self.assertEqual(tools_at, wallet_at + 1)

        commented_js = JS.replace(
            "const applyArgVal",
            "// keep_tools is documented here\nconst applyArgVal",
        )
        patched_js = patch_js(commented_js)
        self.assertIn("keep_wallet: 0, keep_tools: 1", patched_js)
        self.assertIn("// keep_tools is documented here", patched_js)
        self.assertEqual(patch_js(patched_js), patched_js)

    def test_unchanged_content_keeps_date(self):
        first = build_jdpure(PLUGIN, {"JDPure.v18.js": JS}, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        second = build_jdpure(
            PLUGIN,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=first.plugin.decode(),
            local_scripts={"JDPure__hey__JDPure.js": first.scripts["JDPure__hey__JDPure.js"].decode()},
            date="2026-12-13 10:00:00",
        )
        self.assertFalse(second.changed)
        self.assertEqual(second.date, "2026-12-12 10:00:00")

    def test_plugin_merge_body_must_match_upstream_verbatim(self):
        upstream = PLUGIN.replace("[Argument]\n", "[Argument]\n# upstream note\n")
        first = build_jdpure(
            upstream,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        scripts = {
            "JDPure__hey__JDPure.js": first.scripts[
                "JDPure__hey__JDPure.js"
            ].decode()
        }
        normalized = first.plugin.decode().replace("# upstream note\n", "")
        second = build_jdpure(
            upstream,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=normalized,
            local_scripts=scripts,
            date="2026-12-13 10:00:00",
        )
        self.assertTrue(second.changed)
        self.assertEqual(second.date, "2026-12-13 10:00:00")
        expected = first.plugin.decode().replace(
            "2026-12-12 10:00:00", "2026-12-13 10:00:00"
        )
        self.assertEqual(second.plugin.decode(), expected)
        self.assertIn("# upstream note", second.plugin.decode())

        canonical = second.plugin.decode()
        inflated = canonical.replace(
            "#!loon_version=3.2.1(734)", "#!loon_version=3.5.1(998)"
        )
        repaired = build_jdpure(
            upstream,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=inflated,
            local_scripts=scripts,
            date="2026-12-14 10:00:00",
        )
        self.assertTrue(repaired.changed)
        self.assertEqual(repaired.date, "2026-12-14 10:00:00")
        self.assertIn("#!loon_version=3.2.1(734)", repaired.plugin.decode())
        self.assertNotIn("3.5.1(998)", repaired.plugin.decode())

        canonical = repaired.plugin.decode()
        shell_changed = canonical.replace(
            f"#!icon={PLUGIN_ICON_URL}",
            "#!icon=https://hub.kelee.one/icons/app/JD-new.png",
        )
        shell_kept = build_jdpure(
            upstream,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=shell_changed,
            local_scripts=scripts,
            date="2026-12-15 10:00:00",
        )
        self.assertFalse(shell_kept.changed)
        self.assertEqual(shell_kept.date, "2026-12-14 10:00:00")
        self.assertEqual(shell_kept.plugin.decode(), shell_changed)

        duplicated = canonical.replace(
            "top_keep_new = switch,false,tag=首页顶栏保留「新品」\n",
            "top_keep_new = switch,false,tag=首页顶栏保留「新品」\n"
            "top_keep_new = switch,false,tag=首页顶栏保留「新品」\n",
        )
        deduped = build_jdpure(
            upstream,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=duplicated,
            local_scripts=scripts,
            date="2026-12-15 10:00:00",
        )
        self.assertTrue(deduped.changed)
        self.assertEqual(
            deduped.plugin.decode().count(
                "top_keep_new = switch,false,tag=首页顶栏保留「新品」"
            ),
            1,
        )

        changed_argument = upstream.replace(
            "top_keep_new = switch,false", "top_keep_new = switch,true"
        )
        third = build_jdpure(
            changed_argument,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=canonical,
            local_scripts=scripts,
            date="2026-12-15 10:00:00",
        )
        self.assertTrue(third.changed)
        self.assertEqual(third.date, "2026-12-15 10:00:00")

        newer_loon = upstream.replace(
            "#!loon_version = 3.2.1(734)", "#!loon_version = 3.6.0(1000)"
        )
        fourth = build_jdpure(
            newer_loon,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=canonical,
            local_scripts=scripts,
            date="2026-12-15 10:00:00",
        )
        self.assertTrue(fourth.changed)
        self.assertIn("#!loon_version=3.6.0(1000)", fourth.plugin.decode())

    def test_shell_header_update_is_not_reverted_by_stage_one(self):
        first = build_jdpure(
            PLUGIN,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        final_plugin = first.plugin.decode().replace(
            f"#!icon={PLUGIN_ICON_URL}",
            "#!icon=https://hub.kelee.one/icons/app/JD-new.png",
        )
        scripts = {
            "JDPure__hey__JDPure.js": first.scripts[
                "JDPure__hey__JDPure.js"
            ].decode()
        }
        second = build_jdpure(
            PLUGIN,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=final_plugin,
            local_scripts=scripts,
            date="2026-12-13 10:00:00",
        )
        self.assertFalse(second.changed)
        self.assertEqual(second.plugin.decode(), final_plugin)
        self.assertEqual(second.date, "2026-12-12 10:00:00")

    def test_plugin_patch_keeps_upstream_rule_rewrite_host_and_mitm_verbatim(self):
        upstream = PLUGIN.replace(
            "\n[Script]\n",
            "[Rule]\nDOMAIN,example.com,REJECT-NO-DROP\n"
            "[Rewrite]\n^https?://api\\.example\\.com/ad reject-dict\n"
            "[Host]\n*.example.com = 0.0.0.0\n"
            "[Script]\n",
        ).replace(
            "tag=test\n",
            "tag=test\n"
            "[Mitm]\nhostname=api.example.com, pro.m.jd.com\n",
        )
        patched = patch_plugin(
            upstream,
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        upstream_sections = parse_header(upstream)[1]
        patched_body = parse_header(patched)[1]
        for section in ("Rule", "Rewrite", "Host", "Mitm"):
            start = f"[{section}]\n"
            up_block = upstream_sections.split(start, 1)[1].split("\n[", 1)[0]
            local_block = patched_body.split(start, 1)[1].split("\n[", 1)[0]
            self.assertEqual(local_block, up_block, section)
        self.assertEqual(patched.count("keep_tools = switch"), 1)
        self.assertNotIn("keep_tools", upstream_sections.split("[Script]", 1)[1].split("\n", 1)[1])

    def test_crlf_inputs_are_normalized_and_still_idempotent(self):
        crlf_plugin = PLUGIN.replace("\n", "\r\n")
        crlf_js = JS.replace("\n", "\r\n")
        first = build_jdpure(
            crlf_plugin,
            {"JDPure.v18.js": crlf_js},
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        self.assertNotIn("\r", first.plugin.decode())
        self.assertNotIn("\r", first.scripts["JDPure__hey__JDPure.js"].decode())
        second = build_jdpure(
            crlf_plugin,
            {"JDPure.v18.js": crlf_js},
            base_url="https://example.com/repo",
            local_plugin=first.plugin.decode().replace("\n", "\r\n"),
            local_scripts={
                "JDPure__hey__JDPure.js": first.scripts["JDPure__hey__JDPure.js"]
                .decode()
                .replace("\n", "\r\n")
            },
            date="2026-12-13 10:00:00",
        )
        self.assertFalse(second.changed)
        self.assertEqual(second.date, "2026-12-12 10:00:00")
        self.assertEqual(second.plugin, first.plugin)
        self.assertEqual(second.scripts, first.scripts)

        cr_plugin = PLUGIN.replace("\n", "\r")
        cr_js = JS.replace("\n", "\r")
        first_cr = build_jdpure(
            cr_plugin,
            {"JDPure.v18.js": cr_js},
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        self.assertNotIn("\r", first_cr.plugin.decode())
        self.assertNotIn("\r", first_cr.scripts["JDPure__hey__JDPure.js"].decode())
        self.assertEqual(first_cr.plugin, first.plugin)
        self.assertEqual(first_cr.scripts, first.scripts)
        second_cr = build_jdpure(
            cr_plugin,
            {"JDPure.v18.js": cr_js},
            base_url="https://example.com/repo",
            local_plugin=first.plugin.decode().replace("\n", "\r"),
            local_scripts={
                "JDPure__hey__JDPure.js": first.scripts["JDPure__hey__JDPure.js"]
                .decode()
                .replace("\n", "\r")
            },
            date="2026-12-13 10:00:00",
        )
        self.assertFalse(second_cr.changed)
        self.assertEqual(second_cr.date, "2026-12-12 10:00:00")
        self.assertEqual(second_cr.plugin, first.plugin)
        self.assertEqual(second_cr.scripts, first.scripts)

    def test_script_change_updates_date(self):
        first = build_jdpure(PLUGIN, {"JDPure.v18.js": JS}, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        changed_js = JS + "\n// upstream changed\n"
        second = build_jdpure(
            PLUGIN,
            {"JDPure.v18.js": changed_js},
            base_url="https://example.com/repo",
            local_plugin=first.plugin.decode(),
            local_scripts={"JDPure__hey__JDPure.js": first.scripts["JDPure__hey__JDPure.js"].decode()},
            date="2026-12-13 10:00:00",
        )
        self.assertTrue(second.changed)
        self.assertEqual(second.date, "2026-12-13 10:00:00")

    def test_patch_plugin_is_idempotent_and_rejects_bad_sections(self):
        once = patch_plugin(PLUGIN, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        twice = patch_plugin(once, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        self.assertEqual(twice, once)
        self.assertEqual(once.count("keep_tools = switch"), 1)
        self.assertEqual(once.count("argument=["), 1)
        self.assertEqual(once.count("{keep_tools}"), 1)

        no_header = "\n".join(line for line in PLUGIN.splitlines() if not line.startswith("#!"))
        with self.assertRaisesRegex(ValueError, "plugin header missing"):
            patch_plugin(no_header, base_url="https://example.com/repo")
        without_wallet = "\n".join(
            line for line in PLUGIN.splitlines() if not line.startswith("keep_wallet")
        )
        with self.assertRaisesRegex(ValueError, "keep_wallet argument missing"):
            patch_plugin(
                without_wallet,
                base_url="https://example.com/repo",
                date="2026-12-12 10:00:00",
            )

    def test_patch_js_rejects_broken_anchors(self):
        with self.assertRaisesRegex(ValueError, "args anchor missing"):
            patch_js(JS.replace("keep_wallet: 0", "keep_other: 0"))
        with self.assertRaisesRegex(ValueError, "personinfo floor loop anchor missing"):
            patch_js(
                JS.replace(
                    "for (const f of floors) {\n"
                    '      if (!f || typeof f !== "object") continue;',
                    "for (const f of floors) { continue;",
                )
            )
        without_item = re.sub(r'\n\s*\{ k: "keep_wallet",[^\n]*\}', "", JS)
        with self.assertRaisesRegex(ValueError, "settings item anchor missing"):
            patch_js(without_item)

    def test_plugin_change_updates_date(self):
        first = build_jdpure(
            PLUGIN,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            date="2026-12-12 10:00:00",
        )
        changed_plugin = PLUGIN + "\n[Rule]\nDOMAIN,example.com,DIRECT\n"
        second = build_jdpure(
            changed_plugin,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=first.plugin.decode(),
            local_scripts={"JDPure__hey__JDPure.js": first.scripts["JDPure__hey__JDPure.js"].decode()},
            date="2026-12-13 10:00:00",
        )
        self.assertTrue(second.changed)
        self.assertEqual(second.date, "2026-12-13 10:00:00")
        self.assertIn("DOMAIN,example.com,DIRECT", second.plugin.decode())

    def test_write_jdpure_metadata_and_stale_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "Plugins" / "Scripts"
            scripts.mkdir(parents=True)
            (scripts / "JDPure.v17.js").write_text("old\n", encoding="utf-8")
            (scripts / "Other.js").write_text("keep\n", encoding="utf-8")

            result = build_jdpure(
                PLUGIN,
                {"JDPure.v18.js": JS},
                base_url="https://example.com/repo",
                date="2026-12-12 10:00:00",
            )
            source = "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/JD/JDPure.v18.js"
            metadata = write_jdpure(root, result, {"JDPure__hey__JDPure.js": source})

            self.assertEqual((root / "Plugins" / "JDPure.lpx").read_bytes(), result.plugin)
            self.assertEqual((scripts / "JDPure__hey__JDPure.js").read_bytes(), result.scripts["JDPure__hey__JDPure.js"])
            self.assertFalse((scripts / "JDPure.v17.js").exists())
            self.assertTrue((scripts / "Other.js").exists())
            self.assertEqual(list(root.rglob("*.tmp")), [])
            self.assertEqual(metadata["name"], "JDPure")
            self.assertEqual(metadata["plugin"], "Plugins/JDPure.lpx")
            self.assertEqual(metadata["plugin_source"], PLUGIN_URL)
            self.assertEqual(metadata["date"], "2026-12-12 10:00:00")
            self.assertTrue(metadata["changed"])
            self.assertEqual(metadata["sha256"], hashlib.sha256(result.plugin).hexdigest())
            self.assertEqual(metadata["size"], len(result.plugin))
            script_payload = result.scripts["JDPure__hey__JDPure.js"]
            self.assertEqual(
                metadata["scripts"],
                [{
                    "file": "Plugins/Scripts/JDPure__hey__JDPure.js",
                    "source": source,
                    **version_fields(script_payload.decode("utf-8-sig")),
                    "sha256": hashlib.sha256(script_payload).hexdigest(),
                    "size": len(script_payload),
                }],
            )

            with mock.patch.object(
                Path, "write_bytes", side_effect=AssertionError("unchanged file rewritten")
            ):
                again = write_jdpure(root, result, {"JDPure__hey__JDPure.js": source})
            self.assertEqual(again, metadata)

    def test_write_jdpure_rewrites_crlf_to_lf(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "Plugins" / "Scripts"
            scripts.mkdir(parents=True)
            result = build_jdpure(
                PLUGIN,
                {"JDPure.v18.js": JS},
                base_url="https://example.com/repo",
                date="2026-12-12 10:00:00",
            )
            plugin_path = root / "Plugins" / "JDPure.lpx"
            script_path = scripts / "JDPure__hey__JDPure.js"
            plugin_path.write_bytes(result.plugin.replace(b"\n", b"\r\n"))
            script_path.write_bytes(result.scripts["JDPure__hey__JDPure.js"].replace(b"\n", b"\r\n"))

            write_jdpure(root, result, {})

            self.assertEqual(plugin_path.read_bytes(), result.plugin)
            self.assertEqual(script_path.read_bytes(), result.scripts["JDPure__hey__JDPure.js"])
            self.assertNotIn(b"\r", plugin_path.read_bytes())
            self.assertNotIn(b"\r", script_path.read_bytes())

    def test_write_jdpure_failure_keeps_old_files_and_cleans_temps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "Plugins" / "Scripts"
            scripts.mkdir(parents=True)
            plugin_path = root / "Plugins" / "JDPure.lpx"
            script_path = scripts / "JDPure__hey__JDPure.js"
            old_plugin = b"#!name=old\n"
            old_script = b"old script\n"
            plugin_path.write_bytes(old_plugin)
            script_path.write_bytes(old_script)
            result = build_jdpure(
                PLUGIN,
                {"JDPure.v18.js": JS},
                base_url="https://example.com/repo",
                date="2026-12-16 10:00:00",
            )

            with mock.patch.object(Path, "replace", side_effect=OSError("locked")):
                with self.assertRaisesRegex(OSError, "locked"):
                    write_jdpure(root, result, {})

            self.assertEqual(plugin_path.read_bytes(), old_plugin)
            self.assertEqual(script_path.read_bytes(), old_script)
            self.assertEqual(list(root.rglob("*.tmp")), [])

    def test_write_jdpure_replaces_script_before_plugin_and_rolls_back_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "Plugins" / "Scripts"
            scripts.mkdir(parents=True)
            plugin_path = root / "Plugins" / "JDPure.lpx"
            script_path = scripts / "JDPure__hey__JDPure.js"
            old_plugin = b"#!name=old\n"
            old_script = b"old script\n"
            plugin_path.write_bytes(old_plugin)
            script_path.write_bytes(old_script)
            result = build_jdpure(
                PLUGIN,
                {"JDPure.v18.js": JS},
                base_url="https://example.com/repo",
                date="2026-12-16 10:00:00",
            )
            original_replace = Path.replace
            calls: list[Path] = []

            def fail_second(self_path: Path, target: Path) -> None:
                calls.append(target)
                if len(calls) == 2:
                    raise OSError("locked")
                original_replace(self_path, target)

            with mock.patch.object(Path, "replace", new=fail_second):
                with self.assertRaisesRegex(OSError, "locked"):
                    write_jdpure(root, result, {})

            self.assertEqual(calls, [script_path, plugin_path, script_path])
            self.assertEqual(plugin_path.read_bytes(), old_plugin)
            self.assertEqual(script_path.read_bytes(), old_script)
            self.assertEqual(list(root.rglob("*.tmp")), [])

    def test_write_jdpure_cleans_partial_temp_when_staging_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "Plugins" / "Scripts"
            scripts.mkdir(parents=True)
            plugin_path = root / "Plugins" / "JDPure.lpx"
            script_path = scripts / "JDPure__hey__JDPure.js"
            old_plugin = b"#!name=old\n"
            old_script = b"old script\n"
            plugin_path.write_bytes(old_plugin)
            script_path.write_bytes(old_script)
            result = build_jdpure(
                PLUGIN,
                {"JDPure.v18.js": JS},
                base_url="https://example.com/repo",
                date="2026-12-20 10:00:00",
            )
            original_write = Path.write_bytes

            def write_then_fail(path: Path, data: bytes) -> None:
                original_write(path, data)
                if path.name.endswith(".tmp"):
                    raise OSError("disk full")

            with mock.patch.object(Path, "write_bytes", new=write_then_fail):
                with self.assertRaisesRegex(OSError, "disk full"):
                    write_jdpure(root, result, {})

            self.assertEqual(plugin_path.read_bytes(), old_plugin)
            self.assertEqual(script_path.read_bytes(), old_script)
            self.assertEqual(list(root.rglob("*.tmp")), [])


class RepoJDPureTests(unittest.TestCase):
    def test_repo_jdpure_plugin_and_script_match_current_builder_rules(self):
        plugin_path = REPO_ROOT / "Plugins" / "JDPure.lpx"
        text = plugin_path.read_text(encoding="utf-8")
        header, body = parse_header(text)
        self.assertEqual(list(header), HEADER_ORDER)
        self.assertEqual(header["name"], PLUGIN_NAME)
        self.assertRegex(header["date"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

        scripts = sorted(set(re.findall(r"Plugins/Scripts/(JDPure__hey__JDPure\.js)", body)))
        self.assertEqual(len(scripts), 1)
        script_path = REPO_ROOT / "Plugins" / "Scripts" / scripts[0]
        self.assertTrue(script_path.is_file())
        script_text = script_path.read_text(encoding="utf-8")
        version_match = re.search(r'^VERSION = "(v\d+)";', script_text, re.MULTILINE)
        self.assertIsNotNone(version_match)
        self.assertTrue(header["desc"])
        self.assertNotIn("Surge 模块", header["desc"])
        self.assertEqual(patch_js(script_text, version=version_match.group(1)), script_text)
        self.assertIn("try { jdpure(); } catch (_) { $done({}); }", script_text)

        manifest = json.loads(
            (REPO_ROOT / "Plugins" / "manifest.json").read_text(encoding="utf-8-sig")
        )
        manifest_script = manifest["jdpure"]["scripts"][0]
        self.assertEqual(
            manifest_script["version"], version_fields(script_text)["version"]
        )
        self.assertEqual(
            manifest_script["body_sha256"], version_fields(script_text)["body_sha256"]
        )


if __name__ == "__main__":
    unittest.main()
