import unittest

from Sources.Core.jdpure import build_jdpure, patch_js, patch_plugin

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
        self.assertIn("https://example.com/repo/Plugins/Scripts/JDPure.v18.js", patched)
        self.assertNotIn("raw.githubusercontent.com/Hey-sayiwanna", patched)
        self.assertIn("#!icon=https://example.com/repo/Icons/App/JD.png", patched)
        self.assertIn("#!desc=JDPure v18", patched)
        self.assertIn("#!date=2026-12-12 10:00:00", patched)

    def test_js_patch_and_idempotence(self):
        patched = patch_js(JS)
        self.assertIn("keep_tools: 1", patched)
        self.assertIn('"我的工具": "keep_tools"', patched)
        self.assertIn("KEEP_TOOLS_FLOOR", patched)
        self.assertIn("actionTNFloor", patched)
        self.assertIn("out.push(f); continue;", patched)
        self.assertIn("KEEP_TOOLS_FLOOR.test(String(f.mId", patched)
        self.assertIn("KEEP_TOOLS_FLOOR.test(String(f.refId", patched)
        self.assertIn('s.startsWith("{{{")', patched)
        self.assertIn('{ k: "keep_tools"', patched)
        self.assertEqual(patch_js(patched), patched)

    def test_unchanged_content_keeps_date(self):
        first = build_jdpure(PLUGIN, {"JDPure.v18.js": JS}, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        second = build_jdpure(
            PLUGIN,
            {"JDPure.v18.js": JS},
            base_url="https://example.com/repo",
            local_plugin=first.plugin.decode(),
            local_scripts={"JDPure.v18.js": first.scripts["JDPure.v18.js"].decode()},
            date="2026-12-13 10:00:00",
        )
        self.assertFalse(second.changed)
        self.assertEqual(second.date, "2026-12-12 10:00:00")

    def test_script_change_updates_date(self):
        first = build_jdpure(PLUGIN, {"JDPure.v18.js": JS}, base_url="https://example.com/repo", date="2026-12-12 10:00:00")
        changed_js = JS + "\n// upstream changed\n"
        second = build_jdpure(
            PLUGIN,
            {"JDPure.v18.js": changed_js},
            base_url="https://example.com/repo",
            local_plugin=first.plugin.decode(),
            local_scripts={"JDPure.v18.js": first.scripts["JDPure.v18.js"].decode()},
            date="2026-12-13 10:00:00",
        )
        self.assertTrue(second.changed)
        self.assertEqual(second.date, "2026-12-13 10:00:00")


if __name__ == "__main__":
    unittest.main()
