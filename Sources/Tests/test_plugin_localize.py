"""Tests for centralized Plugins/Scripts hosting and URL localization."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from Sources.Core import plugin_scripts as ps

REPO_ROOT = Path(__file__).resolve().parents[2]
BASE_URL = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"


class FakeCache:
    def __init__(self, files: dict[str, bytes], stale: set[str] | None = None):
        self.files = files
        self.stale = stale or set()

    def fetch_many(self, urls: list[str]) -> dict[str, object]:
        results: dict[str, object] = {}
        for url in urls:
            if url in self.files:
                results[url] = SimpleNamespace(
                    data=self.files[url], stale=url in self.stale
                )
            else:
                results[url] = RuntimeError("404 Not Found")
        return results


def _write_plugin(root: Path, name: str, text: str, *, bom: bool = False) -> Path:
    plugins = root / "Plugins"
    plugins.mkdir(parents=True, exist_ok=True)
    path = plugins / name
    payload = text.encode("utf-8")
    if bom:
        payload = b"\xef\xbb\xbf" + payload
    path.write_bytes(payload)
    return path


def _plugin_text(url: str, *, name: str = "Demo") -> str:
    return (
        f"#!name={name}\n"
        "#!desc=测试插件\n"
        "#!tag=去广告\n\n"
        "[Script]\n"
        f"http-response ^https://example\\.com script-path={url}, requires-body=true\n"
    )


class ScriptNamingTests(unittest.TestCase):
    def test_version_suffix_is_removed_and_pattern_is_unified(self):
        self.assertEqual(ps.strip_version_suffix("AmapPure.v8"), "AmapPure")
        self.assertEqual(ps.strip_version_suffix("Txvideoad.surge.v1.35"), "Txvideoad.surge")
        self.assertEqual(ps.strip_version_suffix("WeiboPure"), "WeiboPure")
        self.assertEqual(
            ps.local_script_name("Amap", "hey", "https://x/AmapPure.v8.js"),
            "Amap__hey__AmapPure.js",
        )
        self.assertEqual(
            ps.local_script_name(
                "TencentVideo", "hey", "https://x/Txvideoad.surge.v1.35.js"
            ),
            "TencentVideo__hey__Txvideoad.surge.js",
        )
        self.assertEqual(
            ps.local_script_name(
                "XiaoCan", "hey", "https://x/XiaocanPure.Gate.v13.js"
            ),
            "XiaoCan__hey__XiaocanPure.Gate.js",
        )
        self.assertEqual(ps.script_prefix("WexinMiniPrograms_Remove_ads.lpx"), "WexinMiniPrograms")
        self.assertEqual(ps.script_prefix("1.1.1.1.lpx"), "1.1.1.1")

    def test_relative_script_reference_requires_js_suffix_boundary(self):
        url_map = {
            "https://p.example/plugin/scripts/relative.js":
                "https://base.example/main/Plugins/Scripts/Relative.js"
        }
        text = (
            "script-path=scripts/relative.js\n"
            "script-path=scripts/relative.json\n"
            "script-path=scripts/relative.js.map\n"
        )
        self.assertEqual(
            ps.rewrite_relative_script_paths(
                text, url_map, "https://p.example/plugin/relative.plugin"
            ),
            "script-path=https://base.example/main/Plugins/Scripts/Relative.js\n"
            "script-path=scripts/relative.json\n"
            "script-path=scripts/relative.js.map\n",
        )

    def test_duplicate_stems_get_deterministic_digest_suffix(self):
        used: set[str] = set()
        first = ps.local_script_name("Foo", "keli", "https://a/app.v1.js", used)
        second = ps.local_script_name("Foo", "keli", "https://b/app.v2.js", used)
        self.assertEqual(first, "Foo__keli__app.js")
        self.assertRegex(second, r"^Foo__keli__app_[0-9a-f]{8}\.js$")
        self.assertRegex(first, ps.UNIFIED_SCRIPT_NAME_RE)
        self.assertRegex(second, ps.UNIFIED_SCRIPT_NAME_RE)
        self.assertNotRegex(first[:-3], r"\.v\d+(?:\.\d+)*$")
        self.assertNotRegex(second[:-3], r"\.v\d+(?:\.\d+)*$")

    def test_native_script_names_follow_unified_pattern(self):
        for name in ps.NATIVE_SCRIPT_NAMES:
            self.assertRegex(name, ps.UNIFIED_SCRIPT_NAME_RE)
            self.assertNotRegex(name[:-3], r"\.v\d+(?:\.\d+)*$")

    def test_resource_names_follow_unified_pattern(self):
        used: set[str] = set()
        self.assertEqual(
            ps.local_resource_name(
                "Bilibili", "keli", "https://hub.kelee.one/jq/Bilibili/tab.v2.jq", used
            ),
            "Bilibili__keli__tab.jq",
        )
        self.assertEqual(
            ps.local_resource_name(
                "Bilibili", "keli", "https://hub.kelee.one/jq/Bilibili/tab.v3.jq", used
            ).split("__")[-1],
            "tab_"
            + hashlib.sha256(
                b"https://hub.kelee.one/jq/Bilibili/tab.v3.jq"
            ).hexdigest()[:8]
            + ".jq",
        )
        self.assertEqual(
            ps.find_resource_urls(
                'response.json.jq_file("https://hub.kelee.one/jq/a.jq")\n'
                'mock_file("text", "https://hub.kelee.one/mock/a.js", 200)\n'
                'response.json.jq_file("https://hub.kelee.one/jq/b.jq?x=1")\n'
                'jq_file = "https://hub.kelee.one/jq/c.jq"\n'
            ),
            [
                "https://hub.kelee.one/jq/a.jq",
                "https://hub.kelee.one/jq/b.jq?x=1",
                "https://hub.kelee.one/jq/c.jq",
            ],
        )

    def test_resource_urls_resolve_relative_paths_against_plugin_url(self):
        text = (
            'response.json.jq_file("jq/local.jq")\n'
            'mock_file("text", "./mock/body.json", 200)\n'
            'jq_file = "jq/assign.jq"\n'
        )
        self.assertEqual(ps.find_resource_urls(text), [])
        self.assertEqual(
            ps.find_resource_urls(text, "https://up.example/plugins/Demo.plugin"),
            [
                "https://up.example/plugins/jq/local.jq",
                "https://up.example/plugins/mock/body.json",
                "https://up.example/plugins/jq/assign.jq",
            ],
        )

    def test_escaped_resource_urls_are_decoded_and_rewritten(self):
        plugin_url = "https://up.example/plugins/Demo.plugin"
        text = (
            'response.json.jq_file("jq\\/local.jq")\n'
            'response.json.jq_file("https:\\/\\/cdn.example.com\\/abs.jq")\n'
            'mock_file("text", "mock\\/body.json", 200)\n'
            'jq_file = "jq\\/assign.jq"\n'
        )
        self.assertEqual(
            ps.find_resource_urls(text, plugin_url),
            [
                "https://up.example/plugins/jq/local.jq",
                "https://cdn.example.com/abs.jq",
                "https://up.example/plugins/mock/body.json",
                "https://up.example/plugins/jq/assign.jq",
            ],
        )
        url_map = {
            "https://up.example/plugins/jq/local.jq": "LOCAL_JQ",
            "https://cdn.example.com/abs.jq": "LOCAL_ABS",
            "https://up.example/plugins/mock/body.json": "LOCAL_MOCK",
            "https://up.example/plugins/jq/assign.jq": "LOCAL_ASSIGN",
        }
        rewritten = ps.rewrite_relative_resource_urls(text, url_map, plugin_url)
        self.assertEqual(
            rewritten,
            'response.json.jq_file("LOCAL_JQ")\n'
            'response.json.jq_file("LOCAL_ABS")\n'
            'mock_file("text", "LOCAL_MOCK", 200)\n'
            'jq_file = "LOCAL_ASSIGN"\n',
        )

    def test_mock_file_inline_json_urls_are_not_resources(self):
        text = (
            'response.body.mock_file("text", \'{"banner":"https://cdn.example.com/image.jpg"}\', 200)\n'
            'response.body.mock_file("text", "{\\"cover\\":\\"https://cdn.example.com/cover.png\\"}", 200)\n'
        )
        self.assertEqual(ps.find_resource_urls(text), [])
        self.assertEqual(
            ps.find_resource_urls(text, "https://up.example/plugins/Demo.plugin"),
            [],
        )
        self.assertEqual(
            ps.rewrite_relative_resource_urls(
                text,
                {"https://up.example/plugins/image.jpg": "LOCAL"},
                "https://up.example/plugins/Demo.plugin",
            ),
            text,
        )

    def test_quoted_resource_text_and_lookalike_assignments_are_ignored(self):
        plugin_url = "https://up.example/plugins/Demo.plugin"
        text = (
            'mock_file("text", "jq_file = \'https://cdn.example.com/fake.jq\'", 200)\n'
            'mock_file("text", \'jq_file("https://cdn.example.com/nested.jq")\', 200)\n'
            'my_jq_file = "https://cdn.example.com/lookalike.jq"\n'
            'obj.jq_file = "https://cdn.example.com/property.jq"\n'
            'const tpl = `jq_file("https://cdn.example.com/template.jq")`;\n'
            'const x = 1; // jq_file("https://cdn.example.com/comment.jq")\n'
            '/* mock_file("text", "https://cdn.example.com/block.js", 200) */\n'
            'const y = 2; /* jq_file("https://cdn.example.com/inline-block.jq") */\n'
            'jq_file = "https://cdn.example.com/real.jq"\n'
        )
        self.assertEqual(
            ps.find_resource_urls(text, plugin_url),
            ["https://cdn.example.com/real.jq"],
        )
        relative = (
            'mock_file("jq_file = \'fake.jq\'", "body.json", 200)\n'
            'my_jq_file = "lookalike.jq"\n'
            'obj.jq_file = "property.jq"\n'
            'const tpl = `jq_file("template.jq")`;\n'
            'const x = 1; // jq_file("comment.jq")\n'
            '/* mock_file("text", "block.json", 200) */\n'
            'const y = 2; /* jq_file("inline-block.jq") */\n'
            'jq_file = "real.jq"\n'
        )
        rewritten = ps.rewrite_relative_resource_urls(
            relative,
            {
                "https://up.example/plugins/fake.jq": "FAKE",
                "https://up.example/plugins/body.json": "BODY",
                "https://up.example/plugins/lookalike.jq": "LOOKALIKE",
                "https://up.example/plugins/property.jq": "PROPERTY",
                "https://up.example/plugins/template.jq": "TEMPLATE",
                "https://up.example/plugins/comment.jq": "COMMENT",
                "https://up.example/plugins/block.json": "BLOCK",
                "https://up.example/plugins/inline-block.jq": "INLINEBLOCK",
                "https://up.example/plugins/real.jq": "REAL",
            },
            plugin_url,
        )
        self.assertIn("jq_file = 'fake.jq'", rewritten)
        self.assertNotIn("FAKE", rewritten)
        self.assertIn('"BODY"', rewritten)
        self.assertIn('my_jq_file = "lookalike.jq"', rewritten)
        self.assertIn('obj.jq_file = "property.jq"', rewritten)
        self.assertIn('const tpl = `jq_file("template.jq")`;', rewritten)
        self.assertIn('// jq_file("comment.jq")', rewritten)
        self.assertIn('/* mock_file("text", "block.json", 200) */', rewritten)
        self.assertIn('/* jq_file("inline-block.jq") */', rewritten)
        self.assertNotIn("PROPERTY", rewritten)
        self.assertNotIn("TEMPLATE", rewritten)
        self.assertNotIn("COMMENT", rewritten)
        self.assertNotIn("BLOCK", rewritten)
        self.assertNotIn("INLINEBLOCK", rewritten)
        self.assertIn('jq_file = "REAL"', rewritten)

    def test_script_embedding_html_template_is_not_rejected_as_error_page(self):
        payload = b"const page = `<html lang=\"zh-CN\"><body>ok</body></html>`;\n$done(page);\n"
        self.assertEqual(ps.decode_js_bytes(payload, "embedded"), payload)
        with self.assertRaisesRegex(RuntimeError, "returned HTML"):
            ps.decode_js_bytes(b"<!DOCTYPE html><html><body>404</body></html>", "err")
        with self.assertRaisesRegex(RuntimeError, "returned HTML"):
            ps.decode_js_bytes(b"  <html><head></head><body>err</body></html>", "err")


class SyncPluginScriptsTests(unittest.TestCase):
    def test_rewrites_remote_urls_cleans_stale_files_and_refreshes_manifests(self):
        remote = "https://hub.kelee.one/js/Hub/helper.v2.js"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                _plugin_text(remote).replace("\n", "\r\n"),
                bom=True,
            )
            native_url = f"{BASE_URL}/Plugins/Scripts/{ps.CAMSCANNER_SCRIPT_NAME}"
            _write_plugin(root, "DragonRead_remove_ads.lpx", _plugin_text(native_url))
            scripts = root / "Plugins/Scripts"
            scripts.mkdir(parents=True)
            (scripts / ps.CAMSCANNER_SCRIPT_NAME).write_text(
                "console.log('local');\n", encoding="utf-8"
            )
            (scripts / "Old.v2.js").write_text("old\n", encoding="utf-8")
            (scripts / "Old.js").write_text("old\n", encoding="utf-8")
            hub_snapshot = root / "Plugins/hub-manifest.json"
            hub_snapshot.write_text(
                json.dumps({
                    "plugins": [{
                        "name": "Hub",
                        "file": "Plugins/Hub_remove_ads.lpx",
                        "sha256": "0" * 64,
                        "size": 1,
                    }],
                }, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            manifest = root / "Plugins/manifest.json"
            manifest.write_text(
                json.dumps({
                    "local": [{
                        "file": "Plugins/DragonRead_remove_ads.lpx",
                        "sha256": "0" * 64,
                        "size": 1,
                        "scripts": [{
                            "file": f"Plugins/Scripts/{ps.CAMSCANNER_SCRIPT_NAME}",
                            "sha256": "0" * 64,
                            "size": 1,
                        }],
                    }],
                }, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

            cache = FakeCache({remote: b"console.log('remote');\r\n"})
            summary = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)

            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["removed"], 2)
            self.assertEqual(summary["rewritten_plugins"], 1)
            text = hub_plugin.read_text(encoding="utf-8-sig")
            self.assertIn(
                f"{BASE_URL}/Plugins/Scripts/Hub__keli__helper.js", text
            )
            self.assertNotIn("hub.kelee.one/js", text)
            self.assertTrue(hub_plugin.read_bytes().startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r", hub_plugin.read_bytes())
            self.assertEqual(
                (scripts / "Hub__keli__helper.js").read_bytes(),
                b"console.log('remote');\n",
            )
            self.assertTrue((scripts / ps.CAMSCANNER_SCRIPT_NAME).is_file())
            self.assertFalse((scripts / "Old.v2.js").exists())
            self.assertFalse((scripts / "Old.js").exists())

            hub_row = json.loads(hub_snapshot.read_text(encoding="utf-8"))["plugins"][0]
            payload = hub_plugin.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            self.assertEqual(hub_row["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(hub_row["size"], len(payload))
            local_row = json.loads(manifest.read_text(encoding="utf-8"))["local"][0]
            native_bytes = (root / "Plugins/DragonRead_remove_ads.lpx").read_bytes()
            self.assertEqual(local_row["sha256"], hashlib.sha256(native_bytes).hexdigest())
            script_payload = (
                (scripts / ps.CAMSCANNER_SCRIPT_NAME)
                .read_bytes()
                .replace(b"\r\n", b"\n")
                .replace(b"\r", b"\n")
            )
            self.assertEqual(
                local_row["scripts"][0]["sha256"],
                hashlib.sha256(script_payload).hexdigest(),
            )

            second = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)
            self.assertEqual(second["created"], 0)
            self.assertEqual(second["updated"], 0)
            self.assertEqual(second["removed"], 0)
            self.assertEqual(second["rewritten_plugins"], 0)

    def test_uppercase_script_url_is_localized(self):
        remote = "HTTPS://CDN.EXAMPLE.COM/Tools/Helper.JS"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(root, "Upper_remove_ads.lpx", _plugin_text(remote))
            cache = FakeCache({remote: b"console.log('upper');\n"})
            summary = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)
            text = plugin.read_text(encoding="utf-8")
            self.assertEqual(summary["created"], 1)
            self.assertNotIn(remote, text)
            self.assertIn(
                f"{BASE_URL}/Plugins/Scripts/Upper__keli__Helper.js", text
            )
            self.assertEqual(
                (root / "Plugins/Scripts/Upper__keli__Helper.js").read_text(
                    encoding="utf-8"
                ),
                "console.log('upper');\n",
            )

    def test_keeps_existing_local_copy_when_upstream_is_deleted_or_html(self):
        remote = "https://hub.kelee.one/js/Hub/helper.js"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(root, "Hub_remove_ads.lpx", _plugin_text(remote))
            scripts = root / "Plugins/Scripts"
            scripts.mkdir(parents=True)
            cached = scripts / "Hub__keli__helper.js"
            cached.write_text("console.log('last-known-good');\n", encoding="utf-8")

            summary = ps.sync_plugin_scripts(root, FakeCache({}), base_url=BASE_URL)
            self.assertEqual(summary["kept"], 1)
            self.assertEqual(summary["placeholders"], 0)
            self.assertEqual(cached.read_text(encoding="utf-8"), "console.log('last-known-good');\n")
            self.assertIn(
                f"{BASE_URL}/Plugins/Scripts/Hub__keli__helper.js",
                plugin.read_text(encoding="utf-8"),
            )
            self.assertTrue(any("保留本地副本" in warning for warning in summary["warnings"]))

            html = FakeCache({remote: b"<!DOCTYPE html><html><body>404</body></html>"})
            plugin.write_text(_plugin_text(remote), encoding="utf-8", newline="\n")
            summary = ps.sync_plugin_scripts(root, html, base_url=BASE_URL)
            self.assertEqual(summary["kept"], 1)
            self.assertEqual(cached.read_text(encoding="utf-8"), "console.log('last-known-good');\n")

    def test_writes_placeholder_only_when_no_valid_copy_exists(self):
        remote = "https://hub.kelee.one/js/EasyBike/mobileconfig-gateway.js"
        html = b"<!doctype html><html><body>missing</body></html>"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(root, "EasyBike_remove_ads.lpx", _plugin_text(remote))
            cache = FakeCache({remote: html})
            first = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)
            self.assertEqual(first["placeholders"], 1)
            placeholder = root / "Plugins/Scripts/EasyBike__keli__mobileconfig-gateway.js"
            self.assertTrue(placeholder.is_file())
            self.assertIn("$done({});", placeholder.read_text(encoding="utf-8"))
            self.assertIn(
                f"{BASE_URL}/Plugins/Scripts/EasyBike__keli__mobileconfig-gateway.js",
                plugin.read_text(encoding="utf-8"),
            )

            plugin.write_text(_plugin_text(remote), encoding="utf-8", newline="\n")
            second = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)
            self.assertEqual(second["placeholders"], 0)
            self.assertEqual(second["kept"], 1)
            self.assertIn("$done({});", placeholder.read_text(encoding="utf-8"))

    def test_foreign_raw_github_script_and_resource_urls_are_relocalized(self):
        foreign_js = "https://raw.githubusercontent.com/Other/Repo/main/Plugins/Scripts/helper.js"
        foreign_jq = "https://raw.githubusercontent.com/Other/Repo/main/Plugins/Resources/tab.jq"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                _plugin_text(foreign_js)
                + "\n[Rewrite]\n"
                + f'response if ${{url}} ~= /^https:\\/\\/api\\.example\\.com\\/tab$/i then response.json.jq_file("{foreign_jq}")\n',
            )
            cache = FakeCache({
                foreign_js: b"console.log('helper');\n",
                foreign_jq: b".ad\n",
            })
            summary = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)
            text = plugin.read_text(encoding="utf-8")
            self.assertNotIn("raw.githubusercontent.com/Other/Repo", text)
            self.assertIn(f"{BASE_URL}/Plugins/Scripts/Hub__keli__helper.js", text)
            self.assertIn(f"{BASE_URL}/Plugins/Resources/Hub__keli__tab.jq", text)
            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["resource_created"], 1)

    def test_shared_remote_url_is_downloaded_once_and_rewritten_everywhere(self):
        remote = "https://hub.kelee.one/js/shared/tool.js"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = _write_plugin(root, "Alpha_remove_ads.lpx", _plugin_text(remote))
            second = _write_plugin(root, "Beta_remove_ads.lpx", _plugin_text(remote))
            summary = ps.sync_plugin_scripts(
                root, FakeCache({remote: b"console.log('tool');\n"}), base_url=BASE_URL
            )
            self.assertEqual(summary["created"], 1)
            target = f"{BASE_URL}/Plugins/Scripts/Alpha__keli__tool.js"
            self.assertIn(target, first.read_text(encoding="utf-8"))
            self.assertIn(target, second.read_text(encoding="utf-8"))

    def test_missing_referenced_local_script_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            url = f"{BASE_URL}/Plugins/Scripts/Missing__local__nope.js"
            _write_plugin(root, "Broken_remove_ads.lpx", _plugin_text(url))
            with self.assertRaisesRegex(RuntimeError, "referenced local script missing"):
                ps.sync_plugin_scripts(root, FakeCache({}), base_url=BASE_URL)

    def test_local_script_and_resource_urls_with_query_are_canonicalized(self):
        script_name = "Demo__local__helper.js"
        resource_name = "Demo__local__tab.jq"
        script_url = f"{BASE_URL}/Plugins/Scripts/{script_name}?v=1#frag"
        resource_url = f"{BASE_URL}/Plugins/Resources/{resource_name}?v=2"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            text = (
                _plugin_text(script_url)
                + "\n[Rewrite]\n"
                + f'response if ${{url}} ~= /^https:\\/\\/api\\.example\\.com\\/tab$/i then response.json.jq_file("{resource_url}")\n'
            )
            plugin = _write_plugin(root, "Demo_remove_ads.lpx", text)
            scripts = root / "Plugins/Scripts"
            resources = root / "Plugins/Resources"
            scripts.mkdir(parents=True)
            resources.mkdir(parents=True)
            (scripts / script_name).write_text("console.log('local');\n", encoding="utf-8")
            (resources / resource_name).write_text(".ad | del(.x)\n", encoding="utf-8")

            summary = ps.sync_plugin_scripts(root, FakeCache({}), base_url=BASE_URL)
            output = plugin.read_text(encoding="utf-8")

            self.assertEqual(summary["created"], 0)
            self.assertEqual(summary["removed"], 0)
            self.assertEqual(summary["placeholders"], 0)
            self.assertEqual(summary["resource_removed"], 0)
            self.assertEqual(summary["resource_skipped"], 0)
            self.assertIn(f"{BASE_URL}/Plugins/Scripts/{script_name}", output)
            self.assertIn(f"{BASE_URL}/Plugins/Resources/{resource_name}", output)
            self.assertNotIn("?v=1#frag", output)
            self.assertNotIn("?v=2", output)
            self.assertEqual(sorted(path.name for path in scripts.iterdir()), [script_name])
            self.assertEqual(
                sorted(path.name for path in resources.iterdir()), [resource_name]
            )

    def test_parenthesized_script_url_does_not_create_spurious_local_script(self):
        remote = "https://hub.kelee.one/js/Tools/helper.js"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Demo_remove_ads.lpx",
                _plugin_text(f"({remote})"),
            )
            summary = ps.sync_plugin_scripts(
                root, FakeCache({remote: b"console.log('helper');\n"}), base_url=BASE_URL
            )
            output = plugin.read_text(encoding="utf-8")
            local_url = f"{BASE_URL}/Plugins/Scripts/Demo__keli__helper.js"
            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["removed"], 0)
            self.assertEqual(summary["placeholders"], 0)
            self.assertIn(f"script-path=({local_url}),", output)
            self.assertEqual(
                sorted(path.name for path in (root / "Plugins/Scripts").iterdir()),
                ["Demo__keli__helper.js"],
            )

    def test_angle_bracketed_script_url_is_localized_and_kept(self):
        remote = "https://hub.kelee.one/js/Tools/helper.js"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(root, "Demo_remove_ads.lpx", _plugin_text(f"<{remote}>"))
            summary = ps.sync_plugin_scripts(
                root, FakeCache({remote: b"console.log('helper');\n"}), base_url=BASE_URL
            )
            output = plugin.read_text(encoding="utf-8")
            local_url = f"{BASE_URL}/Plugins/Scripts/Demo__keli__helper.js"
            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["removed"], 0)
            self.assertIn(f"<{local_url}>", output)
            self.assertTrue((root / "Plugins/Scripts/Demo__keli__helper.js").is_file())

    def test_angle_bracketed_relative_script_fragment_is_localized(self):
        source = "https://hub.kelee.one/plugins/Hub_remove_ads.lpx"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                "#!name=Hub\n#!desc=相对脚本\n"
                "[Script]\n"
                "http-response ^https://example\\.com script-path=<js/helper.js#section>, requires-body=true\n",
            )
            (root / "Plugins/hub-manifest.json").write_text(
                json.dumps({
                    "plugins": [{
                        "file": "Plugins/Hub_remove_ads.lpx",
                        "source": source,
                        "sha256": "0" * 64,
                        "size": 1,
                    }],
                }, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            remote = "https://hub.kelee.one/plugins/js/helper.js"
            summary = ps.sync_plugin_scripts(
                root, FakeCache({remote: b"console.log('helper');\n"}), base_url=BASE_URL
            )
            output = plugin.read_text(encoding="utf-8-sig")
            local_url = f"{BASE_URL}/Plugins/Scripts/Hub__keli__helper.js"
            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["removed"], 0)
            self.assertIn(f"script-path={local_url},", output)
            self.assertNotIn("script-path=<js/helper.js", output)
            self.assertNotIn("#section", output)

    def test_quoted_relative_script_path_is_localized(self):
        source = "https://hub.kelee.one/plugins/Hub_remove_ads.lpx"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                "#!name=Hub\n#!desc=相对脚本\n"
                "[Script]\n"
                'http-response ^https://example\\.com script-path="js/helper.js?v=2#section", requires-body=true\n',
            )
            (root / "Plugins/hub-manifest.json").write_text(
                json.dumps({
                    "plugins": [{
                        "file": "Plugins/Hub_remove_ads.lpx",
                        "source": source,
                        "sha256": "0" * 64,
                        "size": 1,
                    }],
                }, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            remote = "https://hub.kelee.one/plugins/js/helper.js"
            summary = ps.sync_plugin_scripts(
                root, FakeCache({remote: b"console.log('helper');\n"}), base_url=BASE_URL
            )
            output = plugin.read_text(encoding="utf-8-sig")
            local_url = f"{BASE_URL}/Plugins/Scripts/Hub__keli__helper.js"
            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["removed"], 0)
            self.assertIn(f"script-path={local_url},", output)
            self.assertNotIn("script-path=\"js/helper.js", output)
            self.assertNotIn("#section", output)

    def test_angle_bracketed_relative_script_is_localized(self):
        source = "https://hub.kelee.one/plugins/Hub_remove_ads.lpx"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                "#!name=Hub\n#!desc=相对脚本\n"
                "[Script]\n"
                "http-response ^https://example\\.com script-path=<js/helper.js?v=2>, requires-body=true\n",
            )
            (root / "Plugins/hub-manifest.json").write_text(
                json.dumps({
                    "plugins": [{
                        "file": "Plugins/Hub_remove_ads.lpx",
                        "source": source,
                        "sha256": "0" * 64,
                        "size": 1,
                    }],
                }, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            remote = "https://hub.kelee.one/plugins/js/helper.js"
            summary = ps.sync_plugin_scripts(
                root, FakeCache({remote: b"console.log('helper');\n"}), base_url=BASE_URL
            )
            output = plugin.read_text(encoding="utf-8-sig")
            local_url = f"{BASE_URL}/Plugins/Scripts/Hub__keli__helper.js"
            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["removed"], 0)
            self.assertIn(f"script-path={local_url},", output)
            self.assertNotIn("script-path=<js/helper.js", output)
            self.assertTrue((root / "Plugins/Scripts/Hub__keli__helper.js").is_file())

    def test_mirrors_jq_and_mock_resources_and_cleans_stale_files(self):
        remote = "https://hub.kelee.one/js/Hub/helper.v2.js"
        jq_url = "https://hub.kelee.one/jq/Hub/tab_Hub_remove_ads.jq"
        mock_url = "https://hub.kelee.one/mock/Hub/body.txt"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            text = (
                _plugin_text(remote)
                + "\n[Rewrite]\n"
                + f'response if ${{url}} ~= /^https:\\/\\/api\\.example\\.com\\/tab$/i then response.json.jq_file("{jq_url}")\n'
                + f'response if ${{url}} ~= /^https:\\/\\/api\\.example\\.com\\/body$/i then mock_file("text", "{mock_url}", 200)\n'
            )
            plugin = _write_plugin(root, "Hub_remove_ads.lpx", text)
            resources = root / "Plugins/Resources"
            resources.mkdir(parents=True)
            (resources / "Old.jq").write_text(".ad | del(.x)\n", encoding="utf-8")
            (resources / "Keep__keli__unused.jq").write_text(".\n", encoding="utf-8")
            manifest = root / "Plugins/manifest.json"
            manifest.write_text(
                json.dumps({
                    "merged": [{
                        "file": "Plugins/Hub_remove_ads.lpx",
                        "sha256": "0" * 64,
                        "size": 1,
                        "resources": [{
                            "file": "Plugins/Resources/Hub__keli__tab_Hub_remove_ads.jq",
                            "sha256": "0" * 64,
                            "size": 1,
                        }],
                    }],
                }, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

            cache = FakeCache({
                remote: b"console.log('helper');\r\n",
                jq_url: b".ad | del(.x)\r\n",
                mock_url: b"{\"ok\": true}\r\n",
            })
            summary = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)

            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["resource_created"], 2)
            self.assertEqual(summary["resource_removed"], 2)
            self.assertEqual(summary["resource_refs"], 2)
            output = plugin.read_text(encoding="utf-8")
            jq_name = "Hub__keli__tab_Hub_remove_ads.jq"
            mock_name = "Hub__keli__body.txt"
            self.assertIn(f"{BASE_URL}/Plugins/Resources/{jq_name}", output)
            self.assertIn(f"{BASE_URL}/Plugins/Resources/{mock_name}", output)
            self.assertNotIn(jq_url, output)
            self.assertNotIn(mock_url, output)
            self.assertEqual(
                (resources / jq_name).read_bytes(), b".ad | del(.x)\n"
            )
            self.assertEqual(
                (resources / mock_name).read_bytes(), b"{\"ok\": true}\n"
            )
            self.assertFalse((resources / "Old.jq").exists())
            self.assertFalse((resources / "Keep__keli__unused.jq").exists())

            row = json.loads(manifest.read_text(encoding="utf-8"))["merged"][0]
            jq_payload = (resources / jq_name).read_bytes()
            self.assertEqual(
                row["resources"][0]["sha256"], hashlib.sha256(jq_payload).hexdigest()
            )
            self.assertEqual(row["resources"][0]["size"], len(jq_payload))

            second = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)
            self.assertEqual(second["resource_created"], 0)
            self.assertEqual(second["resource_updated"], 0)
            self.assertEqual(second["resource_refs"], 2)
            self.assertEqual(second["resource_removed"], 0)
            self.assertEqual(second["rewritten_plugins"], 0)

    def test_argument_and_rule_urls_are_not_localized_as_scripts(self):
        remote = "https://up.example.com/main.js"
        local_script = f"{BASE_URL}/Plugins/Scripts/Old__local__unused.js"
        local_resource = f"{BASE_URL}/Plugins/Resources/Old__local__unused.jq"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                "#!name=Hub\n"
                "[Argument]\n"
                "quick = switch,true,desc=教程 https://docs.example.com/help.js\n"
                f'resource = switch,true,desc=jq_file("{local_resource}") {local_script}\n'
                "[Rule]\n"
                "http-request https://rules.example.com/app.js reject\n"
                "[Script]\n"
                f"http-response ^https://example\\.com script-path={remote}, requires-body=true\n",
            )
            scripts = root / "Plugins/Scripts"
            scripts.mkdir(parents=True)
            (scripts / "Old__local__unused.js").write_text("unused\n", encoding="utf-8")
            resources = root / "Plugins/Resources"
            resources.mkdir(parents=True)
            (resources / "Old__local__unused.jq").write_text(".\n", encoding="utf-8")
            cache = FakeCache({remote: b"console.log('main');\n"})
            summary = ps.sync_plugin_scripts(root, cache, base_url=BASE_URL)
            output = plugin.read_text(encoding="utf-8")
            self.assertIn("desc=教程 https://docs.example.com/help.js", output)
            self.assertIn("http-request https://rules.example.com/app.js reject", output)
            self.assertIn(local_script, output)
            self.assertIn(local_resource, output)
            self.assertIn(
                f"{BASE_URL}/Plugins/Scripts/Hub__keli__main.js", output
            )
            self.assertNotIn("https://docs.example.com/help.js", cache.files)
            self.assertEqual(summary["referenced"], 1)
            self.assertEqual(summary["removed"], 1)
            self.assertEqual(summary["resource_refs"], 0)
            self.assertEqual(summary["resource_removed"], 1)
            self.assertEqual(
                sorted(path.name for path in scripts.glob("*")),
                ["Hub__keli__main.js"],
            )
            self.assertEqual(list(resources.glob("*")), [])

    def test_resource_rewrite_does_not_corrupt_longer_url_prefixes(self):
        jq_url = "https://hub.kelee.one/jq/Hub/tab.json"
        longer_url = f"{jq_url}?v=1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                "#!name=Hub\n[Rewrite]\n"
                f"http-request {longer_url} reject\n"
                f'response if ${{url}} ~= /^https:\\/\\/api\\.example\\.com\\/tab$/i then response.json.jq_file("{jq_url}")\n',
            )
            ps.sync_plugin_scripts(
                root, FakeCache({jq_url: b".\n"}), base_url=BASE_URL
            )
            output = plugin.read_text(encoding="utf-8")
            self.assertIn(f"http-request {longer_url} reject", output)
            self.assertIn(
                f'{BASE_URL}/Plugins/Resources/Hub__keli__tab.json"', output
            )

    def test_resource_fallback_keeps_local_copy_or_upstream_url(self):
        jq_url = "https://hub.kelee.one/jq/Hub/missing.jq"
        kept_name = "Hub__keli__missing.jq"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                "#!name=Hub\n[Rewrite]\n"
                f'response if ${{url}} ~= /^https:\\/\\/api\\.example\\.com\\/tab$/i then response.json.jq_file("{jq_url}")\n',
            )
            resources = root / "Plugins/Resources"
            resources.mkdir(parents=True)
            (resources / kept_name).write_text(".ad\n", encoding="utf-8")

            first = ps.sync_plugin_scripts(root, FakeCache({}), base_url=BASE_URL)
            self.assertEqual(first["resource_kept"], 1)
            self.assertEqual(first["resource_skipped"], 0)
            self.assertIn(
                f"{BASE_URL}/Plugins/Resources/{kept_name}",
                plugin.read_text(encoding="utf-8"),
            )
            self.assertEqual((resources / kept_name).read_text(encoding="utf-8"), ".ad\n")
            self.assertTrue(any("保留本地副本" in warning for warning in first["warnings"]))

            # If no local copy exists, leave the upstream URL untouched instead of
            # writing a placeholder that would corrupt jq/mock behavior.
            other_url = "https://hub.kelee.one/jq/Hub/other.jq"
            plugin.write_text(
                "#!name=Hub\n[Rewrite]\n"
                f'response if ${{url}} ~= /^https:\\/\\/api\\.example\\.com\\/tab$/i then response.json.jq_file("{other_url}")\n',
                encoding="utf-8",
                newline="\n",
            )
            second = ps.sync_plugin_scripts(root, FakeCache({}), base_url=BASE_URL)
            self.assertEqual(second["resource_kept"], 0)
            self.assertEqual(second["resource_skipped"], 1)
            self.assertIn(other_url, plugin.read_text(encoding="utf-8"))
            self.assertFalse((resources / "Hub__keli__other.jq").exists())
            self.assertTrue(any("保留上游地址" in warning for warning in second["warnings"]))

    def test_refresh_plugin_manifests_updates_resources_and_merge_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(root, "Demo_remove_ads.lpx", "#!name=Demo\n")
            script = root / "Plugins/Scripts/Demo__local__x.js"
            script.parent.mkdir(parents=True)
            script.write_text(
                'VERSION = "v2";\nbody();\n', encoding="utf-8", newline="\n"
            )
            resource = root / "Plugins/Resources/Demo__local__a.jq"
            resource.parent.mkdir(parents=True)
            resource.write_text(".a\n", encoding="utf-8", newline="\n")
            manifest = root / "Plugins/manifest.json"
            manifest.write_text(
                json.dumps({
                    "merged": [{
                        "file": "Plugins/Demo_remove_ads.lpx",
                        "sha256": "0" * 64,
                        "size": 1,
                        "scripts": [{
                            "file": "Plugins/Scripts/Demo__local__x.js",
                            "version": "v1",
                            "body_sha256": "0" * 64,
                            "sha256": "0" * 64,
                            "size": 1,
                        }],
                        "resources": [{
                            "file": "Plugins/Resources/Demo__local__a.jq",
                            "sha256": "0" * 64,
                            "size": 1,
                        }],
                    }],
                }, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            report = root / "Plugins/merge-report.json"
            report.write_text(
                json.dumps({
                    "apps": {
                        "Demo_remove_ads.lpx": {
                            "sha256": "0" * 64,
                            "size": 1,
                            "scripts": [{
                                "file": "Plugins/Scripts/Demo__local__x.js",
                                "sha256": "0" * 64,
                                "size": 1,
                            }],
                            "resources": [{
                                "file": "Plugins/Resources/Demo__local__a.jq",
                                "sha256": "0" * 64,
                                "size": 1,
                            }],
                        }
                    }
                }, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

            self.assertTrue(ps.refresh_plugin_manifests(root))
            row = json.loads(manifest.read_text(encoding="utf-8"))["merged"][0]
            app = json.loads(report.read_text(encoding="utf-8"))["apps"]["Demo_remove_ads.lpx"]
            for rel, entry in (
                (plugin, row),
                (script, row["scripts"][0]),
                (resource, row["resources"][0]),
                (plugin, app),
                (script, app["scripts"][0]),
                (resource, app["resources"][0]),
            ):
                payload = rel.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                self.assertEqual(entry["sha256"], hashlib.sha256(payload).hexdigest(), rel)
                self.assertEqual(entry["size"], len(payload), rel)
            expected_body = hashlib.sha256(b"body();\n").hexdigest()
            for entry in (row["scripts"][0], app["scripts"][0]):
                self.assertEqual(entry["version"], "v2")
                self.assertEqual(entry["body_sha256"], expected_body)
            self.assertFalse(ps.refresh_plugin_manifests(root))

    def test_refresh_plugin_manifests_ignores_merge_report_paths_outside_plugins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Plugins").mkdir()
            outside = root / "outside.lpx"
            outside.write_text("#!name=Outside\n", encoding="utf-8")
            report = root / "Plugins/merge-report.json"
            report.write_text(
                json.dumps({
                    "apps": {
                        "../outside.lpx": {
                            "sha256": "0" * 64,
                            "size": 1,
                        }
                    }
                }, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

            self.assertFalse(ps.refresh_plugin_manifests(root))
            row = json.loads(report.read_text(encoding="utf-8"))["apps"]["../outside.lpx"]
            self.assertEqual(row["sha256"], "0" * 64)
            self.assertEqual(row["size"], 1)

    def test_missing_referenced_local_resource_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            url = f"{BASE_URL}/Plugins/Resources/Missing__local__nope.jq"
            _write_plugin(
                root,
                "Broken_remove_ads.lpx",
                "#!name=Broken\n[Rewrite]\n"
                f'response if ${{url}} ~= /^https:\\/\\/api\\.example\\.com\\/x$/i then response.json.jq_file("{url}")\n',
            )
            with self.assertRaisesRegex(RuntimeError, "referenced local resource missing"):
                ps.sync_plugin_scripts(root, FakeCache({}), base_url=BASE_URL)

    def test_skips_files_outside_plugin_dir_in_manifest_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                _plugin_text(f"{BASE_URL}/Plugins/Scripts/Hub__local__x.js"),
            )
            scripts = root / "Plugins/Scripts"
            scripts.mkdir(parents=True)
            (scripts / "Hub__local__x.js").write_text("x();\n", encoding="utf-8")
            outside = root / "outside.lpx"
            outside.write_text("#!name=Outside\n", encoding="utf-8")
            snapshot = root / "Plugins/hub-manifest.json"
            snapshot.write_text(
                json.dumps({"plugins": [
                    {"file": "outside.lpx", "sha256": "old", "size": 1},
                    {"file": "Plugins/Hub_remove_ads.lpx", "sha256": "old", "size": 1},
                ]}, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            ps.sync_plugin_scripts(root, FakeCache({}), base_url=BASE_URL)
            rows = json.loads(snapshot.read_text(encoding="utf-8"))["plugins"]
            self.assertEqual(rows[0]["sha256"], "old")
            payload = plugin.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            self.assertEqual(rows[1]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_hub_manifest_source_localizes_relative_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = "https://hub.kelee.one/plugins/Hub_remove_ads.lpx"
            plugin = _write_plugin(
                root,
                "Hub_remove_ads.lpx",
                "#!name=Hub\n#!desc=相对资源\n"
                "[Script]\n"
                "http-response ^https://example\\.com script-path=js/helper.js, requires-body=true\n"
                "[Rewrite]\n"
                'response if ${url} ~= /^https:\\/\\/api\\.example\\.com\\/x$/i then response.json.jq_file("jq/local.jq")\n',
            )
            (root / "Plugins/hub-manifest.json").write_text(
                json.dumps({
                    "plugins": [{
                        "file": "Plugins/Hub_remove_ads.lpx",
                        "source": source,
                        "sha256": "0" * 64,
                        "size": 1,
                    }],
                }, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            script_url = "https://hub.kelee.one/plugins/js/helper.js"
            jq_url = "https://hub.kelee.one/plugins/jq/local.jq"
            summary = ps.sync_plugin_scripts(
                root,
                FakeCache({
                    script_url: b"console.log('relative');\r\n",
                    jq_url: b'{"ok":true}\r\n',
                }),
                base_url=BASE_URL,
            )
            self.assertEqual(summary["created"], 1)
            self.assertEqual(summary["resource_created"], 1)
            self.assertEqual(summary["rewritten_plugins"], 1)
            text = plugin.read_text(encoding="utf-8-sig")
            self.assertIn(
                f"script-path={BASE_URL}/Plugins/Scripts/Hub__keli__helper.js", text
            )
            self.assertNotIn("script-path=js/helper.js", text)
            self.assertIn(
                f"{BASE_URL}/Plugins/Resources/Hub__keli__local.jq", text
            )
            self.assertNotIn('jq_file("jq/local.jq")', text)
            self.assertEqual(
                (root / "Plugins/Scripts/Hub__keli__helper.js").read_bytes(),
                b"console.log('relative');\n",
            )
            self.assertEqual(
                (root / "Plugins/Resources/Hub__keli__local.jq").read_bytes(),
                b'{"ok":true}\n',
            )


class RepoLocalScriptInvariantTests(unittest.TestCase):
    def test_no_backup_directory_or_legacy_backup_module(self):
        scripts_dir = REPO_ROOT / "Plugins/Scripts"
        self.assertFalse((scripts_dir / "Backup").exists())
        self.assertFalse((REPO_ROOT / "Sources/Core/plugin_backup.py").exists())
        self.assertFalse((REPO_ROOT / "Sources/Tests/test_plugin_backup.py").exists())
        for path in scripts_dir.iterdir():
            self.assertTrue(path.is_file(), f"unexpected entry in Scripts: {path.name}")
            self.assertTrue(path.suffix == ".js", f"non-JS entry in Scripts: {path.name}")

    def test_every_script_has_unified_unversioned_name(self):
        scripts_dir = REPO_ROOT / "Plugins/Scripts"
        names = sorted(path.name for path in scripts_dir.iterdir() if path.is_file())
        self.assertTrue(names)
        for name in names:
            self.assertRegex(name, ps.UNIFIED_SCRIPT_NAME_RE)
            self.assertNotRegex(name[:-3], r"\.v\d+(?:\.\d+)*$")
        self.assertEqual(len({name.casefold() for name in names}), len(names))

    def test_all_plugins_reference_existing_local_scripts_only(self):
        base = f"{BASE_URL}/Plugins/Scripts/"
        scripts_dir = REPO_ROOT / "Plugins/Scripts"
        referenced: set[str] = set()
        for path in sorted((REPO_ROOT / "Plugins").glob("*.lpx")):
            text = path.read_text(encoding="utf-8-sig")
            urls = ps.JS_URL_RE.findall(text)
            for url in urls:
                self.assertTrue(
                    url.startswith(base),
                    f"{path.name} references non-local script: {url}",
                )
                name = url[len(base):]
                self.assertTrue(
                    (scripts_dir / name).is_file(),
                    f"{path.name} references missing script: {name}",
                )
                referenced.add(name)
        on_disk = {
            path.name
            for path in scripts_dir.iterdir()
            if path.is_file() and path.suffix == ".js"
        }
        self.assertEqual(referenced, on_disk)

    def test_all_hub_snapshot_hashes_match_localized_files(self):
        snapshot = json.loads(
            (REPO_ROOT / "Plugins/hub-manifest.json").read_text(encoding="utf-8")
        )
        for row in snapshot["plugins"]:
            path = REPO_ROOT / row["file"]
            self.assertTrue(path.is_file(), row["file"])
            payload = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            self.assertEqual(row["sha256"], hashlib.sha256(payload).hexdigest(), row["file"])
            self.assertEqual(row["size"], len(payload), row["file"])

    def test_all_plugins_reference_existing_local_resources_only(self):
        base = f"{BASE_URL}/Plugins/Resources/"
        resource_dir = REPO_ROOT / "Plugins/Resources"
        referenced: set[str] = set()
        for path in sorted((REPO_ROOT / "Plugins").glob("*.lpx")):
            text = path.read_text(encoding="utf-8-sig")
            for url in ps.find_resource_urls(text):
                self.assertTrue(
                    url.startswith(base),
                    f"{path.name} references non-local resource: {url}",
                )
                name = url[len(base):]
                self.assertTrue(
                    (resource_dir / name).is_file(),
                    f"{path.name} references missing resource: {name}",
                )
                self.assertRegex(name, ps.UNIFIED_RESOURCE_NAME_RE)
                self.assertNotRegex(name.rsplit(".", 1)[0], r"\.v\d+(?:\.\d+)*$")
                referenced.add(name)
        on_disk = (
            {path.name for path in resource_dir.iterdir() if path.is_file()}
            if resource_dir.is_dir()
            else set()
        )
        self.assertEqual(referenced, on_disk)


if __name__ == "__main__":
    unittest.main()
