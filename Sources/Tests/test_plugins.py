import json
import tempfile
import unittest
from pathlib import Path

from Sources.Core.plugins import HUB_URL, LOCAL_PLUGINS, local_plugin_rows, mirror_hub


class _Result:
    def __init__(self, data: bytes):
        self.data = data


class _Cache:
    workers = 1

    def fetch(self, url: str) -> _Result:
        if url == HUB_URL:
            return _Result(json.dumps({
                "lists": [{"name": "Test", "url": "https://example.com/test.lpx"}],
                "notice": [],
                "banners": [],
            }).encode())
        return _Result(b"#!name=Test\n")


class PluginMirrorTests(unittest.TestCase):
    def test_hub_prune_keeps_local_plugins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "Plugins"
            out.mkdir()
            for name in LOCAL_PLUGINS:
                (out / name).write_text("#!name=Local\n", encoding="utf-8")
            (out / "stale.lpx").write_text("#!name=Stale\n", encoding="utf-8")

            mirror_hub(root, _Cache())

            for name in LOCAL_PLUGINS:
                self.assertTrue((out / name).exists(), name)
            self.assertFalse((out / "stale.lpx").exists())
            self.assertTrue((out / "test.lpx").exists())

    def test_local_plugin_rows_describe_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            scripts = plugins / "Scripts"
            scripts.mkdir(parents=True)
            (scripts / "CamScanner.js").write_text("console.log('test');\n", encoding="utf-8")
            (plugins / "CamScanner_unlock.lpx").write_text(
                "#!name=扫描全能王会员\n"
                "#!desc=test\n"
                "#!tag=功能增强\n"
                "#!icon=https://example.com/CamScanner.png\n"
                "#!date=2026-12-12 11:11:28\n\n"
                "[Script]\n"
                "http-response ^https://example\\.com script-path=Plugins/Scripts/CamScanner.js\n",
                encoding="utf-8",
            )

            rows = local_plugin_rows(root)

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["name"], "扫描全能王会员")
            self.assertEqual(rows[0]["file"], "Plugins/CamScanner_unlock.lpx")
            self.assertEqual(rows[0]["scripts"][0]["file"], "Plugins/Scripts/CamScanner.js")
            self.assertEqual(rows[0]["source"], "local")


if __name__ == "__main__":
    unittest.main()
