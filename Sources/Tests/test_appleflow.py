import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from Sources.Core import appleflow
from Sources.Core.appleflow import (
    DEFAULT_BASE_URL,
    ICON_PATH,
    PLUGIN_FILE,
    PLUGIN_URL,
    build_appleflow,
    build_appleflow_mirror,
    convert_sgmodule,
)
from Sources.Core.plugins import main as plugins_main

REPO_ROOT = Path(__file__).resolve().parents[2]
HEADER_KEYS = [
    "name", "desc", "openUrl", "author", "tag", "system",
    "system_version", "loon_version", "homepage", "icon", "date",
]
SGMODULE = """#!name=Test Flow
#!desc=Test description
#!author=Kianuni[https://github.com/Kianuni/AppleFlow]
#!homepage=https://kianuni.github.io/AppleFlow/
#!category= AppleFlow
#!version=1.0.5
#!arguments=Policy:PROXY
#!arguments-desc=Policy：填写支持 UDP/QUIC 的低延迟美国策略组

[Rule]
# 1. Siri
DOMAIN-SUFFIX,guzzoni.apple.com,{{{Policy}}}
DOMAIN,api-siri-prod.apple.com,{{{ Policy }}}
DOMAIN-SUFFIX,openai.com,PROXY
"""
EXPECTED = """#!name=Test Flow
#!desc=Test description
#!openUrl=https://kianuni.github.io/AppleFlow/
#!author=Kianuni[https://github.com/Kianuni/AppleFlow]
#!tag=功能增强
#!system=iOS, iPadOS, macOS
#!system_version=
#!loon_version=3.5.1(998)
#!homepage=https://kianuni.github.io/AppleFlow/
#!icon=https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main/Icons/App/AppleFlow.png
#!date=2026-12-26 10:00:00

[Rule]
# 1. Siri
DOMAIN-SUFFIX,guzzoni.apple.com,PROXY
DOMAIN,api-siri-prod.apple.com,PROXY
DOMAIN-SUFFIX,openai.com,PROXY
"""


class _Cache:
    def __init__(self, data=b"", stale=False):
        self.data = data
        self.stale = stale

    def fetch(self, url):
        self.last_url = url
        return SimpleNamespace(data=self.data, stale=self.stale)


class AppleFlowConvertTests(unittest.TestCase):
    def test_convert_header_order_format_and_policy_placeholder(self):
        text = convert_sgmodule(SGMODULE, date="2026-12-26 10:00:00")
        self.assertEqual(text, EXPECTED)
        header = [line.split("=", 1)[0][2:] for line in text.splitlines() if line.startswith("#!")]
        self.assertEqual(header, HEADER_KEYS)
        self.assertNotIn("{{{", text)

    def test_convert_merges_duplicate_rule_sections(self):
        text = convert_sgmodule(
            SGMODULE + "\n[Rule]\nIP-CIDR,1.2.3.4/32,{{{ Policy }}},no-resolve\n",
            date="2026-12-26 10:00:00",
        )
        self.assertEqual(text.count("[Rule]"), 1)
        self.assertIn("DOMAIN-SUFFIX,guzzoni.apple.com,PROXY\n", text)
        self.assertIn("IP-CIDR,1.2.3.4/32,PROXY,no-resolve\n", text)

    def test_icon_url_follows_base_url(self):
        text = convert_sgmodule(
            SGMODULE, date="x", base_url="https://example.com/fork/"
        )
        self.assertIn(
            "#!icon=https://example.com/fork/Icons/App/AppleFlow.png\n", text
        )

    def test_unknown_bare_author_falls_back_to_hub_link(self):
        text = convert_sgmodule(
            SGMODULE.replace(
                "#!author=Kianuni[https://github.com/Kianuni/AppleFlow]",
                "#!author=UnknownAuthor",
            ),
            date="2026-12-26 10:00:00",
        )
        self.assertIn("#!author=UnknownAuthor[https://hub.kelee.one]\n", text)

    def test_convert_requires_name_desc_and_rule_section(self):
        with self.assertRaisesRegex(ValueError, "name"):
            convert_sgmodule(SGMODULE.replace("#!name=Test Flow\n", ""), date="x")
        with self.assertRaisesRegex(ValueError, "desc"):
            convert_sgmodule(SGMODULE.replace("#!desc=Test description\n", ""), date="x")
        with self.assertRaisesRegex(ValueError, r"\[Rule\] section missing"):
            convert_sgmodule("#!name=A\n#!desc=B\n", date="x")

    def test_convert_rejects_unknown_section_placeholder_and_bad_rule(self):
        with self.assertRaisesRegex(ValueError, r"unsupported section \[MITM\]"):
            convert_sgmodule(SGMODULE + "\n[MITM]\nhostname = a.com\n", date="x")
        with self.assertRaisesRegex(ValueError, "unsupported placeholder"):
            convert_sgmodule(
                SGMODULE.replace("{{{Policy}}}", "{{{Other}}}"), date="x"
            )
        with self.assertRaisesRegex(ValueError, "invalid rule"):
            convert_sgmodule(SGMODULE + "DOMAIN,only-two-parts\n", date="x")

    def test_build_is_idempotent_and_keeps_date(self):
        first = build_appleflow(SGMODULE, date="2026-12-26 10:00:00")
        self.assertTrue(first.changed)
        self.assertEqual(first.date, "2026-12-26 10:00:00")
        second = build_appleflow(
            SGMODULE,
            local_plugin=first.plugin.decode(),
            date="2027-01-01 00:00:00",
        )
        self.assertFalse(second.changed)
        self.assertEqual(second.plugin, first.plugin)
        self.assertEqual(second.date, "2026-12-26 10:00:00")

        lone_cr = build_appleflow(
            SGMODULE,
            local_plugin=first.plugin.decode().replace("\n", "\r"),
            date="2027-01-01 00:00:00",
        )
        self.assertFalse(lone_cr.changed)
        self.assertEqual(lone_cr.plugin, first.plugin)
        self.assertEqual(lone_cr.date, "2026-12-26 10:00:00")

    def test_build_updates_date_when_upstream_changes(self):
        first = build_appleflow(SGMODULE, date="2026-12-26 10:00:00")
        changed = build_appleflow(
            SGMODULE.replace("Test description", "New description"),
            local_plugin=first.plugin.decode(),
            date="2027-01-01 00:00:00",
        )
        self.assertTrue(changed.changed)
        self.assertEqual(changed.date, "2027-01-01 00:00:00")
        self.assertIn("#!date=2027-01-01 00:00:00", changed.plugin.decode())

    def test_build_appleflow_mirror_writes_plugin_and_row(self):
        cache = _Cache(SGMODULE.encode())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.object(
                appleflow, "now_beijing", return_value="2026-12-26 10:00:00"
            ):
                row = build_appleflow_mirror(root, cache)
            self.assertEqual(cache.last_url, PLUGIN_URL)
            plugin_path = root / PLUGIN_FILE
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), EXPECTED)
            self.assertEqual(row["name"], "AppleFlow")
            self.assertEqual(row["plugin"], PLUGIN_FILE)
            self.assertEqual(row["plugin_source"], PLUGIN_URL)
            self.assertEqual(row["date"], "2026-12-26 10:00:00")
            self.assertTrue(row["changed"])
            self.assertEqual(row["sha256"], hashlib.sha256(EXPECTED.encode()).hexdigest())
            self.assertEqual(row["size"], len(EXPECTED.encode()))
            self.assertEqual(row["scripts"], [])

            with mock.patch.object(
                appleflow, "now_beijing", return_value="2027-01-01 00:00:00"
            ):
                again = build_appleflow_mirror(root, _Cache(SGMODULE.encode()))
            self.assertFalse(again["changed"])
            self.assertEqual(again["date"], "2026-12-26 10:00:00")

    def test_build_appleflow_mirror_rebuilds_corrupt_local_plugin(self):
        cache = _Cache(SGMODULE.encode())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_path = root / PLUGIN_FILE
            plugin_path.parent.mkdir(parents=True)
            plugin_path.write_bytes(b"\xff\xfe")
            with mock.patch.object(
                appleflow, "now_beijing", return_value="2026-12-26 10:00:00"
            ):
                row = build_appleflow_mirror(root, cache)
            self.assertTrue(row["changed"])
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), EXPECTED)

    def test_build_appleflow_mirror_rejects_stale_or_non_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(RuntimeError, "stale"):
                build_appleflow_mirror(root, _Cache(SGMODULE.encode(), stale=True))
            with self.assertRaisesRegex(RuntimeError, "not UTF-8"):
                build_appleflow_mirror(root, _Cache(b"#!name=\xff\n"))
            self.assertFalse((root / PLUGIN_FILE).exists())


class AppleFlowCliTests(unittest.TestCase):
    def _run(self, root, cache):
        with mock.patch("Sources.Core.plugins.HttpCache", return_value=cache):
            return plugins_main([
                "--root", str(root),
                "--skip-hub", "--skip-jdpure",
            ])

    def test_cli_builds_appleflow_and_preserves_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            plugin_dir.mkdir(parents=True)
            previous = {"hub_manifest": "Plugins/hub-manifest.json", "local": []}
            (plugin_dir / "manifest.json").write_text(
                json.dumps(previous), encoding="utf-8"
            )
            with mock.patch.object(
                appleflow, "now_beijing", return_value="2026-12-26 10:00:00"
            ):
                code = self._run(root, _Cache(SGMODULE.encode()))
            self.assertEqual(code, 0)
            manifest = json.loads(
                (plugin_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["appleflow"]["date"], "2026-12-26 10:00:00")
            saved = manifest["appleflow"]
            self.assertTrue((root / PLUGIN_FILE).exists())

            code = self._run(root, _Cache(b"#!name=\xff\n"))
            self.assertEqual(code, 0)
            manifest = json.loads(
                (plugin_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["appleflow"], saved)
            self.assertIn("not UTF-8", manifest["appleflow_error"])
            self.assertEqual(
                (root / PLUGIN_FILE).read_text(encoding="utf-8"), EXPECTED
            )

    def test_cli_skip_appleflow_keeps_previous_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            plugin_dir.mkdir(parents=True)
            row = {"name": "AppleFlow", "date": "2026-12-20 00:00:00"}
            (plugin_dir / "manifest.json").write_text(
                json.dumps({
                    "hub_manifest": "Plugins/hub-manifest.json",
                    "appleflow": row,
                    "local": [],
                }),
                encoding="utf-8",
            )
            with mock.patch("Sources.Core.plugins.HttpCache") as cls:
                code = plugins_main([
                    "--root", str(root), "--skip-hub", "--skip-jdpure",
                    "--skip-appleflow",
                ])
            self.assertEqual(code, 0)
            cls.assert_not_called()
            manifest = json.loads(
                (plugin_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["appleflow"], row)
            self.assertNotIn("appleflow_error", manifest)


class RepoAppleFlowTests(unittest.TestCase):
    def test_repo_plugin_and_manifest_are_consistent(self):
        plugin = REPO_ROOT / PLUGIN_FILE
        raw = plugin.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        text = raw.decode("utf-8")
        header_lines = [line for line in text.splitlines() if line.startswith("#!")]
        self.assertEqual([line.split("=", 1)[0][2:] for line in header_lines], HEADER_KEYS)
        self.assertIn("#!author=Kianuni[https://github.com/Kianuni/AppleFlow]", header_lines)
        self.assertNotIn("{{{", text)
        self.assertIn("[Rule]\n", text)
        rules = [
            line for line in text.split("[Rule]", 1)[1].splitlines()
            if line and not line.startswith("#")
        ]
        self.assertGreaterEqual(len(rules), 50)
        self.assertTrue(all(line.endswith(",PROXY") for line in rules))

        manifest = json.loads(
            (REPO_ROOT / "Plugins" / "manifest.json").read_text(encoding="utf-8")
        )
        row = manifest["appleflow"]
        self.assertEqual(row["plugin"], PLUGIN_FILE)
        self.assertEqual(row["plugin_source"], PLUGIN_URL)
        self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(row["size"], len(raw))
        header = dict(
            line[2:].split("=", 1) for line in header_lines
        )
        self.assertEqual(header["date"], row["date"])
        self.assertEqual(
            header["icon"], f"{DEFAULT_BASE_URL}/{ICON_PATH}"
        )
        self.assertEqual(row["scripts"], [])

        icon = REPO_ROOT / ICON_PATH
        raw_icon = icon.read_bytes()
        self.assertEqual(raw_icon[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(int.from_bytes(raw_icon[16:20], "big"), 512)
        self.assertEqual(int.from_bytes(raw_icon[20:24], "big"), 512)


if __name__ == "__main__":
    unittest.main()
