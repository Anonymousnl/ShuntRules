import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from Sources.Core import plugins as plugins_module
from Sources.Core import taobao

TEMPLATE = """#!name=淘宝去广告
#!desc=过滤淘宝开屏广告
#!author=RuCu6[https://github.com/RuCu6]
#!loon_version=3.5.1(998)
#!date=2026-10-02 13:57:49

[Rule]
DOMAIN, adashx.m.taobao.com, REJECT
DOMAIN, ossgw.alicdn.com, REJECT
DOMAIN, hudong.alicdn.com, REJECT

[Rewrite]
request if ${url} ~= /splash/i then reject_dict(200)

[Script]
response if ${url} ~= /^https:\\/\\/poplayer\\.template\\.alibaba\\.com\\/\\w+\\.json/i then script("https://kelee.one/Taobao.js") with tag="移除淘宝开屏广告", requires_body=true

[MitM]
hostname=acs.m.taobao.com, poplayer.template.alibaba.com
"""

UPSTREAM = """#!name = 淘宝去广告
#!author = 杏九

[Argument]
flag = switch,true,tag=开关,desc=说明

[Rule]
DOMAIN,ossgw.alicdn.com,DIRECT
DOMAIN,adashx.m.taobao.com,REJECT
DOMAIN,new.example.com,REJECT
DOMAIN,hudong.alicdn.com,DIRECT
AND,((DOMAIN,acs.m.taobao.com),(PROTOCOL,QUIC)),REJECT

[Rewrite]
^https?:\\/\\/poplayer\\.template\\.alibaba\\.com\\/ reject-dict
^https?:\\/\\/(?:acs|guide-acs)\\.m\\.taobao\\.com\\/gw\\/mtop\\.taobao\\.wireless\\.home\\.splash\\.awesome\\.get\\/ reject-dict
^https?:\\/\\/new\\.example\\.com\\/ reject-dict
^https?:\\/\\/new\\.example\\.com\\/ head header-replace Accept-Encoding gzip

[Script]
http-request ^https?:\\/\\/x script-path=https://raw.githubusercontent.com/xingjiu29/Taobao/refs/heads/main/Taobao.js, requires-body=true, timeout=5, tag=A
http-response ^https?:\\/\\/y script-path=https://raw.githubusercontent.com/xingjiu29/Taobao/main/TaobaoBadge.js, requires-body=true, argument=[{flag}], tag=B

[Mitm]
hostname = big.example.com, acs.m.taobao.com
"""


class FakeCache:
    def __init__(self, files: dict[str, bytes], stale: set[str] | None = None):
        self.files = files
        self.stale = stale or set()
        self.calls: list[str] = []

    def fetch(self, url: str):
        self.calls.append(url)
        if url not in self.files:
            raise RuntimeError(f"missing fixture: {url}")
        return SimpleNamespace(data=self.files[url], stale=url in self.stale)


def _atom(timestamp: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<feed><updated>{timestamp}</updated></feed>"
    ).encode("utf-8")


def _cache_files(template: str = TEMPLATE, upstream: str = UPSTREAM) -> dict[str, bytes]:
    files = {
        taobao.TEMPLATE_URL: template.encode("utf-8"),
        taobao.UPSTREAM_URL: upstream.encode("utf-8"),
        f"{taobao.UPSTREAM_SCRIPT_BASE}/Taobao.js": b"console.log('taobao');\n",
        f"{taobao.UPSTREAM_SCRIPT_BASE}/TaobaoBadge.js": b"console.log('badge');\n",
        f"{taobao.UPSTREAM_ATOM_BASE}/Taobao.plugin.atom": _atom("2026-12-23T13:23:40Z"),
        f"{taobao.UPSTREAM_ATOM_BASE}/Taobao.js.atom": _atom("2026-12-23T13:20:52Z"),
        f"{taobao.UPSTREAM_ATOM_BASE}/TaobaoBadge.js.atom": _atom("2026-12-12T06:16:22Z"),
    }
    return files


class TaobaoMergeTests(unittest.TestCase):
    def test_merge_keeps_template_header_except_date_and_merges_upstream_author(self):
        result = taobao.merge_plugin(
            TEMPLATE,
            UPSTREAM,
            base_url="https://example.com/repo",
            date="2026-12-23 21:23:40",
        )
        self.assertIn(
            "#!author=RuCu6[https://github.com/RuCu6], "
            "杏九[https://github.com/xingjiu29/Taobao]",
            result,
        )
        self.assertNotIn("#!author = 杏九", result)
        self.assertIn("#!date=2026-12-23 21:23:40", result)
        self.assertNotIn("#!date=2026-10-02 13:57:49", result)
        headers = [line for line in result.splitlines() if line.startswith("#!")]
        self.assertEqual(headers[:5], [
            "#!name=淘宝去广告",
            "#!desc=过滤淘宝开屏广告",
            "#!author=RuCu6[https://github.com/RuCu6], "
            "杏九[https://github.com/xingjiu29/Taobao]",
            "#!loon_version=3.5.1(998)",
            "#!date=2026-12-23 21:23:40",
        ])
        positions = [result.index(section) for section in (
            "[Argument]", "[Rule]", "[Rewrite]", "[Script]", "[MitM]"
        )]
        self.assertEqual(positions, sorted(positions))

    def test_merge_dedupes_upstream_author(self):
        template = TEMPLATE.replace(
            "#!author=RuCu6[https://github.com/RuCu6]",
            "#!author=RuCu6[https://github.com/RuCu6], "
            "杏九[https://github.com/xingjiu29/Taobao]",
        )
        result = taobao.merge_plugin(
            template,
            UPSTREAM,
            base_url="https://example.com/repo",
            date="2026-12-23 21:23:40",
        )
        author = next(
            line for line in result.splitlines()
            if line.startswith("#!author=")
        )
        self.assertEqual(
            author,
            "#!author=RuCu6[https://github.com/RuCu6], "
            "杏九[https://github.com/xingjiu29/Taobao]",
        )
        self.assertNotIn("杏九", author.replace("杏九[https://github.com/xingjiu29/Taobao]", ""))

    def test_merge_strips_bom_from_template_header(self):
        result = taobao.merge_plugin(
            "\ufeff" + TEMPLATE,
            UPSTREAM,
            base_url="https://example.com/repo",
            date="2026-12-23 21:23:40",
        )
        self.assertTrue(result.startswith("#!name=淘宝去广告\n"))
        self.assertNotIn("\ufeff", result)
        self.assertEqual(
            taobao._header_date("\ufeff" + TEMPLATE),
            "2026-10-02 13:57:49",
        )

    def test_latest_date_ignores_unparseable_values(self):
        self.assertEqual(
            taobao._latest_date("not-a-date", "2026-10-02 13:57:49"),
            "2026-10-02 13:57:49",
        )
        self.assertEqual(taobao._latest_date("not-a-date", ""), "")

    def test_merge_rules_keep_template_priority_and_skip_duplicates(self):
        result = taobao.merge_plugin(
            TEMPLATE, UPSTREAM, base_url="https://example.com/repo", date="2026-12-23 21:23:40"
        )
        rule_block = result.split("[Rule]\n", 1)[1].split("\n\n[Rewrite]", 1)[0]
        self.assertIn("DOMAIN, ossgw.alicdn.com, REJECT", rule_block)
        self.assertNotIn("DOMAIN,ossgw.alicdn.com,DIRECT", rule_block)
        self.assertIn("DOMAIN, hudong.alicdn.com, REJECT", rule_block)
        self.assertNotIn("DOMAIN,hudong.alicdn.com,DIRECT", rule_block)
        self.assertEqual(rule_block.count("adashx.m.taobao.com"), 1)
        self.assertIn("DOMAIN,new.example.com,REJECT", rule_block)
        self.assertIn("AND,((DOMAIN,acs.m.taobao.com),(PROTOCOL,QUIC)),REJECT", rule_block)

    def test_merge_rewrite_skips_rules_handled_by_template_scripts(self):
        result = taobao.merge_plugin(
            TEMPLATE, UPSTREAM, base_url="https://example.com/repo", date="2026-12-23 21:23:40"
        )
        rewrite_block = result.split("[Rewrite]\n", 1)[1].split("\n\n[Script]", 1)[0]
        self.assertIn("request if ${url} ~= /splash/i", rewrite_block)
        self.assertIn("^https?:\\/\\/new\\.example\\.com\\/ reject-dict", rewrite_block)
        self.assertIn("header-replace Accept-Encoding gzip", rewrite_block)
        self.assertNotIn("poplayer", rewrite_block)
        self.assertNotIn("splash.awesome.get", rewrite_block)

    def test_merge_scripts_rewrite_upstream_urls_and_keep_arguments(self):
        result = taobao.merge_plugin(
            TEMPLATE, UPSTREAM, base_url="https://example.com/repo/", date="2026-12-23 21:23:40"
        )
        script_block = result.split("[Script]\n", 1)[1].split("\n\n[MitM]", 1)[0]
        self.assertIn('script("https://kelee.one/Taobao.js")', script_block)
        self.assertIn(
            "script-path=https://example.com/repo/Plugins/Scripts/Taobao.js",
            script_block,
        )
        self.assertIn(
            "script-path=https://example.com/repo/Plugins/Scripts/TaobaoBadge.js",
            script_block,
        )
        self.assertNotIn("raw.githubusercontent.com/xingjiu29", script_block)
        self.assertIn("argument=[{flag}]", script_block)

    def test_merge_mitm_keeps_template_order_and_deduplicates_hosts(self):
        result = taobao.merge_plugin(
            TEMPLATE, UPSTREAM, base_url="https://example.com/repo", date="2026-12-23 21:23:40"
        )
        mitm = result.split("[MitM]\n", 1)[1].strip()
        self.assertEqual(
            mitm,
            "hostname=acs.m.taobao.com, poplayer.template.alibaba.com, big.example.com",
        )

    def test_extract_script_names_supports_main_and_refs_heads(self):
        names = taobao.extract_script_names(
            "script-path=https://raw.githubusercontent.com/xingjiu29/Taobao/main/"
            "Taobao.js\n"
            "script-path=https://raw.githubusercontent.com/xingjiu29/Taobao/refs/heads/main/"
            "TaobaoBadge.js\n"
            "script-path=https://raw.githubusercontent.com/xingjiu29/Taobao/refs/heads/main/"
            "Taobao.js\n"
        )
        self.assertEqual(names, ["Taobao.js", "TaobaoBadge.js"])

    def test_merge_rejects_unrewritten_upstream_script_url(self):
        bad = UPSTREAM.replace(
            "https://raw.githubusercontent.com/xingjiu29/Taobao/main/TaobaoBadge.js",
            "https://raw.githubusercontent.com/xingjiu29/Taobao/develop/TaobaoBadge.js",
        )
        with self.assertRaisesRegex(ValueError, "unsupported upstream script URL"):
            taobao.merge_plugin(
                TEMPLATE, bad, base_url="https://example.com/repo", date="2026-12-23 21:23:40"
            )

    def test_parse_atom_and_api_timestamps_convert_utc_to_beijing(self):
        self.assertEqual(
            taobao._parse_atom_updated(_atom("2026-12-23T13:23:40Z")),
            "2026-12-23 21:23:40",
        )
        api = json.dumps([{
            "commit": {"committer": {"date": "2026-12-23T13:20:52Z"}}
        }]).encode("utf-8")
        self.assertEqual(
            taobao._parse_api_updated(api),
            "2026-12-23 21:20:52",
        )
        self.assertEqual(
            taobao._parse_api_updated(b"\xef\xbb\xbf" + api),
            "2026-12-23 21:20:52",
        )

    def test_upstream_latest_time_uses_newest_and_falls_back_to_api(self):
        files = {
            f"{taobao.UPSTREAM_ATOM_BASE}/Taobao.plugin.atom": _atom(
                "2026-12-23T13:23:40Z"
            ),
            f"{taobao.UPSTREAM_API_URL}?path=Taobao.js&per_page=1": json.dumps([{
                "commit": {"committer": {"date": "2026-12-24T01:02:03Z"}}
            }]).encode("utf-8"),
            f"{taobao.UPSTREAM_API_URL}?path=TaobaoBadge.js&per_page=1": b"not-json",
            f"{taobao.UPSTREAM_ATOM_BASE}/TaobaoGlobal.js.atom": _atom(
                "2026-12-20T00:00:00Z"
            ),
        }
        result = taobao.upstream_latest_time(
            FakeCache(files),
            ["Taobao.plugin", "Taobao.js", "TaobaoBadge.js", "TaobaoGlobal.js"],
        )
        self.assertEqual(result, "2026-12-24 09:02:03")


class TaobaoBuildTests(unittest.TestCase):
    def test_build_writes_scripts_and_plugin_with_latest_date_and_is_idempotent(self):
        cache = FakeCache(_cache_files())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = taobao.build_taobao_mirror(
                root, cache, "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
            )
            self.assertEqual(first["date"], "2026-12-23 21:23:40")
            self.assertTrue(first["changed"])
            plugin_path = root / taobao.PLUGIN_FILE
            self.assertTrue(plugin_path.is_file())
            plugin_text = plugin_path.read_text(encoding="utf-8")
            self.assertIn("#!date=2026-12-23 21:23:40", plugin_text)
            self.assertIn(
                "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main/Plugins/Scripts/Taobao.js",
                plugin_text,
            )
            script_path = root / "Plugins/Scripts/Taobao.js"
            self.assertEqual(script_path.read_bytes(), b"console.log('taobao');\n")
            self.assertEqual(
                [row["file"] for row in first["scripts"]],
                ["Plugins/Scripts/Taobao.js", "Plugins/Scripts/TaobaoBadge.js"],
            )
            self.assertEqual(
                first["scripts"][0]["sha256"],
                hashlib.sha256(b"console.log('taobao');\n").hexdigest(),
            )

            second = taobao.build_taobao_mirror(
                root, cache, "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
            )
            self.assertEqual(second["date"], "2026-12-23 21:23:40")
            self.assertFalse(second["changed"])
            self.assertEqual(plugin_path.read_text(encoding="utf-8"), plugin_text)

    def test_build_removes_stale_taobao_scripts_only(self):
        cache = FakeCache(_cache_files())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script_dir = root / "Plugins/Scripts"
            script_dir.mkdir(parents=True)
            stale = script_dir / "TaobaoOld.js"
            other = script_dir / "Other.js"
            stale.write_text("old", encoding="utf-8")
            other.write_text("keep", encoding="utf-8")
            result = taobao.build_taobao_mirror(
                root, cache, "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
            )
            self.assertFalse(stale.exists())
            self.assertEqual(other.read_text(encoding="utf-8"), "keep")
            self.assertEqual(
                [row["file"] for row in result["scripts"]],
                ["Plugins/Scripts/Taobao.js", "Plugins/Scripts/TaobaoBadge.js"],
            )

    def test_build_uses_later_template_date_when_template_is_newer(self):
        template = TEMPLATE.replace("2026-10-02 13:57:49", "2027-01-01 00:00:00")
        cache = FakeCache(_cache_files(template=template))
        with tempfile.TemporaryDirectory() as tmp:
            result = taobao.build_taobao_mirror(
                Path(tmp), cache, "https://example.com/repo"
            )
            self.assertEqual(result["date"], "2027-01-01 00:00:00")
            self.assertIn(
                "#!date=2027-01-01 00:00:00",
                (Path(tmp) / taobao.PLUGIN_FILE).read_text(encoding="utf-8"),
            )

    def test_build_strips_utf8_bom_from_upstream_and_scripts(self):
        files = _cache_files()
        for url in (taobao.TEMPLATE_URL, taobao.UPSTREAM_URL):
            files[url] = b"\xef\xbb\xbf" + files[url]
        script_key = f"{taobao.UPSTREAM_SCRIPT_BASE}/Taobao.js"
        files[script_key] = (
            b'\xef\xbb\xbfVERSION = "v1";\nconsole.log("taobao");\n'
        )
        cache = FakeCache(files)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = taobao.build_taobao_mirror(root, cache, "https://example.com/repo")

            plugin_bytes = (root / taobao.PLUGIN_FILE).read_bytes()
            self.assertFalse(plugin_bytes.startswith(b"\xef\xbb\xbf"))
            self.assertIn(b"#!date=2026-12-23 21:23:40", plugin_bytes)
            script_bytes = (root / "Plugins/Scripts/Taobao.js").read_bytes()
            self.assertEqual(
                script_bytes, b'VERSION = "v1";\nconsole.log("taobao");\n'
            )
            row = next(
                item for item in result["scripts"]
                if item["file"] == "Plugins/Scripts/Taobao.js"
            )
            self.assertEqual(row["version"], "v1")

    def test_build_rejects_stale_upstream(self):
        files = _cache_files()
        cache = FakeCache(files, stale={taobao.UPSTREAM_URL})
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "stale"):
                taobao.build_taobao_mirror(Path(tmp), cache, "https://example.com/repo")

    def test_build_keeps_previous_date_when_clock_unavailable(self):
        files = _cache_files()
        files = {
            key: value for key, value in files.items()
            if not key.startswith(taobao.UPSTREAM_ATOM_BASE)
            and not key.startswith(taobao.UPSTREAM_API_URL)
        }
        cache = FakeCache(files)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            merged = taobao.merge_plugin(
                TEMPLATE,
                UPSTREAM,
                base_url="https://example.com/repo",
                date="2026-12-24 00:00:00",
            )
            plugin_path = root / taobao.PLUGIN_FILE
            plugin_path.parent.mkdir(parents=True)
            plugin_path.write_text(merged, encoding="utf-8")
            result = taobao.build_taobao_mirror(root, cache, "https://example.com/repo")
            self.assertEqual(result["date"], "2026-12-24 00:00:00")
            self.assertIn("#!date=2026-12-24 00:00:00", plugin_path.read_text(encoding="utf-8"))

    def test_cli_taobao_failure_keeps_previous_mirror(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            plugin_dir.mkdir()
            previous = {
                "hub_manifest": "Plugins/hub-manifest.json",
                "jdpure": None,
                "dragonread": None,
                "taobao": {"name": "Taobao", "date": "2026-12-23 21:23:40"},
                "local": [],
            }
            (plugin_dir / "manifest.json").write_text(
                json.dumps(previous, ensure_ascii=False), encoding="utf-8"
            )
            with mock.patch.object(
                plugins_module, "build_taobao_mirror", side_effect=RuntimeError("boom")
            ):
                code = plugins_module.main([
                    "--root", tmp,
                    "--skip-hub",
                    "--skip-jdpure",
                    "--skip-dragonread",
                    "--skip-appleflow",
                ])
            self.assertEqual(code, 0)
            manifest = json.loads(
                (plugin_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["taobao"], previous["taobao"])
            self.assertIn("boom", manifest["taobao_error"])


if __name__ == "__main__":
    unittest.main()
