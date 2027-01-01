import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from Sources.Core import plugin_merge as pm
from Sources.Core.fetch import FetchResult
from Sources.Core.script_version import version_fields
from Sources.Core.plugin_merge import (
    APP_SPECS,
    MERGED_HUB_OVERRIDES,
    RETIRED_PLUGIN_MAP,
    AppSpec,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_BY_OUTPUT = {spec.output: spec for spec in APP_SPECS}


class FakeCache:
    def __init__(self, files):
        self.files = dict(files)
        self.calls = []

    def fetch(self, url):
        self.calls.append(url)
        if url not in self.files:
            raise RuntimeError(f"GET {url} failed: HTTP Error 404: Not Found")
        value = self.files[url]
        if isinstance(value, Exception):
            raise value
        if isinstance(value, FetchResult):
            return value
        return FetchResult(value)


def _lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _lf_text(path: Path) -> str:
    return _lf_bytes(path).decode("utf-8-sig")


PRIMARY_PLUGIN = """#!name=主源
#!desc=主源描述
#!author=杏九
#!homepage=https://t.me/XinG9102
#!loon_version=3.5.3(1014)
[Argument]
keep_a = switch,true,tag=A
[Rule]
DOMAIN-SUFFIX,example.com,DIRECT
DOMAIN,api.other.org,REJECT-NO-DROP
[Rewrite]
^https?://api\\.example\\.com/ad reject-dict
[Script]
http-response ^https?://api\\.example\\.com/data script-path=https://up.example.com/main.js, requires-body=true, tag=main
[Mitm]
hostname=api.example.com
"""

TEMPLATE_PLUGIN = """#!name=模板名
#!desc=旧描述
#!openUrl=https://apps.apple.com/app/id1
#!author=可莉🅥[https://example.com/k]
#!tag=去广告
#!system=
#!system_version=
#!loon_version=3.5.1(998)
#!homepage=https://hub.kelee.one
#!icon=https://hub.kelee.one/icons/app/X.png
#!date=2026-10-02 13:57:49
[Argument]
keep_a = switch,false,tag=old
keep_b = switch,true,tag=B
[Rule]
DOMAIN,ad.example.com,REJECT
DOMAIN,ad.extra.org,REJECT
DOMAIN,api.other.org,REJECT
DOMAIN-SUFFIX,other.org,REJECT
[Rewrite]
request if ${url} ~= /^https:\\/\\/api\\.example\\.com\\/ad/i then reject_dict(200)
response if ${url} ~= /^https:\\/\\/extra\\.example\\.org\\/x/i then response.json.delete("ad")
response if ${url} ~= /^https:\\/\\/broken\\.example\\.net\\/y/i then script("https://hub.kelee.one/js/broken.js") with tag="b", requires_body=true
[Script]
response if ${url} ~= /^https:\\/\\/extra\\.example\\.org\\/y/i then script("https://hub.kelee.one/js/extra.js") with tag="x", requires_body=true
[Mitm]
hostname=api.example.com, extra.example.org
"""


def _merged_files():
    return {
        "https://p.example/primary.plugin": PRIMARY_PLUGIN.encode(),
        "https://t.example/template.lpx": TEMPLATE_PLUGIN.encode(),
        "https://up.example.com/main.js": b"console.log('primary');\n",
        "https://hub.kelee.one/js/extra.js": b"console.log('extra');\n",
        "https://hub.kelee.one/js/broken.js": b"<!DOCTYPE html><html>blocked</html>",
    }


def _merged_spec(**overrides):
    values = dict(
        output="Test_remove_ads.lpx",
        slug="Test",
        kind="merged",
        primary=("xingjiu", "https://p.example/primary.plugin"),
        templates=(("keli", "https://t.example/template.lpx"),),
    )
    values.update(overrides)
    return AppSpec(**values)


# Test-only Loon rule/script host parser used by the script-host safety check.
def _test_split_top_level(line: str) -> list[str]:
    parts: list[str] = []
    buffer: list[str] = []
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(line):
        char = line[index]
        if quote is not None:
            buffer.append(char)
            if char == "\\" and index + 1 < len(line):
                buffer.append(line[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
        elif char == "\\" and index + 1 < len(line):
            buffer.append(char)
            buffer.append(line[index + 1])
            index += 2
            continue
        elif char in "\"'":
            quote = char
            buffer.append(char)
        elif char in "([":
            depth += 1
            buffer.append(char)
        elif char in ")]":
            depth = max(0, depth - 1)
            buffer.append(char)
        elif char == "," and depth == 0:
            parts.append("".join(buffer).strip())
            buffer = []
        else:
            buffer.append(char)
        index += 1
    parts.append("".join(buffer).strip())
    return parts


def _test_rule_info(line: str) -> tuple[str, str, str]:
    parts = _test_split_top_level(line)
    if len(parts) < 2:
        return "", "", ""
    kind = parts[0].strip().upper()
    value = parts[1].strip()
    policy = parts[2].strip() if len(parts) >= 3 else ""
    return kind, value, policy


_TEST_REWRITE_COND_RE = re.compile(
    r"~=\s*/(?P<pattern>.+?)/(?P<flags>[a-z]*)\s+then\b", re.IGNORECASE
)


def _test_rewrite_pattern_info(line: str) -> tuple[str, str]:
    match = _TEST_REWRITE_COND_RE.search(line)
    if match:
        return match.group("pattern"), match.group("flags") or ""
    parts = line.split()
    if not parts:
        return "", ""
    head = parts[0].casefold()
    if head in {"http-request", "http-response", "http"} and len(parts) >= 2:
        return parts[1], ""
    if head.startswith(("^", "http://", "https://")):
        return parts[0], ""
    index = line.casefold().find(" then ")
    if index == -1:
        return "", ""
    return line[:index].strip(), ""


_TEST_TLD_SET = frozenset(
    "com cn net org io cc tv me co info biz top xyz app dev cloud site online so im "
    "mobi asia hk tw jp kr sg uk us de fr ru vip pro club shop link life tech wang "
    "ink fun space store host website live today world news global group work studio "
    "design art ai gg ly to be is it nl se ch at ca au nz in id my ph vn th kz by ua "
    "tr ir sa ae il mx br ar cl pe za eg ng ke pk bd lk np".split()
)


def _test_extract_hosts(line: str) -> list[str]:
    normalized = line.replace("\\.", ".").replace("\\-", "-")
    normalized = re.sub(r"\\([A-Za-z0-9/])", r"\1", normalized)
    hosts: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(
        r"(?<![A-Za-z0-9_-])([A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+)",
        normalized,
    ):
        host = match.group(1).lower().strip(".")
        if host in seen:
            continue
        tld = host.rsplit(".", 1)[-1]
        if tld not in _TEST_TLD_SET and not tld.startswith("xn--"):
            continue
        if host.startswith(("www.", "api.")) and tld in {"json", "js"}:
            continue
        seen.add(host)
        hosts.append(host)
    return hosts


class ParserAndReplacementTests(unittest.TestCase):
    def test_template_shell_copies_only_standard_header_fields(self):
        primary = pm.parse_plugin(
            "#!name=主源\n#!desc=主源描述\n#!author=杏九\n"
            "#!homepage=https://t.me/XinG9102\n"
            "[Rule]\nDOMAIN,primary.example.com,REJECT\n"
        )
        shell = pm.parse_plugin(
            "#!name=模板名\n#!desc=模板描述\n#!openUrl=https://apps.apple.com/app/id1\n"
            "#!author=可莉\n#!tag=去广告\n#!loon_version=3.5.1(998)\n"
            "#!homepage=https://hub.kelee.one\n"
            "#!icon=https://hub.kelee.one/icons/app/X.png\n"
            "#!template_only=should_not_leak\n"
        )
        header = pm._merge_header(
            primary,
            shell_doc=shell,
            use_template_shell=True,
            date="2026-12-27 12:00:00",
        )
        self.assertEqual(header["name"], "模板名")
        self.assertEqual(header["desc"], "主源描述")
        self.assertEqual(header["loon_version"], "3.5.1(998)")
        self.assertEqual(header["author"], "杏九[https://github.com/xingjiu29/XinG9]")
        self.assertEqual(header["homepage"], "https://github.com/xingjiu29/XinG9")
        self.assertNotIn("template_only", header)
        self.assertNotIn("should_not_leak", header.values())

    def test_primary_author_unknown_name_falls_back_to_hub_link(self):
        primary = pm.parse_plugin(
            "#!name=主源\n#!author=UnknownAuthor\n"
            "#!homepage=https://example.com/upstream\n"
            "[Rule]\nDOMAIN,primary.example.com,REJECT\n"
        )
        header = pm._merge_header(
            primary,
            shell_doc=None,
            use_template_shell=False,
            date="2026-12-27 12:00:00",
        )
        self.assertEqual(
            header["author"], "UnknownAuthor[https://hub.kelee.one]"
        )
        self.assertEqual(header["homepage"], "https://example.com/upstream")

    def test_rewrite_scripts_replaces_longest_url_first(self):
        line = 'script("https://a.example.com/app.js?v=2")'
        result = pm._rewrite_scripts(
            line,
            {
                "https://a.example.com/app.js": "SHORT",
                "https://a.example.com/app.js?v=2": "LONG",
            },
        )
        self.assertEqual(result, 'script("LONG")')

    def test_rewrite_scripts_does_not_touch_longer_url_prefixes(self):
        line = (
            'http-request https://cdn.example.com/app.js.map reject, '
            'script-path=https://cdn.example.com/app.js, '
            'response.json.jq_file("https://cdn.example.com/tab.json"), '
            'note https://cdn.example.com/tab.json?v=1'
        )
        result = pm._rewrite_scripts(
            line,
            {
                "https://cdn.example.com/app.js": "LOCAL_JS",
                "https://cdn.example.com/tab.json": "LOCAL_JQ",
            },
        )
        self.assertIn("https://cdn.example.com/app.js.map", result)
        self.assertIn("script-path=LOCAL_JS", result)
        self.assertIn('jq_file("LOCAL_JQ")', result)
        self.assertIn("https://cdn.example.com/tab.json?v=1", result)

    def test_primary_sections_ignore_template_body_and_keep_mitm_unchanged(self):
        primary = pm.parse_plugin(PRIMARY_PLUGIN)
        sections, kept, dropped, warnings = pm._build_primary_sections(primary)
        self.assertEqual(sections["Argument"], ["keep_a = switch,true,tag=A"])
        self.assertEqual(
            sections["Rule"],
            [
                "DOMAIN-SUFFIX,example.com,DIRECT",
                "DOMAIN,api.other.org,REJECT-NO-DROP",
            ],
        )
        self.assertEqual(
            sections["Rewrite"], ["^https?://api\\.example\\.com/ad reject-dict"]
        )
        self.assertIn("up.example.com/main.js", "\n".join(sections["Script"]))
        self.assertEqual(sections["Mitm"], ["hostname=api.example.com"])
        self.assertEqual(kept, {"primary": 6, "template": 0})
        self.assertEqual(dropped, {})
        self.assertEqual(warnings, [])
        # Template docs are header-only; their body entries never leak in.
        self.assertNotIn("keep_b", "\n".join(sections["Argument"]))
        self.assertNotIn("ad.example.com", "\n".join(sections["Rule"]))
        self.assertNotIn("broken.example.net", "\n".join(sections["Rewrite"]))
        self.assertNotIn("extra.js", "\n".join(sections["Script"]))
        self.assertNotIn("extra.example.org", "\n".join(sections["Mitm"]))

    def test_build_replaces_keli_body_keeps_template_icon_and_uses_primary_attribution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = FakeCache(_merged_files())
            result = pm._build_app_result(
                _merged_spec(),
                root,
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-27 12:00:00",
            )
            text = result.plugin.decode("utf-8")

            # Header shell (name/openUrl/tag/icon) comes from Keli; author and
            # homepage follow the Xingjiu/Hey primary upstream only.
            self.assertTrue(text.startswith("#!name=模板名\n"))
            self.assertIn("#!desc=主源描述\n", text)
            self.assertIn("#!author=杏九[https://github.com/xingjiu29/XinG9]\n", text)
            self.assertNotIn("可莉", text)
            self.assertIn("#!openUrl=https://apps.apple.com/app/id1\n", text)
            self.assertIn("#!tag=去广告\n", text)
            self.assertIn("#!homepage=https://github.com/xingjiu29/XinG9\n", text)
            self.assertNotIn("#!homepage=https://hub.kelee.one\n", text)
            self.assertIn("#!icon=https://hub.kelee.one/icons/app/X.png\n", text)
            self.assertIn("#!loon_version=3.5.3(1014)\n", text)

            # Functional body is the primary plugin only, not a template merge.
            self.assertIn("keep_a = switch,true,tag=A", text)
            self.assertNotIn("keep_a = switch,false,tag=old", text)
            self.assertNotIn("keep_b = switch,true,tag=B", text)
            self.assertNotIn("DOMAIN,ad.example.com,REJECT", text)
            self.assertNotIn("DOMAIN,ad.extra.org,REJECT", text)
            self.assertNotIn("DOMAIN-SUFFIX,other.org,REJECT", text)
            self.assertNotIn("reject_dict(200)", text)
            self.assertNotIn("extra\\.example\\.org\\/x", text)
            self.assertNotIn("broken.example.net", text)
            self.assertNotIn("extra.example.org\\/y", text)
            self.assertIn("Test__xingjiu__main.js", text)
            self.assertNotIn("up.example.com/main.js", text)
            self.assertNotIn("__keli__", text)
            self.assertIn("hostname=api.example.com\n", text)
            self.assertNotIn("template.example.com", text)

            # Template-only scripts/resources are never fetched or written.
            self.assertNotIn("https://hub.kelee.one/js/extra.js", cache.calls)
            self.assertNotIn("https://hub.kelee.one/js/broken.js", cache.calls)
            self.assertTrue((root / "Plugins/Scripts/Test__xingjiu__main.js").is_file())
            self.assertFalse((root / "Plugins/Scripts/Test__keli__extra.js").exists())
            self.assertEqual(result.warnings, [])
            self.assertEqual(result.kept, {"primary": 6, "template": 0})
            self.assertEqual(result.dropped, {})
            self.assertEqual(result.date, "2026-12-27 12:00:00")
            self.assertEqual(
                result.report["sources"],
                [
                    {
                        "tag": "xingjiu",
                        "url": "https://p.example/primary.plugin",
                        "kind": "primary",
                        "updated_at": "",
                    },
                    {
                        "tag": "keli",
                        "url": "https://t.example/template.lpx",
                        "kind": "template",
                        "updated_at": "2026-10-02T05:57:49Z",
                    },
                ],
            )

            # A second run is idempotent and keeps the date.
            second = pm._build_app_result(
                _merged_spec(),
                root,
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-28 12:00:00",
            )
            self.assertFalse(second.changed)
            self.assertEqual(second.date, result.date)
            self.assertEqual(second.plugin, result.plugin)

    def test_build_replaces_unreadable_previous_plugin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_path = root / "Plugins" / "Test_remove_ads.lpx"
            plugin_path.parent.mkdir(parents=True)
            plugin_path.write_bytes(b"\xff\xfe#!name=broken\n")
            result = pm._build_app_result(
                _merged_spec(),
                root,
                FakeCache(_merged_files()),
                "https://raw.example/ShuntRules/main",
                now="2026-12-27 12:00:00",
            )
            self.assertTrue(result.changed)
            self.assertEqual(plugin_path.read_bytes(), result.plugin)

    def test_primary_body_is_copied_verbatim_with_only_assets_rewritten(self):
        local_base = "https://raw.example/ShuntRules/main"
        primary_plugin = (
            "#!name=主源\n"
            "#!author=杏九\n"
            "\n"
            "[Script]\n"
            "# comment https://docs.example.com/comment.js\n"
            "http-response ^https?://api\\.example\\.com/data "
            "script-path=https://up.example.com/main.js, requires-body=true\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,example.com,DIRECT\n"
            "DOMAIN,example.com,DIRECT\n"
            "[Argument]\n"
            "keep = switch,true,tag=A\n"
            "keep = switch,true,tag=A\n"
            "[Mitm]\n"
            "hostname=api.example.com\n"
            "# keep mitm comment\n"
        )
        files = {
            "https://p.example/primary.plugin": primary_plugin.encode(),
            "https://t.example/template.lpx": TEMPLATE_PLUGIN.encode(),
            "https://up.example.com/main.js": b"console.log('primary');\n",
        }
        spec = _merged_spec()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = FakeCache(files)
            result = pm._build_app_result(
                spec,
                root,
                cache,
                local_base,
                now="2026-12-27 12:00:00",
            )
            text = result.plugin.decode("utf-8")
            body = pm.parse_plugin(text).body
            local_script = (
                f"{local_base}/Plugins/Scripts/Test__xingjiu__main.js"
            )
            self.assertEqual(
                body,
                "[Script]\n"
                "# comment https://docs.example.com/comment.js\n"
                "http-response ^https?://api\\.example\\.com/data "
                f"script-path={local_script}, requires-body=true\n"
                "\n"
                "[Rule]\n"
                "DOMAIN,example.com,DIRECT\n"
                "DOMAIN,example.com,DIRECT\n"
                "[Argument]\n"
                "keep = switch,true,tag=A\n"
                "keep = switch,true,tag=A\n"
                "[Mitm]\n"
                "hostname=api.example.com\n"
                "# keep mitm comment\n",
            )
            self.assertNotIn("https://up.example.com/main.js", text)
            self.assertNotIn("keep_b", text)
            self.assertNotIn("ad.example.com", text)
            self.assertNotIn("extra.example.org", body)
            self.assertNotIn("https://docs.example.com/comment.js", cache.calls)

    def test_template_scripts_and_resources_are_ignored_when_unavailable(self):
        template_plugin = (
            "#!name=模板\n#!author=可莉🅥\n"
            "[Rewrite]\n"
            'response if ${url} ~= /^https:\\/\\/api\\.example\\.com\\/gone$/i then response.json.jq_file("https://hub.kelee.one/jq/Demo/gone.jq")\n'
            "[Script]\n"
            'response if ${url} ~= /^https:\\/\\/api\\.example\\.com\\/gone$/i then script("https://hub.kelee.one/js/gone.js") with tag="gone"\n'
        )
        files = {
            "https://p.example/primary.plugin": PRIMARY_PLUGIN.encode(),
            "https://t.example/template.lpx": template_plugin.encode(),
            "https://up.example.com/main.js": b"console.log('primary');\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = FakeCache(files)
            result = pm._build_app_result(
                _merged_spec(),
                root,
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-27 12:00:00",
            )
            self.assertNotIn("gone.jq", result.plugin.decode("utf-8"))
            self.assertNotIn("gone.js", result.plugin.decode("utf-8"))
            self.assertEqual(result.warnings, [])
            self.assertNotIn("https://hub.kelee.one/jq/Demo/gone.jq", cache.calls)
            self.assertNotIn("https://hub.kelee.one/js/gone.js", cache.calls)
            self.assertNotIn("Plugins/Resources", result.report)
            self.assertFalse((root / "Plugins/Resources").exists())
            self.assertEqual(result.kept["template"], 0)

    def test_argument_and_rule_urls_are_not_script_assets(self):
        local_base = "https://raw.example/ShuntRules/main"
        stale_script = f"{local_base}/Plugins/Scripts/Test__xingjiu__old.js"
        stale_resource = f"{local_base}/Plugins/Resources/Test__xingjiu__old.jq"
        primary_plugin = (
            "#!name=主源\n#!author=杏九\n"
            "[Argument]\n"
            "quick = switch,true,tag=说明,desc=教程 https://docs.example.com/help.js 与 https://up.example.com/main.js "
            f'{stale_script} jq_file("{stale_resource}")\n'
            "[Rule]\n"
            "http-request https://rules.example.com/app.js reject\n"
            "[Script]\n"
            "http-response ^https?://api\\.example\\.com/data "
            "script-path=https://up.example.com/main.js, requires-body=true\n"
        )
        files = {
            "https://p.example/primary.plugin": primary_plugin.encode(),
            "https://t.example/template.lpx": TEMPLATE_PLUGIN.encode(),
            "https://up.example.com/main.js": b"console.log('primary');\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stale_script_path = root / "Plugins/Scripts/Test__xingjiu__old.js"
            stale_script_path.parent.mkdir(parents=True)
            stale_script_path.write_text("old();\n", encoding="utf-8")
            stale_resource_path = root / "Plugins/Resources/Test__xingjiu__old.jq"
            stale_resource_path.parent.mkdir(parents=True)
            stale_resource_path.write_text(".\n", encoding="utf-8")
            cache = FakeCache(files)
            result = pm._build_app_result(
                _merged_spec(),
                root,
                cache,
                local_base,
                now="2026-12-27 12:00:00",
            )
            text = result.plugin.decode("utf-8")
            self.assertIn(
                "quick = switch,true,tag=说明,desc=教程 https://docs.example.com/help.js 与 https://up.example.com/main.js "
                f'{stale_script} jq_file("{stale_resource}")',
                text,
            )
            self.assertIn("http-request https://rules.example.com/app.js reject", text)
            self.assertIn(
                "script-path=https://raw.example/ShuntRules/main/Plugins/Scripts/Test__xingjiu__main.js",
                text,
            )
            self.assertNotIn("https://docs.example.com/help.js", cache.calls)
            self.assertNotIn("https://rules.example.com/app.js", cache.calls)
            self.assertFalse(stale_script_path.exists())
            self.assertFalse(stale_resource_path.exists())
            self.assertEqual(len(result.scripts), 1)

    def test_local_resource_urls_are_kept_without_refetching_or_duplication(self):
        local_base = "https://raw.example/ShuntRules/main"
        local_resource = f"{local_base}/Plugins/Resources/Test__xingjiu__tab.jq"
        local_script = f"{local_base}/Plugins/Scripts/Test__xingjiu__custom.js"
        primary_plugin = (
            "#!name=主源\n#!author=杏九\n"
            "[Rewrite]\n"
            'response if ${url} ~= /^https:\\/\\/api\\.example\\.com\\/tab$/i '
            f'then response.json.jq_file("{local_resource}")\n'
            "[Script]\n"
            "http-response ^https?://api\\.example\\.com/data "
            "script-path=https://up.example.com/main.js, requires-body=true\n"
            "http-response ^https?://api\\.example\\.com/local "
            f"script-path={local_script}, requires-body=true\n"
        )
        files = {
            "https://p.example/primary.plugin": primary_plugin.encode(),
            "https://t.example/template.lpx": TEMPLATE_PLUGIN.encode(),
            "https://up.example.com/main.js": b"console.log('primary');\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resource_file = root / "Plugins/Resources/Test__xingjiu__tab.jq"
            resource_file.parent.mkdir(parents=True)
            resource_file.write_text(".ad\n", encoding="utf-8", newline="\n")
            script_file = root / "Plugins/Scripts/Test__xingjiu__custom.js"
            script_file.parent.mkdir(parents=True)
            script_file.write_text("console.log('local');\n", encoding="utf-8", newline="\n")
            cache = FakeCache(files)
            result = pm._build_app_result(
                _merged_spec(),
                root,
                cache,
                local_base,
                now="2026-12-27 12:00:00",
            )
            self.assertNotIn(local_resource, cache.calls)
            self.assertNotIn(local_script, cache.calls)
            self.assertNotIn("Plugins/Resources", result.report)
            self.assertTrue(resource_file.is_file())
            self.assertTrue(script_file.is_file())
            self.assertEqual(resource_file.read_text(encoding="utf-8"), ".ad\n")
            self.assertEqual(
                script_file.read_text(encoding="utf-8"), "console.log('local');\n"
            )
            self.assertIn(local_resource, result.plugin.decode("utf-8"))
            self.assertIn(local_script, result.plugin.decode("utf-8"))

    def test_local_asset_urls_with_query_are_canonicalized_and_kept(self):
        local_base = "https://raw.example/ShuntRules/main"
        resource_url = f"{local_base}/Plugins/Resources/Test__xingjiu__tab.jq"
        script_url = f"{local_base}/Plugins/Scripts/Test__xingjiu__custom.js"
        primary_plugin = (
            "#!name=主源\n#!author=杏九\n"
            "[Rewrite]\n"
            'response if ${url} ~= /^https:\\/\\/api\\.example\\.com\\/tab$/i '
            f'then response.json.jq_file("{resource_url}?v=2#frag")\n'
            "[Script]\n"
            "http-response ^https?://api\\.example\\.com/data "
            "script-path=https://up.example.com/main.js, requires-body=true\n"
            "http-response ^https?://api\\.example\\.com/local "
            f"script-path={script_url}?v=1#frag, requires-body=true\n"
        )
        files = {
            "https://p.example/primary.plugin": primary_plugin.encode(),
            "https://t.example/template.lpx": TEMPLATE_PLUGIN.encode(),
            "https://up.example.com/main.js": b"console.log('primary');\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resource_file = root / "Plugins/Resources/Test__xingjiu__tab.jq"
            resource_file.parent.mkdir(parents=True)
            resource_file.write_text(".ad\n", encoding="utf-8", newline="\n")
            script_file = root / "Plugins/Scripts/Test__xingjiu__custom.js"
            script_file.parent.mkdir(parents=True)
            script_file.write_text("console.log('local');\n", encoding="utf-8", newline="\n")
            cache = FakeCache(files)
            result = pm._build_app_result(
                _merged_spec(),
                root,
                cache,
                local_base,
                now="2026-12-27 12:00:00",
            )
            text = result.plugin.decode("utf-8")
            self.assertNotIn(resource_url + "?v=2#frag", cache.calls)
            self.assertNotIn(script_url + "?v=1#frag", cache.calls)
            self.assertTrue(resource_file.is_file())
            self.assertTrue(script_file.is_file())
            self.assertIn(resource_url, text)
            self.assertIn(script_url, text)
            self.assertNotIn("?v=2#frag", text)
            self.assertNotIn("?v=1#frag", text)
            self.assertNotIn("Plugins/Resources", result.report)
            self.assertEqual(len(result.scripts), 1)

    def test_primary_script_failure_fails_app(self):
        files = _merged_files()
        del files["https://up.example.com/main.js"]
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "up.example.com/main.js"):
                pm._build_app_result(
                    _merged_spec(),
                    Path(tmp),
                    FakeCache(files),
                    "https://raw.example/ShuntRules/main",
                )

    def test_date_only_upstream_date_is_normalized_to_full_timestamp(self):
        primary_url = "https://p.example/date-only.plugin"
        template_url = pm._hub("DateOnly_remove_ads.lpx")
        cache = FakeCache({
            primary_url: (
                "#!name=DateOnly\n"
                "#!desc=DateOnly\n"
                "#!author=devchristian1337\n"
                "#!homepage=https://github.com/devchristian1337/loon-plugins\n"
                "#!date=2026-11-07\n"
                "[Rule]\nDOMAIN,date-only.example.com,REJECT\n"
            ).encode(),
            template_url: (
                "#!name=模板\n"
                "#!desc=模板\n"
                "#!author=可莉🅥\n"
                "#!date=2026-10-02 13:57:49\n"
                "[Rule]\nDOMAIN,template.example.com,REJECT\n"
            ).encode(),
        })
        spec = AppSpec(
            "DateOnly_remove_ads.lpx",
            "DateOnly",
            "merged",
            ("devchristian", primary_url),
            (("keli", template_url),),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = pm._build_app_result(
                spec,
                root,
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-29 12:00:00",
            )
            self.assertEqual(first.date, "2026-11-07 00:00:00")
            self.assertIn("#!date=2026-11-07 00:00:00\n", first.plugin.decode())
            second = pm._build_app_result(
                spec,
                root,
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-29 13:00:00",
            )
            self.assertFalse(second.changed)
            self.assertEqual(second.date, "2026-11-07 00:00:00")
            # An already-generated file with a legacy date-only header is
            # rewritten once to the full timestamp format.
            previous_path = root / "Plugins" / spec.output
            previous_path.write_text(
                first.plugin.decode().replace(
                    "#!date=2026-11-07 00:00:00",
                    "#!date=2026-11-07",
                ),
                encoding="utf-8",
            )
            repaired = pm._build_app_result(
                spec,
                root,
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-29 14:00:00",
            )
            self.assertTrue(repaired.changed)
            self.assertEqual(repaired.date, "2026-11-07 00:00:00")
            self.assertIn("#!date=2026-11-07 00:00:00\n", repaired.plugin.decode())

    def test_primary_upstream_date_wins_over_newer_previous_plugin_date(self):
        primary_url = "https://p.example/primary.plugin"
        template_url = "https://t.example/template.lpx"
        cache = FakeCache({
            primary_url: (
                "#!name=Primary\n"
                "#!desc=Primary\n"
                "#!author=devchristian1337\n"
                "#!homepage=https://github.com/devchristian1337/loon-plugins\n"
                "#!date=2026-11-07 00:00:00\n"
                "[Rule]\nDOMAIN,primary-date.example.com,REJECT\n"
            ).encode(),
            template_url: TEMPLATE_PLUGIN.encode(),
        })
        spec = AppSpec(
            "PrimaryDate_remove_ads.lpx",
            "PrimaryDate",
            "merged",
            ("devchristian", primary_url),
            (("keli", template_url),),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = pm._build_app_result(
                spec,
                root,
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-29 12:00:00",
            )
            self.assertEqual(first.date, "2026-11-07 00:00:00")
            previous_path = root / "Plugins" / spec.output
            previous_path.write_text(
                first.plugin.decode().replace(
                    "#!date=2026-11-07 00:00:00",
                    "#!date=2026-12-29 00:00:00",
                ),
                encoding="utf-8",
            )
            second = pm._build_app_result(
                spec,
                root,
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-30 12:00:00",
            )
            self.assertTrue(second.changed)
            self.assertEqual(second.date, "2026-11-07 00:00:00")
            self.assertIn(
                "#!date=2026-11-07 00:00:00\n", second.plugin.decode()
            )

    def test_configured_primary_stays_primary_even_when_template_is_newer(self):
        primary_url = "https://raw.githubusercontent.com/xingjiu29/Demo2/main/Demo2.plugin"
        template_url = pm._hub("Demo2_remove_ads.lpx")
        primary_atom = "https://github.com/xingjiu29/Demo2/commits/main/Demo2.plugin.atom"
        cache = FakeCache({
            primary_url: (
                "#!name=主源\n"
                "#!desc=主源描述\n"
                "#!author=杏九\n"
                "#!homepage=https://t.me/XinG9102\n"
                "#!loon_version=3.4.0(962)\n"
                "#!date=2026-12-05 00:00:00\n"
                "[Rule]\n"
                "DOMAIN,primary2.example.com,REJECT\n"
            ).encode(),
            template_url: (
                "#!name=可莉外壳\n"
                "#!desc=可莉描述\n"
                "#!author=可莉🅥\n"
                "#!homepage=https://hub.kelee.one\n"
                "#!loon_version=3.5.1(998)\n"
                "#!date=2026-12-20 09:00:00\n"
                "[Rule]\n"
                "DOMAIN,keli2.example.com,REJECT\n"
            ).encode(),
            primary_atom: (
                b'<?xml version="1.0"?><feed><entry>'
                b"<updated>2026-12-05T00:00:00Z</updated></entry></feed>"
            ),
        })
        spec = AppSpec(
            "LatestKeli_remove_ads.lpx",
            "LatestKeli",
            "merged",
            ("xingjiu", primary_url),
            (("keli", template_url),),
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = pm._build_app_result(
                spec,
                Path(tmp),
                cache,
                "https://raw.example/ShuntRules/main",
                now="2026-12-27 12:00:00",
            )
            text = result.plugin.decode("utf-8")
            self.assertEqual(result.report["primary"], primary_url)
            self.assertEqual(result.report["templates"], [template_url])
            self.assertEqual(result.report["sources"][0]["kind"], "primary")
            self.assertEqual(result.report["sources"][0]["tag"], "xingjiu")
            self.assertEqual(
                result.report["sources"][0]["updated_at"], "2026-12-05T00:00:00Z"
            )
            self.assertEqual(result.report["sources"][1]["kind"], "template")
            self.assertEqual(result.report["sources"][1]["tag"], "keli")
            self.assertEqual(
                result.report["sources"][1]["updated_at"], "2026-12-20T01:00:00Z"
            )
            self.assertIn("#!name=可莉外壳\n", text)
            self.assertIn("#!author=杏九[https://github.com/xingjiu29/XinG9]\n", text)
            self.assertIn("#!homepage=https://github.com/xingjiu29/XinG9\n", text)
            self.assertIn("#!loon_version=3.4.0(962)\n", text)
            self.assertNotIn("3.5.1(998)", text)
            self.assertIn("#!date=2026-12-05 00:00:00\n", text)
            self.assertNotIn("2026-12-20 09:00:00", text)
            self.assertNotIn("可莉🅥", text)
            self.assertNotIn("#!homepage=https://hub.kelee.one\n", text)
            self.assertIn("DOMAIN,primary2.example.com,REJECT", text)
            self.assertNotIn("DOMAIN,keli2.example.com,REJECT", text)
            self.assertIn(primary_atom, cache.calls)

    def test_non_keli_template_does_not_contribute_body_or_shell(self):
        primary_url = "https://p.example/primary.plugin"
        template_url = "https://hey.example/alt.plugin"
        files = {
            primary_url: (
                "#!name=主源\n#!desc=主源描述\n#!author=杏九\n"
                "#!homepage=https://t.me/XinG9102\n"
                "[Rule]\nDOMAIN,primary.example.com,REJECT\n"
            ).encode(),
            template_url: (
                "#!name=另一个上游\n#!desc=另一个描述\n#!author=Hey-sayiwanna\n"
                "#!homepage=https://github.com/Hey-sayiwanna/Surge-Modules\n"
                "[Rule]\nDOMAIN,other.example.com,REJECT\n"
            ).encode(),
        }
        spec = AppSpec(
            "NoShell_remove_ads.lpx",
            "NoShell",
            "merged",
            ("xingjiu", primary_url),
            (("hey", template_url),),
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = pm._build_app_result(
                spec,
                Path(tmp),
                FakeCache(files),
                "https://raw.example/ShuntRules/main",
                now="2026-12-27 12:00:00",
            )
            text = result.plugin.decode("utf-8")
            self.assertIn("#!name=主源\n", text)
            self.assertNotIn("#!name=另一个上游", text)
            self.assertIn("DOMAIN,primary.example.com,REJECT", text)
            self.assertNotIn("DOMAIN,other.example.com,REJECT", text)
            self.assertIn(
                "#!author=杏九[https://github.com/xingjiu29/XinG9]\n",
                text,
            )
            self.assertIn("#!homepage=https://github.com/xingjiu29/XinG9\n", text)
            self.assertNotIn("Hey-sayiwanna", text)

    def test_standalone_rewrites_script_cleans_stale_and_keeps_date(self):
        spec = AppSpec(
            "Foo_remove_ads.lpx",
            "Foo",
            "standalone",
            ("xingjiu", "https://p.example/foo.plugin"),
        )
        plugin = (
            "#!name=上游 Foo\n"
            "#!desc=上游描述\n"
            "#!author=杏九\n"
            "#!homepage=https://t.me/XinG9102\n"
            "[Script]\n"
            "http-response ^https?://foo\\.example\\.com/app script-path=https://up.example.com/foo.js, requires-body=true\n"
        )
        cache = FakeCache({
            "https://p.example/foo.plugin": plugin.encode(),
            "https://up.example.com/foo.js": b"console.log('foo');\n",
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "Plugins/Scripts"
            scripts.mkdir(parents=True)
            stale = scripts / "Foo__xingjiu__old.js"
            stale.write_text("old\n", encoding="utf-8")
            first = pm._build_app_result(
                spec, root, cache, "https://base.example/main", now="2026-12-27 09:00:00"
            )
            text = first.plugin.decode("utf-8")
            self.assertIn(
                "#!author=杏九[https://github.com/xingjiu29/XinG9]\n", text
            )
            self.assertIn("#!date=2026-12-27 09:00:00\n", text)
            self.assertIn("Foo__xingjiu__foo.js", text)
            self.assertFalse(stale.exists())
            self.assertTrue((scripts / "Foo__xingjiu__foo.js").is_file())

            second = pm._build_app_result(
                spec, root, cache, "https://base.example/main", now="2026-12-28 09:00:00"
            )
            self.assertFalse(second.changed)
            self.assertEqual(second.date, "2026-12-27 09:00:00")

            (root / "Plugins" / spec.output).write_bytes(
                first.plugin.replace(b"\n", b"\r\n")
            )
            third = pm._build_app_result(
                spec, root, cache, "https://base.example/main", now="2026-12-29 09:00:00"
            )
            self.assertFalse(third.changed)
            self.assertEqual(third.date, "2026-12-27 09:00:00")
            self.assertNotIn(b"\r", third.plugin)
            self.assertEqual(
                (root / "Plugins" / spec.output).read_bytes(),
                third.plugin,
            )

    def test_standalone_rewrites_relative_script_path(self):
        spec = AppSpec(
            "Relative_remove_ads.lpx",
            "Relative",
            "standalone",
            ("xingjiu", "https://p.example/plugin/relative.plugin"),
        )
        plugin = (
            "#!name=Relative\n"
            "#!desc=相对脚本\n"
            "#!author=杏九\n"
            "[Script]\n"
            "http-response ^https?://foo\\.example\\.com/app "
            "script-path=scripts/relative.js, requires-body=true\n"
        )
        script_url = "https://p.example/plugin/scripts/relative.js"
        cache = FakeCache({
            "https://p.example/plugin/relative.plugin": plugin.encode(),
            script_url: b"console.log('relative');\n",
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = pm._build_app_result(
                spec, root, cache, "https://base.example/main", now="2026-12-27 09:00:00"
            )
            text = result.plugin.decode("utf-8")
            self.assertIn(
                "script-path=https://base.example/main/Plugins/Scripts/"
                "Relative__xingjiu__relative.js",
                text,
            )
            self.assertNotIn("script-path=scripts/relative.js", text)
            self.assertTrue(
                (root / "Plugins/Scripts/Relative__xingjiu__relative.js").is_file()
            )
            self.assertEqual(result.script_rows[0]["source"], script_url)

    def test_relative_script_matching_ignores_json_and_map_suffixes(self):
        plugin_url = "https://p.example/plugin/relative.plugin"
        self.assertEqual(
            pm._find_script_urls("script-path=scripts/relative.js", plugin_url),
            ["https://p.example/plugin/scripts/relative.js"],
        )
        for line in (
            "script-path=scripts/relative.json",
            "script-path=scripts/relative.js.map",
        ):
            self.assertEqual(pm._find_script_urls(line, plugin_url), [])
        url_map = {
            "https://p.example/plugin/scripts/relative.js":
                "https://base.example/main/Plugins/Scripts/Relative.js"
        }
        self.assertEqual(
            pm._rewrite_scripts(
                "script-path=scripts/relative.js", url_map, plugin_url
            ),
            "script-path=https://base.example/main/Plugins/Scripts/Relative.js",
        )
        for line in (
            "script-path=scripts/relative.json",
            "script-path=scripts/relative.js.map",
        ):
            self.assertEqual(pm._rewrite_scripts(line, url_map, plugin_url), line)

    def test_angle_bracketed_script_paths_resolve_without_spurious_urls(self):
        plugin_url = "https://p.example/plugin/relative.plugin"
        absolute = (
            "http-request ^https?://x/ script-path=<https://cdn.example.com/app.js>, "
            "requires-body=true"
        )
        relative = (
            "http-request ^https?://x/ script-path=<scripts/relative.js?v=2>, "
            "requires-body=true"
        )
        fragment = (
            "http-request ^https?://x/ script-path=<scripts/relative.js#section>, "
            "requires-body=true"
        )
        self.assertEqual(
            pm._find_script_urls(absolute, plugin_url),
            ["https://cdn.example.com/app.js"],
        )
        self.assertEqual(
            pm._find_script_urls(relative, plugin_url),
            ["https://p.example/plugin/scripts/relative.js"],
        )
        self.assertEqual(
            pm._find_script_urls(fragment, plugin_url),
            ["https://p.example/plugin/scripts/relative.js"],
        )
        url_map = {
            "https://cdn.example.com/app.js": "LOCAL_ABS",
            "https://p.example/plugin/scripts/relative.js": "LOCAL_REL",
        }
        self.assertEqual(
            pm._rewrite_scripts(absolute, url_map, plugin_url),
            "http-request ^https?://x/ script-path=<LOCAL_ABS>, requires-body=true",
        )
        self.assertEqual(
            pm._rewrite_scripts(relative, url_map, plugin_url),
            "http-request ^https?://x/ script-path=LOCAL_REL, requires-body=true",
        )
        self.assertEqual(
            pm._rewrite_scripts(fragment, url_map, plugin_url),
            "http-request ^https?://x/ script-path=LOCAL_REL, requires-body=true",
        )
        for quoted in (
            'http-request ^https?://x/ script-path="scripts/relative.js#section", requires-body=true',
            "http-request ^https?://x/ script-path='scripts/relative.js?v=2', requires-body=true",
        ):
            with self.subTest(quoted=quoted):
                self.assertEqual(
                    pm._find_script_urls(quoted, plugin_url),
                    ["https://p.example/plugin/scripts/relative.js"],
                )
                self.assertEqual(
                    pm._rewrite_scripts(quoted, url_map, plugin_url),
                    "http-request ^https?://x/ script-path=LOCAL_REL, requires-body=true",
                )
        wrapped = (
            "http-request ^https?://x/ script-path=(https://cdn.example.com/app.js), "
            "requires-body=true"
        )
        self.assertEqual(
            pm._find_script_urls(wrapped, plugin_url),
            ["https://cdn.example.com/app.js"],
        )
        self.assertEqual(
            pm._rewrite_scripts(wrapped, url_map, plugin_url),
            "http-request ^https?://x/ script-path=(LOCAL_ABS), requires-body=true",
        )

    def test_standalone_rewrites_relative_resource_paths(self):
        spec = AppSpec(
            "RelativeResource_remove_ads.lpx",
            "RelativeResource",
            "standalone",
            ("xingjiu", "https://p.example/plugin/relative.plugin"),
        )
        plugin = (
            "#!name=RelativeResource\n"
            "#!desc=相对资源\n"
            "#!author=杏九\n"
            "[Rewrite]\n"
            'response if ${url} ~= /^https:\\/\\/foo\\.example\\.com\\/jq$/i then response.json.jq_file("jq/local.jq")\n'
            'response if ${url} ~= /^https:\\/\\/foo\\.example\\.com\\/mock$/i then response.body.mock_file("text", "mock/body.json", 200)\n'
        )
        jq_url = "https://p.example/plugin/jq/local.jq"
        mock_url = "https://p.example/plugin/mock/body.json"
        cache = FakeCache({
            "https://p.example/plugin/relative.plugin": plugin.encode(),
            jq_url: b'{"ok":true}\n',
            mock_url: b'{"body":1}\n',
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = pm._build_app_result(
                spec, root, cache, "https://base.example/main", now="2026-12-27 09:00:00"
            )
            text = result.plugin.decode("utf-8")
            self.assertIn(
                "Resources/RelativeResource__xingjiu__local.jq", text
            )
            self.assertIn(
                "Resources/RelativeResource__xingjiu__body.json", text
            )
            self.assertNotIn('jq_file("jq/local.jq")', text)
            self.assertNotIn('mock_file("text", "mock/body.json"', text)
            self.assertTrue(
                (root / "Plugins/Resources/RelativeResource__xingjiu__local.jq").is_file()
            )
            self.assertTrue(
                (root / "Plugins/Resources/RelativeResource__xingjiu__body.json").is_file()
            )
            self.assertEqual(
                {row["source"] for row in result.resource_rows},
                {jq_url, mock_url},
            )

    def test_standalone_relative_resource_suffix_is_stripped(self):
        spec = AppSpec(
            "RelativeResource_remove_ads.lpx",
            "RelativeResource",
            "standalone",
            ("xingjiu", "https://p.example/plugin/relative.plugin"),
        )
        plugin = (
            "#!name=RelativeResource\n"
            "#!desc=相对资源\n"
            "#!author=杏九\n"
            "[Rewrite]\n"
            'response if ${url} ~= /^https:\\/\\/foo\\.example\\.com\\/jq$/i then response.json.jq_file("jq/local.jq?v=2#frag")\n'
            'response if ${url} ~= /^https:\\/\\/foo\\.example\\.com\\/mock$/i then mock_file("text", "mock/body.json?v=3", 200)\n'
            'jq_file = "jq/assign.jq?v=4"\n'
        )
        jq_url = "https://p.example/plugin/jq/local.jq"
        mock_url = "https://p.example/plugin/mock/body.json"
        assign_url = "https://p.example/plugin/jq/assign.jq"
        cache = FakeCache({
            "https://p.example/plugin/relative.plugin": plugin.encode(),
            jq_url: b'{"ok":true}\n',
            mock_url: b'{"body":1}\n',
            assign_url: b'{"assign":true}\n',
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = pm._build_app_result(
                spec, root, cache, "https://base.example/main", now="2026-12-27 09:00:00"
            )
            text = result.plugin.decode("utf-8")
            self.assertIn("Resources/RelativeResource__xingjiu__local.jq", text)
            self.assertIn("Resources/RelativeResource__xingjiu__body.json", text)
            self.assertIn("Resources/RelativeResource__xingjiu__assign.jq", text)
            self.assertNotIn("?v=", text)
            self.assertNotIn("#frag", text)
            self.assertEqual(
                {row["source"] for row in result.resource_rows},
                {jq_url, mock_url, assign_url},
            )

    def test_jdpure_keeps_local_script_and_updates_manifest_row(self):
        base_url = "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main"
        jd_template = (
            "#!name=京东去广告\n"
            "#!desc=旧\n"
            "#!openUrl=https://apps.apple.com/app/id1\n"
            "#!author=RuCu6[https://github.com/RuCu6], 可莉🅥[https://example.com/k]\n"
            "#!tag=去广告\n"
            "#!system=\n"
            "#!system_version=\n"
            "#!icon=https://hub.kelee.one/icons/app/JD.png\n"
            "#!date=2026-10-02 13:57:49\n"
            "[Rule]\n"
            "DOMAIN,api.m.jd.com,REJECT\n"
            "[Script]\n"
            'response if ${url} ~= /^https:\\/\\/api\\.m\\.jd\\.com\\/x/i then script("https://hub.kelee.one/js/JD/old.js") with tag="jd"\n'
        )
        jd_waimai = (
            "#!name=京东外卖\n"
            "#!desc=旧外卖\n"
            "#!author=Maasea[https://github.com/Maasea]\n"
            "#!date=2026-10-01 10:00:00\n"
            "[Rewrite]\n"
            "request if ${url} ~= /^https:\\/\\/api\\.m\\.jd\\.com\\/y/i then reject_dict(200)\n"
        )
        cache = FakeCache({
            pm._hub("JD_remove_ads.lpx"): jd_template.encode(),
            pm._hub("JDWaimai_remove_ads.lpx"): jd_waimai.encode(),
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Plugins/Scripts").mkdir(parents=True)
            local_script = root / "Plugins/Scripts/JDPure__hey__JDPure.js"
            local_script.write_bytes(b'VERSION = "v1";\nconsole.log(1);\n')
            (root / "Plugins/Scripts/Other__local__OldArgument.js").write_bytes(
                b'VERSION = "v1";\nconsole.log("argument");\n'
            )
            (root / "Plugins/Scripts/Other__local__OldRule.js").write_bytes(
                b'VERSION = "v1";\nconsole.log("rule");\n'
            )
            local_plugin = root / "Plugins/JDPure.lpx"
            local_plugin.write_text(
                "#!name=京东去广告\n"
                "#!desc=Hey 描述\n"
                "#!author=Hey-sayiwanna[https://github.com/Hey-sayiwanna/Surge-Modules]\n"
                "#!tag=旧标签\n"
                "#!system=iOS,iPadOS\n"
                "#!homepage=https://github.com/Hey-sayiwanna/Surge-Modules\n"
                "#!loon_version=3.2.1(734)\n"
                "#!icon=https://raw.example/ShuntRules/main/Icons/App/JD.png\n"
                "#!date=2026-12-26 15:25:28\n"
                "[Argument]\n"
                "note = Plugins/Scripts/Other__local__OldArgument.js\n"
                "[Rule]\n"
                "AND,((DOMAIN-SUFFIX,jd.com),(PROTOCOL,QUIC)),REJECT-NO-DROP\n"
                "COMMENT,Plugins/Scripts/Other__local__OldRule.js\n"
                "[Script]\n"
                f"http-response ^https?://api\\.m\\.jd\\.com/app script-path={base_url}/Plugins/Scripts/JDPure__hey__JDPure.js, requires-body=true\n",
                encoding="utf-8",
            )
            previous_row = {
                "name": "JDPure",
                "plugin": "Plugins/JDPure.lpx",
                "scripts": [{
                    "file": "Plugins/Scripts/JDPure__hey__JDPure.js",
                    "source": "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/JD/JDPure.v23.js",
                    "version": "v1",
                    "sha256": hashlib.sha256(local_script.read_bytes()).hexdigest(),
                    "size": local_script.stat().st_size,
                }],
            }
            result = pm._build_app_result(
                SPEC_BY_OUTPUT["JDPure.lpx"],
                root,
                cache,
                base_url,
                now="2026-12-27 12:00:00",
            )
            text = result.plugin.decode("utf-8")
            self.assertEqual(
                text.count("Plugins/Scripts/JDPure__hey__JDPure.js"), 1
            )
            self.assertNotIn("JD__", text)
            self.assertIn(
                "#!author=Hey-sayiwanna[https://github.com/Hey-sayiwanna/Surge-Modules]\n",
                text,
            )
            self.assertIn(
                "#!homepage=https://github.com/Hey-sayiwanna/Surge-Modules\n",
                text,
            )
            # JDPure uses the Keli JD shell for name/icon/openUrl/tag/system,
            # while desc, author, homepage, loon_version and date follow Hey.
            self.assertIn("#!name=京东去广告\n", text)
            self.assertIn("#!icon=https://hub.kelee.one/icons/app/JD.png\n", text)
            self.assertIn("#!openUrl=https://apps.apple.com/app/id1\n", text)
            self.assertIn("#!tag=去广告\n", text)
            self.assertIn("#!system=iOS,iPadOS\n", text)
            self.assertNotIn("RuCu6", text)
            self.assertNotIn("Maasea", text)
            self.assertNotIn("DOMAIN,api.m.jd.com,REJECT", text)
            self.assertNotIn(f"{base_url}/Plugins/Scripts/JDPure__hey__JDPure.js", cache.calls)
            self.assertEqual(result.scripts, {})

            row = pm._merge_jdpure_manifest_row(previous_row, result, root)
            self.assertEqual(row["name"], "JDPure")
            self.assertEqual(
                [item["file"] for item in row["scripts"]],
                ["Plugins/Scripts/JDPure__hey__JDPure.js"],
            )
            self.assertEqual(row["scripts"][0]["file"], "Plugins/Scripts/JDPure__hey__JDPure.js")
            self.assertEqual(
                row["scripts"][0]["sha256"],
                hashlib.sha256(_lf_bytes(local_script)).hexdigest(),
            )
            expected_fields = version_fields(local_script.read_text(encoding="utf-8"))
            self.assertEqual(row["scripts"][0]["version"], expected_fields["version"])
            self.assertEqual(
                row["scripts"][0]["body_sha256"], expected_fields["body_sha256"]
            )
            source = previous_row["scripts"][0]["source"]
            self.assertEqual(row["scripts"][0]["source"], source)

            local_script.write_bytes(b'VERSION = "v2";\nconsole.log(2);\n')
            changed_row = pm._merge_jdpure_manifest_row(previous_row, result, root)
            self.assertTrue(changed_row["changed"])
            self.assertEqual(changed_row["scripts"][0]["source"], source)
            self.assertEqual(
                changed_row["scripts"][0]["sha256"],
                hashlib.sha256(_lf_bytes(local_script)).hexdigest(),
            )
            self.assertEqual(changed_row["scripts"][0]["version"], "v2")

            local_script.write_bytes(
                b'\xef\xbb\xbfVERSION = "v3";\nconsole.log(3);\n'
            )
            bom_row = pm._merge_jdpure_manifest_row(previous_row, result, root)
            self.assertEqual(
                bom_row["scripts"][0]["sha256"],
                hashlib.sha256(b'VERSION = "v3";\nconsole.log(3);\n').hexdigest(),
            )
            self.assertEqual(
                bom_row["scripts"][0]["size"],
                len(b'VERSION = "v3";\nconsole.log(3);\n'),
            )
            self.assertEqual(bom_row["scripts"][0]["version"], "v3")

    def test_build_isolates_failures_updates_manifest_and_writes_report(self):
        good = AppSpec(
            "Good_remove_ads.lpx",
            "Good",
            "standalone",
            ("xingjiu", "https://p.example/good.plugin"),
        )
        bad = AppSpec(
            "Bad_remove_ads.lpx",
            "Bad",
            "standalone",
            ("xingjiu", "https://p.example/missing.plugin"),
        )
        cache = FakeCache({
            "https://p.example/good.plugin": (
                "#!name=Good\n#!author=杏九\n#!homepage=https://t.me/XinG9102\n"
                "[Rule]\nDOMAIN,good.example.com,REJECT\n"
            ).encode(),
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            old_bad = plugins / "Bad_remove_ads.lpx"
            old_bad.write_text("#!name=Old Bad\n#!date=2026-01-01\n", encoding="utf-8")
            manifest = {
                "merged": [{"name": "Old Bad", "file": "Plugins/Bad_remove_ads.lpx"}],
                "taobao": {"name": "Legacy Taobao"},
                "taobao_error": "legacy error",
            }
            (plugins / "manifest.json").write_text(
                json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            with mock.patch.object(pm, "APP_SPECS", [good, bad]):
                report = pm.build_plugin_merges_mirror(
                    root, cache, "https://base.example/main", now="2026-12-27 12:00:00"
                )
            self.assertTrue((plugins / "Good_remove_ads.lpx").is_file())
            self.assertEqual(old_bad.read_text(encoding="utf-8"), "#!name=Old Bad\n#!date=2026-01-01\n")
            self.assertIn("Bad_remove_ads.lpx", report["errors"])
            self.assertIn("error", report["apps"]["Bad_remove_ads.lpx"])
            self.assertEqual(report["apps"]["Good_remove_ads.lpx"]["changed"], True)
            saved_manifest = json.loads((plugins / "manifest.json").read_text(encoding="utf-8"))
            files = {row["file"] for row in saved_manifest["merged"]}
            self.assertEqual(files, {"Plugins/Good_remove_ads.lpx", "Plugins/Bad_remove_ads.lpx"})
            self.assertIn("Bad_remove_ads.lpx", saved_manifest["merged_errors"])
            self.assertNotIn("taobao", saved_manifest)
            self.assertNotIn("taobao_error", saved_manifest)
            saved_report = json.loads((root / pm.REPORT_FILE).read_text(encoding="utf-8"))
            self.assertEqual(saved_report["retired"], dict(sorted(RETIRED_PLUGIN_MAP.items())))

    def test_partial_build_preserves_report_errors_for_unselected_apps(self):
        good = AppSpec(
            "Good_remove_ads.lpx",
            "Good",
            "standalone",
            ("xingjiu", "https://p.example/good.plugin"),
        )
        bad = AppSpec(
            "Bad_remove_ads.lpx",
            "Bad",
            "standalone",
            ("xingjiu", "https://p.example/missing.plugin"),
        )
        cache = FakeCache({
            "https://p.example/good.plugin": (
                "#!name=Good\n#!author=杏九\n[Rule]\nDOMAIN,good.example.com,REJECT\n"
            ).encode(),
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            previous_report = {
                "version": 1,
                "apps": {
                    bad.output: {"name": "Bad", "error": "old failure"},
                },
                "errors": {bad.output: "old failure"},
            }
            (root / pm.REPORT_FILE).write_text(
                json.dumps(previous_report, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            with mock.patch.object(pm, "APP_SPECS", [good, bad]):
                report = pm.build_plugin_merges_mirror(
                    root,
                    cache,
                    "https://base.example/main",
                    only={good.output},
                    now="2026-12-27 12:00:00",
                )
            self.assertEqual(report["errors"], {bad.output: "old failure"})
            self.assertIn("error", report["apps"][bad.output])
            self.assertNotIn("error", report["apps"][good.output])
            self.assertTrue(report["apps"][good.output]["changed"])

    def test_full_build_drops_removed_manifest_rows_and_errors(self):
        good = AppSpec(
            "Good_remove_ads.lpx",
            "Good",
            "standalone",
            ("xingjiu", "https://p.example/good.plugin"),
        )
        cache = FakeCache({
            "https://p.example/good.plugin": (
                "#!name=Good\n#!author=杏九\n[Rule]\nDOMAIN,good.example.com,REJECT\n"
            ).encode(),
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugins = root / "Plugins"
            plugins.mkdir()
            previous_manifest = {
                "merged": [
                    {"name": "Stale", "file": "Plugins/Stale_remove_ads.lpx"},
                    {"name": "Good", "file": "Plugins/Good_remove_ads.lpx"},
                ],
                "merged_errors": {"Stale_remove_ads.lpx": "old failure"},
            }
            (plugins / "manifest.json").write_text(
                json.dumps(previous_manifest, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            with mock.patch.object(pm, "APP_SPECS", [good]):
                pm.build_plugin_merges_mirror(
                    root, cache, "https://base.example/main",
                    now="2026-12-27 12:00:00",
                )
            saved_manifest = json.loads(
                (plugins / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                [row["file"] for row in saved_manifest["merged"]],
                ["Plugins/Good_remove_ads.lpx"],
            )
            self.assertNotIn("merged_errors", saved_manifest)


class RegistryTests(unittest.TestCase):
    def test_registry_covers_active_merged_plugins_and_retired_files(self):
        outputs = [spec.output for spec in APP_SPECS]
        self.assertEqual(len(outputs), len(set(outputs)))
        self.assertEqual(
            set(outputs),
            {
                "JDPure.lpx",
                "Amap_remove_ads.lpx",
                "Cainiao_remove_ads.lpx",
                "FleaMarket_remove_ads.lpx",
                "LuckinCoffee_remove_ads.lpx",
                "QQMusic_remove_ads.lpx",
                "Taobao_remove_ads.lpx",
                "YouTube_remove_ads.lpx",
                "DragonRead_remove_ads.lpx",
            },
        )
        self.assertEqual(
            MERGED_HUB_OVERRIDES,
            {
                "Amap_remove_ads.lpx",
                "Cainiao_remove_ads.lpx",
                "DragonRead_remove_ads.lpx",
                "FleaMarket_remove_ads.lpx",
                "LuckinCoffee_remove_ads.lpx",
                "QQMusic_remove_ads.lpx",
                "Taobao_remove_ads.lpx",
                "YouTube_remove_ads.lpx",
            },
        )
        self.assertEqual(
            set(RETIRED_PLUGIN_MAP),
            {"JD_remove_ads.lpx", "JDWaimai_remove_ads.lpx"},
        )
        self.assertEqual(RETIRED_PLUGIN_MAP["JD_remove_ads.lpx"], "JDPure.lpx")
        self.assertEqual(RETIRED_PLUGIN_MAP["JDWaimai_remove_ads.lpx"], "JDPure.lpx")
        # Retained plugins absent from the registry were removed with the
        # Loon.lcf allowlist shrink.
        for removed in (
            "TaobaoGlobal_remove_ads.lpx",
            "TaobaoFlash_remove_ads.lpx",
            "TencentVideoHD_remove_ads.lpx",
            "Tmall_remove_ads.lpx",
            "Tencent_Video_remove_ads.lpx",
            "Weibo_remove_ads.lpx",
        ):
            self.assertNotIn(removed, SPEC_BY_OUTPUT)
        # Taobao main replaces the Keli plugin body with Xingjiu's plugin.
        taobao = SPEC_BY_OUTPUT["Taobao_remove_ads.lpx"]
        self.assertEqual(taobao.kind, "merged")
        self.assertEqual(taobao.primary, ("xingjiu", pm._xingjiu("Taobao")))
        self.assertEqual(
            taobao.templates,
            (("keli", pm._hub("Taobao_remove_ads.lpx")),),
        )
        self.assertIn("Taobao_remove_ads.lpx", MERGED_HUB_OVERRIDES)
        self.assertTrue(SPEC_BY_OUTPUT["JDPure.lpx"].template_shell)
        xingjiu_outputs = [spec.output for spec in APP_SPECS if spec.primary[0] == "xingjiu"]
        hey_outputs = [spec.output for spec in APP_SPECS if spec.primary[0] == "hey"]
        devchristian_outputs = [
            spec.output for spec in APP_SPECS if spec.primary[0] == "devchristian"
        ]
        sweliar_outputs = [spec.output for spec in APP_SPECS if spec.primary[0] == "sweliar"]
        msdogo_outputs = [spec.output for spec in APP_SPECS if spec.primary[0] == "msdogo"]
        self.assertEqual(len(xingjiu_outputs), 3)
        self.assertEqual(len(hey_outputs), 3)
        self.assertEqual(len(devchristian_outputs), 1)
        self.assertEqual(sweliar_outputs, ["DragonRead_remove_ads.lpx"])
        dragonread = SPEC_BY_OUTPUT["DragonRead_remove_ads.lpx"]
        self.assertEqual(dragonread.kind, "merged")
        self.assertEqual(
            dragonread.primary,
            ("sweliar", pm._sweliar("FanqieNovel_AdBlock_Pro.lpx")),
        )
        self.assertEqual(
            dragonread.templates,
            (("keli", pm._hub("DragonRead_remove_ads.lpx")),),
        )
        self.assertEqual(msdogo_outputs, ["QQMusic_remove_ads.lpx"])
        qqmusic = SPEC_BY_OUTPUT["QQMusic_remove_ads.lpx"]
        self.assertEqual(qqmusic.kind, "merged")
        self.assertEqual(
            qqmusic.primary,
            ("msdogo", pm._msdogo("QQMusic_Remove_Ads.lpx")),
        )
        self.assertEqual(
            qqmusic.templates,
            (("keli", pm._hub("QQMusic_remove_ads.lpx")),),
        )
        self.assertEqual(
            len(xingjiu_outputs)
            + len(hey_outputs)
            + len(devchristian_outputs)
            + len(sweliar_outputs)
            + len(msdogo_outputs),
            9,
        )
        from Sources.Core.plugin_utils import ACTIVE_PLUGIN_FILENAMES
        self.assertTrue(set(outputs) <= set(ACTIVE_PLUGIN_FILENAMES))

    def test_plugin_mirror_registries_stay_in_sync(self):
        from Sources.Core import plugins as plugin_mirror
        from Sources.Core.plugin_utils import ACTIVE_PLUGIN_FILENAMES

        self.assertEqual(
            MERGED_HUB_OVERRIDES,
            {spec.output for spec in APP_SPECS if spec.kind == "merged"},
        )
        self.assertTrue(MERGED_HUB_OVERRIDES <= plugin_mirror.LOCAL_OVERRIDES)
        self.assertEqual(
            plugin_mirror.GENERATED_PLUGINS,
            {plugin_mirror.APPLEFLOW_PLUGIN_FILENAME},
        )
        self.assertEqual(plugin_mirror.RETIRED_PLUGIN_FILENAMES, set(RETIRED_PLUGIN_MAP))
        self.assertIn("JDPure.lpx", plugin_mirror.LOCAL_PLUGINS)
        self.assertNotIn("JDPure.lpx", plugin_mirror.LOCAL_OVERRIDES)
        self.assertIn("Taobao_remove_ads.lpx", plugin_mirror.LOCAL_OVERRIDES)
        self.assertIn("Taobao_remove_ads.lpx", MERGED_HUB_OVERRIDES)
        self.assertTrue(plugin_mirror.LOCAL_FILES <= set(ACTIVE_PLUGIN_FILENAMES))
        self.assertTrue({spec.output for spec in APP_SPECS} <= set(ACTIVE_PLUGIN_FILENAMES))
        self.assertIn("QQMusic_remove_ads.lpx", plugin_mirror.LOCAL_OVERRIDES)
        self.assertIn("QQMusic_remove_ads.lpx", MERGED_HUB_OVERRIDES)

    def test_hub_filter_and_refresh_drop_retired_rows(self):
        from Sources.Core import plugins as plugin_mirror

        items = [
            {"url": "https://hub.kelee.one/plugins/JD_remove_ads.lpx"},
            {"url": "https://hub.kelee.one/plugins/JDWaimai_remove_ads.lpx"},
            {"url": "https://hub.kelee.one/plugins/Keep.lpx"},
        ]
        filtered = plugin_mirror._filter_retired_items(items)
        self.assertEqual(
            [item["url"] for item in filtered],
            ["https://hub.kelee.one/plugins/Keep.lpx"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "Plugins"
            plugin_dir.mkdir()
            local = plugin_dir / "DragonRead_remove_ads.lpx"
            local.write_bytes(b"#!name=Dragon\n#!date=2026-12-27 10:00:00\n")
            hub = {
                "count": 2,
                "expected": 2,
                "plugins": [
                    {
                        "name": "旧京东",
                        "file": "Plugins/JD_remove_ads.lpx",
                    },
                    {
                        "name": "旧番",
                        "file": "Plugins/DragonRead_remove_ads.lpx",
                    },
                ],
            }
            refreshed = plugin_mirror.refresh_hub_overrides(root, hub)
            self.assertEqual([row["file"] for row in refreshed["plugins"]], [
                "Plugins/DragonRead_remove_ads.lpx",
            ])
            self.assertEqual(refreshed["count"], 1)
            self.assertEqual(refreshed["expected"], 1)
            self.assertEqual(refreshed["plugins"][0]["name"], "Dragon")


class RepoPluginMergeTests(unittest.TestCase):
    def test_all_merge_outputs_exist_and_only_reference_local_scripts(self):
        script_urls = {}
        local_script_prefix = (
            "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main/Plugins/Scripts/"
        )
        local_resource_prefix = (
            "https://raw.githubusercontent.com/Anonymousnl/ShuntRules/main/Plugins/Resources/"
        )
        for spec in APP_SPECS:
            path = REPO_ROOT / "Plugins" / spec.output
            self.assertTrue(path.is_file(), spec.output)
            text = _lf_text(path)
            urls = re.findall(r"https?://[^\s\"'<>(),]+?\.js(?:\?[^\s\"'<>(),]*)?", text)
            for url in urls:
                self.assertIn(
                    local_script_prefix, url,
                    f"{spec.output} references non-local script {url}",
                )
                local = REPO_ROOT / "Plugins/Scripts" / url.rsplit("/", 1)[-1]
                self.assertTrue(local.is_file(), f"{spec.output} missing {local.name}")
                script_urls.setdefault(spec.output, set()).add(local.name)
            for url in pm._find_resource_urls(text, ""):
                self.assertIn(
                    local_resource_prefix, url,
                    f"{spec.output} references non-local resource {url}",
                )
                local = REPO_ROOT / "Plugins/Resources" / url.rsplit("/", 1)[-1]
                self.assertTrue(local.is_file(), f"{spec.output} missing {local.name}")
        # Every merged/generated plugin with script rules must reference local scripts.
        # Rules-only plugins (for example QQMusic from msdogo) legitimately have none.
        for spec in APP_SPECS:
            text = _lf_text(REPO_ROOT / "Plugins" / spec.output)
            doc = pm.parse_plugin(text)
            if pm._clean_lines(doc.sections.get("Script", [])):
                self.assertTrue(
                    script_urls.get(spec.output, set()),
                    spec.output,
                )

    def test_generated_headers_use_primary_author_homepage_and_keep_template_icon(self):
        expected_homepages = {
            "xingjiu": "https://github.com/xingjiu29/XinG9",
            "hey": "https://github.com/Hey-sayiwanna/Surge-Modules",
            "devchristian": "https://github.com/devchristian1337/loon-plugins/blob/main/README.md",
            "sweliar": "https://github.com/sweliar/loon-fanqie-adblock",
            "msdogo": "https://github.com/msdogo/loon-plugins",
        }
        for spec in APP_SPECS:
            with self.subTest(plugin=spec.output):
                header = pm.parse_plugin(
                    _lf_text(REPO_ROOT / "Plugins" / spec.output)
                ).header
                self.assertNotIn("可莉", header.get("author", ""))
                self.assertNotIn("t.me/XinG9102", header.get("author", ""))
                self.assertIn(
                    header.get("homepage", ""),
                    {"", expected_homepages[spec.primary[0]]},
                )
                if spec.kind == "merged":
                    self.assertTrue(
                        header.get("icon", "").startswith(
                            "https://hub.kelee.one/icons/app/"
                        ),
                        header.get("icon", ""),
                    )

    def test_replaced_keli_plugins_have_no_keli_body_or_scripts(self):
        for spec in APP_SPECS:
            if spec.kind != "merged":
                continue
            text = _lf_text(REPO_ROOT / "Plugins" / spec.output)
            self.assertNotIn("__keli__", text, spec.output)
        for name in (
            "Plugins/Scripts/Taobao__keli__Taobao_remove_ads.js",
            "Plugins/Scripts/YouTube__keli__YouTube_remove_ads_request.js",
            "Plugins/Scripts/YouTube__keli__YouTube_remove_ads_response.js",
        ):
            self.assertFalse((REPO_ROOT / name).exists(), name)
        for name in (
            "Plugins/Resources/Amap__keli__updatable.jq",
            "Plugins/Resources/Amap__keli__search_poi_detail.jq",
        ):
            self.assertFalse((REPO_ROOT / name).exists(), name)

    def test_retired_hub_files_are_removed_and_documented(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for old, new in RETIRED_PLUGIN_MAP.items():
            self.assertFalse((REPO_ROOT / "Plugins" / old).exists(), old)
            self.assertIn(old, readme)
            self.assertIn(new, readme)
        hub = json.loads((REPO_ROOT / "Plugins/hub-manifest.json").read_text(encoding="utf-8"))
        hub_files = {row["file"] for row in hub["plugins"]}
        for old in RETIRED_PLUGIN_MAP:
            self.assertNotIn(f"Plugins/{old}", hub_files)
        self.assertEqual(hub["count"], len(hub["plugins"]))
        self.assertEqual(hub["expected"], len(hub["plugins"]))
        self.assertEqual(hub["count"], 26)
        self.assertIn("已下线重复旧文件", readme)

    def test_merge_manifest_and_report_match_disk(self):
        manifest = json.loads((REPO_ROOT / "Plugins/manifest.json").read_text(encoding="utf-8"))
        merged = manifest.get("merged")
        self.assertIsInstance(merged, list)
        self.assertEqual(len(merged), 8)
        self.assertFalse(manifest.get("merged_errors"))
        seen = set()
        for row in merged:
            self.assertIn(row["file"], {f"Plugins/{spec.output}" for spec in APP_SPECS if spec.kind != "jdpure"})
            self.assertNotIn(row["file"], seen)
            seen.add(row["file"])
            path = REPO_ROOT / row["file"]
            self.assertTrue(path.is_file())
            payload = _lf_bytes(path)
            self.assertEqual(row["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(row["size"], len(payload))
            for script in row.get("scripts", []):
                script_path = REPO_ROOT / script["file"]
                self.assertTrue(script_path.is_file(), script["file"])
                script_payload = _lf_bytes(script_path)
                self.assertEqual(script["sha256"], hashlib.sha256(script_payload).hexdigest())
                self.assertEqual(script["size"], len(script_payload))
            for resource in row.get("resources", []):
                resource_path = REPO_ROOT / resource["file"]
                self.assertTrue(resource_path.is_file(), resource["file"])
                resource_payload = _lf_bytes(resource_path)
                self.assertEqual(resource["sha256"], hashlib.sha256(resource_payload).hexdigest())
                self.assertEqual(resource["size"], len(resource_payload))

        jdpure = manifest["jdpure"]
        jd_path = REPO_ROOT / "Plugins/JDPure.lpx"
        self.assertEqual(jdpure["sha256"], hashlib.sha256(_lf_bytes(jd_path)).hexdigest())
        self.assertEqual(
            [s["file"] for s in jdpure["scripts"]],
            ["Plugins/Scripts/JDPure__hey__JDPure.js"],
        )

        report = json.loads((REPO_ROOT / "Plugins/merge-report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["errors"], {})
        self.assertEqual(set(report["apps"]), {spec.output for spec in APP_SPECS})
        self.assertEqual(report["retired"], dict(sorted(RETIRED_PLUGIN_MAP.items())))
        self.assertEqual(report["upstreams"], pm.UPSTREAM_URLS)
        source_tags = set(report["upstreams"]) | {"keli"}
        for app in report["apps"].values():
            for source in app.get("sources", []):
                self.assertIn(source["tag"], source_tags)
        for spec in APP_SPECS:
            self.assertIn(spec.primary[0], report["upstreams"])
        for output in ("Amap_remove_ads.lpx", "JDPure.lpx"):
            app = report["apps"][output]
            self.assertEqual(app["date"], pm.parse_plugin(_lf_text(REPO_ROOT / "Plugins" / output)).header["date"])
            self.assertTrue(app["sources"])

    def test_merge_report_documents_primary_body_replacement(self):
        report = json.loads((REPO_ROOT / "Plugins/merge-report.json").read_text(encoding="utf-8"))
        merged_specs = [spec for spec in APP_SPECS if spec.kind == "merged"]
        for spec in merged_specs:
            with self.subTest(plugin=spec.output):
                app = report["apps"][spec.output]
                self.assertEqual(app["kept"]["template"], 0)
                self.assertEqual(app["dropped"], {})
                self.assertEqual(app["warnings"], [])
                self.assertEqual(app["sources"][0]["kind"], "primary")
                self.assertEqual(app["sources"][1]["kind"], "template")
                self.assertEqual(app["sources"][0]["tag"], spec.primary[0])
                self.assertEqual(app["sources"][1]["tag"], "keli")

        amap = report["apps"]["Amap_remove_ads.lpx"]
        self.assertNotIn("resources", amap)
        amap_text = _lf_text(REPO_ROOT / "Plugins/Amap_remove_ads.lpx")
        self.assertNotIn("hub.kelee.one/jq", amap_text)
        self.assertIn("Amap__hey__AmapPure.js", amap_text)
        self.assertNotIn("Amap__keli__", amap_text)

        jd_text = _lf_text(REPO_ROOT / "Plugins/JDPure.lpx")
        self.assertNotIn("JD_remove_ads", jd_text)
        self.assertNotIn("JDWaimai", jd_text)

        taobao_text = _lf_text(REPO_ROOT / "Plugins/Taobao_remove_ads.lpx")
        self.assertIn("Taobao__xingjiu__Taobao.js", taobao_text)
        self.assertNotIn("Taobao__keli__", taobao_text)
        taobao_report = report["apps"]["Taobao_remove_ads.lpx"]
        self.assertEqual(taobao_report["kept"]["template"], 0)
        self.assertEqual(taobao_report["sources"][0]["kind"], "primary")
        self.assertEqual(taobao_report["sources"][1]["kind"], "template")
        self.assertNotIn("rule_patches", taobao_report)
        self.assertFalse(hasattr(pm, "TAOBAO_RULE_PATCHES"))
        self.assertNotIn("rule_patches", pm.AppSpec.__dataclass_fields__)

    def test_taobao_plugin_keeps_upstream_rules_without_local_patch(self):
        doc = pm.parse_plugin(
            _lf_text(REPO_ROOT / "Plugins/Taobao_remove_ads.lpx")
        )
        rules = pm._clean_lines(doc.sections.get("Rule", []))
        self.assertEqual(len([rule for rule in rules if rule.startswith("AND,")]), 17)
        for rule in (
            "AND,((DOMAIN,guide-acs.m.taobao.com),(PROTOCOL,QUIC)),REJECT",
            "AND,((DOMAIN,guide-acs.m.taobao.com),(DEST-PORT,443),"
            "(NOT,((PROTOCOL,HTTPS)))),REJECT",
            "AND,((DOMAIN,guide-acs.m.taobao.com.gds.alibabadns.com),"
            "(PROTOCOL,QUIC)),REJECT",
            "AND,((DOMAIN,guide-acs.m.taobao.com.gds.alibabadns.com),"
            "(DEST-PORT,443),(NOT,((PROTOCOL,HTTPS)))),REJECT",
            "AND,((PROTOCOL,QUIC),(OR,((IP-CIDR,59.82.0.0/16,no-resolve),"
            "(IP-CIDR,203.119.0.0/16,no-resolve),(IP-CIDR,106.11.0.0/16,no-resolve),"
            "(IP-CIDR,140.205.0.0/16,no-resolve)))),REJECT",
            "AND,((DEST-PORT,443),(PROTOCOL,TCP),(NOT,((PROTOCOL,HTTPS))),"
            "(OR,((IP-CIDR,59.82.0.0/16,no-resolve),"
            "(IP-CIDR,203.119.0.0/16,no-resolve),"
            "(IP-CIDR,106.11.0.0/16,no-resolve),"
            "(IP-CIDR,140.205.0.0/16,no-resolve)))),REJECT",
        ):
            self.assertEqual(rules.count(rule), 1, rule)
        self.assertEqual(len(rules), len(set(rules)))

    def test_script_hosts_are_not_blocked_by_effective_domain_reject_rules(self):
        for spec in APP_SPECS:
            doc = pm.parse_plugin((REPO_ROOT / "Plugins" / spec.output).read_text(encoding="utf-8-sig"))
            rules = []
            for line in pm._clean_lines(doc.sections.get("Rule", [])):
                kind, value, policy = _test_rule_info(line)
                if kind.upper() in {"DOMAIN", "DOMAIN-SUFFIX"} and policy:
                    rules.append((kind.upper(), value.lower().strip("."), policy))
            for line in pm._clean_lines(doc.sections.get("Script", [])):
                pattern, _ = _test_rewrite_pattern_info(line)
                for host in _test_extract_hosts(pattern):
                    for kind, value, policy in rules:
                        if kind == "DOMAIN":
                            matched = host == value
                        else:
                            matched = host == value or host.endswith("." + value)
                        if matched:
                            self.assertNotIn(
                                "REJECT",
                                policy.upper(),
                                f"{spec.output} blocks script host {host}",
                            )
                            break

    def test_youtube_uses_devchristian_primary_and_keeps_upstream_desc(self):
        path = REPO_ROOT / "Plugins/YouTube_remove_ads.lpx"
        text = _lf_text(path)
        doc = pm.parse_plugin(text)
        header = doc.header
        self.assertEqual(header["name"], "YouTube去广告")
        self.assertTrue(header["desc"].startswith("Removes ads from the YouTube app"))
        self.assertRegex(header["date"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertEqual(header["date"], "2026-11-07 00:00:00")
        self.assertEqual(
            header["author"],
            "devchristian1337[https://github.com/devchristian1337/loon-plugins]",
        )
        self.assertEqual(
            header["homepage"],
            "https://github.com/devchristian1337/loon-plugins/blob/main/README.md",
        )
        self.assertTrue(
            header["icon"].startswith("https://hub.kelee.one/icons/app/")
        )
        self.assertNotIn("# 汉化说明", text)
        self.assertNotIn("__keli__", text)
        self.assertIn("YouTube__devchristian__request.min.js", text)
        self.assertIn("YouTube__devchristian__response.min.js", text)
        self.assertEqual(
            pm._clean_lines(doc.sections.get("Rule", [])),
            [
                "AND,((DOMAIN,youtubei.googleapis.com),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT",
                "AND,((DOMAIN,youtubei-att.googleapis.com),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT",
                "AND,((DOMAIN-SUFFIX,googlevideo.com),(PROTOCOL,QUIC)),REJECT",
                "AND,((DOMAIN-SUFFIX,googlevideo.com),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT",
            ],
        )
        self.assertIn(
            "background_playback = switch,false,tag=Background playback,desc=Keeps audio playing",
            text,
        )

    def test_qqmusic_uses_msdogo_primary_and_keeps_kelee_shell(self):
        path = REPO_ROOT / "Plugins/QQMusic_remove_ads.lpx"
        text = _lf_text(path)
        doc = pm.parse_plugin(text)
        header = doc.header
        self.assertEqual(header["name"], "QQ音乐去广告")
        self.assertEqual(
            header["desc"],
            "去除QQ音乐开屏广告、音频贴片与页面广告，不影响听歌与歌单加载",
        )
        self.assertEqual(header["date"], "2026-12-30 00:00:00")
        self.assertEqual(
            header["author"],
            "msdogo[https://github.com/msdogo/loon-plugins]",
        )
        self.assertEqual(header["homepage"], "https://github.com/msdogo/loon-plugins")
        self.assertEqual(header["icon"], "https://hub.kelee.one/icons/app/QQMusic.png")
        self.assertEqual(header["openUrl"], "https://apps.apple.com/app/id414603431")
        self.assertEqual(header["tag"], "去广告")
        self.assertEqual(header["system"], "iOS,iPadOS")
        self.assertEqual(header["loon_version"], "3.5.1(983)")
        self.assertNotIn("可莉", header["author"])

        self.assertEqual(
            pm._clean_lines(doc.sections.get("Argument", [])),
            [
                "remove_topbanner = switch,true,tag=去除我的页面顶部横幅,"
                "desc=去除「我的」页面顶部的推广横幅"
            ],
        )
        self.assertEqual(
            pm._clean_lines(doc.sections.get("Rule", [])),
            [
                "DOMAIN,tmead.y.qq.com,REJECT",
                "DOMAIN,ad.tencentmusic.com,REJECT",
            ],
        )
        self.assertEqual(
            pm._clean_lines(doc.sections.get("Rewrite", [])),
            [
                r"request if ${url} ~= /^https?:\/\/c6\.y\.qq\.com\/tips\/fcgi-bin\/fcg_get_advert\.fcg/i then reject(404)",
                r"request if ${remove_topbanner} == true && ${url} ~= /^https?:\/\/c6\.y\.qq\.com\/musichall\/fcgi-bin\/3g_get_mymusic_topbanner\.fcg/i then reject(404)",
            ],
        )
        self.assertEqual(
            pm._clean_lines(doc.sections.get("Mitm", [])),
            ["hostname = c6.y.qq.com"],
        )
        self.assertNotIn("Script", doc.sections)
        for old_domain in (
            "adstats.tencentmusic.com",
            "adcdn.tencentmusic.com",
            "adcdn6.tencentmusic.com",
            "adexpo.tencentmusic.com",
            "adclick.tencentmusic.com",
            "mc.tencentmusic.com",
            "monitor.music.qq.com",
            "tmeadbak.y.qq.com",
            "tmeadquic.y.qq.com",
        ):
            self.assertNotIn(old_domain, text)

        manifest = json.loads(
            (REPO_ROOT / "Plugins/manifest.json").read_text(encoding="utf-8")
        )
        row = next(
            item for item in manifest["merged"]
            if item["file"] == "Plugins/QQMusic_remove_ads.lpx"
        )
        self.assertEqual(row["name"], "QQ音乐去广告")
        self.assertEqual(row["kind"], "merged")
        self.assertEqual(
            row["primary"],
            "https://raw.githubusercontent.com/msdogo/loon-plugins/main/QQMusic_Remove_Ads.lpx",
        )
        self.assertEqual(
            row["templates"],
            ["https://hub.kelee.one/plugins/QQMusic_remove_ads.lpx"],
        )
        self.assertEqual(row["date"], "2026-12-30 00:00:00")
        self.assertEqual(row["scripts"], [])
        payload = _lf_bytes(path)
        self.assertEqual(row["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(row["size"], len(payload))

        report = json.loads(
            (REPO_ROOT / "Plugins/merge-report.json").read_text(encoding="utf-8")
        )
        self.assertEqual(set(report["apps"]), {spec.output for spec in APP_SPECS})
        self.assertEqual(report["errors"], {})
        self.assertEqual(
            report["upstreams"]["msdogo"],
            "https://github.com/msdogo/loon-plugins",
        )
        app = report["apps"]["QQMusic_remove_ads.lpx"]
        self.assertEqual(app["kind"], "merged")
        self.assertEqual(
            [(source["tag"], source["kind"]) for source in app["sources"]],
            [("msdogo", "primary"), ("keli", "template")],
        )
        self.assertEqual(app["kept"], {"primary": 6, "template": 0})
        self.assertEqual(app["dropped"], {})
        self.assertEqual(app["warnings"], [])
        self.assertEqual(app["scripts"], [])
        self.assertEqual(app["date"], header["date"])

        snapshot = json.loads(
            (REPO_ROOT / "Plugins/hub-manifest.json").read_text(encoding="utf-8")
        )
        hub_row = next(
            item for item in snapshot["plugins"]
            if item["file"] == "Plugins/QQMusic_remove_ads.lpx"
        )
        self.assertEqual(hub_row["name"], "QQ音乐去广告")
        self.assertEqual(hub_row["date"], "2026-12-30 00:00:00")
        self.assertEqual(hub_row["sha256"], row["sha256"])
        self.assertEqual(hub_row["size"], row["size"])
        self.assertEqual(hub_row["scripts"], [])
        self.assertEqual(
            hub_row["author"],
            [
                {
                    "name": "msdogo",
                    "homepage": "https://github.com/msdogo/loon-plugins",
                }
            ],
        )

    def test_merged_plugins_do_not_supplement_mitm_hosts(self):
        report = json.loads((REPO_ROOT / "Plugins/merge-report.json").read_text(encoding="utf-8"))
        for spec in APP_SPECS:
            self.assertFalse(hasattr(spec, "mitm_extra_hosts"), spec.output)
            self.assertNotIn(
                "mitm_completed",
                report["apps"][spec.output],
                spec.output,
            )
        taobao = pm.parse_plugin(
            _lf_text(REPO_ROOT / "Plugins/Taobao_remove_ads.lpx")
        )
        mitm = " ".join(pm._clean_lines(taobao.sections.get("Mitm", [])))
        self.assertNotIn("amdc.m.taobao.com", mitm)
        self.assertNotIn("amdc.wapa.taobao.com", mitm)

    def test_merged_scripts_use_uniform_unversioned_names(self):
        pattern = re.compile(
            r"^[A-Za-z0-9._-]+__(?:keli|xingjiu|hey|devchristian|sweliar|msdogo|local)__[A-Za-z0-9._-]+\.js$"
        )
        resource_pattern = re.compile(
            r"^[A-Za-z0-9._-]+__(?:keli|xingjiu|hey|devchristian|sweliar|msdogo|local)__[A-Za-z0-9._-]+\.[a-z0-9]{1,8}$"
        )
        for spec in APP_SPECS:
            text = _lf_text(REPO_ROOT / "Plugins" / spec.output)
            for name in re.findall(r"Plugins/Scripts/([A-Za-z0-9._-]+\.js)", text):
                local = REPO_ROOT / "Plugins/Scripts" / name
                self.assertTrue(local.is_file(), name)
                self.assertRegex(name, pattern)
                self.assertNotRegex(name[:-3], r"\.v\d+(?:\.\d+)*$")
            for url in pm._find_resource_urls(text, ""):
                name = url.rsplit("/", 1)[-1]
                local = REPO_ROOT / "Plugins/Resources" / name
                self.assertTrue(local.is_file(), name)
                self.assertRegex(name, resource_pattern)
                self.assertNotRegex(name.rsplit(".", 1)[0], r"\.v\d+(?:\.\d+)*$")


if __name__ == "__main__":
    unittest.main()
