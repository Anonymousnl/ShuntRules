import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from Sources.Core.build import (
    _diff_files,
    _extra_rules,
    _load_rules,
    _merge_category_rules,
    _normalized,
    _offline_blocked,
    _previous_rows,
    _render_category,
    _shrink_warnings,
    _source_rows,
    _unexpected_files,
    build,
    dedupe_rules,
    filter_excluded,
    write_files,
)
from Sources.Core.config import Category, Config, Source, _exclude_rule
from Sources.Core.fetch import FetchResult
from Sources.Core.model import Rule, sort_rules
from Sources.Core.parse import parse_text


class BuildTests(unittest.TestCase):
    def test_dedupe_is_case_insensitive_for_domains(self):
        rules = [Rule("DOMAIN-SUFFIX", "example.com"), Rule("DOMAIN-SUFFIX", "example.com"), Rule("DOMAIN", "example.com")]
        self.assertEqual(len(dedupe_rules(rules)), 2)

    def test_sort_puts_exact_domain_before_suffix(self):
        rules = [Rule("IP-CIDR", "1.2.3.0/24"), Rule("DOMAIN-SUFFIX", "a.com"), Rule("DOMAIN", "b.com")]
        self.assertEqual([rule.kind for rule in sort_rules(rules)], ["DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR"])

    def test_render_mihomo_is_valid_payload(self):
        category = Category("Test", "PROXY", [Source("inline:test", "inline", "test", "http", "u", "u", "lines", "lines")])
        data = _render_category(category, "Mihomo", [Rule("DOMAIN", "a.com"), Rule("IP-CIDR", "1.2.3.0/24", ("no-resolve",))], "2026-12-12 00:00:00")
        parsed = yaml.safe_load(data.decode())
        self.assertEqual(parsed["payload"], ["DOMAIN,a.com", "IP-CIDR,1.2.3.0/24,no-resolve"])

    def test_geoncn_adds_no_resolve_only_for_mihomo(self):
        rule = Rule("GEOIP", "CN")
        self.assertEqual(_extra_rules("GeoCN", "Loon", [rule]), [rule])
        self.assertEqual(_extra_rules("GeoCN", "Mihomo", [rule])[0].options, ("no-resolve",))
        self.assertEqual(_extra_rules("China", "Mihomo", [rule]), [rule])

    def test_geoncn_no_resolve_check_is_case_insensitive(self):
        rule = Rule("GEOIP", "CN", ("No-Resolve",))
        self.assertEqual(_extra_rules("GeoCN", "Mihomo", [rule]), [rule])

    def test_geoncn_dedupes_after_adding_no_resolve(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = Config(
                user_agent="",
                timeout=0,
                retries=0,
                workers=1,
                max_age=0,
                cache_dir=root / ".cache",
                loon_dir=root / "Loon",
                mihomo_dir=root / "Mihomo",
                categories=[],
                extras=[
                    Category(
                        "GeoCN",
                        "DIRECT",
                        rules=(
                            Rule("GEOIP", "CN"),
                            Rule("GEOIP", "CN", ("no-resolve",)),
                        ),
                    )
                ],
                order=["GeoCN"],
            )
            result = build(config, out_root=root, stamp="2026-12-12 00:00:00")
            mihomo = yaml.safe_load(
                next(
                    data.decode()
                    for name, data in result.files.items()
                    if name.replace("\\", "/").endswith("Mihomo/GeoCN.yaml")
                )
            )

            self.assertEqual(mihomo["payload"], ["GEOIP,CN,no-resolve"])
            self.assertEqual(result.manifest["extras"][0]["Mihomo"], 1)

    def test_exclude_rule_parses_full_rule_syntax(self):
        rule = _exclude_rule("USER-AGENT,TVer-Release*")
        self.assertEqual((rule.kind, rule.value), ("USER-AGENT", "TVer-Release*"))

    def test_exclude_filters_suffix_keyword_and_wildcard(self):
        rules = [
            Rule("DOMAIN-SUFFIX", "hulu.jp"),
            Rule("DOMAIN", "hulu.jp"),
            Rule("DOMAIN-SUFFIX", "hulu.com"),
            Rule("DOMAIN-SUFFIX", "hbogoasia.hk"),
            Rule("DOMAIN-SUFFIX", "example.com"),
            Rule("USER-AGENT", "TVer-Release/8.0"),
            Rule("USER-AGENT", "Hulu/1.0"),
        ]
        exclude = (
            _exclude_rule("DOMAIN-SUFFIX,hulu.jp"),
            _exclude_rule("DOMAIN-KEYWORD,hbo"),
            _exclude_rule("USER-AGENT,TVer-Release*"),
        )
        filtered = filter_excluded(rules, exclude)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in filtered],
            [
                ("DOMAIN-SUFFIX", "hulu.com"),
                ("DOMAIN-SUFFIX", "example.com"),
                ("USER-AGENT", "Hulu/1.0"),
            ],
        )

    def test_exclude_respects_case_sensitive_kinds(self):
        rules = [
            Rule("USER-AGENT", "HBO GO/1"),
            Rule("USER-AGENT", "hbo go/1"),
            Rule("PROCESS-NAME", "Foo.exe"),
            Rule("PROCESS-NAME", "foo.exe"),
            Rule("DOMAIN", "ads"),
        ]
        exclude = (
            _exclude_rule("USER-AGENT,HBO*"),
            _exclude_rule("PROCESS-NAME,Foo*"),
            _exclude_rule("DOMAIN-REGEX,^Ads"),
        )
        filtered = filter_excluded(rules, exclude)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in filtered],
            [
                ("USER-AGENT", "hbo go/1"),
                ("PROCESS-NAME", "foo.exe"),
                ("DOMAIN", "ads"),
            ],
        )

    def test_exclude_url_regex_uses_regex_semantics(self):
        rules = [
            Rule("URL-REGEX", "https://ads.example.com/x"),
            Rule("URL-REGEX", "https://ADS.example.com/x"),
            Rule("URL-REGEX", "https://cdn.example.com/x"),
        ]
        exclude = (_exclude_rule(r"URL-REGEX,https://ads\.example\.com/.*"),)
        filtered = filter_excluded(rules, exclude)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in filtered],
            [
                ("URL-REGEX", "https://ADS.example.com/x"),
                ("URL-REGEX", "https://cdn.example.com/x"),
            ],
        )

    def test_exclude_exact_regex_rule_removes_itself(self):
        rule = Rule("URL-REGEX", r"^https://example\.com/.*$")
        other = Rule("URL-REGEX", r"^https://ads\.example\.com/.*$")
        exclude = (_exclude_rule(rule.render("Loon")),)
        self.assertEqual(filter_excluded([rule, other], exclude), [other])

    def test_global_drop_filters_every_category(self):
        rules = [
            Rule("DOMAIN", "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe"),
            Rule("DOMAIN-SUFFIX", "example.com"),
        ]
        drop = (_exclude_rule("DOMAIN,7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe"),)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in filter_excluded(rules, drop)],
            [("DOMAIN-SUFFIX", "example.com")],
        )

    def test_local_rules_survive_category_exclude(self):
        config = Config(
            "", 0, 0, 1, 0, Path("."), Path("."), Path("."), {}, [], []
        )
        category = Category(
            "AI",
            "AI专用策略",
            exclude=(_exclude_rule("DOMAIN-SUFFIX,auth0.com"),),
            rules=(Rule("DOMAIN", "anthropic.auth0.com"),),
        )
        source_rules = [
            Rule("DOMAIN", "anthropic.auth0.com"),
            Rule("DOMAIN-SUFFIX", "cdn.auth0.com"),
        ]
        merged = _merge_category_rules(source_rules, category, config)
        self.assertEqual(
            [(rule.kind, rule.value) for rule in merged],
            [("DOMAIN", "anthropic.auth0.com")],
        )

    def test_local_rule_count_matches_drop_filtered_curated_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = Config(
                user_agent="",
                timeout=1,
                retries=1,
                workers=1,
                max_age=0,
                cache_dir=root / ".cache",
                loon_dir=root / "Loon",
                mihomo_dir=root / "Mihomo",
                categories=[
                    Category(
                        "LocalOnly",
                        "PROXY",
                        rules=(
                            Rule("DOMAIN", "drop.example"),
                            Rule("DOMAIN", "kept.example"),
                        ),
                    )
                ],
                extras=[],
                order=["LocalOnly"],
                drop=(_exclude_rule("DOMAIN,drop.example"),),
            )

            result = build(config, out_root=root, stamp="2026-12-12 00:00:00")

            row = result.manifest["categories"][0]
            self.assertEqual(row["local_rules"], 1)
            rendered = {
                name.replace("\\", "/"): data.decode("utf-8")
                for name, data in result.files.items()
                if name.replace("\\", "/").endswith(
                    ("Loon/LocalOnly.lsr", "Mihomo/LocalOnly.yaml")
                )
            }
            self.assertEqual(len(rendered), 2)
            for text in rendered.values():
                self.assertIn("local:curated (1 rule)", text)
                self.assertNotIn("drop.example", text)
                self.assertIn("kept.example", text)


class SourceRowsTests(unittest.TestCase):
    def test_v2ray_source_row_records_entry_and_http_row_keeps_fields(self):
        v2ray = Source(
            "v2fly:custom",
            "v2fly",
            "custom",
            "v2ray_zip",
            "https://example.com/v2ray.zip",
            "https://example.com/v2ray.zip",
            "v2ray",
            "v2ray",
            entry="custom-entry",
        )
        v2ray_default = Source(
            "v2fly:default",
            "v2fly",
            "default",
            "v2ray_zip",
            "https://example.com/v2ray.zip",
            "https://example.com/v2ray.zip",
            "v2ray",
            "v2ray",
        )
        http = Source(
            "inline:test",
            "inline",
            "test",
            "http",
            "https://example.com/a",
            "https://example.com/a",
            "lines",
            "lines",
        )
        config = Config(
            user_agent="",
            timeout=0,
            retries=0,
            workers=1,
            max_age=0,
            cache_dir=Path("."),
            loon_dir=Path("."),
            mihomo_dir=Path("."),
            categories=[Category("Mixed", "PROXY", sources=[v2ray, v2ray_default, http])],
            extras=[],
            order=["Mixed"],
        )

        rows = _source_rows(config)

        self.assertEqual(
            [row["label"] for row in rows],
            ["v2fly:custom", "v2fly:default", "inline:test"],
        )
        self.assertEqual(rows[0]["entry"], "custom-entry")
        self.assertEqual(rows[1]["entry"], "default")
        self.assertNotIn("entry", rows[2])


class StandaloneFileTests(unittest.TestCase):
    """Every generated file must stay usable on its own.

    Pruning and excludes compare rules inside one category only, so a narrow
    rule in category B survives even when category A has a broader rule that
    would shadow it in the full client chain; that overlap is resolved by the
    client order, not by deleting the rule.
    """

    def _build(self, tmp: Path):
        config = Config(
            user_agent="",
            timeout=0,
            retries=0,
            workers=1,
            max_age=0,
            cache_dir=tmp / ".cache",
            loon_dir=tmp / "Loon",
            mihomo_dir=tmp / "Mihomo",
            categories=[
                Category("Broad", "PROXY", rules=(Rule("DOMAIN-SUFFIX", "example.com"),)),
                Category("Narrow", "PROXY", rules=(Rule("DOMAIN-SUFFIX", "api.example.com"),)),
            ],
            extras=[],
            order=["Broad", "Narrow"],
        )
        result = build(config, out_root=tmp, stamp="2026-12-12 00:00:00")
        return result

    def test_narrow_rule_survives_a_broader_rule_in_another_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._build(Path(tmp))
            narrow = next(
                data.decode()
                for name, data in result.files.items()
                if name.replace("\\", "/").endswith("Loon/Narrow.lsr")
            )
            self.assertIn("DOMAIN-SUFFIX,api.example.com", narrow)

    def test_every_file_carries_its_own_policy_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._build(Path(tmp))
            headers = [
                data.decode()
                for name, data in result.files.items()
                if name.replace("\\", "/").endswith((".lsr", ".yaml"))
            ]
            self.assertTrue(headers)
            for text in headers:
                self.assertIn("# Policy: PROXY", text)


class BuildCheckTests(unittest.TestCase):
    def test_normalized_ignores_crlf(self):
        lf = b"# Generated: old\n# ShuntRules - Test\nDOMAIN,a.com\n"
        crlf = lf.replace(b"\n", b"\r\n")
        self.assertEqual(_normalized("Dist/Loon/Test.lsr", crlf), _normalized("Dist/Loon/Test.lsr", lf))

    def test_normalized_ignores_generated_at_in_manifest(self):
        first = b'{"generated_at": "2026-12-12T00:00:00+08:00", "schema": 2}\n'
        second = b'{"generated_at": "2026-12-13T00:00:00+08:00", "schema": 2}\n'
        self.assertEqual(
            _normalized("Dist/manifest.json", first),
            _normalized("Dist/manifest.json", second),
        )

    def test_normalized_handles_manifest_non_object(self):
        data = b"[]\n"
        self.assertEqual(_normalized("Dist/manifest.json", data), data)

    def test_unexpected_files_reports_stale_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            loon = root / "Loon"
            loon.mkdir()
            expected = loon / "AI.lsr"
            expected.write_text("DOMAIN,a.com\n", encoding="utf-8")
            (loon / "Old.lsr").write_text("DOMAIN,old.com\n", encoding="utf-8")

            problems = _unexpected_files({str(expected): b"DOMAIN,a.com\n"}, root)

            self.assertEqual(len(problems), 1)
            self.assertIn("Old.lsr", problems[0])

    def test_unexpected_files_follows_custom_output_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            custom_loon = root / "Rules" / "CustomLoon"
            custom_mihomo = root / "Rules" / "CustomMihomo"
            custom_loon.mkdir(parents=True)
            custom_mihomo.mkdir()
            expected_loon = custom_loon / "AI.lsr"
            expected_loon.write_bytes(b"DOMAIN,a.com\n")
            expected_mihomo = custom_mihomo / "AI.yaml"
            expected_mihomo.write_bytes(b"payload:\n- DOMAIN,a.com\n")
            stale_loon = custom_loon / "Old.lsr"
            stale_loon.write_bytes(b"DOMAIN,old.com\n")
            stale_mihomo = custom_mihomo / "Old.yaml"
            stale_mihomo.write_bytes(b"payload:\n- DOMAIN,old.com\n")
            decoy_dir = root / "Mihomo"
            decoy_dir.mkdir()
            decoy = decoy_dir / "notes.yaml"
            decoy.write_bytes(b"keep: true\n")
            files = {
                str(expected_loon): b"DOMAIN,a.com\n",
                str(expected_mihomo): b"payload:\n- DOMAIN,a.com\n",
            }

            problems = _unexpected_files(files, root)
            write_files(files, root)

            self.assertEqual(len(problems), 2)
            self.assertTrue(any("Old.lsr" in problem for problem in problems))
            self.assertTrue(any("Old.yaml" in problem for problem in problems))
            self.assertFalse(stale_loon.exists())
            self.assertFalse(stale_mihomo.exists())
            self.assertTrue(decoy.exists())

    def test_diff_files_reports_unreadable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "AI.lsr"
            path.write_bytes(b"DOMAIN,a.com\n")
            with patch.object(Path, "read_bytes", side_effect=OSError("permission denied")):
                problems = _diff_files({str(path): b"DOMAIN,a.com\n"})

            self.assertEqual(len(problems), 1)
            self.assertIn("unreadable:", problems[0])
            self.assertIn("permission denied", problems[0])

    def test_non_generated_files_are_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            loon = root / "Loon"
            loon.mkdir()
            notes = loon / "notes.md"
            notes.write_text("keep me\n", encoding="utf-8")
            (loon / "Old.lsr").write_text("DOMAIN,old.com\n", encoding="utf-8")

            expected = loon / "AI.lsr"
            write_files({str(expected): b"DOMAIN,a.com\n"}, root)

            self.assertTrue(notes.exists())
            self.assertFalse((loon / "Old.lsr").exists())
            self.assertTrue(expected.exists())

    def test_write_files_keeps_file_when_only_timestamp_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            loon = root / "Loon"
            path = loon / "AI.lsr"
            first = (
                "# ShuntRules - AI\n# Policy: AI\n# Rules: 1\n"
                "# Generated: 2026-12-01 00:00:00 (Asia/Shanghai)\n"
                "# Sources:\n#   - inline:test\nDOMAIN,a.com\n"
            )
            write_files({str(path): first.encode()}, root)
            second = first.replace("2026-12-01", "2026-12-02")

            write_files({str(path): second.encode()}, root)

            self.assertEqual(path.read_text(encoding="utf-8"), first)

    def test_write_files_removes_temp_file_on_write_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "Loon" / "AI.lsr"
            with patch.object(Path, "replace", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    write_files({str(path): b"DOMAIN,a.com\n"}, root)

            self.assertEqual(list(path.parent.glob("*.tmp")), [])

    def test_write_files_keeps_manifest_when_only_generated_at_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "manifest.json"
            first = json.dumps({"schema": 2, "generated_at": "2026-12-01T00:00:00+08:00", "totals": {"Loon": 1}})
            write_files({str(path): first.encode()}, root)
            second = json.dumps({"schema": 2, "generated_at": "2026-12-02T00:00:00+08:00", "totals": {"Loon": 1}})

            write_files({str(path): second.encode()}, root)

            self.assertEqual(path.read_text(encoding="utf-8"), first)

    def test_previous_rows_ignores_unrelated_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            path.write_text('{"schema": 1, "categories": [{"name": "AI"}]}', encoding="utf-8")
            self.assertEqual(_previous_rows(path), {})

    def test_previous_rows_rejects_non_list_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            path.write_text(
                '{"schema": 2, "categories": "broken", "extras": []}',
                encoding="utf-8",
            )
            self.assertEqual(_previous_rows(path), {})

    def test_shrink_warnings_skips_non_numeric_previous_counts(self):
        previous = {
            "Bad": {"name": "Bad", "Loon": "many", "Mihomo": 10000},
        }
        rows = [{"name": "Bad", "Loon": 10, "Mihomo": 4000}]

        warnings = _shrink_warnings(previous, rows)

        self.assertEqual(len(warnings), 1)
        self.assertIn("Bad [Mihomo]", warnings[0])

    def test_shrink_warnings_flags_large_drop_only(self):
        previous = {
            "Global": {"name": "Global", "Loon": 10000, "Mihomo": 10000},
            "Small": {"name": "Small", "Loon": 100, "Mihomo": 100},
        }
        rows = [
            {"name": "Global", "Loon": 9000, "Mihomo": 4000},
            {"name": "Small", "Loon": 10, "Mihomo": 10},
        ]

        warnings = _shrink_warnings(previous, rows)

        self.assertEqual(len(warnings), 1)
        self.assertIn("Global [Mihomo]", warnings[0])
        self.assertIn("10000 -> 4000", warnings[0])


class _FakeFetchCache:
    def fetch_many(self, urls: list[str]) -> dict[str, FetchResult]:
        return {url: FetchResult(b"DOMAIN,a.com\n") for url in urls}


class ParseCacheTests(unittest.TestCase):
    def test_source_is_parsed_once_across_categories(self):
        source = Source(
            "inline:test", "inline", "test", "http",
            "https://example.com/a", "https://example.com/a", "lines", "lines",
        )
        cache = _FakeFetchCache()
        parse_cache: dict[tuple[str, str, str], list[Rule]] = {}

        with patch("Sources.Core.build.parse_text", wraps=parse_text) as parser:
            first, _, _ = _load_rules([source], cache, parse_cache=parse_cache)
            second, _, _ = _load_rules([source], cache, parse_cache=parse_cache)

        self.assertEqual(parser.call_count, 1)
        self.assertEqual([rule.value for rule in first["inline:test"]["Loon"]], ["a.com"])
        self.assertEqual([rule.value for rule in second["inline:test"]["Mihomo"]], ["a.com"])


class PrefetchTests(unittest.TestCase):
    def test_build_prefetches_all_categories_and_extras_in_one_batch(self):
        class RecordingCache:
            calls: list[list[str]] = []

            def __init__(self, *args, **kwargs):
                pass

            def fetch_many(self, urls):
                self.__class__.calls.append(list(urls))
                return {url: FetchResult(b"DOMAIN,example.com\n") for url in urls}

        def source(name: str, url: str) -> Source:
            return Source(
                name, "inline", name, "http", url, url, "lines", "lines"
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = Config(
                user_agent="test",
                timeout=1,
                retries=1,
                workers=1,
                max_age=0,
                cache_dir=root / ".cache",
                loon_dir=root / "Dist" / "Loon",
                mihomo_dir=root / "Dist" / "Mihomo",
                categories=[
                    Category("A", "PROXY", [source("a", "https://example.com/a")]),
                    Category("B", "DIRECT", [source("b", "https://example.com/b")]),
                ],
                extras=[Category("GeoCN", "DIRECT", [source("c", "https://example.com/c")])],
                order=["A", "B", "GeoCN"],
            )
            with patch("Sources.Core.build.HttpCache", RecordingCache):
                result = build(config, out_root=root, stamp="2026-12-18 10:00:00")

        self.assertEqual(
            RecordingCache.calls,
            [[
                "https://example.com/a",
                "https://example.com/b",
                "https://example.com/c",
            ]],
        )
        self.assertEqual(result.manifest["warnings"], [])
        self.assertEqual(result.manifest["totals"], {"Loon": 2, "Mihomo": 2})


class OfflineGuardTests(unittest.TestCase):
    def test_offline_blocks_sources_without_rules(self):
        self.assertTrue(_offline_blocked(["skipped https://x: timeout"]))
        self.assertTrue(_offline_blocked(["empty response: https://x"]))
        self.assertTrue(_offline_blocked(["no rules parsed: https://x [lines]"]))
        self.assertFalse(_offline_blocked(["stale cache: https://x"]))


class _FixedFetchCache:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def fetch_many(self, urls: list[str]) -> dict[str, FetchResult]:
        return {url: FetchResult(self.data) for url in urls}


class SourceWarningTests(unittest.TestCase):
    def _source(self) -> Source:
        return Source(
            "inline:test", "inline", "test", "http",
            "https://example.com/a", "https://example.com/a", "lines", "lines",
        )

    def test_empty_response_warns(self):
        _, _, warnings = _load_rules([self._source()], _FixedFetchCache(b""))
        self.assertEqual(warnings, ["empty response: https://example.com/a"])

    def test_error_page_warns_when_nothing_parsed(self):
        _, _, warnings = _load_rules([self._source()], _FixedFetchCache(b"<html>not found</html>"))
        self.assertTrue(any("no rules parsed" in warning for warning in warnings), warnings)


REPO_ROOT = Path(__file__).resolve().parents[2]


def _exact_relative_path(root: Path, relative: str) -> bool:
    current = root
    for part in Path(relative).parts:
        if not current.is_dir():
            return False
        if part not in {entry.name for entry in current.iterdir()}:
            return False
        current = current / part
    return True


class WorkflowConfigTests(unittest.TestCase):
    def _workflow(self) -> dict:
        return yaml.safe_load(
            (REPO_ROOT / ".github" / "workflows" / "sync.yml").read_text(encoding="utf-8")
        )

    def test_raw_build_tolerates_warnings_but_strict_rebuild_is_the_gate(self):
        steps = self._workflow()["jobs"]["build"]["steps"]
        by_name = {step.get("name"): step for step in steps}
        raw = by_name["Build raw rules"]["run"]
        self.assertIn("--ignore-auto-exclude", raw)
        self.assertIn('--out "$RUNNER_TEMP/raw-dist"', raw)
        self.assertNotIn("--strict", raw)
        audit = by_name["Audit rules"]["run"]
        self.assertIn('--dist "$RUNNER_TEMP/raw-dist"', audit)
        repair = by_name["Reconcile auto excludes"]["run"]
        self.assertIn('--dist "$RUNNER_TEMP/raw-dist"', repair)
        self.assertIn('--previous-dist "$RUNNER_TEMP/previous-dist"', repair)
        rebuild = by_name["Rebuild rules"]["run"]
        verify = by_name["Verify rules"]["run"]
        self.assertIn("--strict", rebuild)
        self.assertIn("Sources.Core.audit", verify)
        self.assertIn("--dist Dist", verify)
        self.assertIn("--strict", verify)

    def test_commit_fetches_full_history_and_rebases_before_push(self):
        steps = self._workflow()["jobs"]["build"]["steps"]
        checkout = next(step for step in steps if str(step.get("uses", "")).startswith("actions/checkout@"))
        self.assertEqual(checkout.get("with", {}).get("fetch-depth"), 0)
        by_name = {step.get("name"): step for step in steps}
        script = by_name["Commit"]["run"]
        self.assertIn("git add Dist Plugins Sources/Config/auto-exclude.yaml", script)
        self.assertIn('git pull --rebase origin "${GITHUB_REF_NAME}"', script)
        self.assertIn('git push origin "HEAD:${GITHUB_REF_NAME}"', script)

    def test_workflow_localizes_plugin_scripts_before_commit(self):
        steps = self._workflow()["jobs"]["build"]["steps"]
        names = [step.get("name") for step in steps]
        by_name = {step.get("name"): step for step in steps}
        self.assertIn("Merge upstream plugins", names)
        self.assertIn("Localize plugin scripts", names)
        self.assertNotIn("Refresh JS backup", names)
        self.assertIn(
            "python -m Sources.Core.plugin_merge",
            str(by_name["Merge upstream plugins"].get("run", "")),
        )
        localize_run = str(by_name["Localize plugin scripts"].get("run", "")).strip()
        self.assertIn("python -m Sources.Core.plugin_scripts", localize_run)
        self.assertIn("--base-url", localize_run)
        self.assertLess(names.index("Mirror plugins"), names.index("Merge upstream plugins"))
        self.assertLess(names.index("Merge upstream plugins"), names.index("Localize plugin scripts"))
        self.assertLess(names.index("Localize plugin scripts"), names.index("Commit"))

    def test_workflow_summarizes_staged_changes_before_commit(self):
        steps = self._workflow()["jobs"]["build"]["steps"]
        names = [step.get("name") for step in steps]
        by_name = {step.get("name"): step for step in steps}
        self.assertIn("Summarize changes", names)
        self.assertLess(names.index("Summarize changes"), names.index("Commit"))
        script = str(by_name["Summarize changes"].get("run", ""))
        self.assertIn("git add Dist Plugins Sources/Config/auto-exclude.yaml", script)
        self.assertIn("python -m Sources.Core.sync_summary", script)

    def test_workflow_scope_permissions_and_failure_gates(self):
        workflow = self._workflow()
        triggers = workflow.get("on")
        if triggers is None:
            triggers = workflow.get(True)
        self.assertEqual(set(triggers), {"schedule", "workflow_dispatch"})
        self.assertEqual(triggers["schedule"], [{"cron": "17 3 * * *"}])
        self.assertEqual(workflow["permissions"], {"contents": "write"})
        concurrency = workflow["concurrency"]
        self.assertEqual(concurrency["group"], "sync-rules")
        self.assertIs(concurrency["cancel-in-progress"], False)
        job = workflow["jobs"]["build"]
        self.assertEqual(job["runs-on"], "ubuntu-latest")
        self.assertGreater(job["timeout-minutes"], 0)

        steps = job["steps"]
        by_name = {step.get("name"): step for step in steps}
        continue_steps = [step.get("name") for step in steps if step.get("continue-on-error")]
        self.assertEqual(continue_steps, ["Audit rules"])
        self.assertIn("Sources/Tests", by_name["Test"]["run"])
        cache = next(step for step in steps if str(step.get("uses", "")).startswith("actions/cache@"))
        self.assertEqual(cache.get("with", {}).get("path"), ".cache/http")
        self.assertIn("--hub-json Plugins/hub-manifest.json", by_name["Mirror plugins"]["run"])

        all_runs = "\n".join(str(step.get("run", "")) for step in steps)
        forbidden = ("--force", "git push -f", "git add -A", "git add --all", "git add .")
        for pattern in forbidden:
            self.assertNotIn(pattern, all_runs)


class DistPathCaseTests(unittest.TestCase):
    def test_generated_paths_match_exact_disk_case(self):
        root = REPO_ROOT
        manifest = json.loads((root / "Dist" / "manifest.json").read_text(encoding="utf-8"))
        for row in manifest["categories"] + manifest["extras"]:
            for folder, suffix in (("Loon", ".lsr"), ("Mihomo", ".yaml")):
                relative = f"Dist/{folder}/{row['name']}{suffix}"
                self.assertTrue(_exact_relative_path(root, relative), relative)

    def test_workspace_paths_have_no_case_collisions(self):
        root = REPO_ROOT
        seen: dict[str, str] = {}
        collisions: list[tuple[str, str]] = []
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            parts = set(Path(relative).parts)
            if ".git" in parts or ".cache" in parts or "__pycache__" in parts:
                continue
            key = relative.casefold()
            if key in seen and seen[key] != relative:
                collisions.append((seen[key], relative))
            else:
                seen[key] = relative
        self.assertEqual(collisions, [])


if __name__ == "__main__":
    unittest.main()
