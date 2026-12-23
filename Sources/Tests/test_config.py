import tempfile
import textwrap
import unittest
from pathlib import Path

from Sources.Core.config import load_config


def _load(text: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sources.yaml"
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        return load_config(path)


class ConfigTests(unittest.TestCase):
    def test_config_and_auto_exclude_accept_utf8_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources.yaml").write_text(
                "\ufeff" + textwrap.dedent(
                    """\
                    version: 2
                    categories:
                    - name: LocalOnly
                      rules:
                      - DOMAIN-SUFFIX,example.com
                    order:
                    - LocalOnly
                    """
                ),
                encoding="utf-8",
            )
            (root / "auto-exclude.yaml").write_text(
                "\ufeff" + textwrap.dedent(
                    """\
                    version: 1
                    exclude:
                      LocalOnly:
                      - DOMAIN-SUFFIX,ads.example.com
                    """
                ),
                encoding="utf-8",
            )

            config = load_config(root / "sources.yaml")

        self.assertEqual(
            config.categories[0].exclude[0].render("Loon"),
            "DOMAIN-SUFFIX,ads.example.com",
        )

    def test_category_names_differing_only_by_case_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "differ only by case"):
            _load(
                """\
                version: 2
                categories:
                - name: AI
                  rules:
                  - DOMAIN,a.example
                extras:
                - name: ai
                  rules:
                  - DOMAIN,b.example
                order:
                - AI
                - ai
                """
            )

    def test_rules_only_category_is_allowed(self):
        config = _load(
            """\
            version: 2
            categories:
            - name: LocalOnly
              policy: DIRECT
              rules:
              - DOMAIN-SUFFIX,example.com
            order:
            - LocalOnly
            """
        )
        self.assertEqual([category.name for category in config.categories], ["LocalOnly"])
        self.assertEqual(len(config.categories[0].sources), 0)
        self.assertEqual(config.categories[0].rules[0].value, "example.com")

    def test_invalid_regex_rule_is_rejected(self):
        for entry in (r'"DOMAIN-REGEX,(["', r'"URL-REGEX,*bad"'):
            with self.subTest(entry=entry), self.assertRaisesRegex(
                ValueError, "invalid exclude rule"
            ):
                _load(
                    f"""\
                    version: 2
                    categories:
                    - name: LocalOnly
                      rules:
                      - {entry}
                    order:
                    - LocalOnly
                    """
                )

    def test_extra_cannot_reuse_category_name(self):
        text = """\
        version: 2
        categories:
        - name: Same
          rules:
          - DOMAIN-SUFFIX,example.com
        extras:
        - name: Same
          rules:
          - GEOIP,CN
        order:
        - Same
        """
        with self.assertRaisesRegex(ValueError, "duplicate category/extra"):
            _load(text)

    def test_unknown_provider_type_is_rejected(self):
        text = """\
        version: 2
        providers:
        - name: odd
          type: ftp
        categories:
        - name: Test
          sources:
          - odd:item
        order:
        - Test
        """
        with self.assertRaisesRegex(ValueError, "unknown type"):
            _load(text)

    def test_non_string_provider_type_is_rejected(self):
        for bad in ("[]", "{}", "false", "0", "true"):
            with self.subTest(type=bad), self.assertRaisesRegex(
                ValueError, "unknown type"
            ):
                _load(
                    f"""\
                    version: 2
                    providers:
                    - name: odd
                      type: {bad}
                    categories:
                    - name: Test
                      sources:
                      - odd:item
                    order:
                    - Test
                    """
                )

    def test_v2ray_zip_provider_expands_to_one_source(self):
        source = _load(
            """\
            version: 2
            providers:
            - name: v2fly
              type: v2ray_zip
              zip: https://example.com/domain-list.zip
            categories:
            - name: Geo
              sources:
              - v2fly:geolocation-cn
            order:
            - Geo
            """
        ).categories[0].sources[0]
        self.assertEqual(source.kind, "v2ray_zip")
        self.assertEqual(source.loon, "https://example.com/domain-list.zip")
        self.assertEqual(source.entry, "geolocation-cn")
        self.assertEqual(source.fmt("Mihomo"), "v2ray")

    def test_v2ray_zip_provider_uses_configured_entry(self):
        config = _load(
            """\
            version: 2
            providers:
            - name: v2fly
              type: v2ray_zip
              zip: https://example.com/domain-list.zip
              entry: custom-entry
            categories:
            - name: Geo
              sources:
              - v2fly:label
            order:
            - Geo
            """
        )
        source = config.categories[0].sources[0]
        self.assertEqual(source.label, "v2fly:label")
        self.assertEqual(source.entry, "custom-entry")

    def test_v2ray_zip_provider_requires_zip(self):
        text = """\
        version: 2
        providers:
        - name: v2fly
          type: v2ray_zip
        categories:
        - name: Geo
          sources:
          - v2fly:geolocation-cn
        order:
        - Geo
        """
        with self.assertRaisesRegex(ValueError, "provider 'v2fly' needs zip"):
            _load(text)

    def test_order_must_cover_every_name(self):
        text = """\
        version: 2
        categories:
        - name: Kept
          rules:
          - DOMAIN-SUFFIX,example.com
        - name: Forgotten
          rules:
          - DOMAIN-SUFFIX,example.net
        order:
        - Kept
        """
        with self.assertRaisesRegex(ValueError, "order mismatch"):
            _load(text)

    def test_policy_with_comma_is_rejected(self):
        text = """\
        version: 2
        categories:
        - name: Test
          policy: "A,B"
          rules:
          - DOMAIN-SUFFIX,example.com
        order:
        - Test
        """
        with self.assertRaisesRegex(ValueError, "invalid policy"):
            _load(text)

    def test_non_string_policy_is_rejected(self):
        for bad in ("123", "true", "[]"):
            with self.subTest(policy=bad), self.assertRaisesRegex(ValueError, "invalid policy"):
                _load(
                    f"""\
                    version: 2
                    categories:
                    - name: Test
                      policy: {bad}
                      rules:
                      - DOMAIN-SUFFIX,example.com
                    order:
                    - Test
                    """
                )

    def test_malformed_yaml_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sources.yaml"
            path.write_text("version: 2\ncategories: [\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "cannot read config"):
                load_config(path)

    def test_non_integer_version_is_rejected(self):
        for bad in ("true", '"2"', "2.0", "2.9"):
            with self.subTest(version=bad), self.assertRaisesRegex(ValueError, "version must be 2"):
                _load(
                    f"""\
                    version: {bad}
                    categories:
                    - name: Test
                      rules:
                      - DOMAIN-SUFFIX,example.com
                    order:
                    - Test
                    """
                )

    def test_invalid_container_types_are_rejected(self):
        base = (
            "version: 2\n"
            "categories:\n"
            "- name: Test\n"
            "  rules:\n"
            "  - DOMAIN-SUFFIX,example.com\n"
            "order:\n"
            "- Test\n"
        )
        cases = [
            ("version: 2\nproviders: {}\ncategories:\n- name: Test\n  rules:\n  - DOMAIN,example.com\n", "providers must be a list of mappings"),
            ("version: 2\nproviders:\n- 1\ncategories:\n- name: Test\n  rules:\n  - DOMAIN,example.com\n", "providers must be a list of mappings"),
            ("version: 2\ncategories: {}\n", "categories must be a list of mappings"),
            ("version: 2\ncategories:\n- 1\n", "categories must be a list of mappings"),
            (base + "extras: {}\n", "extras must be a list of mappings"),
            ("version: 2\ncategories:\n- name: Test\n  rules:\n  - DOMAIN,example.com\norder: {}\n", "order must be a list"),
            (base + "fetch: []\n", "fetch must be a mapping"),
            (base + "output: []\n", "output must be a mapping"),
        ]
        for text, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                _load(text)

    def test_category_sources_must_be_a_list(self):
        for bad in ('"odd:item"', "1", "{}"):
            with self.subTest(sources=bad), self.assertRaisesRegex(ValueError, "'sources' must be a list"):
                _load(
                    f"""\
                    version: 2
                    categories:
                    - name: Test
                      sources: {bad}
                    order:
                    - Test
                    """
                )

    def test_rule_lists_reject_falsy_non_lists(self):
        cases = [
            (
                """\
                version: 2
                categories:
                - name: Test
                  rules: ""
                order:
                - Test
                """,
                "rules.*must be a list",
            ),
            (
                """\
                version: 2
                categories:
                - name: Test
                  rules:
                  - DOMAIN-SUFFIX,example.com
                  exclude: false
                order:
                - Test
                """,
                "exclude.*must be a list",
            ),
            (
                """\
                version: 2
                drop: ""
                categories:
                - name: Test
                  rules:
                  - DOMAIN-SUFFIX,example.com
                order:
                - Test
                """,
                "drop.*must be a list",
            ),
        ]
        for text, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                _load(text)


class AutoExcludeTests(unittest.TestCase):
    def _load_with_overlay(self, overlay: str, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            config_dir = Path(tmp) / "Sources" / "Config"
            config_dir.mkdir(parents=True)
            config = config_dir / "sources.yaml"
            config.write_text(
                textwrap.dedent(
                    """\
                    version: 2
                    categories:
                    - name: AppleIntelligence
                      policy: AI专用策略
                      rules:
                      - DOMAIN-SUFFIX,example.com
                    - name: Twitter
                      policy: 兜底策略
                      rules:
                      - DOMAIN-SUFFIX,example.net
                    order:
                    - AppleIntelligence
                    - Twitter
                    """
                ),
                encoding="utf-8",
            )
            (config_dir / "auto-exclude.yaml").write_text(textwrap.dedent(overlay), encoding="utf-8")
            return load_config(config, **kwargs)

    def test_auto_exclude_overlay_is_appended(self):
        config = self._load_with_overlay(
            """\
            version: 1
            exclude:
              AppleIntelligence:
              - DOMAIN-SUFFIX,grok.com
            """
        )
        excluded = [rule.render("Loon") for rule in config.categories[0].exclude]
        self.assertEqual(excluded, ["DOMAIN-SUFFIX,grok.com"])

    def test_auto_exclude_overlay_can_be_ignored_for_raw_baseline(self):
        config = self._load_with_overlay(
            """\
            version: 1
            exclude:
              AppleIntelligence:
              - DOMAIN-SUFFIX,grok.com
            """,
            use_auto_exclude=False,
        )
        self.assertEqual(config.categories[0].exclude, ())

    def test_auto_exclude_unknown_category_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown category"):
            self._load_with_overlay(
                """\
                version: 1
                exclude:
                  Missing:
                  - DOMAIN-SUFFIX,grok.com
                """
            )

    def test_auto_exclude_duplicate_normalized_category_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate category in exclude.*AppleIntelligence"):
            self._load_with_overlay(
                """\
                version: 1
                exclude:
                  AppleIntelligence:
                  - DOMAIN-SUFFIX,grok.com
                  " AppleIntelligence ":
                  - DOMAIN-SUFFIX,example.org
                """
            )

    def test_auto_exclude_schema_typo_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown key"):
            self._load_with_overlay(
                """\
                version: 1
                excludes:
                  Twitter:
                  - DOMAIN-SUFFIX,grok.com
                """
            )

    def test_auto_exclude_non_integer_version_is_rejected(self):
        for bad in ("true", '"1"', "1.0"):
            with self.subTest(version=bad), self.assertRaisesRegex(ValueError, "version must be 1"):
                self._load_with_overlay(
                    f"""\
                    version: {bad}
                    exclude: {{}}
                    """
                )

    def test_auto_exclude_non_mapping_exclude_is_rejected(self):
        for bad in ("[]", '""', "false"):
            with self.subTest(exclude=bad), self.assertRaisesRegex(ValueError, "exclude must be a mapping"):
                self._load_with_overlay(
                    f"""\
                    version: 1
                    exclude: {bad}
                    """
                )

    def test_auto_exclude_malformed_yaml_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "cannot read auto-exclude overlay"):
            self._load_with_overlay("version: 1\nexclude: [\n")


class SourceLabelTests(unittest.TestCase):
    def test_duplicate_label_in_one_category_is_rejected(self):
        text = """\
        version: 2
        categories:
        - name: Test
          sources:
          - name: Local
            loon: https://example.com/a.lsr
            mihomo: https://example.com/a.yaml
          - name: Local
            loon: https://example.com/b.lsr
            mihomo: https://example.com/b.yaml
        order:
        - Test
        """
        with self.assertRaisesRegex(ValueError, "repeats source.*Local"):
            _load(text)

    def test_same_label_with_different_urls_is_rejected(self):
        text = """\
        version: 2
        categories:
        - name: First
          sources:
          - name: Local
            loon: https://example.com/a.lsr
        - name: Second
          sources:
          - name: Local
            loon: https://example.com/b.lsr
        order:
        - First
        - Second
        """
        with self.assertRaisesRegex(ValueError, "refers to different sources"):
            _load(text)

    def test_provider_source_can_repeat_across_categories(self):
        config = _load(
            """\
            version: 2
            providers:
            - name: p
              loon: https://example.com/loon/{name}.list
              mihomo: https://example.com/mihomo/{name}.list
            categories:
            - name: First
              sources:
              - p:x
            - name: Second
              sources:
              - p:x
            order:
            - First
            - Second
            """
        )
        self.assertEqual([category.sources[0].label for category in config.categories], ["p:x", "p:x"])


class UnknownKeyTests(unittest.TestCase):
    def test_top_level_typo_is_rejected(self):
        text = """\
        version: 2
        categories:
        - name: Test
          rules:
          - DOMAIN-SUFFIX,example.com
        order:
        - Test
        excludes: []
        """
        with self.assertRaisesRegex(ValueError, "unknown key.*excludes"):
            _load(text)

    def test_category_typo_is_rejected(self):
        text = """\
        version: 2
        categories:
        - name: Test
          excludes:
          - DOMAIN-SUFFIX,example.com
          rules:
          - DOMAIN-SUFFIX,example.net
        order:
        - Test
        """
        with self.assertRaisesRegex(ValueError, "category 'Test'.*excludes"):
            _load(text)

    def test_provider_typo_is_rejected(self):
        text = """\
        version: 2
        providers:
        - name: odd
          loon: https://example.com/loon/{name}.list
          mihomo: https://example.com/mihomo/{name}.list
          timeout: 5
        categories:
        - name: Test
          sources:
          - odd:item
        order:
        - Test
        """
        with self.assertRaisesRegex(ValueError, "provider 'odd'.*timeout"):
            _load(text)

    def test_http_provider_rejects_v2ray_only_keys(self):
        text = """\
        version: 2
        providers:
        - name: odd
          loon: https://example.com/loon/{name}.list
          mihomo: https://example.com/mihomo/{name}.list
          zip: https://example.com/list.zip
        categories:
        - name: Test
          sources:
          - odd:item
        order:
        - Test
        """
        with self.assertRaisesRegex(ValueError, "provider 'odd'.*unknown key.*zip"):
            _load(text)

    def test_inline_source_typo_is_rejected(self):
        text = """\
        version: 2
        categories:
        - name: Test
          sources:
          - name: Local
            loon: https://example.com/list.txt
            mihomo_url: https://example.com/list.txt
        order:
        - Test
        """
        with self.assertRaisesRegex(ValueError, "inline source 'Local'.*mihomo_url"):
            _load(text)


class ScalarValidationTests(unittest.TestCase):
    @staticmethod
    def _with(extra: str) -> str:
        return (
            "version: 2\n"
            + extra
            + "categories:\n"
            "- name: Test\n"
            "  rules:\n"
            "  - DOMAIN,example.com\n"
            "order:\n"
            "- Test\n"
        )

    def test_fetch_integer_options_are_validated(self):
        cases = [
            ("timeout", "0", 1),
            ("timeout", "-1", 1),
            ("timeout", "true", 1),
            ("timeout", "'5'", 1),
            ("timeout", "2.5", 1),
            ("retries", "0", 1),
            ("workers", "-3", 1),
            ("max_age", "-1", 0),
            ("max_age", "true", 0),
        ]
        for field, value, minimum in cases:
            with self.subTest(field=field, value=value), self.assertRaisesRegex(
                ValueError, rf"fetch\.{field} must be an integer >= {minimum}"
            ):
                _load(self._with(f"fetch:\n  {field}: {value}\n"))

    def test_scalar_options_reject_bad_types_or_empty_text(self):
        cases = [
            ("fetch:\n  user_agent: ''\n", r"fetch\.user_agent must be a non-empty string"),
            ("fetch:\n  user_agent: 123\n", r"fetch\.user_agent must be a non-empty string"),
            ("fetch:\n  cache_dir: []\n", r"fetch\.cache_dir must be a non-empty string"),
            ("output:\n  loon: ''\n", r"output\.loon must be a non-empty string"),
            ("output:\n  mihomo: 123\n", r"output\.mihomo must be a non-empty string"),
        ]
        for extra, error in cases:
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, error):
                _load(self._with(extra))

    def test_valid_boundary_scalars_are_preserved(self):
        config = _load(
            self._with(
                "fetch:\n"
                "  user_agent: TestAgent/1.0\n"
                "  timeout: 1\n"
                "  retries: 1\n"
                "  workers: 1\n"
                "  max_age: 0\n"
                "  cache_dir: CacheDir\n"
                "output:\n"
                "  loon: Custom/Loon\n"
                "  mihomo: Custom/Mihomo\n"
            )
        )
        self.assertEqual(config.user_agent, "TestAgent/1.0")
        self.assertEqual(
            (config.timeout, config.retries, config.workers, config.max_age),
            (1, 1, 1, 0),
        )
        self.assertEqual(config.cache_dir.name, "CacheDir")
        self.assertEqual(config.loon_dir.parts[-2:], ("Custom", "Loon"))
        self.assertEqual(config.mihomo_dir.parts[-2:], ("Custom", "Mihomo"))

    def test_standalone_config_resolves_paths_from_its_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "nested"
            folder.mkdir()
            path = folder / "sources.yaml"
            path.write_text(
                textwrap.dedent(
                    """\
                    version: 2
                    categories:
                    - name: Test
                      rules:
                      - DOMAIN,example.com
                    order:
                    - Test
                    """
                ),
                encoding="utf-8",
            )

            config = load_config(path)

            self.assertEqual(config.cache_dir, folder / ".cache" / "http")
            self.assertEqual(config.loon_dir, folder / "Dist" / "Loon")
            self.assertEqual(config.mihomo_dir, folder / "Dist" / "Mihomo")

    def test_repo_layout_config_resolves_paths_from_repo_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            config_dir = repo / "Sources" / "Config"
            config_dir.mkdir(parents=True)
            path = config_dir / "sources.yaml"
            path.write_text(
                textwrap.dedent(
                    """\
                    version: 2
                    categories:
                    - name: Test
                      rules:
                      - DOMAIN,example.com
                    order:
                    - Test
                    """
                ),
                encoding="utf-8",
            )

            config = load_config(path)

            self.assertEqual(config.cache_dir, repo / ".cache" / "http")
            self.assertEqual(config.loon_dir, repo / "Dist" / "Loon")
            self.assertEqual(config.mihomo_dir, repo / "Dist" / "Mihomo")


class FormatAndInlineValidationTests(unittest.TestCase):
    @staticmethod
    def _provider_config(extra: str) -> str:
        return (
            "version: 2\n"
            "providers:\n"
            "- name: p\n"
            "  loon: https://example.com/loon/{name}.list\n"
            "  mihomo: https://example.com/mihomo/{name}.list\n"
            + extra
            + "categories:\n"
            "- name: Test\n"
            "  sources:\n"
            "  - p:item\n"
            "order:\n"
            "- Test\n"
        )

    @staticmethod
    def _inline_config(source_lines: str) -> str:
        return (
            "version: 2\n"
            "categories:\n"
            "- name: Test\n"
            "  sources:\n"
            + source_lines
            + "order:\n"
            "- Test\n"
        )

    def test_provider_unknown_formats_are_rejected(self):
        cases = [
            ("  format: csv\n", r"provider 'p' has unknown format: 'csv'"),
            ("  loon_format: toml\n", r"provider 'p' has unknown format: 'toml'"),
            ("  mihomo_format: 123\n", r"provider 'p' has unknown format: 123"),
            ("  format: []\n", r"provider 'p' has unknown format: \[\]"),
        ]
        for extra, error in cases:
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, error):
                _load(self._provider_config(extra))

    def test_provider_template_placeholders_are_validated(self):
        cases = [
            (
                "loon: https://example.com/loon/{missing}.list",
                r"provider 'p' loon has invalid template",
            ),
            (
                "mihomo: https://example.com/mihomo/{name.list",
                r"provider 'p' mihomo has invalid template",
            ),
        ]
        template = (
            "version: 2\n"
            "providers:\n"
            "- name: p\n"
            "  loon: https://example.com/loon/{name}.list\n"
            "  mihomo: https://example.com/mihomo/{name}.list\n"
            "categories:\n"
            "- name: Test\n"
            "  sources:\n"
            "  - p:item\n"
            "order:\n"
            "- Test\n"
        )
        for replacement, error in cases:
            field = replacement.split(":", 1)[0]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, error):
                lines = [
                    f"  {replacement}" if line.strip().startswith(f"{field}:") else line
                    for line in template.splitlines()
                ]
                _load("\n".join(lines) + "\n")

    def test_provider_source_names_are_validated(self):
        for source in ("'p:bad name'", '"p:bad\\nname"', "'p:'", "'p:x/y'"):
            with self.subTest(source=source), self.assertRaisesRegex(
                ValueError, r"(empty|invalid) source name for provider 'p'"
            ):
                text = (
                    "version: 2\n"
                    "providers:\n"
                    "- name: p\n"
                    "  loon: https://example.com/loon/{name}.list\n"
                    "  mihomo: https://example.com/mihomo/{name}.list\n"
                    "categories:\n"
                    "- name: Test\n"
                    "  sources:\n"
                    f"  - {source}\n"
                    "order:\n"
                    "- Test\n"
                )
                _load(text)

    def test_provider_and_category_names_reject_non_strings(self):
        provider_text = (
            "version: 2\n"
            "providers:\n"
            "- name: 123\n"
            "  loon: https://example.com/loon/{name}.list\n"
            "  mihomo: https://example.com/mihomo/{name}.list\n"
            "categories:\n"
            "- name: Test\n"
            "  sources:\n"
            "  - p:item\n"
            "order:\n"
            "- Test\n"
        )
        with self.assertRaisesRegex(ValueError, r"invalid provider name: 123"):
            _load(provider_text)
        category_text = (
            "version: 2\n"
            "categories:\n"
            "- name: true\n"
            "  rules:\n"
            "  - DOMAIN,example.com\n"
            "order:\n"
            "- true\n"
        )
        with self.assertRaisesRegex(ValueError, r"invalid category name: True"):
            _load(category_text)
        inline_text = (
            "version: 2\n"
            "categories:\n"
            "- name: Test\n"
            "  sources:\n"
            "  - name: 123\n"
            "    loon: https://example.com/list.txt\n"
            "order:\n"
            "- Test\n"
        )
        with self.assertRaisesRegex(ValueError, r"invalid inline source name: 123"):
            _load(inline_text)

    def test_provider_source_entry_rejects_non_string_key_or_value(self):
        text = (
            "version: 2\n"
            "providers:\n"
            "- name: p\n"
            "  loon: https://example.com/loon/{name}.list\n"
            "  mihomo: https://example.com/mihomo/{name}.list\n"
            "categories:\n"
            "- name: Test\n"
            "  sources:\n"
            "  - p: 123\n"
            "order:\n"
            "- Test\n"
        )
        with self.assertRaisesRegex(ValueError, r"invalid source entry"):
            _load(text)

    def test_order_entries_must_be_strings(self):
        text = (
            "version: 2\n"
            "categories:\n"
            "- name: Test\n"
            "  rules:\n"
            "  - DOMAIN,example.com\n"
            "order:\n"
            "- 123\n"
        )
        with self.assertRaisesRegex(ValueError, r"order entries must be strings"):
            _load(text)

    def test_provider_format_defaults_and_overrides(self):
        config = _load(self._provider_config("  format: yaml\n"))
        source = config.categories[0].sources[0]
        self.assertEqual((source.loon_format, source.mihomo_format), ("yaml", "yaml"))

        config = _load(
            self._provider_config("  loon_format: lines\n  mihomo_format: domainset\n")
        )
        source = config.categories[0].sources[0]
        self.assertEqual((source.loon_format, source.mihomo_format), ("lines", "domainset"))

    def test_inline_name_and_urls_are_validated(self):
        cases = [
            (
                "  - name: ''\n    loon: https://example.com/a\n",
                r"invalid inline source name: ''",
            ),
            (
                "  - name: 'bad name'\n    loon: https://example.com/a\n",
                r"invalid inline source name: 'bad name'",
            ),
            (
                "  - name: Local\n    loon: ''\n",
                r"inline source 'Local' needs a non-empty loon URL",
            ),
            (
                "  - name: Local\n    loon: 123\n",
                r"inline source 'Local' needs a non-empty loon URL",
            ),
            (
                "  - name: Local\n    loon: https://example.com/a\n    mihomo: []\n",
                r"inline source 'Local' mihomo URL must be a non-empty string",
            ),
            (
                "  - name: Local\n    loon: https://example.com/a\n    format: csv\n",
                r"inline source 'Local' has unknown format: 'csv'",
            ),
        ]
        for source_lines, error in cases:
            with self.subTest(source_lines=source_lines), self.assertRaisesRegex(
                ValueError, error
            ):
                _load(self._inline_config(source_lines))

    def test_inline_format_and_mihomo_fallback(self):
        config = _load(
            self._inline_config(
                "  - name: Local\n"
                "    loon: ' https://example.com/a '\n"
                "    format: yaml\n"
            )
        )
        source = config.categories[0].sources[0]
        self.assertEqual(source.loon, "https://example.com/a")
        self.assertEqual(source.mihomo, "https://example.com/a")
        self.assertEqual((source.loon_format, source.mihomo_format), ("yaml", "yaml"))

    def test_provider_and_v2ray_urls_must_be_http(self):
        cases = [
            (
                "version: 2\n"
                "providers:\n"
                "- name: p\n"
                "  loon: file:///tmp/{name}.list\n"
                "  mihomo: https://example.com/mihomo/{name}.list\n"
                "categories:\n"
                "- name: Test\n"
                "  sources:\n"
                "  - p:item\n"
                "order:\n"
                "- Test\n",
                r"provider 'p' loon URL must be an http",
            ),
            (
                "version: 2\n"
                "providers:\n"
                "- name: p\n"
                "  loon: https://example.com/loon/{name}.list\n"
                "  mihomo: 123\n"
                "categories:\n"
                "- name: Test\n"
                "  sources:\n"
                "  - p:item\n"
                "order:\n"
                "- Test\n",
                r"provider 'p' needs loon and mihomo URLs",
            ),
            (
                "version: 2\n"
                "providers:\n"
                "- name: v2fly\n"
                "  type: v2ray_zip\n"
                "  zip: ftp://example.com/domain-list.zip\n"
                "categories:\n"
                "- name: Geo\n"
                "  sources:\n"
                "  - v2fly:geolocation-cn\n"
                "order:\n"
                "- Geo\n",
                r"provider 'v2fly' zip URL must be an http",
            ),
            (
                "version: 2\n"
                "providers:\n"
                "- name: v2fly\n"
                "  type: v2ray_zip\n"
                "  zip: https://example.com/domain-list.zip\n"
                "  entry: 123\n"
                "categories:\n"
                "- name: Geo\n"
                "  sources:\n"
                "  - v2fly:geolocation-cn\n"
                "order:\n"
                "- Geo\n",
                r"provider 'v2fly' entry must be a non-empty string",
            ),
            (
                "version: 2\n"
                "providers:\n"
                "- name: v2fly\n"
                "  type: v2ray_zip\n"
                "  zip: https://example.com/domain-list.zip\n"
                "  entry: ../escape\n"
                "categories:\n"
                "- name: Geo\n"
                "  sources:\n"
                "  - v2fly:geolocation-cn\n"
                "order:\n"
                "- Geo\n",
                r"provider 'v2fly' entry is invalid",
            ),
        ]
        for text, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                _load(text)

    def test_inline_urls_must_be_http(self):
        cases = [
            (
                "  - name: Local\n    loon: file:///tmp/list.txt\n",
                r"inline source 'Local' loon URL must be an http",
            ),
            (
                "  - name: Local\n    loon: https://\n",
                r"inline source 'Local' loon URL must be an http",
            ),
            (
                "  - name: Local\n    loon: https:///missing-host\n",
                r"inline source 'Local' loon URL must be an http",
            ),
            (
                "  - name: Local\n    loon: https://example.com/a\n"
                "    mihomo: ftp://example.com/b\n",
                r"inline source 'Local' mihomo URL must be an http",
            ),
        ]
        for source_lines, error in cases:
            with self.subTest(source_lines=source_lines), self.assertRaisesRegex(
                ValueError, error
            ):
                _load(self._inline_config(source_lines))

    def test_v2ray_provider_rejects_http_only_keys(self):
        text = (
            "version: 2\n"
            "providers:\n"
            "- name: v2fly\n"
            "  type: v2ray_zip\n"
            "  zip: https://example.com/domain-list.zip\n"
            "  loon: https://example.com/loon/{name}.list\n"
            "categories:\n"
            "- name: Geo\n"
            "  sources:\n"
            "  - v2fly:geolocation-cn\n"
            "order:\n"
            "- Geo\n"
        )
        with self.assertRaisesRegex(ValueError, "provider 'v2fly'.*unknown key.*loon"):
            _load(text)


if __name__ == "__main__":
    unittest.main()
