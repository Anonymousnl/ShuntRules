import json
import unittest

from Sources.Core.sync_summary import build_summary


def _manifest(counts, totals, sources=1):
    return json.dumps(
        {
            "categories": [
                {"name": name, "Loon": loon, "Mihomo": mihomo}
                for name, (loon, mihomo) in counts.items()
            ],
            "extras": [],
            "grand_totals": {"Loon": totals[0], "Mihomo": totals[1]},
            "source_count": sources,
        }
    )


class SyncSummaryTests(unittest.TestCase):
    def test_no_changes(self):
        self.assertEqual(build_summary({}), ["本次同步没有需要提交的变更。"])

    def test_rule_and_manifest_changes_are_shown(self):
        changes = {
            "Dist/manifest.json": (
                "M",
                _manifest({"China": (1, 1)}, (1, 1)),
                _manifest({"China": (2, 1)}, (2, 1)),
            ),
            "Dist/Loon/China.lsr": (
                "M",
                "# Rules: 1\nDOMAIN,old.example\n",
                "# Rules: 2\nDOMAIN,old.example\nDOMAIN,new.example\n",
            ),
            "Dist/Mihomo/China.yaml": (
                "M",
                "payload:\n- DOMAIN,old.example\n",
                "payload:\n- DOMAIN,old.example\n- DOMAIN,new.example\n",
            ),
        }
        text = "\n".join(build_summary(changes))
        self.assertIn("规则总量变化", text)
        self.assertIn("Loon: 1 → 2 (+1)", text)
        self.assertIn("规则明细变化", text)
        self.assertIn("China:", text)
        self.assertIn("Loon: +1 / -0", text)
        self.assertIn("+ DOMAIN,new.example", text)

    def test_plugin_and_script_changes_include_content_and_versions(self):
        changes = {
            "Plugins/Scripts/Foo__upstream__foo.js": (
                "M",
                'VERSION = "v1";\nconsole.log(1);\n',
                'VERSION = "v2";\nconsole.log(2);\n',
            ),
            "Plugins/Foo_remove_ads.lpx": (
                "M",
                "#!name=示例去广告\n#!date=2026-01-01 00:00:00\n\n[Rule]\nDOMAIN,old.example\n",
                "#!name=示例去广告\n#!date=2026-01-02 00:00:00\n\n[Rule]\nDOMAIN,old.example\nDOMAIN,new.example\n",
            ),
            "Plugins/manifest.json": (
                "M",
                json.dumps(
                    {
                        "merged": [
                            {
                                "scripts": [
                                    {
                                        "file": "Plugins/Scripts/Foo__upstream__foo.js",
                                        "version": "v1",
                                    }
                                ]
                            }
                        ]
                    }
                ),
                json.dumps(
                    {
                        "merged": [
                            {
                                "scripts": [
                                    {
                                        "file": "Plugins/Scripts/Foo__upstream__foo.js",
                                        "version": "v2",
                                    }
                                ]
                            }
                        ]
                    }
                ),
            ),
            "Sources/Config/auto-exclude.yaml": (
                "M",
                "version: 1\nexclude:\n  China:\n  - DOMAIN,old.example\n",
                "version: 1\nexclude:\n  China:\n  - DOMAIN,new.example\n",
            ),
            "README.md": (
                "M",
                "| Loon | 1 条 / 1 个文件 |\n",
                "| Loon | 2 条 / 1 个文件 |\n",
            ),
        }
        text = "\n".join(build_summary(changes))
        self.assertIn("插件变化", text)
        self.assertIn("日期 2026-01-01 00:00:00 → 2026-01-02 00:00:00", text)
        self.assertIn("+ DOMAIN,new.example", text)
        self.assertIn("脚本/资源变化", text)
        self.assertIn("版本 v1 → v2", text)
        self.assertIn("自动排除变化", text)
        self.assertIn("+ China: DOMAIN,new.example", text)
        self.assertIn("- China: DOMAIN,old.example", text)
        self.assertIn("README 变化", text)
        self.assertIn("| Loon | 2 条 / 1 个文件 |", text)

    def test_deleted_and_added_categories_are_reported(self):
        changes = {
            "Dist/manifest.json": (
                "M",
                _manifest({"China": (1, 1), "Old": (2, 2)}, (3, 3)),
                _manifest({"China": (1, 1), "New": (4, 5)}, (5, 6)),
            ),
        }
        text = "\n".join(build_summary(changes))
        self.assertIn("Old: Loon 删除；Mihomo 删除", text)
        self.assertIn("New: Loon 新增 4；Mihomo 新增 5", text)

    def test_manifest_metadata_change_without_count_changes(self):
        changes = {
            "Dist/manifest.json": (
                "M",
                _manifest({"China": (1, 1)}, (1, 1)),
                _manifest({"China": (1, 1)}, (1, 1)),
            ),
        }
        text = "\n".join(build_summary(changes))
        self.assertIn("（无总量变化）", text)
        self.assertNotIn("规则分类计数变化", text)

    def test_examples_are_capped(self):
        old_rules = ["DOMAIN,old.example"]
        new_rules = old_rules + [f"DOMAIN,new{i}.example" for i in range(10)]
        changes = {
            "Dist/Loon/China.lsr": (
                "M",
                "\n".join(old_rules) + "\n",
                "\n".join(new_rules) + "\n",
            )
        }
        text = "\n".join(build_summary(changes, max_examples=2))
        self.assertIn("Loon: +10 / -0", text)
        self.assertIn("+ DOMAIN,new0.example", text)
        self.assertIn("+ DOMAIN,new1.example", text)
        self.assertNotIn("+ DOMAIN,new2.example", text)
        self.assertIn("其余新增 8 条", text)


if __name__ == "__main__":
    unittest.main()
