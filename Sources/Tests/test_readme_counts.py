import json
import tempfile
import unittest
from pathlib import Path

from Sources.Core.readme_counts import main, sync_readme_counts


SAMPLE = (
    "| 产物 | 地址 | 规模 |\n"
    "| --- | --- | ---: |\n"
    "| Loon | `https://example.com/Loon/{分类}.lsr` | 1,000 条 / 3 个文件 |\n"
    "| Mihomo | `https://example.com/Mihomo/{分类}.yaml` | 999 条 / 3 个文件 |\n"
    "| 清单 | `https://example.com/manifest.json` | 清单 |\n"
)


class ReadmeCountsTests(unittest.TestCase):
    def test_updates_both_rows_and_keeps_other_lines(self):
        updated = sync_readme_counts(
            SAMPLE,
            {"grand_totals": {"Loon": 56779, "Mihomo": 56653}},
            {"Loon": 46, "Mihomo": 46},
        )
        self.assertIn("| Loon | `https://example.com/Loon/{分类}.lsr` | 56,779 条 / 46 个文件 |", updated)
        self.assertIn("| Mihomo | `https://example.com/Mihomo/{分类}.yaml` | 56,653 条 / 46 个文件 |", updated)
        self.assertIn("| 清单 | `https://example.com/manifest.json` | 清单 |", updated)

    def test_preserves_crlf_line_endings(self):
        crlf = SAMPLE.replace("\n", "\r\n")
        updated = sync_readme_counts(
            crlf,
            {"grand_totals": {"Loon": 1500, "Mihomo": 1400}},
            {"Loon": 4, "Mihomo": 4},
        )
        self.assertIn("1,500 条 / 4 个文件 |\r\n", updated)
        self.assertIn("1,400 条 / 4 个文件 |\r\n", updated)
        self.assertNotIn("\n\n", updated.replace("\r\n", "\n"))

    def test_is_idempotent(self):
        manifest = {"grand_totals": {"Loon": 1500, "Mihomo": 1400}}
        counts = {"Loon": 4, "Mihomo": 4}
        once = sync_readme_counts(SAMPLE, manifest, counts)
        self.assertEqual(sync_readme_counts(once, manifest, counts), once)

    def test_missing_row_or_invalid_total_fails(self):
        manifest = {"grand_totals": {"Loon": 1500, "Mihomo": 1400}}
        counts = {"Loon": 4, "Mihomo": 4}
        with self.assertRaisesRegex(ValueError, "Mihomo.*not found"):
            sync_readme_counts(SAMPLE.replace("| Mihomo |", "| Other |"), manifest, counts)
        with self.assertRaisesRegex(ValueError, "grand_totals"):
            sync_readme_counts(SAMPLE, {}, counts)
        with self.assertRaisesRegex(ValueError, "invalid Loon total"):
            sync_readme_counts(SAMPLE, {"grand_totals": {"Loon": True, "Mihomo": 1}}, counts)
        with self.assertRaisesRegex(ValueError, "JSON object"):
            sync_readme_counts(SAMPLE, [], counts)
        with self.assertRaisesRegex(ValueError, "mapping"):
            sync_readme_counts(SAMPLE, manifest, [])

    def test_cli_rejects_missing_dist_directories_without_rewriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "Dist"
            dist.mkdir()
            (dist / "manifest.json").write_text(
                json.dumps({"grand_totals": {"Loon": 2, "Mihomo": 1}}),
                encoding="utf-8",
            )
            readme = root / "README.md"
            readme.write_text(SAMPLE, encoding="utf-8")
            before = readme.read_bytes()
            self.assertEqual(main(["--readme", str(readme), "--dist", str(dist)]), 1)
            self.assertEqual(readme.read_bytes(), before)

    def test_cli_updates_and_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "Dist"
            (dist / "Loon").mkdir(parents=True)
            (dist / "Mihomo").mkdir(parents=True)
            (dist / "manifest.json").write_text(
                json.dumps({"grand_totals": {"Loon": 2, "Mihomo": 1}}),
                encoding="utf-8",
            )
            (dist / "Loon" / "A.lsr").write_text("", encoding="utf-8")
            (dist / "Mihomo" / "A.yaml").write_text("", encoding="utf-8")
            readme = root / "README.md"
            readme.write_text(SAMPLE, encoding="utf-8")

            self.assertEqual(
                main(["--readme", str(readme), "--dist", str(dist), "--check"]),
                1,
            )
            self.assertEqual(main(["--readme", str(readme), "--dist", str(dist)]), 0)
            self.assertIn("2 条 / 1 个文件", readme.read_text(encoding="utf-8"))
            self.assertEqual(
                main(["--readme", str(readme), "--dist", str(dist), "--check"]),
                0,
            )


if __name__ == "__main__":
    unittest.main()
