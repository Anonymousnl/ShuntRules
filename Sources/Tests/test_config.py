import tempfile
import unittest
from pathlib import Path

from Sources.Core.config import load_config


class ConfigTests(unittest.TestCase):
    def test_rules_only_category_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sources.yaml"
            path.write_text(
                """version: 2
categories:
- name: LocalOnly
  policy: DIRECT
  rules:
  - DOMAIN-SUFFIX,example.com
order:
- LocalOnly
""",
                encoding="utf-8",
            )
            config = load_config(path)
            self.assertEqual([category.name for category in config.categories], ["LocalOnly"])
            self.assertEqual(len(config.categories[0].sources), 0)
            self.assertEqual(config.categories[0].rules[0].value, "example.com")


if __name__ == "__main__":
    unittest.main()
