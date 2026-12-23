import hashlib
import unittest

from Sources.Core.script_version import parse_version, sync_version, version_fields


def _body_hash(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class ScriptVersionTests(unittest.TestCase):
    def test_version_fields_and_parse_version(self):
        text = 'VERSION = "v2";\nconsole.log("x");\n'
        self.assertEqual(parse_version(text), 2)
        self.assertEqual(
            version_fields(text),
            {"version": "v2", "body_sha256": _body_hash('console.log("x");\n')},
        )
        self.assertIsNone(parse_version("console.log('x');\n"))
        self.assertEqual(version_fields("console.log('x');\n"), {})

    def test_missing_version_line_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "start with VERSION"):
            sync_version("console.log('x');\n")
        with self.assertRaisesRegex(ValueError, "start with VERSION"):
            sync_version('const VERSION = "v1";\n')

    def test_first_run_keeps_current_version_and_records_body_hash(self):
        text = 'VERSION = "v2";\nconsole.log("x");\n'
        synced = sync_version(text, None)
        self.assertEqual(synced.text, text)
        self.assertEqual(synced.version, "v2")
        self.assertEqual(synced.body_sha256, _body_hash('console.log("x");\n'))
        self.assertFalse(synced.changed)

    def test_body_change_bumps_version_once(self):
        previous = {
            "version": "v2",
            "body_sha256": _body_hash('console.log("old");\n'),
            "sha256": "0" * 64,
        }
        changed = sync_version('VERSION = "v2";\nconsole.log("new");\n', previous)
        self.assertEqual(changed.text, 'VERSION = "v3";\nconsole.log("new");\n')
        self.assertEqual(changed.version, "v3")
        self.assertEqual(changed.body_sha256, _body_hash('console.log("new");\n'))
        self.assertTrue(changed.changed)

        next_previous = {
            "version": changed.version,
            "body_sha256": changed.body_sha256,
            "sha256": "1" * 64,
        }
        again = sync_version(changed.text, next_previous)
        self.assertFalse(again.changed)
        self.assertEqual(again.version, "v3")

    def test_manual_version_bump_is_preserved_without_double_increment(self):
        previous = {
            "version": "v2",
            "body_sha256": _body_hash('console.log("old");\n'),
        }
        bumped_body = sync_version('VERSION = "v4";\nconsole.log("new");\n', previous)
        self.assertEqual(bumped_body.version, "v4")
        self.assertEqual(bumped_body.text, 'VERSION = "v4";\nconsole.log("new");\n')
        self.assertFalse(bumped_body.changed)

        bumped_only = sync_version('VERSION = "v5";\nconsole.log("old");\n', previous)
        self.assertEqual(bumped_only.version, "v5")
        self.assertFalse(bumped_only.changed)

    def test_version_is_monotonic_when_previous_is_higher(self):
        previous = {
            "version": "v5",
            "body_sha256": _body_hash('console.log("old");\n'),
        }
        same_body = sync_version('VERSION = "v1";\nconsole.log("old");\n', previous)
        self.assertEqual(same_body.version, "v5")
        self.assertEqual(same_body.text, 'VERSION = "v5";\nconsole.log("old");\n')
        self.assertTrue(same_body.changed)

        changed_body = sync_version('VERSION = "v1";\nconsole.log("new");\n', previous)
        self.assertEqual(changed_body.version, "v6")
        self.assertEqual(changed_body.text, 'VERSION = "v6";\nconsole.log("new");\n')

    def test_crlf_does_not_count_as_body_change(self):
        body = 'console.log("x");\n'
        previous = {"version": "v2", "body_sha256": _body_hash(body)}
        synced = sync_version('VERSION = "v2";\r\nconsole.log("x");\r\n', previous)
        self.assertFalse(synced.changed)
        self.assertEqual(synced.version, "v2")
        self.assertEqual(synced.text, 'VERSION = "v2";\nconsole.log("x");\n')

    def test_legacy_manifest_migrates_from_full_file_hash(self):
        text = 'VERSION = "v2";\nconsole.log("x");\n'
        same = sync_version(text, {"sha256": hashlib.sha256(text.encode()).hexdigest()})
        self.assertFalse(same.changed)
        self.assertEqual(same.version, "v2")

        changed = sync_version(text, {"sha256": "f" * 64})
        self.assertTrue(changed.changed)
        self.assertEqual(changed.version, "v3")
        self.assertEqual(changed.text, 'VERSION = "v3";\nconsole.log("x");\n')


if __name__ == "__main__":
    unittest.main()
