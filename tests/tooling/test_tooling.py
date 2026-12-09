"""Real tests for handoff guard failure paths; not product acceptance tests."""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from disk_guard import measure
from evidence import capture, source_fingerprint
from check_spec_integrity import check
from public_audit import audit


class ToolsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "source.txt").write_text("test fixture")
    def tearDown(self): self.temp.cleanup()

    def test_evidence_captures_failure_not_pass(self):
        r = capture(self.root, [sys.executable, "-c", "import sys;print('observed');sys.exit(3)"], "test", [], 5)
        self.assertEqual(r["status"], "FAIL"); self.assertEqual(r["exit_code"], 3)
        data = (self.root / "verification" / r["stdout"]).read_bytes()
        self.assertEqual(r["stdout_sha256"], hashlib.sha256(data).hexdigest())

    def test_evidence_preserves_blocked_and_timeout(self):
        r = capture(self.root, [sys.executable, "-c", "raise SystemExit(77)"], "test", [], 5)
        self.assertEqual(r["status"], "BLOCKED")
        r = capture(self.root, [sys.executable, "-c", "import time;time.sleep(3)"], "test", [], .1)
        self.assertEqual(r["status"], "FAIL"); self.assertEqual(r["stop_reason"], "timeout")

    def test_evidence_bounds_logs(self):
        r = capture(self.root, [sys.executable, "-c", "print('x'*100000)"], "test", [], 5, max_log=1024)
        self.assertEqual(r["status"], "FAIL"); self.assertEqual(r["stop_reason"], "log_limit")
        self.assertLessEqual(r["retained_bytes"], 2048)

    def test_evidence_does_not_inherit_api_secret(self):
        os.environ["SYNTHETIC_API_SECRET"] = "not-real-test-value"
        try:
            r = capture(self.root, [sys.executable, "-c", "import os;print('SYNTHETIC_API_SECRET' in os.environ)"], "test", [], 5)
        finally: del os.environ["SYNTHETIC_API_SECRET"]
        self.assertEqual((self.root / "verification" / r["stdout"]).read_text().strip(), "False")

    def test_source_hash_changes_but_ignores_evidence(self):
        before = source_fingerprint(self.root)
        (self.root / "verification").mkdir(); (self.root / "verification/log").write_text("raw")
        self.assertEqual(before, source_fingerprint(self.root))
        (self.root / "source.txt").write_text("changed")
        self.assertNotEqual(before, source_fingerprint(self.root))

    def test_disk_counts_roots_and_rejects_symlink(self):
        self.assertGreater(measure([self.root]), 0)
        self.assertEqual(measure([self.root]), measure([self.root, self.root]))
        (self.root / "link").symlink_to(self.root / "source.txt")
        with self.assertRaises(ValueError): measure([self.root])

    def test_disk_allows_only_explicitly_counted_symlink_targets(self):
        (self.root / "link").symlink_to(self.root / "source.txt")
        self.assertGreater(measure([self.root], allow_contained_symlinks=True), 0)
        with tempfile.TemporaryDirectory() as outside:
            external = Path(outside)
            (external / "target").write_text("separately counted")
            (self.root / "link").unlink()
            (self.root / "link").symlink_to(external / "target")
            with self.assertRaisesRegex(ValueError, "outside"):
                measure([self.root], allow_contained_symlinks=True)
            self.assertGreater(measure([self.root, external], allow_contained_symlinks=True), 0)

    def test_acceptance_tamper_detected(self):
        (self.root / "spec").mkdir()
        for name in ("acceptance.json", "requirements.json", "locks.json"):
            (self.root / "spec" / name).write_bytes((ROOT / "spec" / name).read_bytes())
        (self.root / "ACCEPTANCE_SPEC.md").write_bytes((ROOT / "ACCEPTANCE_SPEC.md").read_bytes())
        check(self.root)
        with (self.root / "spec/acceptance.json").open("a") as f: f.write(" ")
        with self.assertRaisesRegex(ValueError, "changed"): check(self.root)

    def test_export_denies_private_paths(self):
        (self.root / "public-files.json").write_text(json.dumps({"files":["../private/secret"]}))
        with self.assertRaises(ValueError): audit(self.root)

    def test_export_denies_key_patterns_and_symlinks(self):
        (self.root / "public-files.json").write_text(json.dumps({"files":["source.txt"]}))
        self.assertEqual(len(audit(self.root)), 1)
        (self.root / "source.txt").write_text("ghp_" + "A" * 36)
        with self.assertRaisesRegex(ValueError, "credential"): audit(self.root)
        (self.root / "source.txt").unlink(); (self.root / "source.txt").symlink_to(self.root / "public-files.json")
        with self.assertRaisesRegex(ValueError, "symlink"): audit(self.root)


if __name__ == "__main__": unittest.main()
