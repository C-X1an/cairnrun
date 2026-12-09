"""Contract-derived reference tests. They do not run Wasm or prove isolation."""
from __future__ import annotations
import copy
import random
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from reference.broker import Broker, Denied, ReplyLost


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "state.db"
        self.b = Broker(self.path)
        self.b.put_object("input", b"hello")
        self.b.put_object("out", b"", mutable=True)
        self.b.put_object("forbidden", b"canary")
        self.rights = {"input": {"read"}, "out": {"write"}}
        self.b.issue("root", "owner", self.rights, max_bytes=100, max_calls=100)
        self.b.start("run", "root", {0: "input", 1: "out", 2: "forbidden"})

    def tearDown(self):
        self.b.close(); self.temp.cleanup()

    def code(self, code, fn):
        with self.assertRaisesRegex(Denied, "^" + code + "$"):
            fn()

    def usage(self, gid="root"):
        return tuple(self.b.db.execute("SELECT used_calls,used_bytes FROM grants WHERE id=?", (gid,)).fetchone())

    def test_allowed_read_and_denied_object(self):
        self.assertEqual(self.b.call("run", 0, 0, "read", 0), b"hello")
        self.code("DENIED", lambda: self.b.call("run", 0, 1, "read", 2))
        self.assertEqual(self.usage(), (1, 5))

    def test_attenuation_no_escalation(self):
        for rights in ({"input": {"write"}}, {"forbidden": {"read"}}):
            self.code("DENIED", lambda: self.b.issue("bad", "owner", rights, max_bytes=50, max_calls=50, parent="root"))
        self.b.issue("child", "owner", {"input": {"read"}}, max_bytes=50, max_calls=50, parent="root")
        self.code("DENIED", lambda: self.b.issue("other", "different", self.rights, max_bytes=1, max_calls=1, parent="root"))

    def test_parent_revocation_blocks_child_and_cached_response(self):
        self.b.issue("child", "owner", self.rights, max_bytes=50, max_calls=50, parent="root")
        self.b.start("childrun", "child", {0: "input", 1: "out"})
        self.b.call("childrun", 0, 0, "read", 0)
        self.b.revoke("root")
        self.code("REVOKED", lambda: self.b.call("childrun", 0, 0, "read", 0))
        self.code("REVOKED", lambda: self.b.call("childrun", 0, 1, "write", 1, payload=b"bad"))
        self.assertEqual(self.usage(), (1, 5))

    def test_idempotence_no_double_charge_and_payload_conflict(self):
        a = self.b.call("run", 0, 0, "write", 1, payload=b"abc")
        self.assertEqual(a, self.b.call("run", 0, 0, "write", 1, payload=b"abc"))
        self.assertEqual(self.usage(), (1, 3))
        self.code("CONFLICT", lambda: self.b.call("run", 0, 0, "write", 1, payload=b"xyz"))
        self.code("CONFLICT", lambda: self.b.call("run", 0, 2, "write", 1, payload=b"abc"))

    def test_reply_loss_persists_exactly_one_local_effect(self):
        with self.assertRaises(ReplyLost):
            self.b.call("run", 0, 0, "emit", 1, payload=b"once", fault="reply_loss")
        self.b.call("run", 0, 0, "emit", 1, payload=b"once")
        self.assertEqual(bytes(self.b.db.execute("SELECT data FROM objects WHERE id='out'").fetchone()[0]), b"once")
        self.assertEqual(self.usage(), (1, 4))

    def test_before_commit_rolls_back_effect_quota_and_journal(self):
        with self.assertRaisesRegex(RuntimeError, "injected"):
            self.b.call("run", 0, 0, "write", 1, payload=b"no", fault="rollback")
        self.assertEqual(self.usage(), (0, 0))
        self.assertEqual(len(self.b.snapshot("run")["entries"]), 0)
        self.assertEqual(bytes(self.b.db.execute("SELECT data FROM objects WHERE id='out'").fetchone()[0]), b"")

    def test_actual_child_process_crash_before_and_after_commit(self):
        for stage, expected in [("crash_before_commit", b""), ("crash_after_commit", b"committed")]:
            cp = subprocess.run([sys.executable, "-m", "reference.crash_fixture", str(self.path), stage], capture_output=True, timeout=10)
            self.assertEqual(cp.returncode, 87, cp.stderr.decode())
            self.assertEqual(bytes(self.b.db.execute("SELECT data FROM objects WHERE id='out'").fetchone()[0]), expected)
        self.assertEqual(self.usage(), (1, 9))
        self.b.call("run", 0, 0, "write", 1, payload=b"committed")
        self.assertEqual(self.usage(), (1, 9))

    def test_shared_parent_budget_with_concurrent_siblings(self):
        for n in range(2):
            self.b.issue(f"c{n}", "owner", self.rights, max_bytes=100, max_calls=100, parent="root")
            self.b.start(f"r{n}", f"c{n}", {0: "input", 1: "out"})
        barrier = threading.Barrier(2); outcomes = []
        def work(n):
            barrier.wait()
            try:
                self.b.call(f"r{n}", 0, 0, "write", 1, payload=b"x" * 60)
                outcomes.append("committed")
            except Denied as exc:
                outcomes.append(str(exc))
        threads = [threading.Thread(target=work, args=(i,)) for i in range(2)]
        for t in threads: t.start()
        for t in threads: t.join(timeout=5); self.assertFalse(t.is_alive())
        self.assertCountEqual(outcomes, ["committed", "LIMIT"])
        self.assertEqual(self.usage(), (1, 60))

    def test_cancel_fences_old_and_new_generation(self):
        generation = self.b.transition("run", "cancel")
        self.code("STALE_GENERATION", lambda: self.b.call("run", 0, 0, "read", 0))
        self.code("DENIED", lambda: self.b.call("run", generation, 0, "read", 0))
        self.assertEqual(self.b.transition("run", "cancel"), generation)

    def test_recovery_replays_only_current_authority(self):
        self.b.call("run", 0, 0, "read", 0)
        self.b.transition("run", "interrupt")
        g = self.b.transition("run", "recover")
        self.assertEqual(self.b.call("run", g, 0, "read", 0), b"hello")
        self.assertEqual(self.usage(), (1, 5))
        self.code("STALE_GENERATION", lambda: self.b.call("run", 0, 1, "write", 1, payload=b"x"))
        self.b.revoke("root")
        self.code("REVOKED", lambda: self.b.call("run", g, 0, "read", 0))

    def test_expiry_and_delegation_limits(self):
        self.code("DENIED", lambda: self.b.issue("too", "owner", self.rights, parent="root", max_bytes=101, max_calls=100))
        self.b.clock = lambda: 9_000_000_000_001
        self.code("EXPIRED", lambda: self.b.call("run", 0, 0, "read", 0))

    def test_invalid_numbers_and_payload_bounds(self):
        for seq in (-1, True, 1 << 64):
            self.code("INVALID", lambda: self.b.call("run", 0, seq, "read", 0))
        self.code("INVALID", lambda: self.b.call("run", 0, 0, "write", 1, payload=b"x" * 1_048_577))

    def test_transcript_tampering_and_truncation(self):
        self.b.call("run", 0, 0, "read", 0)
        bundle = self.b.snapshot("run"); head = bundle["head"]
        self.assertTrue(Broker.verify_transcript(bundle, head))
        bad = copy.deepcopy(bundle); bad["entries"][0]["response"] = "00"
        self.assertFalse(Broker.verify_transcript(bad, head))
        bad = copy.deepcopy(bundle); bad["entries"] = []; bad["head"] = "0" * 64
        self.assertFalse(Broker.verify_transcript(bad, head))

    def test_request_key_is_bound_to_request(self):
        self.assertEqual(self.b.start("ignored", "root", {0:"input", 1:"out", 2:"forbidden"}, key="run"), "run")
        self.code("CONFLICT", lambda: self.b.start("other", "root", {0:"input"}, key="run"))

    def test_seeded_budget_accounting_against_integer_oracle(self):
        rng = random.Random(20261208)
        total = 0; ordinal = 0
        for _ in range(100):
            n = rng.randint(1, 17)
            if total + n <= 100:
                self.b.call("run", 0, ordinal, "write", 1, payload=b"x" * n)
                total += n; ordinal += 1
            else:
                self.code("LIMIT", lambda: self.b.call("run", 0, ordinal, "write", 1, payload=b"x" * n))
            self.assertEqual(self.usage(), (ordinal, total))


if __name__ == "__main__": unittest.main()
