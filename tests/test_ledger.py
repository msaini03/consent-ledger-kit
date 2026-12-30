import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from consent_ledger import Ledger, LedgerError, RETENTION, verify_receipt

ROOT = Path(__file__).resolve().parents[1]
SUB = "sub_DEMO0001"
PURPOSE = "product_updates"
CHANNEL = "email"


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "ledger.sqlite"
        self.key = secrets.token_bytes(32)
        self.ledger = Ledger(self.path, self.key)

    def tearDown(self):
        self.ledger.close()
        self.tmp.cleanup()

    def grant(self, t=100, duration=10, event_id=None):
        return self.ledger.grant(SUB, PURPOSE, CHANNEL, t, duration, event_id)

    def status(self, t):
        return self.ledger.status(SUB, PURPOSE, CHANNEL, t)

    def test_no_record(self):
        self.assertEqual(self.status(99), {"active": False, "reason": "no_record"})

    def test_receipt_verified_and_no_raw_id(self):
        receipt = self.grant()
        self.assertTrue(verify_receipt(self.key, receipt))
        self.assertNotIn(SUB, json.dumps(receipt))
        self.assertNotIn(SUB.encode(), self.path.read_bytes())

    def test_expiry_exact_boundary(self):
        self.grant()
        self.assertTrue(self.status(109)["active"])
        self.assertEqual(self.status(110)["reason"], "expired")

    def test_withdraw_and_regrant(self):
        self.grant()
        withdrawal = self.ledger.withdraw(SUB, PURPOSE, CHANNEL, 101)
        self.assertTrue(verify_receipt(self.key, withdrawal))
        self.assertFalse(self.status(101)["active"])
        self.grant(102)
        self.assertTrue(self.status(102)["active"])

    def test_scope_isolation(self):
        self.grant()
        self.assertFalse(self.ledger.status("sub_DEMO0002", PURPOSE, CHANNEL, 101)["active"])
        self.assertFalse(self.ledger.status(SUB, "support_followup", CHANNEL, 101)["active"])
        self.assertFalse(self.ledger.status(SUB, PURPOSE, "messaging", 101)["active"])

    def test_replay_same_payload_does_not_extend_expiry(self):
        a = self.grant(event_id="1"*32)
        b = self.grant(105, event_id="1"*32)
        self.assertEqual(a, b)
        self.assertFalse(self.status(110)["active"])

    def test_conflicting_event_id_rejected(self):
        self.grant(event_id="f"*32)
        with self.assertRaises(LedgerError):
            self.grant(101, 20, "f"*32)
        with self.assertRaises(LedgerError):
            self.ledger.withdraw(SUB, PURPOSE, CHANNEL, 101, "f"*32)

    def test_replay_after_withdrawal_does_not_reactivate(self):
        self.grant(event_id="0"*32)
        self.ledger.withdraw(SUB, PURPOSE, CHANNEL, 101)
        self.grant(102, event_id="0"*32)
        self.assertEqual(self.status(102)["reason"], "withdrawn")

    def test_retention_purge_no_resurrection(self):
        self.grant(100, RETENTION)
        self.ledger.withdraw(SUB, PURPOSE, CHANNEL, 101)
        self.assertEqual(self.ledger.purge(100+RETENTION), 1)
        self.assertEqual(self.status(100+RETENTION)["reason"], "withdrawn")
        self.assertEqual(self.ledger.purge(101+RETENTION), 1)
        self.assertEqual(self.status(101+RETENTION)["reason"], "no_record")

    def test_invalid_input_and_boolean(self):
        for duration in (0, -1, True, RETENTION+1):
            with self.assertRaises(LedgerError):
                self.grant(duration=duration)
        with self.assertRaises(LedgerError):
            self.ledger.grant("name@example.invalid", PURPOSE, CHANNEL, 100, 10)
        with self.assertRaises(LedgerError):
            self.ledger.grant(SUB, "unknown", CHANNEL, 100, 10)

    def test_clock_rollback_rejected(self):
        self.grant(100)
        with self.assertRaises(LedgerError):
            self.grant(99)
        with self.assertRaises(LedgerError):
            self.status(99)
        self.assertTrue(self.status(100)["active"])

    def test_signature_tamper_and_unknown_fields(self):
        r = self.grant()
        self.assertFalse(verify_receipt(self.key, {**r, "expires_at": r["expires_at"] + 1}))
        self.assertFalse(verify_receipt(self.key, {**r, "pii": "synthetic"}))
        self.assertFalse(verify_receipt(secrets.token_bytes(32), r))

    def test_index_tamper_fails_closed(self):
        self.grant()
        self.ledger.db.execute("UPDATE receipts SET issued_at=3")
        with self.assertRaises(LedgerError):
            self.status(100)
        with self.assertRaises(LedgerError):
            self.ledger.purge(RETENTION + 100)

    def test_persistence_and_wrong_key(self):
        self.grant(100, 50)
        with Ledger(self.path, self.key) as restarted:
            self.assertTrue(restarted.status(SUB, PURPOSE, CHANNEL, 110)["active"])
        with self.assertRaises(LedgerError):
            Ledger(self.path, secrets.token_bytes(32))

    def test_cli_demo(self):
        result = subprocess.run([sys.executable, "consent_ledger.py", "demo"],
                                cwd=ROOT, text=True, capture_output=True, check=True)
        report = json.loads(result.stdout)
        self.assertTrue(report["grant_receipt_valid"])
        self.assertTrue(report["active"]["active"])
        self.assertFalse(report["other_channel"]["active"])
        self.assertFalse(report["after_withdrawal"]["active"])
        self.assertEqual(report["purged_rows"], 2)

    def test_cli_persistent_flow_and_verify(self):
        env = {**os.environ, "CONSENT_LEDGER_KEY": self.key.hex()}
        db = str(Path(self.tmp.name) / "cli.sqlite")
        base = [sys.executable, "consent_ledger.py", "--db", db]
        def run(*args):
            return subprocess.run([*base, *args], cwd=ROOT, env=env, text=True, capture_output=True,
                                  check=True)
        receipt = run("grant", SUB, PURPOSE, CHANNEL).stdout
        self.assertTrue(json.loads(run("status", SUB, PURPOSE, CHANNEL).stdout)["active"])
        receipt_path = Path(self.tmp.name) / "receipt.json"
        receipt_path.write_text(receipt)
        self.assertTrue(json.loads(run("verify", str(receipt_path)).stdout)["receipt_valid"])
        run("withdraw", SUB, PURPOSE, CHANNEL)
        self.assertFalse(json.loads(run("status", SUB, PURPOSE, CHANNEL).stdout)["active"])

    def test_cli_missing_key_fails(self):
        env = {k: v for k, v in os.environ.items() if k != "CONSENT_LEDGER_KEY"}
        result = subprocess.run([sys.executable, "consent_ledger.py", "purge"],
                                cwd=ROOT, env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("CONSENT_LEDGER_KEY", result.stderr)


if __name__ == "__main__":
    unittest.main()
