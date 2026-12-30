"""Pseudonymous opt-in receipt ledger; local demonstration, not legal advice."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DAY = 86400
RETENTION = 30 * DAY
PURPOSES = frozenset({"product_updates", "support_followup"})
CHANNELS = frozenset({"email", "messaging"})
SUBJECT = re.compile(r"sub_[A-Z0-9]{8,48}\Z")
EVENT = re.compile(r"[0-9a-f]{32}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
BODY_FIELDS = frozenset(
    {"seq", "event_id", "subject_hash", "purpose", "channel", "action",
     "issued_at", "expires_at", "version"}
)


class LedgerError(ValueError):
    """Invalid input or inconsistent local state."""


def integer(value: Any, label: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise LedgerError(f"invalid {label}")
    return value


def canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sign(key: bytes, domain: bytes, data: bytes) -> str:
    return hmac.new(key, domain + b"\x00" + data, hashlib.sha256).hexdigest()


def check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 32:
        raise LedgerError("use a generated 32-byte key")


def validate_body(body: Any) -> None:
    if not isinstance(body, dict) or set(body) != BODY_FIELDS:
        raise LedgerError("invalid receipt fields")
    integer(body["version"], "receipt version", 1, 1)
    integer(body["seq"], "sequence", 1, (2**63)-1)
    integer(body["issued_at"], "issue time", 0, (2**63)-RETENTION-1)
    if not isinstance(body["event_id"], str) or not EVENT.fullmatch(body["event_id"]):
        raise LedgerError("invalid event ID")
    if not isinstance(body["subject_hash"], str) or not DIGEST.fullmatch(body["subject_hash"]):
        raise LedgerError("invalid subject hash")
    if not isinstance(body["purpose"], str) or body["purpose"] not in PURPOSES:
        raise LedgerError("invalid purpose")
    if not isinstance(body["channel"], str) or body["channel"] not in CHANNELS:
        raise LedgerError("invalid channel")
    if body["action"] == "grant":
        integer(body["expires_at"], "expiry", body["issued_at"] + 1,
                body["issued_at"] + RETENTION)
    elif body["action"] == "withdraw":
        if body["expires_at"] is not None:
            raise LedgerError("withdrawal has no consent expiry")
    else:
        raise LedgerError("invalid action")


def verify_receipt(key: bytes, receipt: Any) -> bool:
    """An authenticated receipt is not proof that current consent remains active."""
    check_key(key)
    try:
        if not isinstance(receipt, dict) or set(receipt) != BODY_FIELDS | {"signature"}:
            return False
        signature = receipt["signature"]
        if not isinstance(signature, str) or not DIGEST.fullmatch(signature):
            return False
        body = {k: v for k, v in receipt.items() if k != "signature"}
        validate_body(body)
        return hmac.compare_digest(signature, sign(key, b"receipt-v1", canonical(body)))
    except (LedgerError, TypeError):
        return False


class Ledger:
    def __init__(self, db_path: str | Path, key: bytes):
        check_key(key)
        self.key = key
        self.db = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.execute("PRAGMA secure_delete = ON")
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("""CREATE TABLE IF NOT EXISTS meta (
                field TEXT PRIMARY KEY, value TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS receipts (
                seq INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE,
                subject_hash TEXT NOT NULL, purpose TEXT NOT NULL, channel TEXT NOT NULL,
                issued_at INTEGER NOT NULL, signed_json TEXT NOT NULL)""")
            self.db.execute("""CREATE INDEX IF NOT EXISTS receipt_lookup
                ON receipts(subject_hash, purpose, channel, seq DESC)""")
            expected = sign(key, b"key-check-v1", b"consent-ledger")
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('key_check', ?)", (expected,))
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('last_time', '-1')")
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('next_seq', '1')")
            actual = self.db.execute("SELECT value FROM meta WHERE field='key_check'").fetchone()[0]
            if not hmac.compare_digest(actual, expected):
                raise LedgerError("key does not match this database")
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _identity(self, subject: str, purpose: str, channel: str) -> str:
        if not isinstance(subject, str) or not SUBJECT.fullmatch(subject):
            raise LedgerError("provide an opaque identifier matching sub_[A-Z0-9]{8,48}")
        if not isinstance(purpose, str) or purpose not in PURPOSES:
            raise LedgerError("unknown purpose")
        if not isinstance(channel, str) or channel not in CHANNELS:
            raise LedgerError("unknown channel")
        return sign(self.key, b"subject-v1", subject.encode())

    def _meta(self, field: str) -> int:
        return int(self.db.execute("SELECT value FROM meta WHERE field=?", (field,)).fetchone()[0])

    def _now(self, now: int) -> None:
        integer(now, "time", 0, (2**63)-RETENTION-1)
        if now < self._meta("last_time"):
            raise LedgerError("clock moved backwards")

    def _advance_time(self, now: int) -> None:
        self.db.execute("UPDATE meta SET value=? WHERE field='last_time'", (str(now),))

    def _decode(self, row: sqlite3.Row) -> dict[str, Any]:
        try:
            receipt = json.loads(row["signed_json"])
        except (ValueError, TypeError) as exc:
            raise LedgerError("unreadable stored receipt") from exc
        if not verify_receipt(self.key, receipt):
            raise LedgerError("receipt authentication failed")
        for field in ("seq", "event_id", "subject_hash", "purpose", "channel", "issued_at"):
            if receipt[field] != row[field]:
                raise LedgerError("receipt index integrity failed")
        return receipt

    def _record(self, subject: str, purpose: str, channel: str, action: str,
                now: int, duration: int | None, event_id: str | None) -> dict[str, Any]:
        ident = self._identity(subject, purpose, channel)
        if action == "grant":
            integer(duration, "grant duration", 1, RETENTION)
        if event_id is None:
            event_id = secrets.token_hex(16)
        if not isinstance(event_id, str) or not EVENT.fullmatch(event_id):
            raise LedgerError("event ID must be 32 lower-case hexadecimal characters")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._now(now)
            existing = self.db.execute("SELECT * FROM receipts WHERE event_id=?", (event_id,)).fetchone()
            if existing is not None:
                prior = self._decode(existing)
                prior_duration = None if prior["expires_at"] is None else prior["expires_at"] - prior["issued_at"]
                if (prior["subject_hash"], prior["purpose"], prior["channel"],
                    prior["action"], prior_duration) != (ident, purpose, channel, action, duration):
                    raise LedgerError("event ID already used with another request")
                self._advance_time(now)
                self.db.execute("COMMIT")
                return prior
            seq = self._meta("next_seq")
            body = {"version": 1, "seq": seq, "event_id": event_id, "subject_hash": ident,
                    "purpose": purpose, "channel": channel, "action": action, "issued_at": now,
                    "expires_at": now + duration if duration is not None else None}
            validate_body(body)
            receipt = {**body, "signature": sign(self.key, b"receipt-v1", canonical(body))}
            self.db.execute("INSERT INTO receipts VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (seq, event_id, ident, purpose, channel, now, canonical(receipt).decode()))
            self._advance_time(now)
            self.db.execute("UPDATE meta SET value=? WHERE field='next_seq'", (str(seq + 1),))
            self.db.execute("COMMIT")
            return receipt
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def grant(self, subject: str, purpose: str, channel: str, now: int,
              duration: int, event_id: str | None = None) -> dict[str, Any]:
        return self._record(subject, purpose, channel, "grant", now, duration, event_id)

    def withdraw(self, subject: str, purpose: str, channel: str, now: int,
                 event_id: str | None = None) -> dict[str, Any]:
        return self._record(subject, purpose, channel, "withdraw", now, None, event_id)

    def status(self, subject: str, purpose: str, channel: str, now: int) -> dict[str, Any]:
        ident = self._identity(subject, purpose, channel)
        # A read snapshot prevents checking a clock watermark from one transaction and
        # state from another transaction. It does not write or advance the watermark.
        self.db.execute("BEGIN")
        try:
            self._now(now)
            row = self.db.execute("""SELECT * FROM receipts WHERE subject_hash=? AND purpose=?
                                  AND channel=? ORDER BY seq DESC LIMIT 1""",
                                  (ident, purpose, channel)).fetchone()
            if row is None:
                result = {"active": False, "reason": "no_record"}
            else:
                receipt = self._decode(row)
                if receipt["issued_at"] > now:
                    raise LedgerError("future receipt")
                if now - receipt["issued_at"] >= RETENTION:
                    result = {"active": False, "reason": "retention_elapsed"}
                elif receipt["action"] == "withdraw":
                    result = {"active": False, "reason": "withdrawn"}
                elif receipt["expires_at"] <= now:
                    result = {"active": False, "reason": "expired"}
                else:
                    result = {"active": True, "reason": "granted",
                              "expires_at": receipt["expires_at"]}
            self.db.execute("COMMIT")
            return result
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def purge(self, now: int) -> int:
        """Delete a chronological prefix; withdrawal cannot expose an older grant."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self._now(now)
            # Verify index against authenticated timestamp before expiry decisions.
            for row in self.db.execute("SELECT * FROM receipts"):
                self._decode(row)
            count = self.db.execute("DELETE FROM receipts WHERE issued_at<=?",
                                    (now - RETENTION,)).rowcount
            self._advance_time(now)
            self.db.execute("COMMIT")
            return count
        except BaseException:
            self.db.execute("ROLLBACK")
            raise


def key_from_env() -> bytes:
    value = os.environ.get("CONSENT_LEDGER_KEY", "")
    if not DIGEST.fullmatch(value):
        raise LedgerError("set CONSENT_LEDGER_KEY to 64 lower-case hex digits from a secure generator")
    return bytes.fromhex(value)


def demo() -> dict[str, Any]:
    key = secrets.token_bytes(32)
    subject, purpose, channel = "sub_DEMO0001", "product_updates", "email"
    with tempfile.TemporaryDirectory() as directory:
        with Ledger(Path(directory) / "demo.sqlite", key) as ledger:
            receipt = ledger.grant(subject, purpose, channel, 100, DAY)
            active = ledger.status(subject, purpose, channel, 101)
            other = ledger.status(subject, purpose, "messaging", 101)
            withdrawal = ledger.withdraw(subject, purpose, channel, 102)
            withdrawn = ledger.status(subject, purpose, channel, 103)
            count = ledger.purge(102 + RETENTION)
    return {"synthetic_only": True, "grant_receipt_valid": verify_receipt(key, receipt),
            "active": active, "other_channel": other, "withdrawal_receipt_valid":
                verify_receipt(key, withdrawal), "after_withdrawal": withdrawn, "purged_rows": count}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="data.sqlite")
    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("demo")
    for name in ("grant", "withdraw", "status"):
        sub = subs.add_parser(name)
        sub.add_argument("subject", metavar="OPAQUE_ID")
        sub.add_argument("purpose", choices=sorted(PURPOSES))
        sub.add_argument("channel", choices=sorted(CHANNELS))
        if name in {"grant", "withdraw"}:
            sub.add_argument("--event-id")
        if name == "grant":
            sub.add_argument("--seconds", type=int, default=DAY)
    subs.add_parser("purge")
    ver = subs.add_parser("verify")
    ver.add_argument("receipt", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            result = demo()
        else:
            key = key_from_env()
            if args.command == "verify":
                if args.receipt.stat().st_size > 4096:
                    raise LedgerError("receipt file too large")
                valid = verify_receipt(key, json.loads(args.receipt.read_text(encoding="utf-8")))
                print(json.dumps({"receipt_valid": valid}))
                return 0 if valid else 2
            now = int(time.time())
            with Ledger(args.db, key) as ledger:
                if args.command == "grant":
                    result = ledger.grant(args.subject, args.purpose, args.channel, now,
                                          args.seconds, args.event_id)
                elif args.command == "withdraw":
                    result = ledger.withdraw(args.subject, args.purpose, args.channel, now, args.event_id)
                elif args.command == "status":
                    result = ledger.status(args.subject, args.purpose, args.channel, now)
                else:
                    result = {"purged_rows": ledger.purge(now)}
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except (LedgerError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
