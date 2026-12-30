# Consent Ledger Kit

A dependency-free **reference implementation** for opt-in receipts, withdrawal,
expiration and retention, with a local SQLite ledger. Its scope is deliberately narrow:
synthetic, pseudonymous subjects and two example purpose/channel pairs. It never
contacts anyone or sends personal data. It is not a compliance certification or
production-ready consent management platform.

## Try it

Requires Python 3.10+ and the standard library. No package installation or internet.

```sh
python3 consent_ledger.py demo
python3 -m unittest discover -s tests -v
```

The demo makes a temporary SQLite database and random key; exercises a grant,
cross-channel separation, withdrawal and purge; and prints JSON. Both database
and key are discarded when it exits.

## Persistent local CLI (synthetic only)

Generate a **new random** 32-byte secret; do not use the literal placeholder.

```sh
export CONSENT_LEDGER_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 consent_ledger.py --db demo.sqlite grant sub_DEMO0001 product_updates email --seconds 3600 > receipt.json
python3 consent_ledger.py --db demo.sqlite verify receipt.json
python3 consent_ledger.py --db demo.sqlite status sub_DEMO0001 product_updates email
python3 consent_ledger.py --db demo.sqlite withdraw sub_DEMO0001 product_updates email
python3 consent_ledger.py --db demo.sqlite status sub_DEMO0001 product_updates email
python3 consent_ledger.py --db demo.sqlite purge
```

On PowerShell, use `$env:CONSENT_LEDGER_KEY = python -c "import secrets; print(secrets.token_hex(32))"`
and replace `python3` with `python`. Keep that same generated key across all commands.
The `.env.example` file documents the required variable; no dotenv loader is installed.
For persistent use, secure key storage, restricted database permissions and encrypted
backups are operator responsibilities. Never commit local key, DB, receipt, or env file.

## Invariants

- Raw opaque identifiers are not written to the database; a keyed,
  domain-separated HMAC indexes them. This is pseudonymization, not anonymization.
- Canonical JSON HMAC-SHA256 authenticates event, scope, sequence and validity time.
  The database retains a key verifier, not the signing key. Use a strong random key.
- `active` is true only for the newest authentic, unexpired grant in the **same**
  subject/purpose/channel scope. An authentic older receipt is **not** current permission.
- Withdrawal overrides prior grants. A genuinely new explicit grant may replace it.
- An existing event ID with the same action, scope and duration returns the original
  receipt, not a renewed grant. Conflicting reuse is rejected. IDs can optionally be
  provided using `--event-id`; deduplication applies while the row is retained.
- Grant duration is at most 30 days; purge removes a chronological prefix after 30
  days. A later withdrawal cannot be purged before an earlier grant. A mutation
  rejects clocks older than the persisted write watermark.
- Writes use SQLite immediate transactions; status uses a read snapshot.

## Design and limitations

The implementation has no account authentication, operator/visitor permissions,
transport or outreach adapters, privacy notices, legal policy choices, infrastructure,
external key management, or independent timestamping. It does **not** provide
tamper-proof history: HMAC detects altered retrieved content, not erased or replayed
authentic snapshots. An administrator or signer can forge receipts. Key rotation
is not supported; use a new database after a controlled migration. Backups and
database journals need their own deletion and encryption controls; SQLite
`secure_delete` is not a forensic erasure guarantee. Retention is an illustrative
constant, not legal advice. Do not put real emails, phone numbers, or identifiers
in demo inputs. Test deployment with security, privacy and legal specialists before
handling real records.

MIT licensed. See `LICENSE`.
