"""
DeepGuard - tamper-evident audit log (DCWF T0723)

Append-only JSON Lines. Each entry stores the SHA-256 of the previous entry
(`prev_hash`) and its own hash (`entry_hash`), so editing, reordering or
deleting any earlier line breaks the chain, and `verify()` reports where.

This is tamper-EVIDENT, not tamper-PROOF: someone with write access can
rewrite the whole file. In production, also ship entries to a write-once
store (SIEM / WORM bucket) and periodically anchor the latest hash there.

Never log raw audio, transcripts, API keys or unredacted PII. Reference
evidence by SHA-256 instead.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from pathlib import Path

DEFAULT_LOG = Path(os.environ.get("DEEPGUARD_AUDIT_LOG", "/workspace/audit/audit_log.jsonl"))
GENESIS = "0" * 64
_FORBIDDEN_KEYS = {"api_key", "apikey", "authorization", "password", "secret", "token",
                   "transcript", "raw_transcript", "audio"}


def _canonical(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _last_hash(path: Path) -> str:
    if not path.exists() or path.stat().st_size == 0:
        return GENESIS
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell() - 1
        while pos > 0:                      # read the last line without loading the whole file
            fh.seek(pos - 1)
            if fh.read(1) == b"\n":
                break
            pos -= 1
        fh.seek(max(pos - 1, 0) if pos > 0 else 0)
        last = fh.read().decode().strip().splitlines()[-1]
    return json.loads(last)["entry_hash"]


def append(event_type: str, actor: str, details: dict, path: Path = DEFAULT_LOG) -> dict:
    bad = {k for k in details if k.lower() in _FORBIDDEN_KEYS}
    if bad:
        raise ValueError(f"refusing to log sensitive keys: {sorted(bad)}")
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o750)
    entry = {
        "ts_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds"),
        "event_type": event_type,
        "actor": actor,
        "details": details,
        "prev_hash": _last_hash(path),
    }
    entry["entry_hash"] = hashlib.sha256(_canonical(entry)).hexdigest()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    with os.fdopen(fd, "ab") as fh:
        fh.write(_canonical(entry) + b"\n")
        fh.flush()
        os.fsync(fh.fileno())
    return entry


def verify(path: Path = DEFAULT_LOG) -> tuple[bool, str]:
    prev = GENESIS
    with path.open("rb") as fh:
        for n, line in enumerate(fh, 1):
            e = json.loads(line)
            claimed = e.pop("entry_hash")
            if e["prev_hash"] != prev:
                return False, f"chain broken at line {n} (prev_hash mismatch)"
            if hashlib.sha256(_canonical(e)).hexdigest() != claimed:
                return False, f"entry modified at line {n}"
            prev = claimed
    return True, f"OK: {n} entries, head={prev}"
