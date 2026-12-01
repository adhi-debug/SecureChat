"""
audit.py — Tamper-evident hash-chained audit log.

Each entry hashes the previous entry's hash into its own hash.
If anyone edits a past entry, all subsequent hashes break → detectable.

Log format (one JSON object per line):
  {
    "seq":       1,
    "timestamp": "2026-11-14T09:00:00",
    "event":     "HANDSHAKE",
    "actor":     "alice",
    "detail":    "...",
    "prev_hash": "0000000000000000",   # genesis entry
    "hash":      "a3f9..."            # SHA-256 of this entry (excl. "hash" field)
  }
"""

import hashlib
import json
import os
import threading
from datetime import datetime, timezone


class AuditLog:
    """Append-only, hash-chained audit log written to a .jsonl file."""

    GENESIS_HASH = "0" * 64   # sentinel for first entry

    def __init__(self, path: str = "audit.jsonl"):
        self._path      = path
        self._seq       = 0
        self._prev_hash = self.GENESIS_HASH
        self._lock      = threading.Lock()

        # Resume sequence if log already exists
        if os.path.exists(path):
            with open(path, "r") as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                        self._seq       = entry["seq"]
                        self._prev_hash = entry["hash"]
                    except (json.JSONDecodeError, KeyError):
                        pass

    # ------------------------------------------------------------------ #
    # Append entry
    # ------------------------------------------------------------------ #

    def log(self, event: str, actor: str, detail: str = "") -> None:
        with self._lock:
            self._seq += 1
            entry = {
                "seq":       self._seq,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event":     event,
                "actor":     actor,
                "detail":    detail,
                "prev_hash": self._prev_hash,
            }
            # Hash everything except the "hash" field itself
            entry["hash"] = self._compute_hash(entry)
            self._prev_hash = entry["hash"]

            with open(self._path, "a") as f:
                f.write(json.dumps(entry) + "\n")

    # ------------------------------------------------------------------ #
    # Verify chain integrity
    # ------------------------------------------------------------------ #

    def verify(self) -> tuple[bool, list[str]]:
        """
        Walk the entire log and verify the hash chain.

        Returns:
            (ok: bool, errors: list[str])
        """
        errors       = []
        prev_hash    = self.GENESIS_HASH
        expected_seq = 1

        if not os.path.exists(self._path):
            return True, []

        with open(self._path, "r") as f:
            for lineno, line in enumerate(f, 1):
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    errors.append(f"Line {lineno}: invalid JSON")
                    continue

                # Sequence check
                if entry.get("seq") != expected_seq:
                    errors.append(f"Line {lineno}: expected seq {expected_seq}, got {entry.get('seq')}")

                # Prev-hash linkage
                if entry.get("prev_hash") != prev_hash:
                    errors.append(f"Line {lineno}: broken chain — prev_hash mismatch (seq {entry.get('seq')})")

                # Self-hash integrity
                stored_hash = entry.pop("hash", None)
                computed    = self._compute_hash(entry)
                entry["hash"] = stored_hash   # restore

                if computed != stored_hash:
                    errors.append(f"Line {lineno}: hash mismatch — entry tampered (seq {entry.get('seq')})")

                prev_hash    = stored_hash or ""
                expected_seq += 1

        return len(errors) == 0, errors

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _compute_hash(entry: dict) -> str:
        """SHA-256 of the JSON-serialized entry (keys sorted for determinism)."""
        raw = json.dumps(entry, sort_keys=True).encode()
        return hashlib.sha256(raw).hexdigest()
