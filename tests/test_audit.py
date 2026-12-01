"""Tests for audit log."""

import os
import json
import tempfile
import pytest

from src.messenger.audit import AuditLog


class TestAuditLog:
    def setup_method(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False)
        self.tmp.close()
        self.log = AuditLog(self.tmp.name)

    def teardown_method(self):
        os.unlink(self.tmp.name)

    def test_log_creates_entries(self):
        self.log.log("SEND", "alice", "hello")
        self.log.log("RECV", "bob",   "world")

        with open(self.tmp.name) as f:
            lines = f.readlines()
        assert len(lines) == 2

    def test_chain_valid_after_writes(self):
        for i in range(5):
            self.log.log("EVENT", "alice", f"entry {i}")
        ok, errors = self.log.verify()
        assert ok, f"Chain should be valid but got: {errors}"

    def test_tampered_entry_detected(self):
        self.log.log("SEND", "alice", "sensitive")
        self.log.log("SEND", "alice", "another")

        # Tamper with first line
        with open(self.tmp.name, "r") as f:
            lines = f.readlines()

        entry = json.loads(lines[0])
        entry["detail"] = "TAMPERED"
        lines[0] = json.dumps(entry) + "\n"

        with open(self.tmp.name, "w") as f:
            f.writelines(lines)

        ok, errors = self.log.verify()
        assert not ok, "Tampered log should fail verification"
        assert len(errors) > 0

    def test_sequence_numbers_increment(self):
        self.log.log("A", "u", "1")
        self.log.log("B", "u", "2")
        self.log.log("C", "u", "3")

        with open(self.tmp.name) as f:
            seqs = [json.loads(l)["seq"] for l in f]
        assert seqs == [1, 2, 3]
