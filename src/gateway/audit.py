"""Hash-chained audit log: append-only JSONL, plus verify (R6, R7).

Every entry carries a sequence number, the previous entry's hash and its own:

    hash_n = SHA-256(hash_(n-1) + canonical_json(entry_n without "hash"))

where canonical JSON has sorted keys and no extra whitespace, and the first
entry's previous hash is 64 zeros. Editing, deleting, inserting or reordering
any entry breaks the chain from that point on.

The chain alone cannot reveal that the newest entries were cut off. After each
entry the latest hash is written to `<log>.head`, and the gateway prints it at
shutdown; `verify --head <hash>` compares against a copy saved elsewhere.

Every write is flushed and fsynced. If a write fails, AuditLog raises
AuditError, refuses all later writes, and the gateway denies the call.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64

# Every entry has these keys; missing ones are filled with None.
BASE_FIELDS = ("tool", "arguments", "decision", "rule", "approver")


class AuditError(Exception):
    """The audit log cannot be written, or is not intact."""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(prev_hash: str, entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256((prev_hash + canonical_json(body)).encode("utf-8")).hexdigest()


def head_path_for(log_path: str | os.PathLike[str]) -> Path:
    p = Path(log_path)
    return p.with_name(p.name + ".head")


# --------------------------------------------------------------------- verify


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    count: int  # entries that verified
    last_hash: str  # hash of the last verified entry (GENESIS if none)
    bad_seq: int | None = None  # first sequence number that does not verify
    error: str | None = None


def verify(path: str | os.PathLike[str], head: str | None = None) -> VerifyResult:
    """Recompute the chain from the first entry; report the first entry that does not match."""
    try:
        with open(path, encoding="utf-8") as f:
            raw_lines = f.read().split("\n")
    except OSError as e:
        return VerifyResult(False, 0, GENESIS, None, f"cannot read log: {e.strerror or e}")
    except UnicodeDecodeError as e:
        return VerifyResult(False, 0, GENESIS, None, f"log is not valid UTF-8: {e}")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()  # trailing newline

    prev = GENESIS
    for i, line in enumerate(raw_lines):
        seq = i + 1

        def bad(msg: str, seq: int = seq) -> VerifyResult:
            return VerifyResult(False, seq - 1, prev, seq, f"seq {seq} (line {seq}): {msg}")

        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return bad("not valid JSON")
        if not isinstance(entry, dict):
            return bad("not a JSON object")
        if entry.get("seq") != seq:
            return bad(f"sequence number is {entry.get('seq')!r}, expected {seq} (entry deleted, inserted or reordered)")
        if entry.get("prev_hash") != prev:
            return bad("previous-hash link is broken (an earlier entry was changed, deleted or reordered)")
        if entry.get("hash") != entry_hash(prev, entry):
            return bad("hash does not match the entry's contents (entry edited)")
        prev = entry["hash"]

    count = len(raw_lines)
    if head is not None and head.strip().lower() != prev:
        return VerifyResult(
            False,
            count,
            prev,
            count + 1,
            f"latest hash {prev} differs from the expected head {head.strip()}: "
            "newest entries were removed, or the log was replaced",
        )
    return VerifyResult(True, count, prev)


# --------------------------------------------------------------------- writing


class AuditLog:
    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)
        self.head_path = head_path_for(self.path)
        self._failed: str | None = None

        if self.path.exists():
            result = verify(self.path)
            if not result.ok:
                raise AuditError(f"existing audit log {self.path} failed verification: {result.error}")
            self.seq, self.last_hash = result.count, result.last_hash
        else:
            self.seq, self.last_hash = 0, GENESIS
        if self.head_path.exists():
            saved = self.head_path.read_text(encoding="utf-8").strip()
            if saved != self.last_hash:
                raise AuditError(
                    f"audit log {self.path} ends at {self.last_hash} but {self.head_path} says {saved}: "
                    "newest entries may have been removed"
                )

    def append(self, entry: dict[str, Any]) -> dict[str, Any]:
        if self._failed:
            raise AuditError(f"audit log is unusable after an earlier write failure: {self._failed}")
        full: dict[str, Any] = {k: None for k in BASE_FIELDS}
        full.update(entry)
        full.update(seq=self.seq + 1, timestamp=now(), prev_hash=self.last_hash)
        full.pop("hash", None)
        full["hash"] = entry_hash(self.last_hash, full)
        line = canonical_json(full) + "\n"
        try:
            self._append_line(line)
            self._write_head(full["hash"])
        except Exception as e:
            self._failed = f"{type(e).__name__}: {e}"
            raise AuditError(f"cannot write audit log: {self._failed}") from e
        self.seq, self.last_hash = full["seq"], full["hash"]
        return full

    def _append_line(self, line: str) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            data = line.encode("utf-8")
            if os.write(fd, data) != len(data):
                raise OSError("short write")
            os.fsync(fd)
        finally:
            os.close(fd)

    def _write_head(self, digest: str) -> None:
        tmp = self.head_path.with_name(self.head_path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(fd, (digest + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.head_path)
