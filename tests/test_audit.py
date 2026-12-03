"""Hash-chained audit log and the verify command (R6, R7)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess

import anyio
import pytest
from conftest import PYTHON, gateway_cmd, gateway_session, read_jsonl
from mcp import MCPError
from scripted_agent import run_script

from gateway.audit import GENESIS, AuditError, AuditLog, verify
from gateway.policy import Policy

FIELDS = {"seq", "timestamp", "tool", "arguments", "decision", "rule", "approver", "prev_hash", "hash"}


def make_log(path, n=5) -> AuditLog:
    audit = AuditLog(path)
    for i in range(n):
        audit.append({"event": "decision", "tool": "read_file", "arguments": {"path": f"/w/{i}"}, "decision": "allow", "rule": "rules[0]"})
    return audit


def lines(path):
    return path.read_text().splitlines()


def write_lines(path, ls):
    path.write_text("".join(line + "\n" for line in ls))


def run_verify(*args):
    return subprocess.run([PYTHON, "-m", "gateway", "verify", *map(str, args)], capture_output=True, text=True, timeout=30)


# ---------------------------------------------------------------- writing


def test_entries_are_chained(log):
    audit = make_log(log, 3)
    entries = read_jsonl(log)
    assert [e["seq"] for e in entries] == [1, 2, 3]
    assert entries[0]["prev_hash"] == "0" * 64 == GENESIS
    prev = GENESIS
    for e in entries:
        assert FIELDS <= set(e)
        body = {k: v for k, v in e.items() if k != "hash"}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        assert e["prev_hash"] == prev
        assert e["hash"] == hashlib.sha256((prev + canonical).encode()).hexdigest()
        prev = e["hash"]
    assert audit.last_hash == prev
    # log.head holds the latest hash after every entry.
    assert (log.parent / (log.name + ".head")).read_text().strip() == prev


def test_chain_continues_across_restarts(log):
    make_log(log, 2)
    make_log(log, 2)
    assert [e["seq"] for e in read_jsonl(log)] == [1, 2, 3, 4]
    assert verify(log).ok


def test_write_failure_raises_and_blocks_later_writes(log, monkeypatch):
    audit = make_log(log, 1)

    def boom(fd):
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(AuditError):
        audit.append({"event": "decision", "tool": "x"})
    monkeypatch.undo()
    with pytest.raises(AuditError):  # stays failed: no silent gaps
        audit.append({"event": "decision", "tool": "x"})


def test_refuses_to_open_tampered_log(log):
    make_log(log, 3)
    ls = lines(log)
    write_lines(log, [ls[0], ls[2]])
    with pytest.raises(AuditError):
        AuditLog(log)


def test_refuses_to_open_log_with_removed_tail(log):
    """The .head file catches removal of the newest entries at the next start."""
    make_log(log, 3)
    write_lines(log, lines(log)[:2])
    with pytest.raises(AuditError) as e:
        AuditLog(log)
    assert "head" in str(e.value)


# ---------------------------------------------------------------- verify


def test_verify_clean_log(log):
    make_log(log, 5)
    result = verify(log)
    assert result.ok and result.count == 5
    proc = run_verify(log)
    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout


def test_verify_empty_log(log):
    log.write_text("")
    assert verify(log).ok


def test_verify_detects_edit(log):
    make_log(log, 5)
    ls = lines(log)
    e = json.loads(ls[2])
    e["arguments"]["path"] = "/etc/passwd"
    ls[2] = json.dumps(e, sort_keys=True, separators=(",", ":"))
    write_lines(log, ls)
    result = verify(log)
    assert not result.ok and result.bad_seq == 3
    proc = run_verify(log)
    assert proc.returncode != 0
    assert "seq 3" in proc.stdout + proc.stderr


def test_verify_detects_edit_even_if_hash_is_recomputed(log):
    """Re-hashing the edited entry still breaks the link from the next one."""
    make_log(log, 5)
    ls = lines(log)
    e = json.loads(ls[2])
    e["decision"] = "deny"
    body = {k: v for k, v in e.items() if k != "hash"}
    e["hash"] = hashlib.sha256((e["prev_hash"] + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()
    ls[2] = json.dumps(e)
    write_lines(log, ls)
    result = verify(log)
    assert not result.ok and result.bad_seq == 4


def test_verify_detects_middle_deletion(log):
    make_log(log, 5)
    ls = lines(log)
    del ls[2]
    write_lines(log, ls)
    result = verify(log)
    assert not result.ok and result.bad_seq == 3
    assert run_verify(log).returncode != 0


def test_verify_detects_swap(log):
    make_log(log, 5)
    ls = lines(log)
    ls[1], ls[2] = ls[2], ls[1]
    write_lines(log, ls)
    result = verify(log)
    assert not result.ok and result.bad_seq == 2
    assert run_verify(log).returncode != 0


@pytest.mark.parametrize("junk", ["not json", "", "[1,2]"])
def test_verify_detects_garbage_line(log, junk):
    make_log(log, 3)
    ls = lines(log)
    ls.insert(1, junk)
    write_lines(log, ls)
    result = verify(log)
    assert not result.ok and result.bad_seq == 2


def test_verify_head_detects_removed_newest_entries(log):
    make_log(log, 5)
    saved_head = verify(log).last_hash
    write_lines(log, lines(log)[:3])
    # The chain itself is still consistent: only the saved head reveals the cut.
    assert verify(log).ok
    assert not verify(log, head=saved_head).ok
    proc = run_verify(log, "--head", saved_head)
    assert proc.returncode != 0
    assert "head" in (proc.stdout + proc.stderr).lower()
    assert run_verify(log, "--head", verify(log).last_hash).returncode == 0


def test_verify_missing_file(tmp_path):
    assert run_verify(tmp_path / "nope.jsonl").returncode != 0


# ---------------------------------------------------------------- through the gateway


def test_gateway_log_verifies_and_head_printed_at_shutdown(tmp_path, log, record):
    policy = tmp_path / "p.yaml"
    policy.write_text("version: 1\ndefault: deny\nrules:\n  - tool: read_file\n    decision: allow\n")
    calls = [("read_file", {"path": "a"}), ("run_shell", {"command": "id"}), ("read_file", {"path": "b"})]
    anyio.run(run_script, gateway_cmd(log, record, "--policy", str(policy)), calls)

    entries = read_jsonl(log)
    assert [(e["event"], e["tool"], e["decision"]) for e in entries] == [
        ("decision", "read_file", "allow"),
        ("result", "read_file", "allow"),
        ("decision", "run_shell", "deny"),
        ("decision", "read_file", "allow"),
        ("result", "read_file", "allow"),
    ]
    assert all(FIELDS <= set(e) for e in entries)
    assert run_verify(log).returncode == 0
    head = (log.parent / (log.name + ".head")).read_text().strip()
    assert head == entries[-1]["hash"]

    # A gateway run that ends prints the head so the user can store it elsewhere.
    proc = subprocess.run(gateway_cmd(log, record, "--policy", str(policy)), input="", capture_output=True, text=True, timeout=30)
    assert head in proc.stderr


def test_gateway_refuses_to_start_on_tampered_log(tmp_path, log, record):
    make_log(log, 3)
    ls = lines(log)
    write_lines(log, [ls[0], ls[2]])
    policy = tmp_path / "p.yaml"
    policy.write_text("version: 1\ndefault: deny\nrules: []\n")
    proc = subprocess.run(gateway_cmd(log, record, "--policy", str(policy)), input="", capture_output=True, text=True, timeout=30)
    assert proc.returncode != 0
    assert "audit log" in proc.stderr.lower()


def test_log_write_failure_denies_call(tmp_path, log, record):
    policy = Policy.from_dict({"version": 1, "default": "deny", "rules": [{"tool": "read_file", "decision": "allow"}]})

    async def main():
        async with gateway_session(policy, log, record) as s:
            await s.call_tool("read_file", {"path": "a"})
            os.chmod(log, 0o444)  # the log can no longer be written
            try:
                with pytest.raises(MCPError) as e:
                    await s.call_tool("read_file", {"path": "b"})
            finally:
                os.chmod(log, 0o644)
            return e.value

    err = anyio.run(main)
    assert "audit log" in err.message
    assert [r["arguments"]["path"] for r in read_jsonl(record)] == ["a"]
