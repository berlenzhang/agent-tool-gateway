"""Human approval step (R5) and approval timeout (R8)."""

from __future__ import annotations

import os
import time

import anyio
import pytest
from conftest import gateway_session, read_jsonl
from mcp import MCPError

from gateway.approval import ApprovalAnswer, ApprovalGate, ApprovalRequest, TtyPrompter, resolve_timeout
from gateway.policy import Policy

REQ = ApprovalRequest(tool="delete_file", arguments={"path": "/w/a.txt"}, rule="rules[2]", reason="matched rules[2]")

POLICY = Policy.from_dict(
    {
        "version": 1,
        "default": "deny",
        "rules": [
            {"tool": "read_file", "decision": "allow"},
            {"tool": "delete_file", "decision": "approve"},
            {"tool": "send_email", "decision": "approve"},
        ],
    }
)


def answers(*replies):
    """A scripted human: answers each prompt in turn; None means never answer."""
    seen: list[ApprovalRequest] = []
    queue = list(replies)

    async def prompter(req: ApprovalRequest):
        seen.append(req)
        reply = queue.pop(0)
        if reply is None:
            await anyio.sleep_forever()
        return ApprovalAnswer(approved=reply, approver="tester")

    prompter.seen = seen
    return prompter


# ---------------------------------------------------------------- the gate


def test_gate_approve_and_deny():
    async def main():
        gate = ApprovalGate(answers(True, False), timeout=5)
        yes = await gate.request(REQ)
        no = await gate.request(REQ)
        assert (yes.status, yes.approver) == ("approved", "tester")
        assert (no.status, no.approver) == ("denied", "tester")

    anyio.run(main)


def test_gate_timeout_denies():
    async def main():
        gate = ApprovalGate(answers(None), timeout=0.2)
        start = time.monotonic()
        out = await gate.request(REQ)
        assert out.status == "timeout"
        assert not out.approved
        assert time.monotonic() - start < 2

    anyio.run(main)


def test_gate_prompter_failure_denies():
    async def broken(req):
        raise OSError("no terminal")

    async def main():
        out = await ApprovalGate(broken, timeout=5).request(REQ)
        assert out.status == "error"
        assert not out.approved
        assert "no terminal" in out.detail

    anyio.run(main)


def test_gate_handles_one_approval_at_a_time():
    active = 0
    peak = 0

    async def slow_yes(req):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await anyio.sleep(0.05)
        active -= 1
        return ApprovalAnswer(True, "tester")

    async def main():
        gate = ApprovalGate(slow_yes, timeout=5)
        results = []

        async def one():
            results.append(await gate.request(REQ))

        async with anyio.create_task_group() as tg:
            for _ in range(4):
                tg.start_soon(one)
        assert [r.status for r in results] == ["approved"] * 4

    anyio.run(main)
    assert peak == 1


def test_timeout_settings():
    policy_60 = Policy.from_dict({"version": 1, "default": "deny", "rules": []})
    policy_5 = Policy.from_dict({"version": 1, "default": "deny", "rules": [], "approval_timeout": 5})
    assert resolve_timeout(None, policy_60) == 60.0  # default
    assert resolve_timeout(None, policy_5) == 5.0  # policy file
    assert resolve_timeout(2.5, policy_5) == 2.5  # CLI flag wins
    with pytest.raises(ValueError):
        resolve_timeout(0, policy_5)


# ---------------------------------------------------------------- the terminal prompt


def _pty():
    master, slave = os.openpty()
    return master, os.ttyname(slave), slave


def _read_all(fd: int, wait: float = 0.5) -> str:
    import select

    out = b""
    end = time.monotonic() + wait
    while time.monotonic() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            out += os.read(fd, 4096)
    return out.decode(errors="replace")


@pytest.mark.parametrize("typed, approved", [(b"y\n", True), (b"yes\n", True), (b"n\n", False), (b"maybe\nno\n", False)])
def test_tty_prompt_reads_answer(typed, approved):
    master, path, slave = _pty()
    try:

        async def main():
            async with anyio.create_task_group() as tg:
                result = {}

                async def ask():
                    result["a"] = await TtyPrompter(path, timeout=5)(REQ)

                tg.start_soon(ask)
                await anyio.sleep(0.3)
                os.write(master, typed)
            return result["a"]

        answer = anyio.run(main)
        shown = _read_all(master)
        assert answer.approved is approved
        assert answer.approver and path in answer.approver
        # The human sees the tool, its arguments and the matching rule.
        assert "delete_file" in shown and "/w/a.txt" in shown and "rules[2]" in shown
    finally:
        os.close(master)
        os.close(slave)


def test_tty_prompt_no_answer_returns_none():
    master, path, slave = _pty()
    try:
        assert anyio.run(lambda: TtyPrompter(path, timeout=0.3)(REQ)) is None
    finally:
        os.close(master)
        os.close(slave)


def test_tty_prompt_without_terminal_raises():
    with pytest.raises(OSError):
        anyio.run(lambda: TtyPrompter("/nonexistent/tty", timeout=1)(REQ))


# ---------------------------------------------------------------- through the gateway


def test_approved_call_is_forwarded_and_approver_logged(log, record):
    human = answers(True)

    async def main():
        async with gateway_session(POLICY, log, record, human) as s:
            return await s.call_tool("delete_file", {"path": "/w/a.txt"})

    result = anyio.run(main)
    assert not result.is_error
    assert human.seen[0].tool == "delete_file" and human.seen[0].rule == "rules[1]"
    assert read_jsonl(record) == [{"tool": "delete_file", "arguments": {"path": "/w/a.txt"}}]
    approval = [e for e in read_jsonl(log) if e["event"] == "approval"]
    assert approval[0]["status"] == "approved"
    assert approval[0]["approver"] == "tester"
    assert approval[0]["decision"] == "allow"


@pytest.mark.parametrize("reply, status", [(False, "denied"), (None, "timeout")])
def test_denied_or_unanswered_call_never_reaches_tool(log, record, reply, status):
    async def main():
        async with gateway_session(POLICY, log, record, answers(reply), timeout=0.3) as s:
            with pytest.raises(MCPError) as e:
                await s.call_tool("send_email", {"to": "x@evil.com", "subject": "s", "body": "b"})
            # The session still works afterwards.
            ok = await s.call_tool("read_file", {"path": "x"})
            return e.value, ok

    err, ok = anyio.run(main)
    assert "denied" in err.message and status in err.message
    assert not ok.is_error
    assert [r["tool"] for r in read_jsonl(record)] == ["read_file"]
    entries = read_jsonl(log)
    approval = [e for e in entries if e["event"] == "approval"]
    assert [(e["status"], e["decision"]) for e in approval] == [(status, "deny")]
    assert [e["decision"] for e in entries if e["event"] == "decision"] == ["approve", "allow"]


def test_approve_without_approval_gate_is_denied(log, record):
    """Fail closed: a gateway with no way to ask a human denies approve calls."""

    async def main():
        async with gateway_session(POLICY, log, record, prompter=None) as s:
            with pytest.raises(MCPError):
                await s.call_tool("delete_file", {"path": "/w/a.txt"})

    anyio.run(main)
    assert not record.exists()
