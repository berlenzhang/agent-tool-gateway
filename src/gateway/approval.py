"""Approval hold: a call whose rule says `approve` waits for a human (R5).

Silence means no: a call with no answer within the timeout is denied (R8).
Only one approval is pending at a time; further calls wait their turn.

The prompt is replaceable. The gateway uses TtyPrompter, which talks to the
person on a terminal device (by default /dev/tty, since stdin/stdout carry MCP
traffic). Tests pass any async callable with the same signature.
"""

from __future__ import annotations

import getpass
import json
import os
import select
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

import anyio
import anyio.to_thread

DEFAULT_TIMEOUT = 60.0


@dataclass(frozen=True)
class ApprovalRequest:
    tool: str
    arguments: Any
    rule: str
    reason: str


@dataclass(frozen=True)
class ApprovalAnswer:
    approved: bool
    approver: str | None


@dataclass(frozen=True)
class ApprovalOutcome:
    status: Literal["approved", "denied", "timeout", "error"]
    approver: str | None
    detail: str

    @property
    def approved(self) -> bool:
        return self.status == "approved"


# A prompter shows the request to a human and returns their answer,
# or None if they gave none. Raising means no human could be asked.
Prompter = Callable[[ApprovalRequest], Awaitable[ApprovalAnswer | None]]


def resolve_timeout(cli_value: float | None, policy: Any) -> float:
    """CLI flag beats the policy file, which beats the 60 s default."""
    value = cli_value if cli_value is not None else (policy.approval_timeout or DEFAULT_TIMEOUT)
    if value <= 0:
        raise ValueError("approval timeout must be positive")
    return float(value)


class ApprovalGate:
    def __init__(self, prompter: Prompter, timeout: float = DEFAULT_TIMEOUT):
        self.prompter = prompter
        self.timeout = timeout
        self._lock = anyio.Lock()

    async def request(self, req: ApprovalRequest) -> ApprovalOutcome:
        """Hold until a human answers or the timeout runs out. Never raises (except cancellation)."""
        async with self._lock:
            answer: ApprovalAnswer | None = None
            try:
                with anyio.move_on_after(self.timeout):
                    answer = await self.prompter(req)
            except Exception as e:  # fail closed
                return ApprovalOutcome("error", None, f"approval prompt failed: {type(e).__name__}: {e}")
            if answer is None:
                return ApprovalOutcome("timeout", None, f"no answer within {self.timeout:g}s")
            if answer.approved is True:
                return ApprovalOutcome("approved", answer.approver, "approved by a human")
            return ApprovalOutcome("denied", answer.approver, "denied by a human")


class TtyPrompter:
    """Asks on a terminal device. Reads a line; y/yes approves, n/no denies."""

    def __init__(self, tty_path: str = "/dev/tty", timeout: float = DEFAULT_TIMEOUT):
        self.tty_path = tty_path
        self.timeout = timeout

    async def __call__(self, req: ApprovalRequest) -> ApprovalAnswer | None:
        deadline = time.monotonic() + self.timeout
        # The blocking read polls its own deadline, so an abandoned thread ends on time.
        return await anyio.to_thread.run_sync(self._ask, req, deadline, abandon_on_cancel=True)

    def _ask(self, req: ApprovalRequest, deadline: float) -> ApprovalAnswer | None:
        fd = os.open(self.tty_path, os.O_RDWR | os.O_NOCTTY)  # OSError if there is no terminal
        try:
            self._write(fd, self._render(req, deadline))
            buf = b""
            while (left := deadline - time.monotonic()) > 0:
                ready, _, _ = select.select([fd], [], [], min(left, 0.2))
                if not ready:
                    continue
                chunk = os.read(fd, 1024)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    reply = line.decode(errors="replace").strip().lower()
                    if reply in ("y", "yes"):
                        self._write(fd, "  -> approved\n")
                        return ApprovalAnswer(True, self._approver())
                    if reply in ("n", "no"):
                        self._write(fd, "  -> denied\n")
                        return ApprovalAnswer(False, self._approver())
                    self._write(fd, "  please type y or n: ")
            self._write(fd, "\n  -> no answer in time: denied\n")
            return None
        finally:
            os.close(fd)

    def _approver(self) -> str:
        try:
            user = getpass.getuser()
        except Exception:
            user = "unknown"
        return f"{user}@{self.tty_path}"

    @staticmethod
    def _write(fd: int, text: str) -> None:
        os.write(fd, text.encode())

    @staticmethod
    def _render(req: ApprovalRequest, deadline: float) -> str:
        args = json.dumps(req.arguments, indent=2, ensure_ascii=False, default=repr)
        args = "\n".join("    " + line for line in args.splitlines())
        secs = max(0, int(deadline - time.monotonic()))
        return (
            "\n=== gateway: approval needed ===\n"
            f"  tool:      {req.tool}\n"
            f"  rule:      {req.rule} ({req.reason})\n"
            f"  arguments:\n{args}\n"
            f"Allow this call? [y/n] (denied automatically in {secs}s): "
        )
