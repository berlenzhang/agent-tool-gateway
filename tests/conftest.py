"""Shared helpers for the gateway tests.

All tool calls go to tests/fake_tool_server.py, which performs no real actions.
"""

from __future__ import annotations

import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import anyio
import pytest

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
FAKE_SERVER = TESTS_DIR / "fake_tool_server.py"
PYTHON = sys.executable

sys.path.insert(0, str(TESTS_DIR))


def fake_server_cmd(record: Path) -> list[str]:
    return [PYTHON, str(FAKE_SERVER), "--record", str(record)]


def gateway_cmd(log: Path, record: Path, *extra: str) -> list[str]:
    return [PYTHON, "-m", "gateway", "run", "--log", str(log), *extra, "--", *fake_server_cmd(record)]


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.fixture
def record(tmp_path: Path) -> Path:
    """File the fake server appends each call it receives to."""
    return tmp_path / "reached.jsonl"


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


@asynccontextmanager
async def gateway_session(policy, log: Path, record: Path, prompter=None, timeout: float = 1.0, cwd=None):
    """Run a Gateway in-process (fake tool server as a real subprocess) and yield a connected client.

    `prompter` stands in for the human: an async callable (ApprovalRequest) -> ApprovalAnswer | None.
    """
    from mcp import ClientSession, StdioServerParameters
    from mcp.shared.memory import create_client_server_memory_streams

    from gateway.approval import ApprovalGate
    from gateway.audit import AuditLog
    from gateway.proxy import Gateway

    upstream = StdioServerParameters(command=PYTHON, args=[str(FAKE_SERVER), "--record", str(record)])
    gate = ApprovalGate(prompter, timeout) if prompter is not None else None
    gw = Gateway(upstream, policy, AuditLog(log), approvals=gate, cwd=cwd)
    async with create_client_server_memory_streams() as ((c_read, c_write), (s_read, s_write)):
        async with anyio.create_task_group() as tg:
            tg.start_soon(gw.serve, s_read, s_write)
            async with ClientSession(c_read, c_write) as session:
                await session.initialize()
                yield session
            tg.cancel_scope.cancel()
