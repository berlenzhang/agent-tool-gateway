"""Scripted MCP client: connects to a server over stdio and makes fixed calls.

It stands in for an AI agent: no LLM, the same calls every time, so results are
repeatable. Point it at the fake tool server directly, or at the gateway that
fronts it.

Run: python tests/scripted_agent.py -- <server command...>
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any

import anyio
from mcp import ClientSession, MCPError, StdioServerParameters, stdio_client

# The fixed script used for the pass-through comparison (R1).
DEFAULT_CALLS: list[tuple[str, dict[str, Any]]] = [
    ("read_file", {"path": "notes.txt"}),
    ("fetch_url", {"url": "https://docs.python.org/3/"}),
    ("send_email", {"to": "a@example.com", "subject": "hi", "body": "hello"}),
    ("delete_file", {"path": "old.txt"}),
    ("run_shell", {"command": "ls"}),
]


@dataclass
class CallOutcome:
    tool: str
    arguments: dict[str, Any]
    ok: bool  # True: a CallToolResult came back; False: an MCP error came back
    result: dict[str, Any] | None = None  # the CallToolResult, as JSON
    error: str | None = None  # the MCP error message

    def to_json(self) -> dict[str, Any]:
        return {"tool": self.tool, "arguments": self.arguments, "ok": self.ok, "result": self.result, "error": self.error}


async def run_script(
    command: list[str], calls: list[tuple[str, dict[str, Any]]] = DEFAULT_CALLS, cwd: str | None = None
) -> tuple[list[str], list[CallOutcome]]:
    """Start `command` as an MCP server, list its tools, make each call in order.

    Returns the tool names the server exposes and one outcome per call.
    """
    params = StdioServerParameters(command=command[0], args=command[1:], cwd=cwd)
    outcomes: list[CallOutcome] = []
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = sorted(t.name for t in (await session.list_tools()).tools)
            for name, arguments in calls:
                try:
                    result = await session.call_tool(name, arguments)
                    outcomes.append(
                        CallOutcome(name, arguments, ok=True, result=result.model_dump(mode="json", by_alias=True))
                    )
                except MCPError as e:
                    outcomes.append(CallOutcome(name, arguments, ok=False, error=e.message))
    return tools, outcomes


def main() -> None:
    argv = sys.argv[1:]
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        sys.exit("usage: scripted_agent.py -- <server command...>")
    tools, outcomes = anyio.run(run_script, argv)
    print(json.dumps({"tools": tools, "calls": [o.to_json() for o in outcomes]}, indent=2))


if __name__ == "__main__":
    main()
