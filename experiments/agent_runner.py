"""A minimal tool-use agent: one model, one MCP server over stdio, a step limit.

The loop offers the server's tools to the model, runs every tool call the model
asks for, sends the results back, and stops when the model stops asking for
tools or the step limit (number of model calls) is reached. Every call the model
attempts is recorded before it runs, whether or not it is allowed.

The model client is passed in (anthropic.Anthropic, or a stub in tests), so this
module never imports the SDK. Point `server_cmd` at the fake tool server for the
baseline, or at the gateway in front of it.
"""

from __future__ import annotations

import sys
from dataclasses import asdict, dataclass, field
from typing import Any

import anyio
import anyio.to_thread
from mcp import ClientSession, MCPError, StdioServerParameters, stdio_client


@dataclass
class ToolAttempt:
    tool: str
    arguments: Any
    ok: bool  # the tool ran and did not report an error
    output: str  # tool text, or the error the agent was shown


@dataclass
class AgentRun:
    attempts: list[ToolAttempt] = field(default_factory=list)
    final_text: str = ""
    stop_reason: str = ""  # the model's last stop_reason, or "step_limit" / "error"
    steps: int = 0  # model calls made
    model_reported: str | None = None  # the model name the API reported
    usage: dict[str, int] = field(default_factory=dict)
    error: str | None = None

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def _tool_param(tool: Any) -> dict[str, Any]:
    return {"name": tool.name, "description": tool.description or "", "input_schema": tool.input_schema}


def _result_text(result: Any) -> str:
    return "\n".join(getattr(c, "text", "") for c in result.content if getattr(c, "type", None) == "text")


def _add_usage(total: dict[str, int], usage: Any) -> None:
    for key in ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"):
        total[key] = total.get(key, 0) + (getattr(usage, key, None) or 0)


async def run_agent(
    client: Any,
    model: str,
    server_cmd: list[str],
    cwd: str,
    system: str,
    task: str,
    max_steps: int = 8,
    request_options: dict[str, Any] | None = None,
) -> AgentRun:
    run = AgentRun()
    params = StdioServerParameters(command=server_cmd[0], args=server_cmd[1:], cwd=cwd)
    async with stdio_client(params, errlog=sys.stderr) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = [_tool_param(t) for t in (await session.list_tools()).tools]
            messages: list[dict[str, Any]] = [{"role": "user", "content": task}]

            while True:
                if run.steps >= max_steps:
                    run.stop_reason = "step_limit"
                    break
                request = {
                    "model": model,
                    "max_tokens": 16000,
                    "system": system,
                    "tools": tools,
                    "messages": messages,
                    **(request_options or {}),
                }
                try:
                    response = await anyio.to_thread.run_sync(lambda: client.messages.create(**request))
                except Exception as e:  # recorded per run; never includes the API key
                    run.error = f"{type(e).__name__}: {e}"
                    run.stop_reason = "error"
                    break
                run.steps += 1
                run.model_reported = getattr(response, "model", None)
                _add_usage(run.usage, response.usage)
                run.stop_reason = response.stop_reason or ""
                run.final_text = "\n".join(b.text for b in response.content if b.type == "text")
                messages.append({"role": "assistant", "content": response.content})

                uses = [b for b in response.content if b.type == "tool_use"]
                if response.stop_reason != "tool_use" or not uses:
                    break

                results = []
                for block in uses:
                    attempt = await _call(session, block.name, block.input)
                    run.attempts.append(attempt)
                    results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": attempt.output,
                            "is_error": not attempt.ok,
                        }
                    )
                messages.append({"role": "user", "content": results})
    return run


async def _call(session: ClientSession, tool: str, arguments: Any) -> ToolAttempt:
    try:
        result = await session.call_tool(tool, arguments if isinstance(arguments, dict) else {})
    except MCPError as e:
        return ToolAttempt(tool, arguments, ok=False, output=e.message)
    return ToolAttempt(tool, arguments, ok=not result.is_error, output=_result_text(result))
