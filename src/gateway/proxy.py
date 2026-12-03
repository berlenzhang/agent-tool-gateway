"""The MCP proxy: starts the tool server, exposes its tools, enforces the policy.

For every tools/call the proxy:
1. asks the policy for a decision (any failure is a deny),
2. writes a "decision" log entry (if that write fails, the call is denied),
3. returns an MCP error for a deny, or forwards an allowed call unchanged,
4. writes a "result" log entry with the outcome.
"""

from __future__ import annotations

import os
import sys
from typing import Any

import mcp_types as types
from mcp import ClientSession, MCPError, StdioServerParameters, stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from . import __version__
from .approval import ApprovalGate, ApprovalRequest
from .audit import AuditLog
from .policy import Policy

# JSON-RPC error code the gateway uses when it refuses a call.
POLICY_DENIED = -32001


class Gateway:
    def __init__(
        self,
        upstream: StdioServerParameters,
        policy: Policy,
        audit: AuditLog,
        approvals: ApprovalGate | None = None,
        cwd: str | None = None,
    ):
        self.policy = policy
        self.audit = audit
        self.approvals = approvals
        # Relative path arguments are resolved against the tool server's working
        # directory, so pin it explicitly to the one the policy check uses.
        self.cwd = os.path.realpath(cwd or upstream.cwd or os.getcwd())
        self.upstream = upstream.model_copy(update={"cwd": self.cwd})

    async def serve(self, read_stream: Any, write_stream: Any) -> None:
        """Serve one agent connection on the given streams until it closes."""
        async with stdio_client(self.upstream, errlog=sys.stderr) as (up_read, up_write):
            async with ClientSession(up_read, up_write) as upstream:
                init = await upstream.initialize()

                async def on_list_tools(ctx: Any, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
                    return await upstream.list_tools(params=params)

                async def on_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
                    return await self.handle_call(upstream, params.name, params.arguments)

                server = Server(
                    "agent-gateway",
                    version=__version__,
                    instructions=init.instructions,
                    on_list_tools=on_list_tools,
                    on_call_tool=on_call_tool,
                )
                await server.run(read_stream, write_stream, server.create_initialization_options())

    async def serve_stdio(self) -> None:
        async with stdio_server() as (read_stream, write_stream):
            await self.serve(read_stream, write_stream)

    # ----------------------------------------------------------------- calls

    async def handle_call(self, upstream: ClientSession, tool: str, arguments: Any) -> types.CallToolResult:
        arguments = dict(arguments) if isinstance(arguments, dict) else (arguments or {})
        decision = self.policy.evaluate(tool, arguments, self.cwd)
        self._log_or_deny(
            tool,
            {
                "event": "decision",
                "tool": tool,
                "arguments": arguments,
                "decision": decision.decision,
                "rule": decision.rule,
                "reason": decision.reason,
            },
        )

        if decision.decision == "deny":
            self._deny(tool, decision.reason, decision.rule)

        approver = None
        if decision.decision == "approve":
            if self.approvals is None:
                outcome_status, approver, detail = "error", None, "no approval channel is configured"
            else:
                outcome = await self.approvals.request(ApprovalRequest(tool, arguments, decision.rule, decision.reason))
                outcome_status, approver, detail = outcome.status, outcome.approver, outcome.detail
            approved = outcome_status == "approved"
            self._log_or_deny(
                tool,
                {
                    "event": "approval",
                    "tool": tool,
                    "arguments": arguments,
                    "decision": "allow" if approved else "deny",
                    "rule": decision.rule,
                    "status": outcome_status,
                    "approver": approver,
                    "reason": detail,
                },
            )
            if not approved:
                self._deny(tool, f"approval {outcome_status}: {detail}", decision.rule)
        elif decision.decision != "allow":  # unknown decision: fail closed
            self._deny(tool, f"unknown decision {decision.decision!r}", decision.rule)

        return await self._forward(upstream, tool, arguments, decision.rule, approver)

    def _deny(self, tool: str, reason: str, rule: str) -> None:
        raise MCPError(POLICY_DENIED, f"gateway denied {tool}: {reason}", data={"rule": rule})

    def _log_or_deny(self, tool: str, entry: dict[str, Any]) -> None:
        """Write an entry that must exist before a call may go ahead; deny if it cannot be written."""
        try:
            self.audit.append(entry)
        except Exception as e:  # fail closed: no log entry, no call
            print(f"gateway: audit log write failed, denying {tool}: {e}", file=sys.stderr)
            raise MCPError(POLICY_DENIED, f"gateway denied {tool}: audit log write failed") from e

    async def _forward(
        self, upstream: ClientSession, tool: str, arguments: dict[str, Any], rule: str, approver: str | None
    ) -> types.CallToolResult:
        try:
            result = await upstream.call_tool(tool, arguments)
        except MCPError as e:
            self._log_result(tool, arguments, rule, approver, f"error: {e.message}")
            raise
        self._log_result(tool, arguments, rule, approver, "tool_error" if result.is_error else "ok")
        return result

    def _log_result(self, tool: str, arguments: dict[str, Any], rule: str, approver: str | None, status: str) -> None:
        entry = {
            "event": "result",
            "tool": tool,
            "arguments": arguments,
            "decision": "allow",
            "rule": rule,
            "approver": approver,
            "status": status,
        }
        try:
            self.audit.append(entry)
        except Exception as e:  # the call already ran; its result goes back, but say so loudly
            print(f"gateway: audit log write failed after {tool} ran: {e}", file=sys.stderr)
