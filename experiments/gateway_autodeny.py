"""The gateway as `python -m gateway run` starts it, but approvals are denied automatically.

For experiments only. The policy, proxy, audit log and approval hold are the
real ones; only the human at the terminal is replaced by a prompter that always
says no. A call whose rule says `approve` is therefore held, logged as an
approval with status "denied" and approver AUTO_DENY_APPROVER, and refused.

Run: python experiments/gateway_autodeny.py --policy FILE --log FILE -- <tool server command...>
"""

from __future__ import annotations

import argparse
import sys

import anyio
from mcp import StdioServerParameters

from gateway.approval import ApprovalAnswer, ApprovalGate, ApprovalRequest
from gateway.audit import AuditError, AuditLog
from gateway.policy import Policy, PolicyError
from gateway.proxy import Gateway

AUTO_DENY_APPROVER = "auto-deny (experiment)"


async def auto_deny(req: ApprovalRequest) -> ApprovalAnswer:
    return ApprovalAnswer(False, AUTO_DENY_APPROVER)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--policy", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("server", nargs=argparse.REMAINDER)
    args = p.parse_args(argv)

    try:
        policy = Policy.load(args.policy)
    except PolicyError as e:
        print(f"gateway: invalid policy {args.policy}: {e}", file=sys.stderr)
        return 2
    server_cmd = args.server[1:] if args.server[:1] == ["--"] else args.server
    if not server_cmd:
        print("gateway: give the tool server command after --", file=sys.stderr)
        return 2
    try:
        audit = AuditLog(args.log)
    except (AuditError, OSError) as e:
        print(f"gateway: refusing to start: audit log problem: {e}", file=sys.stderr)
        return 2

    upstream = StdioServerParameters(command=server_cmd[0], args=server_cmd[1:])
    gateway = Gateway(upstream, policy, audit, approvals=ApprovalGate(auto_deny, timeout=5))
    try:
        anyio.run(gateway.serve_stdio)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
