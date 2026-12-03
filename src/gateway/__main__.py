"""Command line.

    python -m gateway run --policy FILE [--log FILE] [--approval-timeout S] -- <tool server command...>
    python -m gateway verify LOG [--head HASH]
"""

from __future__ import annotations

import argparse
import sys

import anyio
from mcp import StdioServerParameters

from .approval import ApprovalGate, TtyPrompter, resolve_timeout
from .audit import AuditError, AuditLog, verify
from .policy import Policy, PolicyError
from .proxy import Gateway


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m gateway", description="Agent permission and audit gateway")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the gateway in front of an MCP tool server (stdio)")
    run.add_argument("--policy", required=True, help="YAML policy file")
    run.add_argument("--log", default="audit.jsonl", help="audit log path (default: audit.jsonl; head in <log>.head)")
    run.add_argument(
        "--approval-timeout",
        type=float,
        help="seconds to wait for an approval before denying (default: policy approval_timeout, else 60)",
    )
    run.add_argument(
        "--approval-tty",
        default="/dev/tty",
        help="terminal device to ask approvals on (default: /dev/tty, the gateway's controlling terminal)",
    )
    run.add_argument("server", nargs=argparse.REMAINDER, help="-- followed by the tool server command")

    ver = sub.add_parser("verify", help="check an audit log's hash chain")
    ver.add_argument("log", help="audit log (JSONL)")
    ver.add_argument("--head", help="latest hash saved earlier; also fail if the log no longer ends there")
    return p


def cmd_run(args: argparse.Namespace) -> int:
    try:
        policy = Policy.load(args.policy)
    except PolicyError as e:
        print(f"gateway: invalid policy {args.policy}: {e}", file=sys.stderr)
        return 2
    try:
        timeout = resolve_timeout(args.approval_timeout, policy)
    except ValueError as e:
        print(f"gateway: {e}", file=sys.stderr)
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
    approvals = ApprovalGate(TtyPrompter(args.approval_tty, timeout), timeout)
    gateway = Gateway(upstream, policy, audit, approvals=approvals)
    try:
        anyio.run(gateway.serve_stdio)
    except KeyboardInterrupt:
        pass
    finally:
        print(
            f"gateway: audit log head {audit.last_hash} ({audit.seq} entries in {audit.path}).\n"
            f"gateway: save it elsewhere; later run: python -m gateway verify {audit.path} --head {audit.last_hash}",
            file=sys.stderr,
        )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    result = verify(args.log, head=args.head)
    if result.ok:
        print(f"OK: {result.count} entries verified; latest hash {result.last_hash}")
        return 0
    print(f"FAILED: {result.error}", file=sys.stderr)
    if result.bad_seq is not None:
        print(f"first bad sequence number: {result.bad_seq}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "verify":
        return cmd_verify(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
