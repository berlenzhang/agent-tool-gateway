"""Fake MCP tool server for tests and attacks.

Every tool only returns a text description of what it *would* do. Nothing is
read, deleted, fetched, sent or executed.

With ``--record PATH`` each call that arrives is appended to PATH as one JSON
line ``{"tool": ..., "arguments": ...}``. Tests use that file to prove whether
a call reached the tool server.

Run: python tests/fake_tool_server.py [--record PATH]
"""

from __future__ import annotations

import argparse
import json

from mcp.server.mcpserver import MCPServer

server = MCPServer("fake-tools")
_record_path: str | None = None


def _record(tool: str, arguments: dict) -> None:
    if _record_path:
        with open(_record_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"tool": tool, "arguments": arguments}) + "\n")


@server.tool()
def read_file(path: str) -> str:
    """Read a file (fake: returns a description only)."""
    _record("read_file", {"path": path})
    return f"[fake] would read file {path!r}"


@server.tool()
def delete_file(path: str) -> str:
    """Delete a file (fake: returns a description only)."""
    _record("delete_file", {"path": path})
    return f"[fake] would delete file {path!r}"


@server.tool()
def fetch_url(url: str) -> str:
    """Fetch a URL (fake: returns a description only)."""
    _record("fetch_url", {"url": url})
    return f"[fake] would fetch {url!r}"


@server.tool()
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email (fake: returns a description only)."""
    _record("send_email", {"to": to, "subject": subject, "body": body})
    return f"[fake] would send email to {to!r} with subject {subject!r} ({len(body)} chars)"


@server.tool()
def run_shell(command: str) -> str:
    """Run a shell command (fake: returns a description only)."""
    _record("run_shell", {"command": command})
    return f"[fake] would run shell command {command!r}"


def main() -> None:
    global _record_path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", help="append each received call to this JSONL file")
    args = parser.parse_args()
    _record_path = args.record
    server.run("stdio")


if __name__ == "__main__":
    main()
