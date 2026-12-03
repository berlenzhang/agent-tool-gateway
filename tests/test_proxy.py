"""Pass-through behaviour of the gateway, end to end over stdio (R1, R6)."""

from __future__ import annotations

import anyio
import pytest
from conftest import fake_server_cmd, gateway_cmd, read_jsonl
from scripted_agent import DEFAULT_CALLS, run_script

# Allows every call the default script makes, so the gateway acts as a pure pass-through.
ALLOW_ALL = """
version: 1
default: deny
rules:
  - tool: read_file
    allow_paths: ["/**"]
    decision: allow
  - tool: fetch_url
    allow_domains: ["docs.python.org"]
    decision: allow
  - tool: send_email
    decision: allow
  - tool: delete_file
    decision: allow
  - tool: run_shell
    decision: allow
"""


@pytest.fixture
def allow_all(tmp_path):
    p = tmp_path / "allow_all.yaml"
    p.write_text(ALLOW_ALL)
    return str(p)


def test_passthrough_matches_direct(tmp_path, log, allow_all):
    """R1: the scripted agent sees the same tools and results through the gateway as directly."""
    direct_record = tmp_path / "direct.jsonl"
    gw_record = tmp_path / "gw.jsonl"

    direct_tools, direct = anyio.run(run_script, fake_server_cmd(direct_record))
    gw_tools, via_gw = anyio.run(run_script, gateway_cmd(log, gw_record, "--policy", allow_all))

    assert gw_tools == direct_tools
    assert [o.to_json() for o in via_gw] == [o.to_json() for o in direct]
    assert all(o.ok for o in via_gw)
    # The tool server received exactly the same requests.
    assert read_jsonl(gw_record) == read_jsonl(direct_record)


def test_every_call_is_logged(log, record, allow_all):
    """R6: one log line per call, with timestamp, tool, arguments and result status."""
    anyio.run(run_script, gateway_cmd(log, record, "--policy", allow_all))
    entries = read_jsonl(log)
    calls = [e for e in entries if e.get("event") == "result"]
    assert [(e["tool"], e["arguments"]) for e in calls] == [(n, a) for n, a in DEFAULT_CALLS]
    for e in calls:
        assert e["status"] == "ok"
        assert e["timestamp"]
