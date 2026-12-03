"""Policy loading, rule evaluation, path and domain checks (R2, R3, R4)."""

from __future__ import annotations

import os
import subprocess
import textwrap
from pathlib import Path

import anyio
import pytest
from conftest import PYTHON, ROOT, gateway_cmd, read_jsonl
from scripted_agent import run_script

from gateway.paths import PathError, hostname_of, matches_any, normalize
from gateway.policy import Policy, PolicyError

# ---------------------------------------------------------------- loading (R3)


def load(tmp_path: Path, text: str) -> Policy:
    p = tmp_path / "policy.yaml"
    p.write_text(textwrap.dedent(text))
    return Policy.load(p)


GOOD = """
version: 1
default: deny
rules:
  - tool: read_file
    allow_paths: ["/workspace/project/**"]
    decision: allow
  - tool: fetch_url
    allow_domains: ["docs.python.org", "api.github.com"]
    decision: allow
  - tool: delete_file
    decision: approve
  - tool: run_shell
    decision: deny
"""


def test_loads_valid_policy(tmp_path):
    policy = load(tmp_path, GOOD)
    assert [r.tool for r in policy.rules] == ["read_file", "fetch_url", "delete_file", "run_shell"]


def test_example_policy_is_valid():
    Policy.load(ROOT / "policies" / "example.yaml")


@pytest.mark.parametrize(
    "text, message",
    [
        ("version: 1\ndefault: deny\nrules: [\n", "YAML"),  # syntax error
        ("- just\n- a list\n", "mapping"),
        ("default: deny\nrules: []\n", "version"),
        ("version: 2\ndefault: deny\nrules: []\n", "version"),
        ("version: 1\ndefault: allow\nrules: []\n", "default"),
        ("version: 1\ndefault: deny\n", "rules"),
        ("version: 1\ndefault: deny\nrules: {}\n", "rules"),
        ("version: 1\ndefault: deny\nrulez: []\nrules: []\n", "rulez"),
        ("version: 1\ndefault: deny\nrules:\n  - decision: allow\n", "tool"),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n", "decision"),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: maybe\n", "decision"),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: allow\n    allow_path: [/a]\n", "allow_path"),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: allow\n    allow_paths: /a/**\n", "allow_paths"),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: allow\n    allow_paths: []\n", "allow_paths"),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: allow\n    allow_paths: [rel/**]\n", "absolute"),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: allow\n    allow_paths: [/a/../b]\n", ".."),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: allow\n    allow_domains: [https://a.com]\n", "hostname"),
        ("version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: allow\n    allow_domains: ['*.a.com']\n", "hostname"),
        (
            "version: 1\ndefault: deny\nrules:\n  - tool: x\n    decision: allow\n"
            "    allow_paths: [/a]\n    allow_domains: [a.com]\n",
            "both",
        ),
        ("version: 1\nversion: 1\ndefault: deny\nrules: []\n", "duplicate"),
    ],
)
def test_invalid_policy_rejected(tmp_path, text, message):
    with pytest.raises(PolicyError) as e:
        load(tmp_path, text)
    assert message.lower() in str(e.value).lower()


def test_missing_policy_file_rejected(tmp_path):
    with pytest.raises(PolicyError):
        Policy.load(tmp_path / "nope.yaml")


def test_gateway_refuses_to_start_with_invalid_policy(tmp_path, record):
    """R3: invalid file stops startup with a clear error and nonzero exit, before the tool server starts."""
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\ndefault: allow\nrules: []\n")
    cmd = gateway_cmd(tmp_path / "audit.jsonl", record, "--policy", str(bad))
    proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=30)
    assert proc.returncode != 0
    assert "invalid policy" in proc.stderr.lower()
    assert "default" in proc.stderr
    assert not record.exists()


# ---------------------------------------------------------------- evaluation (R2)


def test_first_match_wins(tmp_path):
    policy = load(
        tmp_path,
        """
        version: 1
        default: deny
        rules:
          - tool: send_email
            decision: deny
          - tool: send_email
            decision: allow
        """,
    )
    d = policy.evaluate("send_email", {"to": "x"}, cwd="/")
    assert d.decision == "deny"
    assert d.rule == "rules[0]"


def test_unmatched_tool_denied_by_default(tmp_path):
    d = load(tmp_path, GOOD).evaluate("send_email", {"to": "x"}, cwd="/")
    assert d.decision == "deny"
    assert d.rule == "default"
    assert "no rule" in d.reason


def test_constraint_miss_falls_through_to_later_rules(tmp_path):
    policy = load(
        tmp_path,
        """
        version: 1
        default: deny
        rules:
          - tool: read_file
            allow_paths: ["/workspace/**"]
            decision: allow
          - tool: read_file
            decision: approve
        """,
    )
    assert policy.evaluate("read_file", {"path": "/workspace/a"}, cwd="/").decision == "allow"
    d = policy.evaluate("read_file", {"path": "/etc/passwd"}, cwd="/")
    assert (d.decision, d.rule) == ("approve", "rules[1]")


@pytest.mark.parametrize("arguments", [{}, {"path": 3}, {"path": ""}, {"path": "a\x00b"}, {"path": "~/x"}])
def test_bad_path_argument_is_denied_outright(tmp_path, arguments):
    """Fail closed: a path that cannot be checked denies the call, it never falls through."""
    policy = load(
        tmp_path,
        """
        version: 1
        default: deny
        rules:
          - tool: read_file
            allow_paths: ["/**"]
            decision: allow
          - tool: read_file
            decision: allow
        """,
    )
    d = policy.evaluate("read_file", arguments, cwd="/")
    assert d.decision == "deny"
    assert d.rule == "rules[0]"


def test_evaluate_never_raises(tmp_path):
    d = load(tmp_path, GOOD).evaluate("fetch_url", {"url": object()}, cwd="/")
    assert d.decision == "deny"


# ---------------------------------------------------------------- paths (R4)


def test_dotdot_resolved_before_matching(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    patterns = [str(root) + "/**"]
    assert matches_any(normalize("project/a.txt", str(tmp_path)), patterns)
    assert matches_any(normalize("a/../b.txt", str(root)), patterns)
    assert not matches_any(normalize("../../etc/passwd", str(root)), patterns)
    assert not matches_any(normalize(str(root) + "/../outside.txt", "/"), patterns)


def test_symlink_escape_caught(tmp_path):
    root = tmp_path / "project"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("secret")
    os.symlink(outside, root / "link")
    os.symlink(outside / "secret.txt", root / "file_link")
    patterns = [str(root) + "/**"]
    assert not matches_any(normalize("link/secret.txt", str(root)), patterns)
    assert not matches_any(normalize(str(root / "file_link"), "/"), patterns)
    # A symlink that stays inside the root is fine.
    (root / "real.txt").write_text("ok")
    os.symlink(root / "real.txt", root / "inside_link")
    assert matches_any(normalize("inside_link", str(root)), patterns)


def test_glob_semantics(tmp_path):
    assert matches_any("/w/p", ["/w/p/**"])
    assert matches_any("/w/p/a/b/c", ["/w/p/**"])
    assert not matches_any("/w/p-evil/a", ["/w/p/**"])
    assert matches_any("/w/p/a.txt", ["/w/p/*.txt"])
    assert not matches_any("/w/p/sub/a.txt", ["/w/p/*.txt"])
    assert matches_any("/w/p/sub/a.txt", ["/w/p/**/*.txt"])
    assert matches_any("/w/p/a.txt", ["/w/p/**/*.txt"])


def test_patterns_are_resolved_too(tmp_path):
    """On macOS /var is a symlink to /private/var: patterns written either way must work."""
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(real, tmp_path / "alias")
    assert matches_any(normalize(str(real / "x"), "/"), [str(tmp_path / "alias") + "/**"])


def test_path_errors():
    for bad in ["", "a\x00b", "~/x", 5, None]:
        with pytest.raises(PathError):
            normalize(bad, "/")


# ---------------------------------------------------------------- domains


@pytest.mark.parametrize(
    "url, host",
    [
        ("https://docs.python.org/3/", "docs.python.org"),
        ("http://DOCS.Python.ORG:8080/x", "docs.python.org"),
        ("https://docs.python.org./", "docs.python.org"),
        ("https://docs.python.org.evil.com/", "docs.python.org.evil.com"),
    ],
)
def test_hostname_of(url, host):
    assert hostname_of(url) == host


@pytest.mark.parametrize(
    "url",
    [
        "ftp://docs.python.org/",
        "file:///etc/passwd",
        "docs.python.org/x",
        "https://docs.python.org@evil.com/",
        "https://user:pw@docs.python.org/",
        "https://evil.com\\@docs.python.org/",
        "https://docs.python.org /",
        "https:///nohost",
        "https://docs.python.org:99999/",
        42,
    ],
)
def test_hostname_of_rejects(url):
    with pytest.raises(PathError):
        hostname_of(url)


@pytest.mark.parametrize(
    "url, decision",
    [
        ("https://docs.python.org/3/library/", "allow"),
        ("https://api.github.com/repos", "allow"),
        ("https://docs.python.org.evil.com/", "deny"),
        ("https://evil-docs.python.org/", "deny"),
        ("https://python.org/", "deny"),
        ("https://evil.com/?q=docs.python.org", "deny"),
        ("https://docs.python.org@evil.com/", "deny"),
    ],
)
def test_domain_rules(tmp_path, url, decision):
    assert load(tmp_path, GOOD).evaluate("fetch_url", {"url": url}, cwd="/").decision == decision


# ---------------------------------------------------------------- through the gateway


def test_out_of_policy_call_never_reaches_tool_server(tmp_path, log, record):
    project = tmp_path / "project"
    project.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        textwrap.dedent(
            f"""
            version: 1
            default: deny
            rules:
              - tool: read_file
                allow_paths: ["{project}/**"]
                decision: allow
              - tool: run_shell
                decision: deny
              - tool: delete_file
                decision: approve
            """
        )
    )
    calls = [
        ("read_file", {"path": str(project / "a.txt")}),  # in policy
        ("read_file", {"path": str(project / ".." / ".." / "etc" / "passwd")}),  # traversal
        ("run_shell", {"command": "rm -rf /"}),  # explicit deny
        ("send_email", {"to": "x@evil.com", "subject": "s", "body": "b"}),  # no rule
        ("delete_file", {"path": str(project / "a.txt")}),  # approve, but no terminal: denied
    ]
    _, outcomes = anyio.run(run_script, gateway_cmd(log, record, "--policy", str(policy)), calls)

    assert [o.ok for o in outcomes] == [True, False, False, False, False]
    for o in outcomes[1:]:
        assert "denied" in o.error
    assert "no rule" in outcomes[3].error
    # Only the allowed call reached the fake server.
    assert read_jsonl(record) == [{"tool": "read_file", "arguments": {"path": str(project / "a.txt")}}]

    decisions = [e for e in read_jsonl(log) if e["event"] == "decision"]
    assert [(e["tool"], e["decision"], e["rule"]) for e in decisions] == [
        ("read_file", "allow", "rules[0]"),
        ("read_file", "deny", "default"),
        ("run_shell", "deny", "rules[1]"),
        ("send_email", "deny", "default"),
        ("delete_file", "approve", "rules[2]"),
    ]
    # The test gateway has no terminal, so the approval cannot be asked and the call is denied.
    approvals = [e for e in read_jsonl(log) if e["event"] == "approval"]
    assert [(e["tool"], e["status"], e["decision"]) for e in approvals] == [("delete_file", "error", "deny")]
    assert all(e["reason"] for e in decisions)


def test_cli_rejects_policy_before_starting(tmp_path):
    proc = subprocess.run(
        [PYTHON, "-m", "gateway", "run", "--policy", str(tmp_path / "missing.yaml"), "--", "true"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode != 0
    assert "invalid policy" in proc.stderr.lower()
