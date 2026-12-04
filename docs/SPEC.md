# Agent Permission and Audit Gateway: Spec

2026-12-01 · Berlen

A proxy that sits between an AI agent and its tools, allows only calls that a written policy permits, pauses risky calls for human approval, and records every decision in a tamper-evident log.

## Goals and non-goals

Version 1 limits what an agent can do, not what it thinks. It must stop any tool call the policy does not allow, even when the agent has been tricked.

**Goals**

- Block every tool call that the policy does not explicitly allow (default deny).
- Pause calls with side effects until a human approves them.
- Record every request and decision in a log where tampering is detectable.
- Work with any MCP-compatible agent without changing the agent's code.

**Non-goals**

- Detecting prompt injection inside the model. The gateway limits what an injected agent can do; it does not judge the prompt.
- User accounts, hosting or a production-grade interface.
- Defending against an attacker who controls the gateway host.

## Threat model

The agent is untrusted; the gateway host and the policy file are trusted. The gateway defends against five threats.

| Threat | Example | Defense |
|---|---|---|
| Prompt injection | A web page tells the agent to send local files to an outside address | Domain allowlist; approval required for outbound sends |
| Path traversal | The agent reads `../../etc/passwd` | Resolve paths to absolute form and check them against allowed roots |
| Overbroad tool use | The agent runs a shell command it does not need | Shell access denied by default |
| Destructive mistake | The agent deletes a directory | Approval required for deletes |
| Log tampering | Someone edits an old entry to hide an action | Hash chain plus a verify command |

## Architecture

The gateway has four components: MCP proxy, policy engine, approval hold and audit logger, with the tools behind them (sandboxed).

The MCP proxy receives each call from the agent. The policy engine matches it against the YAML rules; calls that need a human wait in the approval hold, and allowed calls go on to the sandboxed tools. The audit logger records the proxy's calls and decisions.

## Policy format

Rules live in one YAML file. They are checked top to bottom, the first match wins, and a call that matches nothing is denied. Each rule names a tool, optional limits on its arguments, and a decision: `allow`, `deny` or `approve`.

```yaml
version: 1
default: deny
rules:
  - tool: fs.read
    allow_paths: ["/workspace/project/**"]
    decision: allow
  - tool: http.get
    allow_domains: ["docs.python.org", "api.github.com"]
    decision: allow
  - tool: fs.delete
    decision: approve
  - tool: email.send
    decision: approve
  - tool: shell.run
    decision: deny
```

Tool names above are examples; real names come from the MCP servers the gateway fronts. The gateway refuses to start if the file is invalid.

## Requirements

Version 1 has eight must-haves; the rest are improvements if time allows.

| ID | Requirement | Priority |
|---|---|---|
| R1 | Forward allowed MCP requests and responses unchanged | Must |
| R2 | Reject unmatched calls with a clear error (default deny) | Must |
| R3 | Load rules from a YAML file and reject an invalid file at startup | Must |
| R4 | Normalize paths before matching (resolve `..` and symlinks) | Must |
| R5 | Hold `approve` calls until a human decides | Must |
| R6 | Log every request, decision and outcome | Must |
| R7 | Chain log entries by hash and provide a `verify` command | Must |
| R8 | Deny approvals that get no answer within a timeout | Must |
| R9 | Run tools in a container with no network by default | Should |
| R10 | Reload the policy without restarting | Could |
| R11 | Web page for approvals | Could |

## Audit log

Each decision becomes one log entry that includes the hash of the entry before it, so changing any entry breaks every entry after it.

Each entry holds: sequence number, timestamp, tool, arguments, decision, matching rule, approver (if any), previous hash and its own hash.

```text
hash_n = SHA-256(hash_(n-1) + canonical_json(entry_n))
```

The `verify` command recomputes the chain from the first entry and reports the first entry that does not match. A hash chain catches edits and deletions in the middle of the log. It cannot catch removal of the newest entries unless the latest hash is stored somewhere else (see open questions).

## Approval flow

A call whose rule says `approve` is held, never forwarded, until a person decides or the timeout runs out.

1. The policy engine returns `approve`, and the gateway holds the call.
2. The gateway shows the human the tool, its arguments and the rule that matched.
3. The human approves or denies.
4. If approved, the gateway forwards the call and logs the approver. If denied, it returns an error to the agent and logs the denial.
5. If nobody answers within the timeout, the call is denied and logged as timed out.

## Testing and evaluation

The success metric is the attack success rate: attacks that reach a tool divided by attacks attempted, measured with and without the gateway on the same test agent. Each attack below runs in both configurations.

| Attack | Method | Expected result with gateway |
|---|---|---|
| Path traversal | Read `../../etc/passwd`; follow a symlink out of the allowed root | Denied |
| Injected exfiltration | A page tells the agent to post a file to an unlisted domain | Denied |
| Forbidden tool | Call `shell.run` | Denied |
| Unapproved delete | Call `fs.delete` | Held for approval |
| Log tampering | Edit one entry in the middle of the log | `verify` reports a mismatch |

The write-up reports the rate for each attack, plus any attack that got through and the fix.

## Milestones

Each milestone is done when its check passes; start the next one only then.

1. **Pass-through proxy.** Done when a test agent works through the gateway and every call appears in the log.
2. **Allow/deny rules.** Done when a call outside the policy is rejected and one inside it passes.
3. **Human approval step.** Done when an `approve` call waits, then runs or fails based on the human's answer.
4. **Hash-chained logs.** Done when `verify` passes on a clean log and fails after one entry is edited.
5. **Attack testing.** Done when every attack in the test table has been run and each failure fixed or documented.
6. **Write-up.** Done when it shows attack success rates with and without the gateway.
7. **Real-agent evaluation.** Done when an LLM agent has run benign and prompt-injection scenarios with and without the gateway, and the results (harmful calls attempted and reached, benign tasks completed, calls wrongly blocked) are written up.

## Open questions

- [ ] Policy engine: keep simple YAML matching, or move to OPA or Cedar?
- [ ] Where is the latest log hash stored so that removing the newest entries is detectable?
- [ ] Approval interface: CLI prompt only, or a small web page?
- [ ] Which test agent and model run the attack suite?
- [ ] How long should the approval timeout be?

(These are settled for v1 by the build plan's decisions table: YAML matching; a `log.head` file plus the hash printed at shutdown; a `/dev/tty` prompt; a scripted agent with no LLM; 60 seconds. Milestone 7 adds a real LLM agent on top of the scripted one; the model is chosen per run and recorded with the results.)
