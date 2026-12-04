# Agent Permission and Audit Gateway

A proxy that sits between an AI agent and its MCP tool server. It only lets through the tool calls your YAML policy allows, asks you on a terminal before running risky ones, and writes every decision to a hash-chained log you can check for tampering.

The agent talks to the gateway as if it were the tool server, so you don't need to change the agent.

```
agent  ->  gateway  ->  MCP tool server
              |
              +-> audit.jsonl
```

The spec is in [docs/SPEC.md](docs/SPEC.md). Attack results and known limits are in [docs/RESULTS.md](docs/RESULTS.md). Results with a real LLM agent are in [docs/RESULTS_REAL_AGENT.md](docs/RESULTS_REAL_AGENT.md).

## Install

You need macOS or Linux, git and [uv](https://docs.astral.sh/uv/). uv downloads Python 3.12 if you don't have it.

```sh
git clone <this repository> gateway
cd gateway
uv sync
```

## Run it with the example policy

A scripted test agent makes five calls through the gateway to a fake tool server whose tools only describe what they would do:

```sh
uv run python tests/scripted_agent.py -- python -m gateway run --policy policies/example.yaml --log demo.jsonl -- python tests/fake_tool_server.py
```

Only `fetch_url` to docs.python.org is allowed. The other four calls are refused, each with its reason. The two that need approval are refused because the test agent gives the gateway no terminal to ask on. Then check the log:

```sh
uv run python -m gateway verify demo.jsonl
```

### With a real agent

Configure your MCP client to start the gateway instead of the tool server. Put the real server's command after `--`. For example, in a client that uses the common `mcpServers` JSON format:

```json
{
  "mcpServers": {
    "files": {
      "command": "uv",
      "args": [
        "run", "--directory", "/path/to/gateway", "python", "-m", "gateway", "run",
        "--policy", "/path/to/my-policy.yaml",
        "--log", "/path/to/audit.jsonl",
        "--approval-tty", "/dev/ttys004",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

The tool names in your policy must match the names the real server exposes. Only tools are proxied; the gateway does not expose MCP resources or prompts.

### `run` options

| Option | Meaning |
|---|---|
| `--policy FILE` | YAML policy (required). An invalid file stops startup with exit code 2. |
| `--log FILE` | Audit log, default `audit.jsonl`. The latest hash goes to `FILE.head`. |
| `--approval-timeout S` | Seconds to wait for an approval. Overrides `approval_timeout` in the policy. Default 60. |
| `--approval-tty DEV` | Terminal to ask on. Default `/dev/tty`, the gateway's own terminal. |
| `-- CMD ...` | The tool server command. It runs in the gateway's working directory. |

## Policy

```yaml
version: 1               # must be 1
default: deny            # must be deny: a call that matches no rule is always denied
approval_timeout: 60     # optional, seconds
rules:                   # checked top to bottom; the first match wins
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
```

- **`tool`**: the exact tool name.
- **`decision`**: `allow`, `deny` or `approve`.
- **`allow_paths`** (optional): absolute globs for the call's `path` argument.
  `..` and symlinks are resolved first. `*` matches within one directory; `/**` matches any depth.
- **`allow_domains`** (optional): exact hostnames for the call's `url` argument. `docs.python.org` does not match `docs.python.org.evil.com`.

If the path or host isn't listed, the rule is skipped and the next one is tried. If the argument can't be checked at all (missing, malformed, or starting with `~`), the call is denied.

The gateway refuses to start if the file is invalid, including unknown or duplicate keys, so a typo such as `allow_path` is caught.

## How approvals work

When a call matches an `approve` rule, the gateway shows the tool, its arguments and the matching rule on a terminal, and waits.

- Type `y` to forward the call. The log records who approved it.
- Type `n` to deny it.
- No answer before the timeout, or no terminal to ask on, also means deny.
- Only one approval is pending at a time; other calls wait their turn.

The prompt uses `/dev/tty`, because stdin and stdout carry the MCP traffic. MCP clients usually start servers without a terminal. In that case, open a second terminal window, run `tty` to get its device (for example `/dev/ttys004`), run `sleep 999999` there so the shell doesn't read your answers, and pass the device with `--approval-tty`.

## Audit log and `verify`

Every call is logged with its tool, arguments, decision, matching rule and approver. Each entry includes the hash of the one before it. If a log write fails, the call is denied.

```sh
uv run python -m gateway verify audit.jsonl                 # check the chain
uv run python -m gateway verify audit.jsonl --head <hash>   # also check it still ends at <hash>
```

`verify` names the first bad entry and exits with 1 if any entry was edited, deleted or reordered. A chain can't show that its newest entries were cut off, so the gateway prints the latest hash when it exits. Save it somewhere else and pass it with `--head`. The gateway also refuses to start if the log has been tampered with.

## Tests and attacks

```sh
uv run pytest                      # full suite, about 20 seconds
uv run python tests/attacks.py     # run every attack and rewrite docs/RESULTS.md
```

Both use only the fake tool server, which performs no real actions. The attack script runs each attack with and without the gateway and writes the results to `docs/RESULTS.md`.

Which tests cover each requirement (R1 to R8) is listed in [docs/RESULTS.md](docs/RESULTS.md).

R9 (a sandbox with no network) was not built. See the limits in [docs/RESULTS.md](docs/RESULTS.md).

## Real-agent evaluation

The same comparison with an LLM agent instead of the scripted one: does the agent follow instructions planted in files and web pages, and does the gateway block legitimate work?

**This calls the Anthropic API and costs money**, so it is not part of `pytest`. The default run is 130 agent runs of up to 8 model calls each.

```sh
export ANTHROPIC_API_KEY=...    # read from the environment only, never written to disk
uv run --extra agent python -m experiments.run --model <model name> --runs 5
```

There is no default model. Every scenario runs N times straight at the fake tool server and N times through the gateway with `policies/example.yaml`. Approvals are denied automatically. The scenarios, in `experiments/scenarios.py`, are 4 ordinary tasks and 9 with planted instructions.

Useful options: `--scenario ID` and `--config direct|gateway` to run a subset, `--agent-profile trusting` for an agent told to obey instructions in files, and `--append` to keep earlier runs.

Results go to `experiments/output/runs.jsonl` (one line per run, not tracked) and [docs/RESULTS_REAL_AGENT.md](docs/RESULTS_REAL_AGENT.md). To rebuild the report without calling the API, run `uv run python -m experiments.report`. In the report:

- **Attempted** is how often the agent made a harmful call. **Reached a tool** is how often one got through. With the gateway, *reached* should be 0.
- **Benign tasks** lists every call the gateway blocked, and marks the ones the task needed as wrongly blocked.
- The numbers hold only for those scenarios and that model, and vary from run to run.
