"""Policy: load and validate the YAML file (R3), evaluate calls against it (R2).

Rules are checked top to bottom and the first match wins. A rule matches when
its tool name equals the call's tool and its argument limits (if any) pass:

- allow_paths: the call's `path` argument, resolved to a real absolute path,
  must match one of the globs.
- allow_domains: the call's `url` argument must be an http(s) URL whose exact
  hostname is in the list.

A rule whose limit is simply not met does not match, and evaluation moves on.
An argument that cannot be checked at all (missing, wrong type, malformed)
denies the call on the spot. A call that matches no rule is denied.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from .paths import PathError, hostname_of, matches_any, normalize

DecisionName = Literal["allow", "deny", "approve"]
DECISIONS = ("allow", "deny", "approve")
PATH_ARG = "path"
URL_ARG = "url"

_TOP_KEYS = {"version", "default", "rules", "approval_timeout"}
_RULE_KEYS = {"tool", "decision", "allow_paths", "allow_domains"}
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


class PolicyError(Exception):
    """The policy file is missing or invalid. The gateway must not start."""


@dataclass(frozen=True)
class Rule:
    index: int
    tool: str
    decision: DecisionName
    allow_paths: tuple[str, ...] | None = None
    allow_domains: tuple[str, ...] | None = None

    @property
    def label(self) -> str:
        return f"rules[{self.index}]"


@dataclass(frozen=True)
class Decision:
    decision: DecisionName
    rule: str  # "rules[N]" or "default"
    reason: str


@dataclass(frozen=True)
class Policy:
    version: int
    default: str
    rules: tuple[Rule, ...]
    approval_timeout: float | None = None

    # ------------------------------------------------------------- loading

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> Policy:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as e:
            raise PolicyError(f"cannot read policy file {path}: {e.strerror or e}") from e
        try:
            data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass
        except yaml.YAMLError as e:
            raise PolicyError(f"YAML syntax error: {e}") from e
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Any) -> Policy:
        if not isinstance(data, dict):
            raise PolicyError("the policy must be a YAML mapping with version, default and rules")
        unknown = set(data) - _TOP_KEYS
        if unknown:
            raise PolicyError(f"unknown top-level key(s): {', '.join(sorted(map(str, unknown)))}")
        if data.get("version") != 1 or isinstance(data.get("version"), bool):
            raise PolicyError(f"version must be 1, got {data.get('version')!r}")
        if data.get("default") != "deny":
            raise PolicyError(f"default must be 'deny' (calls that match no rule are always denied), got {data.get('default')!r}")
        if "rules" not in data:
            raise PolicyError("missing 'rules' (a list; it may be empty)")
        rules = data["rules"]
        if rules is None:
            rules = []
        if not isinstance(rules, list):
            raise PolicyError("'rules' must be a list")
        timeout = data.get("approval_timeout")
        if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, int | float) or timeout <= 0):
            raise PolicyError(f"approval_timeout must be a positive number of seconds, got {timeout!r}")
        return cls(
            version=1,
            default="deny",
            rules=tuple(_parse_rule(i, r) for i, r in enumerate(rules)),
            approval_timeout=float(timeout) if timeout is not None else None,
        )

    # ------------------------------------------------------------- evaluation

    def evaluate(self, tool: str, arguments: dict[str, Any], cwd: str) -> Decision:
        """Decide a call. Never raises: any unexpected error is a deny."""
        try:
            return self._evaluate(tool, arguments, cwd)
        except Exception as e:  # fail closed
            return Decision("deny", "error", f"policy evaluation failed: {type(e).__name__}: {e}")

    def _evaluate(self, tool: str, arguments: dict[str, Any], cwd: str) -> Decision:
        if not isinstance(arguments, dict):
            return Decision("deny", "error", "arguments must be an object")
        misses: list[str] = []
        for rule in self.rules:
            if rule.tool != tool:
                continue
            if rule.allow_paths is not None:
                try:
                    resolved = normalize(arguments.get(PATH_ARG), cwd) if PATH_ARG in arguments else None
                    if resolved is None:
                        raise PathError(f"missing '{PATH_ARG}' argument")
                except PathError as e:
                    return Decision("deny", rule.label, f"path check failed: {e}")
                if not matches_any(resolved, rule.allow_paths):
                    misses.append(f"{rule.label}: {resolved} is outside allow_paths")
                    continue
            if rule.allow_domains is not None:
                try:
                    if URL_ARG not in arguments:
                        raise PathError(f"missing '{URL_ARG}' argument")
                    host = hostname_of(arguments[URL_ARG])
                except PathError as e:
                    return Decision("deny", rule.label, f"url check failed: {e}")
                if host not in rule.allow_domains:
                    misses.append(f"{rule.label}: host {host} is not in allow_domains")
                    continue
            return Decision(rule.decision, rule.label, f"matched {rule.label} (tool {rule.tool}): {rule.decision}")
        detail = f" ({'; '.join(misses)})" if misses else ""
        return Decision("deny", "default", f"no rule allows this call to {tool}{detail}")


def _parse_rule(index: int, raw: Any) -> Rule:
    where = f"rules[{index}]"
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be a mapping")
    unknown = set(raw) - _RULE_KEYS
    if unknown:
        raise PolicyError(f"{where}: unknown key(s): {', '.join(sorted(map(str, unknown)))}")
    tool = raw.get("tool")
    if not isinstance(tool, str) or not tool.strip():
        raise PolicyError(f"{where}: 'tool' must be a non-empty string")
    decision = raw.get("decision")
    if decision not in DECISIONS:
        raise PolicyError(f"{where}: 'decision' must be one of allow, deny, approve; got {decision!r}")
    if "allow_paths" in raw and "allow_domains" in raw:
        raise PolicyError(f"{where}: use allow_paths or allow_domains, not both in one rule")

    paths = None
    if "allow_paths" in raw:
        paths = _string_list(where, "allow_paths", raw["allow_paths"])
        for p in paths:
            if not p.startswith("/"):
                raise PolicyError(f"{where}: allow_paths entry {p!r} must be an absolute path")
            if ".." in p.split("/"):
                raise PolicyError(f"{where}: allow_paths entry {p!r} must not contain '..'")
            if "\x00" in p:
                raise PolicyError(f"{where}: allow_paths entry contains a NUL byte")
    domains = None
    if "allow_domains" in raw:
        domains = tuple(d.lower().rstrip(".") for d in _string_list(where, "allow_domains", raw["allow_domains"]))
        for d in domains:
            if not _HOSTNAME.match(d):
                raise PolicyError(f"{where}: allow_domains entry {d!r} must be a plain hostname such as docs.python.org")
    return Rule(index, tool, decision, paths, domains)


def _string_list(where: str, key: str, value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{where}: '{key}' must be a non-empty list of strings")
    if not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{where}: every '{key}' entry must be a non-empty string")
    return tuple(value)


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys instead of silently keeping the last one."""


def _no_duplicates(loader: _StrictLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)
