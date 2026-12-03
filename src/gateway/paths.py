"""Path normalization, path globs and URL hostnames (R4).

Every check here either returns a clean answer or raises PathError; callers
treat PathError as "deny".
"""

from __future__ import annotations

import os
import re
from functools import lru_cache
from urllib.parse import urlsplit

_GLOB_CHARS = set("*?")


class PathError(ValueError):
    """A path or URL argument that cannot be checked safely."""


def normalize(path: object, cwd: str) -> str:
    """Resolve a path argument to a real absolute path.

    Relative paths are taken against `cwd` (the tool server's working
    directory), then `..`, `.` and every symlink that exists are resolved.
    """
    if not isinstance(path, str):
        raise PathError(f"path must be a string, got {type(path).__name__}")
    if not path:
        raise PathError("path is empty")
    if "\x00" in path:
        raise PathError("path contains a NUL byte")
    if path.startswith("~"):
        # The gateway cannot know how the tool server expands ~; refuse rather than guess.
        raise PathError("home-relative (~) paths are not allowed; use an absolute path")
    try:
        return os.path.realpath(os.path.join(cwd, path))
    except (OSError, ValueError) as e:
        raise PathError(f"cannot resolve path: {e}") from e


def _resolve_pattern(pattern: str) -> str:
    """Resolve symlinks in the literal (glob-free) leading part of a pattern."""
    parts = pattern.split("/")
    for i, part in enumerate(parts):
        if _GLOB_CHARS & set(part):
            literal, rest = "/".join(parts[:i]) or "/", parts[i:]
            break
    else:
        literal, rest = pattern, []
    resolved = os.path.realpath(literal)
    if not rest:
        return resolved
    return resolved.rstrip("/") + "/" + "/".join(rest)


@lru_cache(maxsize=1024)
def _compile(pattern: str) -> re.Pattern[str]:
    p = _resolve_pattern(pattern)
    out: list[str] = []
    i = 0
    while i < len(p):
        if p.startswith("/**", i) and (i + 3 == len(p) or p[i + 3] == "/"):
            if i + 3 == len(p):
                out.append("(?:/.*)?")  # trailing /** : the directory itself or anything below it
                i += 3
            else:
                out.append("/(?:[^/]+/)*")  # /**/ : zero or more directories
                i += 4
        elif p.startswith("**", i):
            out.append("[^/]*")
            i += 2
        elif p[i] == "*":
            out.append("[^/]*")
            i += 1
        elif p[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(p[i]))
            i += 1
    return re.compile("".join(out), re.DOTALL)


def matches_any(resolved_path: str, patterns: list[str] | tuple[str, ...]) -> bool:
    """True if an already-normalized path matches one of the allow_paths globs.

    `*` and `?` stay within one path component; `/**` matches any depth,
    including the directory itself.
    """
    return any(_compile(p).fullmatch(resolved_path) for p in patterns)


def hostname_of(url: object) -> str:
    """Exact, lowercased hostname of an http(s) URL; PathError if it is not a plain one."""
    if not isinstance(url, str):
        raise PathError(f"url must be a string, got {type(url).__name__}")
    if any(c.isspace() or ord(c) < 32 or c == "\\" for c in url):
        # Parsers disagree on backslashes and whitespace; refuse instead of guessing.
        raise PathError("url contains whitespace, control characters or backslashes")
    try:
        parts = urlsplit(url)
        parts.port  # raises ValueError on a bad port
    except ValueError as e:
        raise PathError(f"cannot parse url: {e}") from e
    if parts.scheme.lower() not in ("http", "https"):
        raise PathError(f"url scheme must be http or https, got {parts.scheme!r}")
    if "@" in parts.netloc:
        raise PathError("url must not contain user info (user@host)")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise PathError("url has no hostname")
    return host
