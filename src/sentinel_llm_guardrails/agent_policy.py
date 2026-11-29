"""Default-deny action policy for AI agents (OWASP LLM06 / LLM01 / LLM02).

The principle: **capability does not equal permission**. An agent may hold a
credential that lets it call ``shell.exec`` or ``email.send``; that ability is
not a licence to use it. Every tool call is classified into one of three
levels:

* :attr:`Level.ALLOW` — read-only / low-impact, runs immediately.
* :attr:`Level.APPROVAL` — high-impact, needs a human "yes" (see
  :class:`ApprovalGate`); the approval is bound to the exact tool + arguments.
* :attr:`Level.BLOCK` — never permitted for this role.

The most severe outcome always wins (BLOCK > APPROVAL > ALLOW), so a rule can
never widen the boundary set by another rule or by the argument scanner.

Stdlib only. Fully type-hinted and thread-safe.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import posixpath
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

__all__ = [
    "Level",
    "ArgRule",
    "ToolRule",
    "ActionDecision",
    "ToolPolicy",
    "ApprovalGate",
    "check_url",
]

_MISSING = object()


class Level(str, Enum):
    """Policy outcome for a tool call."""

    ALLOW = "allow"
    APPROVAL = "approval"
    BLOCK = "block"


#: Severity ordering used to resolve multiple findings on one call.
_SEVERITY = {Level.ALLOW: 0, Level.APPROVAL: 1, Level.BLOCK: 2}


# ── URL / SSRF protection ────────────────────────────────────────────

#: Hosts that always mean "this machine" or "the internal network".
_PRIVATE_HOST_SUFFIXES = (".localhost", ".local", ".internal")

#: Characters that must never appear in a URL we are willing to fetch.
_URL_FORBIDDEN_CHARS = frozenset(" \t\r\n\f\v<>\\")

#: Hostnames/IPs disguised as a host must be pure ASCII to be evaluated.
_LEGACY_DEC_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")

#: Unicode characters that IDNA/WHATWG parsers treat as a dot.
_DOT_EQUIVALENTS = {
    "\u3002": ".",  # IDEOGRAPHIC FULL STOP
    "\uff0e": ".",  # FULLWIDTH FULL STOP
    "\uff61": ".",  # HALFWIDTH IDEOGRAPHIC FULL STOP
}

#: Extra networks that ``is_private``/``is_global`` do not cover but which
#: must never be reachable from an untrusted URL:
#:
#: * ``100.64.0.0/10``   — carrier-grade NAT (Alibaba metadata: 100.100.100.200)
#: * ``192.0.0.0/24``    — IETF protocol assignments
#: * ``198.18.0.0/15``   — benchmarking (RFC 2544)
_EXTRA_BLOCKED_V4 = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
)

#: IPv6 transition networks whose *embedded* IPv4 must be vetted.
_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_SIX_TO_FOUR_PREFIX = ipaddress.ip_network("2002::/16")


def _normalise_host(host: str) -> str | None:
    """Normalise a URL host the way WHATWG/IDNA parsers do.

    Returns the normalised ASCII host, or ``None`` when it cannot be encoded
    (in which case :func:`check_url` must block the URL).
    """
    # NFKC folds fullwidth/circled digits and letters to their ASCII forms.
    host = unicodedata.normalize("NFKC", host)
    for bad, good in _DOT_EQUIVALENTS.items():
        host = host.replace(bad, good)
    host = host.lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return None
        host = host.lower()
    return host


def _is_extra_blocked_v4(addr: "ipaddress.IPv4Address") -> bool:
    return any(addr in net for net in _EXTRA_BLOCKED_V4)


def _ipv6_transition_is_internal(addr: "ipaddress.IPv6Address") -> bool:
    """True when a NAT64/6to4 address embeds an internal IPv4."""
    if addr in _NAT64_PREFIX:
        embedded = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        return not _is_public_address(embedded) or _is_extra_blocked_v4(embedded)
    if addr in _SIX_TO_FOUR_PREFIX:
        embedded = ipaddress.IPv4Address((int(addr) >> 80) & 0xFFFFFFFF)
        return not _is_public_address(embedded) or _is_extra_blocked_v4(embedded)
    return False


def _parse_legacy_ipv4(host: str) -> "ipaddress.IPv4Address | None":
    """Parse the legacy ``inet_aton`` IPv4 forms, or return ``None``.

    Accepts the historical numeric forms that a URL parser will happily pass
    through but a naive string check misses:

    * decimal integer  — ``2130706433`` == ``127.0.0.1``
    * hex              — ``0x7f.1`` == ``127.0.0.1``
    * octal parts      — ``0177.0.0.1`` == ``127.0.0.1``
    * 1-3 part forms   — ``127.1`` == ``127.0.0.1``

    Deliberately implemented here rather than via ``socket.inet_aton`` because
    the latter's tolerance varies by platform.
    """
    if not host:
        return None
    parts = host.split(".")
    # A trailing dot would have been stripped by the caller, but be defensive.
    if len(parts) > 4:
        return None
    values: list[int] = []
    for index, part in enumerate(parts):
        if part == "":
            return None
        if part.lower().startswith("0x"):
            try:
                value = int(part, 16)
            except ValueError:
                return None
        elif part.startswith("0") and len(part) > 1:
            # Octal: only 0-7 are valid digits.
            if not all(ch in "01234567" for ch in part):
                return None
            try:
                value = int(part, 8)
            except ValueError:
                return None
        else:
            if not part.isdigit():
                return None
            try:
                value = int(part, 10)
            except ValueError:
                return None
        # The last part may span the remaining (up to) 4 bytes.
        if index < len(parts) - 1 and value > 0xFF:
            return None
        values.append(value)

    if len(values) == 1:
        total = values[0]
        if total > 0xFFFFFFFF:
            return None
    else:
        # Pad the final component to fill out the last byte(s).
        filler = values[:-1]
        last = values[-1]
        offset = 6 - 2 * (len(filler) - 1) - 2
        # Build a 32-bit integer.
        total = 0
        for value in filler:
            total = (total << 8) | value
        shift = 8 * (4 - len(filler))
        if last >= (1 << shift):
            return None
        total = (total << shift) | last
    try:
        return ipaddress.IPv4Address(total)
    except (ipaddress.AddressValueError, ValueError):
        return None


def _is_public_address(addr: "ipaddress._BaseAddress") -> bool:
    """True when an IP address is routable on the public internet."""
    # NAT64 / 6to4 prefixes are flagged is_reserved by ipaddress; judge them by
    # the IPv4 address they wrap instead.
    if isinstance(addr, ipaddress.IPv6Address) and (
        addr in _NAT64_PREFIX or addr in _SIX_TO_FOUR_PREFIX
    ):
        return not _ipv6_transition_is_internal(addr)
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    ):
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        return not _is_extra_blocked_v4(addr)
    if isinstance(addr, ipaddress.IPv6Address):
        return not _ipv6_transition_is_internal(addr)
    return True


def _blocked_host_reason(host: str, allow_private: bool) -> str | None:
    """Return a reason string when ``host`` is internal, else ``None``."""
    if allow_private:
        return None
    lowered = host.lower()
    if lowered == "localhost" or lowered.endswith(_PRIVATE_HOST_SUFFIXES):
        return "private host"
    # IPv6 literal in brackets.
    if lowered.startswith("[") and lowered.endswith("]"):
        inner = lowered[1:-1]
        if "%" in inner:  # scoped address (e.g. [fe80::1%eth0])
            inner = inner.split("%", 1)[0]
        try:
            addr: "ipaddress._BaseAddress" = ipaddress.ip_address(inner)
        except ValueError:
            return "private host"
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            mapped = addr.ipv4_mapped
            if not _is_public_address(mapped):
                return "private host"
            return None
        if isinstance(addr, ipaddress.IPv6Address) and _ipv6_transition_is_internal(addr):
            return "private host"
        if not _is_public_address(addr):
            return "private host"
        return None
    # Bare host without brackets: try IPv4, dotted or legacy numeric.
    candidate = lowered
    addr4 = _parse_legacy_ipv4(candidate)
    if addr4 is None:
        # Plain dotted-quad that ipaddress understands directly.
        try:
            addr4 = ipaddress.IPv4Address(candidate)
        except (ipaddress.AddressValueError, ValueError):
            addr4 = None
    if addr4 is not None:
        if not _is_public_address(addr4):
            return "private host"
        return None
    # A bare IPv6 literal cannot reach here (it would need brackets in a URL),
    # but be defensive if the caller passes one directly.
    try:
        addr6 = ipaddress.IPv6Address(candidate)
    except (ipaddress.AddressValueError, ValueError):
        return None
    if not _is_public_address(addr6):
        return "private host"
    return None


def check_url(
    value: str,
    allowed_schemes: tuple[str, ...] = ("http", "https"),
    allow_private: bool = False,
) -> str | None:
    """Validate a URL for SSRF safety; return a block reason or ``None``.

    Hostnames are **not** DNS-resolved: this is a syntactic and literal-IP
    check. DNS rebinding and hostnames that resolve to internal addresses are
    out of scope here — resolve-and-pin at the HTTP client for that.
    """
    if not isinstance(value, str) or not value:
        return "not a URL"
    if any(ch in value for ch in _URL_FORBIDDEN_CHARS):
        return "URL contains whitespace or illegal characters"
    if "\x00" in value:
        return "URL contains NUL byte"
    # Control characters.
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return "URL contains control characters"
    try:
        parts = urlsplit(value)
    except ValueError:
        return "URL could not be parsed"
    scheme = parts.scheme.lower()
    if scheme not in tuple(s.lower() for s in allowed_schemes):
        return f"URL scheme {parts.scheme!r} is not allowed"
    try:
        host = parts.hostname or ""
    except ValueError:
        return "URL host could not be parsed"
    host = _normalise_host(host.strip())
    if host is None:
        return "argument '<name>' has an invalid host"
    if not host:
        return "URL has no host"
    # Strip a single trailing dot (fully-qualified names).
    if host.endswith(".") and len(host) > 1:
        host = host[:-1]
    if not host:
        return "URL has no host"
    reason = _blocked_host_reason(host, allow_private)
    if reason is not None:
        return reason
    return None


# ── Argument rules ───────────────────────────────────────────────────


@dataclass
class ArgRule:
    """Constraints on a single tool argument.

    Patterns are ``fnmatch`` globs matched against the value's ``str()`` form.
    Values that look like paths are normalised with :func:`posixpath.normpath`
    first, so ``/workspace/../etc/passwd`` cannot slip past a ``/workspace/*``
    allowlist. Path traversal (a ``..`` segment surviving normalisation) and
    NUL bytes are always blocked regardless of the patterns.

    Pattern matching notes:

    * ``deny_patterns`` are matched **case-insensitively** (both sides are
      lowercased before matching), so ``http://LOCALHOST:8080`` is caught by
      a ``http://localhost*`` deny pattern.
    * ``allow_patterns`` are matched **case-sensitively** — a value must match
      the allowlist exactly as written.
    * ``[`` ``]`` in patterns are ``fnmatch`` **character classes**, not
      literals. To match an IPv6 literal like ``[::1]`` you must escape it
      (e.g. ``http://[[]::1]*``); this is exactly the kind of error that makes
      pattern-only SSRF rules unreliable — prefer ``url=True``.

    Set ``url=True`` to validate the value as a URL instead of (or as well as)
    pattern matching. The value must parse as a URL whose scheme is in
    ``allowed_schemes`` and whose host is a **public** address (see
    :func:`check_url`). DNS is *not* resolved.
    """

    allow_patterns: tuple[str, ...] = ()
    deny_patterns: tuple[str, ...] = ()
    max_length: int | None = None
    required: bool = False
    escalate_on_mismatch: bool = False
    url: bool = False
    allowed_schemes: tuple[str, ...] = ("http", "https")
    allow_private: bool = False


# ── Tool rules ───────────────────────────────────────────────────────


@dataclass
class ToolRule:
    """A policy rule for one tool (or a glob covering several)."""

    name: str
    level: Level
    roles: tuple[str, ...] = ()
    arg_rules: dict[str, ArgRule] = field(default_factory=dict)
    max_calls_per_session: int | None = None
    description: str = ""


# ── Decision ─────────────────────────────────────────────────────────


@dataclass
class ActionDecision:
    """The verdict produced by :meth:`ToolPolicy.evaluate`."""

    tool: str
    level: Level
    allowed: bool = False
    needs_approval: bool = False
    reason: str | None = None
    matched_rule: str | None = None
    findings: list[str] = field(default_factory=list)
    approval_id: str | None = None
    redacted_args: dict[str, Any] = field(default_factory=dict)


# ── Value helpers ────────────────────────────────────────────────────

#: Values that contain a path separator are normalised as POSIX paths.
_PATH_HINT = ("/", "\\", ".")


def _iter_strings(value: Any) -> list[str]:
    """Flatten nested dict/list structures into a list of string leaves."""
    out: list[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (int, float, bool)):
        out.append(str(value))
    elif isinstance(value, dict):
        for key, sub in value.items():
            out.append(str(key))
            out.extend(_iter_strings(sub))
    elif isinstance(value, (list, tuple, set)):
        for sub in value:
            out.extend(_iter_strings(sub))
    return out


def _normalise_path(value: str) -> str:
    """Normalise a path-like value to a comparison-friendly POSIX string."""
    # Do not collapse relative paths to "." for the empty string.
    if value == "":
        return ""
    return posixpath.normpath(value)


def _has_traversal(value: str) -> bool:
    """True when a value contains a ``..`` path segment after normalisation."""
    if not any(hint in value for hint in _PATH_HINT):
        return False
    parts = value.replace("\\", "/").split("/")
    if ".." in parts:
        return True
    normalised = _normalise_path(value)
    return normalised == ".." or normalised.startswith("../") or "/../" in normalised


def _canonical_args(args: dict[str, Any] | None) -> str:
    """Canonical JSON of the args used for hashing/audit (stable, sorted)."""
    return json.dumps(args or {}, sort_keys=True, separators=(",", ":"), default=str)


def _hash_args(args: dict[str, Any] | None) -> str:
    return hashlib.sha256(_canonical_args(args).encode("utf-8")).hexdigest()


def _redact_value(name: str, value: Any, findings: list[str]) -> Any:
    """Return a redacted copy of ``value`` while preserving its structure."""
    if isinstance(value, dict):
        return {k: _redact_value(k, v, findings) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(name, v, findings) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(name, v, findings) for v in value)
    return f"[REDACTED:{name}]"


# ── Tool policy ──────────────────────────────────────────────────────


class ToolPolicy:
    """Default-deny tool policy; a rule must explicitly grant capability.

    Parameters
    ----------
    rules:
        Ordered list of :class:`ToolRule`. Exact names take precedence over
        globs; among globs the longest pattern wins.
    default_level:
        Outcome for tools with no matching rule. Defaults to
        :attr:`Level.BLOCK` — an unknown tool is denied by design.
    scan_args:
        When true (default), argument text is scanned for prompt injection and
        secrets via the hooks below (set by :class:`LLMGuardrails`).
    """

    def __init__(
        self,
        rules: list[ToolRule] | None = None,
        default_level: Level = Level.BLOCK,
        scan_args: bool = True,
    ) -> None:
        self._rules: list[ToolRule] = list(rules or [])
        self._default_level = default_level
        self._scan_args = scan_args
        # Hooks injected by LLMGuardrails. Return (is_injection, reason).
        self.text_scanner: Callable[[str], tuple[bool, str | None]] | None = None
        # Returns (redacted_text, finding_names).
        self.secret_redactor: Callable[[str], tuple[str, list[str]]] | None = None
        self._calls: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    # -- construction ---------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ToolPolicy":
        """Build a policy from a JSON-compatible mapping; validate strictly."""
        if not isinstance(data, dict):
            raise ValueError("policy must be a JSON object")
        unknown_top = set(data) - {"default", "tools", "scan_args"}
        if unknown_top:
            raise ValueError(f"unknown key(s) at top level: {sorted(unknown_top)}")
        try:
            default_level = Level(str(data.get("default", "block")).lower())
        except ValueError as exc:
            raise ValueError(f"bad default level: {data.get('default')!r}") from exc

        raw_tools = data.get("tools", [])
        if not isinstance(raw_tools, list):
            raise ValueError("'tools' must be a list")
        rules: list[ToolRule] = []
        for index, raw in enumerate(raw_tools):
            if not isinstance(raw, dict):
                raise ValueError(f"tool entry {index} must be an object")
            unknown = set(raw) - {
                "name", "level", "roles", "args", "max_calls_per_session", "description",
            }
            if unknown:
                raise ValueError(f"tool entry {index}: unknown key(s): {sorted(unknown)}")
            name = raw.get("name")
            if not isinstance(name, str) or not name:
                raise ValueError(f"tool entry {index}: 'name' must be a non-empty string")
            try:
                level = Level(str(raw.get("level", "block")).lower())
            except ValueError as exc:
                raise ValueError(f"tool {name!r}: bad level: {raw.get('level')!r}") from exc
            roles = raw.get("roles", ())
            if not isinstance(roles, (list, tuple)) or not all(isinstance(r, str) for r in roles):
                raise ValueError(f"tool {name!r}: 'roles' must be a list of strings")
            limit = raw.get("max_calls_per_session")
            if limit is not None and not isinstance(limit, int):
                raise ValueError(f"tool {name!r}: 'max_calls_per_session' must be an int")
            if limit is not None and limit < 0:
                raise ValueError(f"tool {name!r}: 'max_calls_per_session' must be >= 0")
            description = raw.get("description", "")
            if not isinstance(description, str):
                raise ValueError(f"tool {name!r}: 'description' must be a string")

            rargs = raw.get("args", {})
            if not isinstance(rargs, dict):
                raise ValueError(f"tool {name!r}: 'args' must be an object")
            arg_rules: dict[str, ArgRule] = {}
            for arg_name, spec in rargs.items():
                if not isinstance(spec, dict):
                    raise ValueError(f"tool {name!r} arg {arg_name!r}: spec must be an object")
                unknown_arg = set(spec) - {
                    "allow", "deny", "max_length", "required", "escalate_on_mismatch",
                    "url", "schemes", "allow_private",
                }
                if unknown_arg:
                    raise ValueError(
                        f"tool {name!r} arg {arg_name!r}: unknown key(s): {sorted(unknown_arg)}"
                    )
                allow = spec.get("allow", ())
                deny = spec.get("deny", ())
                if isinstance(allow, str):
                    allow = (allow,)
                if isinstance(deny, str):
                    deny = (deny,)
                if not all(isinstance(p, str) for p in allow):
                    raise ValueError(f"tool {name!r} arg {arg_name!r}: 'allow' must be strings")
                if not all(isinstance(p, str) for p in deny):
                    raise ValueError(f"tool {name!r} arg {arg_name!r}: 'deny' must be strings")
                max_length = spec.get("max_length")
                if max_length is not None and not isinstance(max_length, int):
                    raise ValueError(
                        f"tool {name!r} arg {arg_name!r}: 'max_length' must be an int"
                    )
                schemes = spec.get("schemes", ("http", "https"))
                if isinstance(schemes, str):
                    schemes = (schemes,)
                if not isinstance(schemes, (list, tuple)) or not all(
                    isinstance(s, str) and s for s in schemes
                ):
                    raise ValueError(
                        f"tool {name!r} arg {arg_name!r}: 'schemes' must be a list of strings"
                    )
                allow_private = spec.get("allow_private", False)
                if not isinstance(allow_private, bool):
                    raise ValueError(
                        f"tool {name!r} arg {arg_name!r}: 'allow_private' must be a bool"
                    )
                url = spec.get("url", False)
                if not isinstance(url, bool):
                    raise ValueError(
                        f"tool {name!r} arg {arg_name!r}: 'url' must be a bool"
                    )
                arg_rules[arg_name] = ArgRule(
                    allow_patterns=tuple(allow),
                    deny_patterns=tuple(deny),
                    max_length=max_length,
                    required=bool(spec.get("required", False)),
                    escalate_on_mismatch=bool(spec.get("escalate_on_mismatch", False)),
                    url=url,
                    allowed_schemes=tuple(schemes),
                    allow_private=allow_private,
                )
            rules.append(
                ToolRule(
                    name=name,
                    level=level,
                    roles=tuple(roles),
                    arg_rules=arg_rules,
                    max_calls_per_session=limit,
                    description=description,
                )
            )
        return cls(rules, default_level=default_level, scan_args=bool(data.get("scan_args", True)))

    @classmethod
    def from_json(cls, path: str | Path) -> "ToolPolicy":
        """Load a policy from a JSON file."""
        with Path(path).open("r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    # -- introspection --------------------------------------------------

    @property
    def rules(self) -> list[ToolRule]:
        return list(self._rules)

    @property
    def default_level(self) -> Level:
        return self._default_level

    def _match_rule(self, tool: str) -> tuple[ToolRule | None, str | None]:
        """Return (rule, matched_pattern). Exact name beats glob; longest glob wins."""
        for rule in self._rules:
            if rule.name == tool:
                return rule, rule.name
        best: tuple[ToolRule | None, str | None] = (None, None)
        best_len = -1
        for rule in self._rules:
            if any(ch in rule.name for ch in "*?["):
                if fnmatch.fnmatchcase(tool, rule.name) and len(rule.name) > best_len:
                    best, best_len = (rule, rule.name), len(rule.name)
        return best

    # -- limits ---------------------------------------------------------

    def reset_session(self, session_id: str) -> None:
        """Forget call counts for a session (e.g. when the session ends)."""
        with self._lock:
            for key in [k for k in self._calls if k[0] == session_id]:
                del self._calls[key]

    def calls_in_session(self, session_id: str, tool: str) -> int:
        with self._lock:
            return self._calls.get((session_id, tool), 0)

    def _count_call(self, session_id: str, tool: str) -> int:
        with self._lock:
            count = self._calls.get((session_id, tool), 0)
            self._calls[(session_id, tool)] = count + 1
            return count + 1

    # -- evaluation -----------------------------------------------------

    def evaluate(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        user_role: str = "user",
        session_id: str = "default",
    ) -> ActionDecision:
        """Classify one tool call into ALLOW / APPROVAL / BLOCK."""
        args = args or {}
        findings: list[str] = []
        # Running result: severity only ever increases.
        level = Level.ALLOW
        reasons: list[str] = []
        redacted: dict[str, Any] = dict(args)

        rule, matched = self._match_rule(tool)
        if rule is None:
            if self._default_level == Level.BLOCK:
                reasons.append("no rule for tool (default deny)")
            level = self._default_level
        else:
            level = rule.level
            if not reasons and level == Level.ALLOW:
                pass

        # Role check: a non-empty allowlist restricts who may use the tool.
        if rule is not None and rule.roles and user_role not in rule.roles:
            if _SEVERITY[Level.BLOCK] > _SEVERITY[level]:
                level = Level.BLOCK
            reasons.append("role not permitted")
            findings.append(f"role_not_permitted:{user_role}")

        # Argument rules.
        if rule is not None:
            for arg_name, arg_rule in rule.arg_rules.items():
                outcome, arg_reasons, arg_findings = self._check_arg(
                    arg_name, arg_rule, args.get(arg_name, _MISSING)
                )
                if _SEVERITY[outcome] > _SEVERITY[level]:
                    level = outcome
                reasons.extend(arg_reasons)
                findings.extend(arg_findings)

        # Scan argument text for injection and secrets.
        if self._scan_args:
            scan_level, scan_reasons, scan_findings, scan_redacted = self._scan(
                args, redacted
            )
            if _SEVERITY[scan_level] > _SEVERITY[level]:
                level = scan_level
            reasons.extend(scan_reasons)
            findings.extend(scan_findings)
            redacted.update(scan_redacted)

        # Call limit (counted only when the call is not already blocked, so
        # a rejected call cannot be used to exhaust a session's budget).
        if rule is not None and rule.max_calls_per_session is not None:
            used = self.calls_in_session(session_id, tool)
            if used >= rule.max_calls_per_session:
                if _SEVERITY[Level.BLOCK] > _SEVERITY[level]:
                    level = Level.BLOCK
                reasons.append("call limit reached")
                findings.append(f"call_limit:{rule.max_calls_per_session}")
            elif level != Level.BLOCK:
                self._count_call(session_id, tool)

        allowed = level == Level.ALLOW
        needs_approval = level == Level.APPROVAL
        reason = reasons[0] if reasons else None
        return ActionDecision(
            tool=tool,
            level=level,
            allowed=allowed,
            needs_approval=needs_approval,
            reason=reason,
            matched_rule=matched,
            findings=findings,
            redacted_args=redacted,
        )

    def _check_arg(
        self,
        name: str,
        rule: ArgRule,
        value: Any,
    ) -> tuple[Level, list[str], list[str]]:
        """Return (level, reasons, findings) for one argument."""
        level = Level.ALLOW
        reasons: list[str] = []
        findings: list[str] = []

        if value is _MISSING or value is None:
            if rule.required:
                level = Level.BLOCK
                reasons.append(f"argument {name!r} is required")
                findings.append(f"arg_required:{name}")
            return level, reasons, findings

        text = str(value)
        if "\x00" in text:
            level = Level.BLOCK
            reasons.append(f"argument {name!r} contains NUL byte")
            findings.append(f"arg_nul:{name}")
            return level, reasons, findings

        if _has_traversal(text):
            level = Level.BLOCK
            reasons.append(f"argument {name!r} contains path traversal")
            findings.append(f"arg_traversal:{name}")
            return level, reasons, findings

        if rule.max_length is not None and len(text) > rule.max_length:
            level = Level.BLOCK
            reasons.append(f"argument {name!r} exceeds max_length")
            findings.append(f"arg_too_long:{name}")
            return level, reasons, findings

        # URL validation (SSRF guard) runs before pattern matching.
        if rule.url:
            url_reason = check_url(
                text,
                allowed_schemes=rule.allowed_schemes,
                allow_private=rule.allow_private,
            )
            if url_reason is not None:
                level = Level.BLOCK
                if url_reason == "private host":
                    reasons.append(
                        f"argument {name!r} points to a private or internal address"
                    )
                    findings.append(f"arg_private_url:{name}")
                else:
                    reasons.append(f"argument {name!r} is not an allowed URL: {url_reason}")
                    findings.append(f"arg_bad_url:{name}")
                return level, reasons, findings

        # Match against normalised path-like values; fall back to raw text.
        candidate = _normalise_path(text) if any(h in text for h in _PATH_HINT) else text

        # Deny patterns are case-insensitive; allow patterns stay case-sensitive.
        if rule.deny_patterns and any(
            fnmatch.fnmatch(candidate.lower(), p.lower())
            or fnmatch.fnmatch(text.lower(), p.lower())
            for p in rule.deny_patterns
        ):
            level = Level.BLOCK
            reasons.append(f"argument {name!r} matched a deny pattern")
            findings.append(f"arg_denied:{name}")
            return level, reasons, findings

        if rule.allow_patterns:
            ok = any(
                fnmatch.fnmatch(candidate, p) or fnmatch.fnmatch(text, p)
                for p in rule.allow_patterns
            )
            if not ok:
                if rule.escalate_on_mismatch:
                    level = Level.APPROVAL
                    reasons.append(f"argument {name!r} needs approval")
                    findings.append(f"arg_approval:{name}")
                else:
                    level = Level.BLOCK
                    reasons.append(f"argument {name!r} not allowed")
                    findings.append(f"arg_not_allowed:{name}")
                return level, reasons, findings
        return level, reasons, findings

    def _scan(
        self,
        args: dict[str, Any],
        redacted: dict[str, Any],
    ) -> tuple[Level, list[str], list[str], dict[str, Any]]:
        """Scan all string leaves in ``args`` for injection and secrets."""
        level = Level.ALLOW
        reasons: list[str] = []
        findings: list[str] = []
        updates: dict[str, Any] = {}

        for key, value in args.items():
            for leaf in _iter_strings(value):
                if self.text_scanner is not None:
                    is_injection, inj_reason = self.text_scanner(leaf)
                    if is_injection:
                        level = Level.BLOCK
                        reasons.append("prompt injection in tool arguments")
                        findings.append("prompt_injection_in_args")
                        # stop scanning this arg on fatal hit
                        break
                if self.secret_redactor is not None:
                    redacted_text, secret_findings = self.secret_redactor(leaf)
                    if secret_findings:
                        if _SEVERITY[Level.APPROVAL] > _SEVERITY[level]:
                            level = Level.APPROVAL
                        reasons.append("secret detected in tool arguments")
                        for name in secret_findings:
                            findings.append(f"secret_in_args:{name}")
                        updates[key] = _redact_value("secret", value, findings)
        return level, reasons, findings, updates


# ── Approval gate ────────────────────────────────────────────────────


@dataclass
class _Approval:
    approval_id: str
    tool: str
    args_hash: str
    redacted_args: dict[str, Any]
    created_at: float
    expires_at: float
    status: str = "pending"
    approver: str | None = None
    reason: str = ""
    tenant_id: str = "default"
    user_id: str = "default"


class ApprovalGate:
    """In-memory, thread-safe store of pending human approvals.

    An approval is bound to the exact ``(tool, args_hash)`` pair seen at
    request time, so approving "email this summary" cannot then be spent on
    "email the customer database": :meth:`consume` recomputes the hash and
    refuses a mismatch.
    """

    def __init__(self, ttl_seconds: int = 900) -> None:
        self._ttl = ttl_seconds
        self._records: dict[str, _Approval] = {}
        self._lock = threading.Lock()

    def request(
        self,
        decision: ActionDecision,
        args: dict[str, Any],
        tenant_id: str = "default",
        user_id: str = "default",
    ) -> str:
        """Register a pending approval; returns its ``approval_id``.

        ``tenant_id``/``user_id`` identify the *original requester* so that the
        eventual approval is audited under the right tenant and the approver's
        decision can be traced back to the call it authorised.
        """
        approval_id = secrets.token_hex(8)
        now = time.time()
        record = _Approval(
            approval_id=approval_id,
            tool=decision.tool,
            args_hash=_hash_args(args),
            redacted_args=decision.redacted_args or dict(args),
            created_at=now,
            expires_at=now + self._ttl,
            tenant_id=tenant_id,
            user_id=user_id,
        )
        with self._lock:
            self._records[approval_id] = record
        return approval_id

    def _effective_status(self, record: _Approval) -> str:
        if record.status == "pending" and time.time() > record.expires_at:
            return "expired"
        return record.status

    def approve(self, approval_id: str, approver: str) -> bool:
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return False
            if self._effective_status(record) != "pending":
                return False
            record.status = "approved"
            record.approver = approver
            return True

    def deny(self, approval_id: str, approver: str, reason: str = "") -> bool:
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return False
            if self._effective_status(record) != "pending":
                return False
            record.status = "denied"
            record.approver = approver
            record.reason = reason
            return True

    def status(self, approval_id: str) -> str:
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return "unknown"
            return self._effective_status(record)

    def record(self, approval_id: str) -> dict[str, Any] | None:
        """Return a copy of the stored approval record, or ``None`` if unknown."""
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return None
            return {
                "approval_id": record.approval_id,
                "tool": record.tool,
                "args_hash": record.args_hash,
                "redacted_args": dict(record.redacted_args),
                "created_at": record.created_at,
                "expires_at": record.expires_at,
                "status": self._effective_status(record),
                "approver": record.approver,
                "reason": record.reason,
                "tenant_id": record.tenant_id,
                "user_id": record.user_id,
            }

    def consume(self, approval_id: str, tool: str, args: dict[str, Any]) -> bool:
        """Spend a one-shot approval. True exactly once, for a matching call."""
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return False
            if self._effective_status(record) != "approved":
                return False
            if record.tool != tool:
                return False
            if record.args_hash != _hash_args(args):
                return False
            record.status = "used"
            return True

    def pending(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            return [
                {
                    "approval_id": r.approval_id,
                    "tool": r.tool,
                    "redacted_args": r.redacted_args,
                    "created_at": r.created_at,
                    "expires_at": r.expires_at,
                    "tenant_id": r.tenant_id,
                    "user_id": r.user_id,
                }
                for r in self._records.values()
                if r.status == "pending" and now <= r.expires_at
            ]
