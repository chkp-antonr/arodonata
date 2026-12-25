"""Fail-closed recursive-descent SmartConsole log filter parser and evaluator.

Pure stdlib leaf module (zero `eval`, zero regex backtracking).
Precedence: `()` > `NOT` > explicit `AND` / implicit adjacency `AND` > `OR`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

MAX_FILTER_LENGTH = 4096
MAX_FILTER_TOKENS = 256
MAX_FILTER_DEPTH = 16

FREE_TEXT_FIELDS: tuple[str, ...] = (
    "orig",
    "blade",
    "action",
    "type",
    "src",
    "dst",
    "service",
    "proto",
    "resource",
    "rule_name",
    "HTTPS_inspection_rule_name",
    "https_inspection_action",
    "message",
    "bypass_reason",
    "failure_details",
    "proxied_server_ip",
    "client_to_gateway_tls_version",
    "client_to_gateway_ciphers",
    "client_to_gateway_group",
    "gateway_to_server_tls_version",
    "gateway_to_server_ciphers",
    "gateway_to_server_group",
    "cookiei",
    "cookier",
    "srckeyid",
    "dstkeyid",
    "vpn_feature_name",
    "scheme",
    "description",
    "methods",
    "ike_ids",
    "community",
    "peer_gateway",
    "peer_gateway_attr",
)


class LogFilterSyntaxError(ValueError):
    """Raised when a Check Point `show-logs` filter expression is malformed or exceeds bounds."""


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str  # LPAREN, RPAREN, AND, OR, NOT, FIELD_TERM, TEXT_TERM
    field: str | None = None
    value: str = ""


@dataclass(frozen=True, slots=True)
class _MatchAllNode:
    pass


@dataclass(frozen=True, slots=True)
class _TermNode:
    field: str | None
    pattern: str


@dataclass(frozen=True, slots=True)
class _NotNode:
    child: FilterNode


@dataclass(frozen=True, slots=True)
class _AndNode:
    left: FilterNode
    right: FilterNode


@dataclass(frozen=True, slots=True)
class _OrNode:
    left: FilterNode
    right: FilterNode


FilterNode = _MatchAllNode | _TermNode | _NotNode | _AndNode | _OrNode


def _read_quoted(expr: str, start: int) -> tuple[str, int]:
    """Read a double-quoted string starting at `expr[start] == '\"'`, supporting `\\\"` and `\\\\`."""
    idx = start + 1
    out: list[str] = []
    n = len(expr)
    while idx < n:
        ch = expr[idx]
        if ch == "\\":
            if idx + 1 >= n:
                raise LogFilterSyntaxError("Unterminated escape sequence in quoted string")
            out.append(expr[idx + 1])
            idx += 2
            continue
        if ch == '"':
            return "".join(out), idx + 1
        out.append(ch)
        idx += 1
    raise LogFilterSyntaxError("Unterminated quoted string in filter expression")


def _read_bare(expr: str, start: int) -> tuple[str, int]:
    """Read an unquoted token up to whitespace, parentheses, quotes, or colon."""
    idx = start
    n = len(expr)
    while idx < n and expr[idx] not in ' \t\r\n()":':
        idx += 1
    return expr[start:idx], idx


def _tokenize(expr: str) -> list[_Token]:
    """Tokenize a Check Point log filter expression within strict length and token bounds."""
    if len(expr) > MAX_FILTER_LENGTH:
        raise LogFilterSyntaxError(f"Filter expression exceeds maximum length of {MAX_FILTER_LENGTH} characters")

    tokens: list[_Token] = []
    idx = 0
    n = len(expr)
    while idx < n:
        ch = expr[idx]
        if ch in " \t\r\n":
            idx += 1
            continue
        if len(tokens) >= MAX_FILTER_TOKENS:
            raise LogFilterSyntaxError(f"Filter expression exceeds maximum of {MAX_FILTER_TOKENS} tokens")
        if ch == "(":
            tokens.append(_Token("LPAREN"))
            idx += 1
            continue
        if ch == ")":
            tokens.append(_Token("RPAREN"))
            idx += 1
            continue
        if ch == ":":
            raise LogFilterSyntaxError("Unexpected ':' without field name")
        if ch == '"':
            val, idx = _read_quoted(expr, idx)
            if not val:
                raise LogFilterSyntaxError("Empty quoted term is not allowed")
            tokens.append(_Token("TEXT_TERM", value=val))
            continue

        word, next_idx = _read_bare(expr, idx)
        if next_idx < n and expr[next_idx] == ":":
            val_start = next_idx + 1
            while val_start < n and expr[val_start] in " \t":
                val_start += 1
            if val_start >= n or expr[val_start] in "\r\n()":
                raise LogFilterSyntaxError(f"Missing value after '{word}:'")
            if expr[val_start] == '"':
                val, idx = _read_quoted(expr, val_start)
                if not val:
                    raise LogFilterSyntaxError(f"Empty quoted value after '{word}:'")
            else:
                val, idx = _read_bare(expr, val_start)
                if not val or val.upper() in ("AND", "OR", "NOT") or (idx < n and expr[idx] == ":"):
                    raise LogFilterSyntaxError(f"Missing value after '{word}:'")
            tokens.append(_Token("FIELD_TERM", field=word, value=val))
            continue

        idx = next_idx
        upper = word.upper()
        if upper == "AND":
            tokens.append(_Token("AND"))
        elif upper == "OR":
            tokens.append(_Token("OR"))
        elif upper == "NOT":
            tokens.append(_Token("NOT"))
        else:
            tokens.append(_Token("TEXT_TERM", value=word))
    return tokens


class _Parser:
    def __init__(self, tokens: list[_Token]) -> None:
        self._tokens = tokens
        self._pos = 0
        self._depth = 0

    def _peek(self) -> _Token | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _advance(self) -> _Token:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def parse(self) -> FilterNode:
        node = self._parse_or()
        if self._peek() is not None:
            raise LogFilterSyntaxError(f"Unexpected token {self._peek()!r} in filter expression")
        return node

    def _parse_or(self) -> FilterNode:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok.kind == "OR":
            self._advance()
            right = self._parse_and()
            left = _OrNode(left, right)
        return left

    def _parse_and(self) -> FilterNode:
        left = self._parse_not()
        while (tok := self._peek()) is not None:
            if tok.kind == "AND":
                self._advance()
                right = self._parse_not()
                left = _AndNode(left, right)
            elif tok.kind in ("LPAREN", "NOT", "FIELD_TERM", "TEXT_TERM"):
                right = self._parse_not()
                left = _AndNode(left, right)
            else:
                break
        return left

    def _parse_not(self) -> FilterNode:
        tok = self._peek()
        if tok is not None and tok.kind == "NOT":
            self._advance()
            self._depth += 1
            if self._depth > MAX_FILTER_DEPTH:
                raise LogFilterSyntaxError(f"Filter nesting exceeds maximum depth of {MAX_FILTER_DEPTH}")
            try:
                return _NotNode(self._parse_not())
            finally:
                self._depth -= 1
        return self._parse_primary()

    def _parse_primary(self) -> FilterNode:
        tok = self._peek()
        if tok is None:
            raise LogFilterSyntaxError("Unexpected end of filter expression")
        if tok.kind == "LPAREN":
            self._advance()
            if self._peek() is not None and self._peek().kind == "RPAREN":  # type: ignore[union-attr]
                raise LogFilterSyntaxError("Empty parentheses '()' are not allowed")
            self._depth += 1
            if self._depth > MAX_FILTER_DEPTH:
                raise LogFilterSyntaxError(f"Filter nesting exceeds maximum depth of {MAX_FILTER_DEPTH}")
            try:
                inner = self._parse_or()
            finally:
                self._depth -= 1
            closing = self._peek()
            if closing is None or closing.kind != "RPAREN":
                raise LogFilterSyntaxError("Unbalanced parentheses: missing ')'")
            self._advance()
            return inner
        if tok.kind == "FIELD_TERM":
            self._advance()
            return _TermNode(field=tok.field, pattern=tok.value)
        if tok.kind == "TEXT_TERM":
            self._advance()
            return _TermNode(field=None, pattern=tok.value)
        raise LogFilterSyntaxError(f"Unexpected operator or token {tok.kind!r}")


def _wildcard_match(pattern: str, text: str) -> bool:
    """Linear-time two-pointer case-insensitive `*` wildcard matcher (zero regex)."""
    p = pattern.casefold()
    t = text.casefold()
    pi = 0
    ti = 0
    star_idx = -1
    match_idx = 0
    pn = len(p)
    tn = len(t)

    while ti < tn:
        if pi < pn and p[pi] == t[ti]:
            pi += 1
            ti += 1
        elif pi < pn and p[pi] == "*":
            star_idx = pi
            match_idx = ti
            pi += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_idx += 1
            ti = match_idx
        else:
            return False

    while pi < pn and p[pi] == "*":
        pi += 1
    return pi == pn


def _match_value(pattern: str, candidate: Any, *, free_text: bool, _depth: int = 0) -> bool:
    """Match `pattern` against scalar or nested string values."""
    if candidate is None or _depth > MAX_FILTER_DEPTH:
        return False
    if isinstance(candidate, (list, tuple)):
        return any(_match_value(pattern, item, free_text=free_text, _depth=_depth + 1) for item in candidate)
    if isinstance(candidate, Mapping):
        return any(_match_value(pattern, val, free_text=free_text, _depth=_depth + 1) for val in candidate.values())
    text = str(candidate)
    if "*" in pattern:
        return _wildcard_match(pattern, text)
    if free_text:
        return pattern.casefold() in text.casefold()
    return text.casefold() == pattern.casefold()


def _lookup_field(entry: Mapping[str, Any], field_name: str) -> Any:
    """Case-insensitive lookup of `field_name` in `entry`."""
    if field_name in entry:
        return entry[field_name]
    folded = field_name.casefold()
    for key, val in entry.items():
        if key.casefold() == folded:
            return val
    return None


def compile_log_filter(expr: str) -> FilterNode:
    """Compile a Check Point `show-logs` filter string into an immutable AST node."""
    if not isinstance(expr, str):
        raise LogFilterSyntaxError("Filter expression must be a string")
    stripped = expr.strip()
    if not stripped:
        return _MatchAllNode()
    tokens = _tokenize(stripped)
    if not tokens:
        return _MatchAllNode()
    return _Parser(tokens).parse()


def matches_log_filter(entry: Mapping[str, Any], compiled: FilterNode) -> bool:
    """Evaluate a compiled log filter AST node against a single log entry mapping."""
    if isinstance(compiled, _MatchAllNode):
        return True
    if isinstance(compiled, _NotNode):
        return not matches_log_filter(entry, compiled.child)
    if isinstance(compiled, _AndNode):
        return matches_log_filter(entry, compiled.left) and matches_log_filter(entry, compiled.right)
    if isinstance(compiled, _OrNode):
        return matches_log_filter(entry, compiled.left) or matches_log_filter(entry, compiled.right)
    if compiled.field is not None:
        val = _lookup_field(entry, compiled.field)
        return _match_value(compiled.pattern, val, free_text=False)
    return any(_match_value(compiled.pattern, entry.get(f), free_text=True) for f in FREE_TEXT_FIELDS)
