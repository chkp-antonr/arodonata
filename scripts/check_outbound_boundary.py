#!/usr/bin/env python3
"""Enforce zero-baseline outbound-network and subprocess AST boundary across `src/arodonata/`."""

from __future__ import annotations

import argparse
import ast
import sys
from collections.abc import Sequence
from pathlib import Path

ALLOWLIST_PREFIXES: tuple[str, ...] = (
    "src/arodonata/adapters/checkpoint/",
    "src/arodonata/adapters/ssh/",
)
ALLOWLIST_FILES: frozenset[str] = frozenset(
    {
        "src/arodonata/testing/mock_server.py",
    }
)

FORBIDDEN_MODULE_PREFIXES: tuple[str, ...] = (
    "aiohttp",
    "httpx",
    "requests",
    "urllib3",
    "socket",
    "ssl",
    "asyncssh",
    "paramiko",
    "subprocess",
    "smtplib",
    "ldap3",
    "websockets",
    "ftplib",
    "telnetlib",
    "xmlrpc.client",
    "pty",
    "multiprocessing",
    "ctypes",
    "concurrent.futures.process",
    "urllib.request",
    "http.client",
    "asyncio.subprocess",
    "asyncio.streams",
    "asyncio.base_events",
    "asyncio.unix_events",
    "importlib.util",
)

FORBIDDEN_DOTTED_SYMBOLS: frozenset[str] = frozenset(
    {
        "asyncio.open_connection",
        "asyncio.open_unix_connection",
        "asyncio.start_server",
        "asyncio.start_unix_server",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
        "os.system",
        "os.popen",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.posix_spawnp",
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnlpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "ssl.wrap_socket",
        "importlib.import_module",
        "importlib.__import__",
        "builtins.__import__",
    }
)

FORBIDDEN_ATTR_CALLS: frozenset[str] = frozenset(
    {
        "create_connection",
        "create_unix_connection",
        "create_server",
        "create_unix_server",
        "create_datagram_endpoint",
        "connect_accepted_socket",
        "sock_connect",
        "sock_sendall",
        "subprocess_exec",
        "subprocess_shell",
    }
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _is_allowlisted(rel_posix: str) -> bool:
    if rel_posix in ALLOWLIST_FILES:
        return True
    return any(rel_posix.startswith(prefix) for prefix in ALLOWLIST_PREFIXES)


def _matches_module_prefix(dotted: str, prefix: str) -> bool:
    return dotted == prefix or dotted.startswith(f"{prefix}.")


def _is_forbidden_dotted(dotted: str) -> str | None:
    for mod in FORBIDDEN_MODULE_PREFIXES:
        if _matches_module_prefix(dotted, mod):
            return mod
    for sym in FORBIDDEN_DOTTED_SYMBOLS:
        if _matches_module_prefix(dotted, sym):
            return sym
    return None


def _module_dotted_for_file(src_root: Path, py_file: Path) -> tuple[str, bool]:
    rel = py_file.relative_to(src_root)
    is_pkg = rel.name == "__init__.py"
    parts = list(rel.parts[:-1]) if is_pkg else [*rel.parts[:-1], rel.stem]
    return ".".join(parts), is_pkg


def _resolve_relative_module(node: ast.ImportFrom, module_dotted: str, is_pkg: bool) -> str:
    if node.level == 0:
        return node.module or ""
    pkg_parts = module_dotted.split(".") if is_pkg else module_dotted.split(".")[:-1]
    up = node.level - 1
    base = pkg_parts[: len(pkg_parts) - up] if up <= len(pkg_parts) else []
    return ".".join([*base, node.module]) if node.module else ".".join(base)


def _extract_attr_chain(node: ast.AST) -> list[str] | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return parts
    return None


def _scan_file(root: Path, src_root: Path, py_file: Path) -> list[str]:
    rel_posix = py_file.relative_to(root).as_posix()
    if _is_allowlisted(rel_posix):
        return []

    try:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
    except SyntaxError as exc:
        return [f"{rel_posix}:{exc.lineno or 1}: failed to parse Python file: {exc.msg}"]

    module_dotted, is_pkg = _module_dotted_for_file(src_root, py_file)
    alias_map: dict[str, str] = {}
    findings: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                matched = _is_forbidden_dotted(alias.name)
                if matched:
                    findings.append(f"{rel_posix}:{node.lineno}: forbidden import {alias.name!r} (matches {matched!r})")
                if alias.asname:
                    alias_map[alias.asname] = alias.name
                else:
                    top = alias.name.split(".", 1)[0]
                    alias_map.setdefault(top, top)
        elif isinstance(node, ast.ImportFrom):
            base_mod = _resolve_relative_module(node, module_dotted, is_pkg)
            if base_mod:
                matched_base = _is_forbidden_dotted(base_mod)
                if matched_base:
                    findings.append(
                        f"{rel_posix}:{node.lineno}: forbidden import from {base_mod!r} (matches {matched_base!r})"
                    )
            for alias in node.names:
                if alias.name == "*":
                    source = base_mod if base_mod else f"{'.' * (node.level or 0)}{node.module or ''}"
                    findings.append(
                        f"{rel_posix}:{node.lineno}: star import from {source!r} is forbidden; "
                        "list imported names explicitly (REQ-ITEST-050)"
                    )
                    continue
                resolved = f"{base_mod}.{alias.name}" if base_mod else alias.name
                matched_sym = _is_forbidden_dotted(resolved)
                if matched_sym:
                    findings.append(
                        f"{rel_posix}:{node.lineno}: forbidden import {resolved!r} (matches {matched_sym!r})"
                    )
                local_name = alias.asname or alias.name
                alias_map[local_name] = resolved

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            chain = _extract_attr_chain(node)
            if chain is not None:
                root_target = alias_map.get(chain[0], chain[0])
                resolved_chain = ".".join([root_target, *chain[1:]])
                matched = _is_forbidden_dotted(resolved_chain)
                if matched:
                    findings.append(
                        f"{rel_posix}:{node.lineno}: forbidden attribute {resolved_chain!r} (matches {matched!r})"
                    )
            if node.attr in FORBIDDEN_ATTR_CALLS:
                findings.append(f"{rel_posix}:{node.lineno}: forbidden loop/subprocess attribute '.{node.attr}'")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id == "__import__":
                    findings.append(f"{rel_posix}:{node.lineno}: forbidden dynamic import '__import__'")
                elif node.func.id in alias_map:
                    resolved = alias_map[node.func.id]
                    matched = _is_forbidden_dotted(resolved)
                    if matched:
                        findings.append(
                            f"{rel_posix}:{node.lineno}: forbidden call to {resolved!r} (matches {matched!r})"
                        )

    return sorted(set(findings))


def run_checks(root: Path | None = None) -> list[str]:
    """Scan `src/arodonata/` for outbound-network and subprocess primitives outside allowlisted adapters."""
    repo_root = (root or _repo_root()).resolve()
    pkg_dir = repo_root / "src" / "arodonata"
    src_root = repo_root / "src"
    if not pkg_dir.is_dir():
        return [f"Missing package directory: {pkg_dir}"]

    findings: list[str] = []
    for py_file in sorted(pkg_dir.rglob("*.py")):
        findings.extend(_scan_file(repo_root, src_root, py_file))
    return findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate zero-baseline outbound-network and subprocess AST boundary.")
    parser.add_argument("--root", type=Path, default=_repo_root(), help="Repository root directory.")
    args = parser.parse_args(argv)

    findings = run_checks(args.root)
    if findings:
        for item in findings:
            print(f"[outbound-boundary] {item}", file=sys.stderr)
        print(f"[outbound-boundary] FAILED with {len(findings)} finding(s).", file=sys.stderr)
        return 1

    print("[outbound-boundary] OK: zero outbound-network or subprocess violations outside allowlisted adapters.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
