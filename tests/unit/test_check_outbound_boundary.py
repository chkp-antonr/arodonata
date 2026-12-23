"""Unit and smoke-drill tests for `scripts/check_outbound_boundary.py` (`SCN-ITEST-050-1`, `SCN-ITEST-050-2`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.check_outbound_boundary import main, run_checks


def _write_pkg_file(root: Path, rel_path: str, code: str) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(code, encoding="utf-8")


@pytest.mark.spec("SCN-ITEST-050-1")
def test_outbound_boundary_passes_on_clean_repository() -> None:
    """Real `src/arodonata/` source tree passes zero-baseline outbound boundary AST gate."""
    assert run_checks() == []
    assert main([]) == 0


@pytest.mark.spec("SCN-ITEST-050-2")
@pytest.mark.parametrize(
    ("snippet", "expected_fragment"),
    [
        ("import socket\n", "socket"),
        ("import socket as s\ns.create_connection(('1.2.3.4', 80))\n", "socket"),
        ("from http import client\n", "http.client"),
        ("import urllib\nurllib.request.urlopen('https://example.com')\n", "urllib.request"),
        ("import asyncio as aio\naio.create_subprocess_exec('id')\n", "asyncio.create_subprocess_exec"),
        ("from asyncio import streams\nstreams.open_connection('1.2.3.4', 80)\n", "asyncio.streams"),
        ("from asyncio import base_events\n", "asyncio.base_events"),
        ("from asyncio import unix_events\n", "asyncio.unix_events"),
        ("async def f(loop):\n    await loop.create_connection(object, '1.2.3.4', 80)\n", "create_connection"),
        ("async def f(loop):\n    await loop.sock_connect(None, ('1.2.3.4', 80))\n", "sock_connect"),
        ("async def f(loop):\n    await loop.create_server(object, '1.2.3.4', 80)\n", "create_server"),
        ("async def f(loop):\n    await loop.create_datagram_endpoint(object)\n", "create_datagram_endpoint"),
        ("import importlib\nimportlib.import_module('socket')\n", "importlib.import_module"),
        ("import importlib\nimportlib.__import__('socket')\n", "importlib.__import__"),
        ("import importlib.util\n", "importlib.util"),
        ("import builtins\nbuiltins.__import__('socket')\n", "builtins.__import__"),
        ("import ctypes\n", "ctypes"),
        ("from concurrent.futures.process import ProcessPoolExecutor\n", "concurrent.futures.process"),
        ("def f():\n    return __import__('subprocess')\n", "__import__"),
        ("from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import aiohttp\n", "aiohttp"),
        ("import os\nos.system('true')\n", "os.system"),
        ("import os\nos.fork()\n", "os.fork"),
        ("from os import *\nsystem('id')\n", "star import"),
        ("from subprocess import *\nrun(['id'])\n", "star import"),
        ("def broken(:\n", "failed to parse"),
    ],
)
def test_outbound_boundary_smoke_drill_rejects_injected_primitives(
    tmp_path: Path,
    snippet: str,
    expected_fragment: str,
) -> None:
    """Synthetic `src/arodonata/core/` violations fail closed with exact diagnostics."""
    _write_pkg_file(tmp_path, "src/arodonata/__init__.py", "")
    _write_pkg_file(tmp_path, "src/arodonata/core/bad_mod.py", snippet)

    findings = run_checks(tmp_path)
    assert findings, f"Expected failure for {snippet!r}"
    assert any("src/arodonata/core/bad_mod.py" in item and expected_fragment in item for item in findings), findings
    assert main(["--root", str(tmp_path)]) == 1


@pytest.mark.spec("SCN-ITEST-050-2")
def test_outbound_boundary_allows_safe_stdlib_and_allowlisted_adapters(tmp_path: Path) -> None:
    """`urllib.parse`, `importlib.resources`, and allowlisted adapters pass cleanly."""
    _write_pkg_file(
        tmp_path,
        "src/arodonata/core/safe.py",
        "import urllib.parse\nfrom urllib import parse\nimport importlib.resources\n",
    )
    _write_pkg_file(
        tmp_path,
        "src/arodonata/adapters/checkpoint/net.py",
        "import aiohttp\nimport socket\nimport ssl\n",
    )
    _write_pkg_file(
        tmp_path,
        "src/arodonata/adapters/ssh/net.py",
        "import asyncssh\nimport socket\nimport importlib\nimportlib.import_module('asyncssh')\n",
    )
    _write_pkg_file(
        tmp_path,
        "src/arodonata/testing/mock_server.py",
        "import subprocess\nimport ssl\nfrom aiohttp import web\n",
    )

    assert run_checks(tmp_path) == []
    assert main(["--root", str(tmp_path)]) == 0
