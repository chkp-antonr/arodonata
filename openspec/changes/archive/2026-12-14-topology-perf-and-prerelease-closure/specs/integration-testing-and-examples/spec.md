# Spec Delta

## ADDED Requirements

### Requirement: Zero-Baseline Outbound-Network and Subprocess AST Boundary Gate

**ID**: REQ-ITEST-050\
**Intent**: Enforce the hexagonal outbound-network and subprocess boundary across `src/arodonata/` in CI.\
**Non-goals**: Scanning `tests/` or ASGI servers (`starlette`/`uvicorn`).

`scripts/check_outbound_boundary.py` (in `.github/workflows/specs.yml`) SHALL AST-scan `src/arodonata/` (resolving aliases, dotted chains, and `TYPE_CHECKING`) and fail closed on outbound network, SSH, RPC, subprocess, or dynamic-import primitives (allowing `urllib.parse` and `importlib.resources`) outside `adapters/checkpoint/`, `adapters/ssh/`, and `testing/mock_server.py`.

#### Scenario: SCN-ITEST-050-1 — Outbound boundary gate passes on clean repository with zero baseline violations

- **GIVEN** the repository `src/arodonata/` source tree with allowlisted adapters (`adapters/checkpoint/`, `adapters/ssh/`, and `testing/mock_server.py`)
- **WHEN** `scripts/check_outbound_boundary.py` runs
- **THEN** it SHALL exit `0` with zero forbidden outbound-network or subprocess findings

#### Scenario: SCN-ITEST-050-2 — Smoke-drill self-test proves gate rejects injected outbound primitives and aliases in core

- **GIVEN** synthetic source trees injecting `import socket`, aliased `asyncio` calls, `from http import client`, `import urllib; urllib.request.urlopen(...)`, `loop.create_connection(...)`, `importlib.import_module("socket")`, or `TYPE_CHECKING` outbound imports inside `src/arodonata/core/`
- **WHEN** `scripts/check_outbound_boundary.py` scans those synthetic trees
- **THEN** the gate SHALL exit non-zero with exact file, line, and primitive diagnostics while allowing `urllib.parse` and `importlib.resources`
