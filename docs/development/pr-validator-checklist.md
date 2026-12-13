# Independent PR Validator Checklist

**Status:** Active · **Scope:** Clean-context pre-merge review for Arodonata v2 PRs

Run this checklist in a **clean context** (an independent agent or reviewer who did not author the PR) against `git diff master_v2...HEAD` before squash-merging. Automated gates prove presence and structure; this checklist attacks the *substance* of the change.

## How to Run

1. Read `proposal.md`, `design.md` (including `External Assumptions` and `Adversarial Checklist`), and the diff without reading author chat history.
2. Probe every axis below. Any concrete defect blocks merge; document verified findings with file and line numbers.

## 5 Review Axes

### 1. Secret & SID Hygiene

- Can any SID, password, API key, SSH passphrase, or bearer token leak into `str()`, `repr()`, `arlogi` logs (`%s` or `exc_info=True`), OTel span attributes, or raised error messages?
- Did the PR add a new model or config field carrying a secret without registering it in `tests/property/test_secret_canary.py`?
- Automated gate: `uv run pytest tests/property/test_secret_canary.py` and `tests/conftest.py` `sid_leak_guard`.

### 2. Injection, Auth, TLS & Allow-Lists

- Are CLI/SSH/CPRID snippets, script tokens, VSX names, or filter inputs validated against strict allow-lists and shell-escaped before reaching a gateway?
- Does any new endpoint, MCP tool, or transport path weaken TLS hostname/pinning verification, bypass `AuthProvider` / RBAC scope, or trust raw user-supplied domain/target strings instead of `DomainTarget`?

### 3. Fail-Open & `CancelledError` Safety

- What happens on empty `{}` / `""` / `None` server payloads, HTTP 4xx/5xx, partial pagination, or `asyncio.CancelledError` mid-operation?
- Does every error path fail closed without leaving dangling locks, half-registered SIDs, or swallowed cancellations inside `except Exception` / `shielded_best_effort`?

### 4. Real Seam Verification & `EA-*` Honesty

- Are new Check Point server assumptions registered in `openspec/external-assumptions.yaml` with honest status (`schema-verified`, `live-verified`, or `unverified` tied to a task)?
- Do tests exercise `FileReplayApiMock` profiles or `ContractCheckingApiPort` rather than unratified hand-written `api_call` fakes?
- Automated gates: `uv run python scripts/check_external_assumptions.py` and `scripts/check_api_contract_doubles.py`.

### 5. Class Invariants, Concurrency & ADR Discipline

- Does the PR preserve every `INV-*` and `forbidden_imports` boundary in `openspec/contracts/*.yaml`?
- Are locks, rate-limit gates (`LoginGate`), and cleanup calls (`discard`, `logout`, double-close) safe under concurrent callers and retries (no backoff sleeps holding a lock, no resend after `request_sent=True`)?
- If the change alters a public contract/isolation boundary, rejects a simpler option, is expensive to roll back, or reverses a prior ADR, was `docs/adr/ADR-NNN-*.md` created/updated?
- Automated gate: `uv run python scripts/check_contracts.py`.
