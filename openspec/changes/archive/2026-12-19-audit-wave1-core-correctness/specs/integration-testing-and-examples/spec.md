# Spec Delta: Audit Wave 1 – Session Guard UID-Based Self-Exclusion

## MODIFIED Requirements

### Requirement: Hardened Embedded MCP Example, Atomic Lab Guard Locking, Replay Parity, and CI Supply-Chain Controls

**ID**: REQ-ITEST-027\
**Intent**: Eliminate hardcoded credentials and header-spoofed principals in `examples/12_mcp_embedded.py`, prevent concurrent clobbering of `examples/_session_guard.py`, enforce domain isolation and test-control token strictness in testing doubles, and harden CI workflows.\
**Non-goals**: Changing live lab integration test topology (`REQ-ITEST-011`..`REQ-ITEST-016`).
`examples/12_mcp_embedded.py` SHALL require `ACME_HOST_API_KEY`, verify it in constant time, binding principals to the credential; `examples/_session_guard.py` SHALL write state atomically (`0600`/`0700`, symlink-safe) under locking; replay `show-session`/`show-changes` SHALL enforce domain binding; workflows SHALL use least-privilege permissions, SHA-pinned actions. The guard's discard sweep SHALL exclude its own session by the `show-session`-resolved `uid` on the guard SID, never the raw SID.

#### Scenario: SCN-ITEST-027-1 — Embedded MCP example fails fast without ACME_HOST_API_KEY and lab guard writes atomically under lock

- **GIVEN** `examples/12_mcp_embedded.py` invoked without `ACME_HOST_API_KEY` (or with valid credential mapping) and `examples/_session_guard.py` writing state under concurrent runs
- **WHEN** the example authenticates or `_write_state_file()` / `guarded_session()` executes
- **THEN** `examples/12_mcp_embedded.py` SHALL fail fast without a hardcoded default token, compare bearer tokens with `hmac.compare_digest`, derive principal from the credential rather than `X-Client-ID`, and default `cpcrud=False`
- **AND** `examples/_session_guard.py` SHALL write state atomically (`0700` dir, `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` temp file + `os.replace`), guard concurrent runs with an advisory lock/PID check, and handle `JSONDecodeError` fail-closed
- **AND** `_discard_open_sessions()` SHALL resolve the guard session's own `uid` via `show-session` on the guard SID and exclude that `uid` from discard (fail-safe: when `show-session` cannot resolve the `uid`, it SHALL log a warning and rely on the zero-changes/zero-locks filter rather than comparing `uid` to the raw SID)

#### Scenario: SCN-ITEST-027-2 — Replay emulator show-session/show-changes enforce domain binding and mock_server honors --test-control-token

- **GIVEN** a SID bound to domain `"Branch"` calling `show-session` or `show-changes` for a staged session in `"Corp"`, OR `mock_server` started with `--enable-test-control --test-control-token <tok>`
- **WHEN** the replay endpoint or `/__testing__/*` authorization executes
- **THEN** `resolve_session_by_uid()` and `handle_show_changes()` SHALL reject cross-domain bindings with `generic_err_object_not_found`
- **AND** `_authorize_testing_request()` SHALL require `X-Arodonata-Test-Token` without falling back to `X-chkp-sid` whenever `--test-control-token` is configured (and warn on non-loopback `--enable-test-control` binds)

#### Scenario: SCN-ITEST-027-3 — GitHub Actions workflows enforce least-privilege job permissions, SHA pinning, and locked uv sync

- **GIVEN** `.github/workflows/docs.yml` and `.github/workflows/specs.yml`
- **WHEN** CI workflow permissions, action references, and dependency installation commands are inspected
- **THEN** `docs.yml` SHALL restrict workflow-level permissions to `contents: read` and grant `pages: write` / `id-token: write` only on `deploy`
- **AND** both workflows SHALL pin `uses:` references to full 40-char commit SHAs and pass `--locked` to `uv sync`
