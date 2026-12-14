# Design

## Context

See `proposal.md` for motivation and scope across Blocks A, B, and C. This design records the architectural and algorithmic choices for:

1. Extracting `_interval_index.py` and eliminating `O(S * R)` reconciliation bottlenecks and blocking event-loop calls in `reconciler.py` and `route_collection.py`.
2. Implementing a zero-baseline AST outbound-network/subprocess boundary gate (`scripts/check_outbound_boundary.py`) and aligning `LoginGate.acquire()` (`rate_limiter.py`) with `ADR-001` / `INV-LOGIN-001`.
3. Closing all confirmed `/doc-drift` findings and regenerating NotebookLM and plugin reference bundles.

## Goals / Non-Goals

**Goals:**

- Reduce `reconcile_gateway_topology()` Phases 2–4 complexity from `O(S * R)` to `O((S + R) log(S + R) + K log R)` (`K` = total containing matches across queries) with 100% behavioral parity (IPv4 and IPv6 isolation, adjacent CIDR merging, deterministic `other_if_matches[0]` ordering, `same_if_static[:1]`, and `vpn-domain` handling).
- Offload heavy CPU work (`parse_combined_cli_routes_with_status` when `len(raw_stdout) >= 32768` and aggregate gateway Phases 1–3 when `len(topo_entries) >= 256`) onto a **lazy** dedicated 2-worker `ThreadPoolExecutor` (`arodonata-topo`) via `run_in_topology_executor(...)` so single-worker Uvicorn servers remain responsive without starving the loop's default DNS/I/O executor or spawning OS threads at import time.
- Keep `reconciler.py` and `_interval_index.py` under `<= 700 LOC` each.
- Enforce a zero-baseline outbound-network/subprocess AST gate across `src/arodonata/` in CI (`.github/workflows/specs.yml`).
- Release `local_lock` (tracked via explicit `local_held: bool` set immediately inside `asyncio.timeout`) and distributed locks (via `asyncio.shield`) before `await self._sleep(...)` in `LoginGate.acquire()`, splitting `_cooldown_until` from `_next_slot_at` to eliminate starvation/livelock.
- Resolve all 14 confirmed HIGH/MEDIUM and 10 confirmed LOW doc-drift findings, rebuild `docs-notebooklm/*` and plugin references, and confirm `truncated_batches == 0` via `/doc-drift --max-tokens 32768 --no-write`.

**Non-Goals:**

- Altering public `TopologyService` / `ArodonataClient` signatures, `TopologyDiscrepancy` schemas, or `TopologyConfidenceWeights`.
- Rewriting `_is_range_covered_by_intervals` or `_is_cidr_covered_by_entries` public staticmethod wrappers in `scoring.py` / `service.py` (they remain intact for backward compatibility and oracle comparison).
- Modifying `LoginGate.__init__`, `LoginGate.record_cooldown()`, or `RateLimiter`.
- Enforcing `<= 700 LOC` retroactively on unrelated pre-existing modules in `core/services/topology/`.

## Decisions

### 1. Dual-Stack `MergedIntervalIndex` and Static Binary `ContainingIntervalIndex` (`_interval_index.py`)

- **Builder Input Validation**:
  - `GatewayTopologyEntry.model_post_init()` guarantees `ip_first_int <= ip_last_int` and non-`None` integer bounds, whereas SQL storage stores `ip_first_int IS NULL` for IPv6 (`INV-TOPO-003`).
  - Index builders (`from_entries`, `from_grouped_entries`, `from_intervals`) skip entries whose `ip_version not in (4, 6)` and explicitly raise `ValueError` if any interval carries `ip_first_int is None`, `ip_last_int is None`, or `ip_first_int > ip_last_int` so worker threads never fail with cryptic `TypeError` during sorting.
- **`MergedIntervalIndex`**:
  - Stores two independent sorted, non-overlapping, non-adjacent interval arrays – one for `ip_version=4` and one for `ip_version=6` – as `(starts: tuple[int, ...], ends: tuple[int, ...])`.
  - Build (`from_entries` / `from_intervals`): filters by `ip_version` (`4` or `6`), sorts `(ip_first_int, ip_last_int)` pairs in `O(N log N)`, and merges intervals whenever `next_lo <= cur_hi + 1` (so two adjacent `/25` prefixes merge into one `/24`, matching `_is_range_covered_by_intervals` 100%).
  - `covers(ip_version, q_lo, q_hi) -> bool`: if `ip_version not in (4, 6)` or `q_lo > q_hi` or the family bucket is empty, returns `False`; otherwise uses `idx = bisect_right(starts, q_lo) - 1` and returns `idx >= 0 and ends[idx] >= q_hi` in `O(log N)`.
  - `overlaps(ip_version, q_lo, q_hi) -> bool`: if `ip_version not in (4, 6)` or `q_lo > q_hi` or bucket is empty, returns `False`; uses `idx = bisect_right(starts, q_hi) - 1` and returns `idx >= 0 and ends[idx] >= q_lo` in `O(log N)`.
- **`ContainingIntervalIndex`**:
  - Built per `ip_version` (`4` and `6`) via `from_grouped_entries(route_by_if: Mapping[str, Sequence[GatewayTopologyEntry]])`.
  - Iterates `for _, r_list in route_by_if.items(): for entry in r_list:` assigning a monotonic `rank: int` (`0, 1, 2, ...`) to every entry. This preserves the exact traversal order of the original nested loop in `reconciler.py` (`other_if_matches[0].interface_name` and `route_sources`) even when `route_internal` interleaves interfaces differently.
  - Sorts each AF bucket by `(entry.ip_first_int, rank)` into a **static balanced binary interval tree** storing `(lo, hi, rank, entry, max_hi, left, right)`:
    - Every node stores `max_hi = max(node.hi, left.max_hi, right.max_hi)`.
    - Query `query_containing(ip_version, q_lo, q_hi, *, exclude_interface: str | None = None) -> list[GatewayTopologyEntry]` returns `[]` on invalid AF, empty tree, or `q_lo > q_hi`. During traversal, it prunes immediately when `node.max_hi < q_hi` and visits the right child only when `node.lo <= q_lo`. Matches are collected only when `node.lo <= q_lo and q_hi <= node.hi` and `(exclude_interface is None or node.entry.interface_name != exclude_interface)`, then sorted by `rank`.
    - Complexity per query is `O((k + 1) log R)` (overall Phases 2–4 `O((S + R) log(S + R) + K log R)` where `K` is total matches), avoiding linear degradation even when `0.0.0.0/0` or `/8` supernets coexist with thousands of `/24` routes. Tracks `last_query_visits` and `total_visits` counters for deterministic complexity testing.

### 2. Reconciler Phases 2–4 & Lazy Dedicated Executor Offload (`reconciler.py`, `route_collection.py`, `_shared.py`)

- **Phase 2 (`_reconcile_static_against_routes`)**:
  - Precompute `route_idx_by_if: dict[str, MergedIntervalIndex]`, `all_route_idx = MergedIntervalIndex.from_entries(route_internal)` (used strictly when `se.interface_name == "vpn-domain"`), and `containing_idx = ContainingIntervalIndex.from_grouped_entries(route_by_if)`.
  - Preserve the `if se.interface_name != "vpn-domain":` guard around `containing_idx.query_containing(se.ip_version, se.ip_first_int, se.ip_last_int, exclude_interface=se.interface_name)` so `vpn-domain` statics never report `interface_mismatch` instead of `stale_in_topology`.
- **Phase 3 (`_reconcile_routes_against_static`)**:
  - Precompute `static_idx_by_if: dict[str, MergedIntervalIndex]` from `static_by_if` (keeping `static_by_if` so `same_if_static[:1]` in `missing_in_topology` remains identical) and replace `_is_cidr_covered_by_entries(...)` with `static_idx.covers(...)`.
- **Phase 4 (`_reconcile_policy_against_topology`)**:
  - Precompute `effective_idx = MergedIntervalIndex.from_entries(effective_internal)` once per gateway and replace the nested `(ep, ie)` generator with `any(effective_idx.overlaps(ep.ip_version, ep.ip_first_int, ep.ip_last_int) for ep in (*rule.source_intervals, *rule.destination_intervals))`.
- **Lazy Dedicated Executor Offload (`_shared.py`, `reconciler.py`, `route_collection.py`)**:
  - Add `_get_topology_executor()` and `run_in_topology_executor(fn, *args, **kwargs)` in `_shared.py`, lazily creating `ThreadPoolExecutor(max_workers=2, thread_name_prefix="arodonata-topo")` under a `threading.Lock` on first offload (never at module import time) and propagating `contextvars.copy_context().run` through `loop.run_in_executor`. This isolates DNS `loop.getaddrinfo` / default executor callers from heavy topology CPU tasks.
  - Extract pure synchronous batch helper `_reconcile_gateways_routes_batch_sync(...)` in `reconciler.py` that computes Phases 1–3 across all gateways and returns fresh `list[tuple[Asset, list[TopologyDiscrepancy], _PolicyPayload | None]]` structures without mutating caller-owned containers (safe even if the awaiting coroutine is cancelled while the worker thread finishes its slice). Offload the entire batch when aggregate `len(topo_entries) >= 256` (`_RECONCILE_THREAD_THRESHOLD = 256`), catching both single large gateways and thousands of sub-threshold gateways.
  - In `route_collection.py`, offload `parse_combined_cli_routes_with_status(...)` via `await run_in_topology_executor(...)` when `len(raw_stdout) >= 32768` (`_PARSE_ROUTES_THREAD_THRESHOLD = 32768`).
- **Module Size Guard & Performance Verification**:
  - Keep `reconciler.py` and `_interval_index.py` `<= 700 LOC` each (if `reconciler.py` approaches 700 LOC, relocate `_make_discrepancy` and `_reconcile_default_route` into `_interval_index.py` or a private helper).
  - Verify `2,000 x 5,000` reconciliation (`< 0.5s` without coverage; `< 2.5s` when `sys.gettrace()`, Python 3.13 `sys.monitoring.get_tool(sys.monitoring.COVERAGE_ID)`, or `COV_CORE_SOURCE` is active) plus deterministic `ContainingIntervalIndex.total_visits` and `1x`-vs-`4x` sub-quadratic scaling assertions.

### 3. Zero-Baseline Outbound-Network & Subprocess AST Gate (`scripts/check_outbound_boundary.py`)

- **Scanner Rules**:
  - Walk all `.py` files under `src/arodonata/` using `ast.parse` (including `TYPE_CHECKING` blocks; fail closed on `SyntaxError`).
  - Resolve per-file import aliases (`import X as Y`, `from pkg import sub as alias`, relative `from . import ...`) to canonical dotted names before checking.
  - Forbidden module prefixes: `aiohttp`, `httpx`, `requests`, `urllib3`, `socket`, `ssl`, `asyncssh`, `paramiko`, `subprocess`, `smtplib`, `ldap3`, `websockets`, `ftplib`, `telnetlib`, `xmlrpc.client`, `pty`, `multiprocessing`, `urllib.request`, `http.client`, `asyncio.subprocess` (explicitly allowing `urllib.parse` and `importlib.resources`).
  - Forbidden resolved dotted chains / calls: `asyncio.{open_connection,open_unix_connection,start_server,start_unix_server,create_subprocess_exec,create_subprocess_shell}`, `os.{system,popen,posix_spawn,posix_spawnp,exec*,spawn*}`, `ssl.wrap_socket`, `urllib.request.*`, `http.client.*`, `importlib.import_module`, and `__import__`, plus receiver-agnostic `ast.Attribute` calls `create_connection`, `create_unix_connection`, `subprocess_exec`, and `subprocess_shell`.
  - Explicit allowlist (relative to repo root): `src/arodonata/adapters/checkpoint/`, `src/arodonata/adapters/ssh/`, and `src/arodonata/testing/mock_server.py`.
  - Wired into `.github/workflows/specs.yml` inside the `quality` job (`uv run python scripts/check_outbound_boundary.py`), backed by smoke-drill self-tests in `tests/unit/test_check_outbound_boundary.py`.

### 4. `LoginGate.acquire()` Slot-Reserved Lock-Free Cooldown Loop (`rate_limiter.py`)

- Split `LoginGate._next_allowed_at` into two dictionaries:
  - `_cooldown_until: dict[str, float]` – updated solely by `record_cooldown()`.
  - `_next_slot_at: dict[str, float]` – updated solely on slot reservation when `min_login_interval > 0`.
- Replace the acquire flow with an explicit `local_held = False` ownership flag and `reserved_slot: float | None = None`:
  1. Compute `remaining = deadline - self._monotonic()`; if `remaining <= 0`, raise `AuthenticationError`.
  2. Enter `async with asyncio.timeout(remaining): await local_lock.acquire(); local_held = True` (setting `local_held = True` immediately with zero intervening `await`).
  3. Compute `now = self._monotonic()`:
     - On first iteration (`reserved_slot is None`): `slot = max(now, self._cooldown_until[target_ip], self._next_slot_at[target_ip])`. If `slot > deadline`, raise `AuthenticationError` without mutating `_next_slot_at`. Set `reserved_slot = slot`; if `min_login_interval > 0`, set `_next_slot_at[target_ip] = slot + min_login_interval`. If `slot > now`, release `local_lock` (`local_held = False`), `await self._sleep(slot - now)`, and `continue`.
     - On wakeup (`reserved_slot is not None`): re-check `target_wake = max(reserved_slot, self._cooldown_until[target_ip])` (ignoring `_next_slot_at` advances by newer arrivals so reserved waiters never starve/livelock). If `target_wake > now`: if `target_wake > deadline`, raise `AuthenticationError`; update `reserved_slot = target_wake` and bump `_next_slot_at` if needed; release `local_lock` (`local_held = False`), `await self._sleep(target_wake - now)`, and `continue`.
  4. Local-only (`self._lock_port is None`): `yield target_ip; return`.
  5. Distributed (`self._lock_port is not None`): acquire `lock_cm` (`wait_timeout=max(0.01, deadline - self._monotonic())`). Re-check `cooldown_wait = self._cooldown_until[target_ip] - self._monotonic()`: if `cooldown_wait > 0`, release `lock_cm` under `await asyncio.shield(lock_cm.__aexit__(None, None, None))`, validate deadline against `_cooldown_until[target_ip]`, update `reserved_slot` / `_next_slot_at`, release `local_lock` (`local_held = False`), `await self._sleep(cooldown_wait)`, and `continue`. Otherwise yield inside `try / except BaseException / else` shielding `lock_cm.__aexit__` and `return`.
  6. Outer `finally: if local_held: local_lock.release()` guarantees zero lock leaks and zero double-releases.

### 5. Doc-Drift Remediation & Bundle Sync

- Fix all 14 confirmed HIGH/MEDIUM findings (notably documenting real `SshHostKeyPolicy = Literal["known_hosts", "tofu", "strict"]` with default `"known_hosts"` and `ServerIdentityError` vs `TrustStoreError` in `docs/user-guide/gateway-execution.md`, separating `ScriptRepositoryService.run_repository_script` vs `ensure_script`/`delete_script` in `docs/architecture/index.md`, fixing `GatewayTopologyRecord`/`TopologyNetworkExclusionRecord`/`SIDCacheRecord` in `database-schema.md`, moving `owned_sessions` to `SessionScope` in `change-report.md`, and fixing `ADR-010`, `caching-and-sync.md`, `ai-builder-developer-guide.md`, `enterprise-replay-mock-server.md`, `mock-testing-scenarios.md`) plus all 10 confirmed LOW findings and 1-sentence clarifications on `ADR-004` and `07-context-and-overlay.md`.
- Regenerate `docs-notebooklm/*` and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*` via `docs/scripts/build_notebooklm_docs.py`.
- Run a final `/doc-drift --max-tokens 32768 --no-write` check before archiving to confirm `truncated_batches == 0`.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-002 | Non-login `/web_api/<command>` calls must never auto-resend after request bytes leave the socket, while login inside `LoginCoordinator` allows bounded retry alongside cooldown backoff. | policy | `docs/adr/ADR-001-no-resend-after-request-sent.md` |

## Red-Zone Threat Model

- **Assets:** Check Point `LoginGate` serialization state (`local_lock`, distributed lock, `_cooldown_until`, `_next_slot_at`), Management API credentials/SIDs, TLS pinning / `PeerAddressPolicy` enforcement across `src/arodonata/`.
- **Trust Boundaries:** `core` / `client` / `mcp` / `cpcrud` / `reports` <-> outbound transport adapters (`adapters/checkpoint/`, `adapters/ssh/`); concurrent async tasks <-> `LoginGate.acquire()` local & distributed critical sections.
- **Top 2 Abuse Cases:**
  1. **Lock Leak, Double-Release, or Sleeper Starvation in `LoginGate.acquire()`:** Task cancellation or `TimeoutError` during cooldown sleep, `local_lock.acquire()`, or `lock_cm.__aexit__` could leak locks or raise `RuntimeError`, while unreserved wakeups under `min_login_interval > 0` could livelock until timeout. *Mitigation:* Explicit `local_held: bool` set immediately inside `asyncio.timeout`, `asyncio.shield` on distributed `lock_cm.__aexit__`, and separated `_cooldown_until` / `_next_slot_at` slot reservation.
  2. **Hexagonal Outbound Boundary Bypass:** A future module in `core/`, `mcp/`, or `cpcrud/` importing `socket`, `httpx`, `aiohttp`, `subprocess`, or using `importlib.import_module` / aliases could bypass `ApiTransport` SSRF pinning (`PeerAddressPolicy`), SHA-256 TLS verification, or SID redaction. *Mitigation:* Zero-baseline alias-resolving AST gate `scripts/check_outbound_boundary.py` enforced on every PR in `.github/workflows/specs.yml`.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Builders reject `None`/inverted bounds with `ValueError` and skip invalid `ip_version`; `LoginGate.acquire()` raises `AuthenticationError` before mutating `_next_slot_at` when `slot > deadline`; `check_outbound_boundary.py` fails closed on forbidden AST primitives, aliases, `TYPE_CHECKING`, and syntax errors. |
| Trust / Secret / Auth Boundary | Zero changes to SID redaction or TLS verification; `check_outbound_boundary.py` locks outbound sockets/subprocesses strictly to `adapters/checkpoint/`, `adapters/ssh/`, and `testing/mock_server.py`; `gateway-execution.md` corrected to state fail-closed `known_hosts` default and `ServerIdentityError`. |
| Concurrency / Cleanup / Idempotency | `local_held: bool`, `_cooldown_until`/`_next_slot_at` slot reservation, and `asyncio.shield` on `lock_cm.__aexit__` prevent leaks, double-release, and livelock; lazy 2-worker `ThreadPoolExecutor` avoids import-time threads and DNS pool starvation; `_reconcile_gateways_routes_batch_sync` returns fresh containers. |
| Real Seam Verification | Hypothesis property oracles (`test_topology_interval_index.py`) compare directly against `_is_range_covered_by_intervals` and linear `reconciler` oracles; `test_rate_limiter.py` exercises real `asyncio.Lock` + `SqlLockAdapter`/`_TrackingLockPort`; `test_check_outbound_boundary.py` exercises `scripts/check_outbound_boundary.py` on real repo + synthetic AST injections. |
| ADR Trigger | Not required – aligns `LoginGate` with existing ADR-001 (`INV-LOGIN-001`), preserves ADR-009 interval semantics with zero public API changes, and codifies the existing hexagonal outbound boundary in CI. |

## Risks / Trade-offs

- **Lazy dedicated executor cancellation semantics:** Cancelling `await run_in_topology_executor(...)` detaches the caller coroutine immediately, while the Python worker thread completes its current CPU slice cleanly (and cannot corrupt caller state because `_reconcile_gateways_routes_batch_sync` builds fresh return structures). Offload shortens event-loop stalls rather than bypassing the GIL for multi-core throughput.
- **Conservative slot pacing on cancelled reservations:** If a caller reserves `slot` in `_next_slot_at` and is later cancelled before entering the critical section, the next caller may still wait `min_login_interval` once rather than risking livelock starvation.
- **Static interval tree recursion depth:** Balanced midpoint split bounds tree height to `floor(log2(R)) + 1` (`<= 20` frames for `1,000,000` routes), well below Python's recursion limit while avoiding `prefix_max_hi` degradation on `0.0.0.0/0` supernets.
