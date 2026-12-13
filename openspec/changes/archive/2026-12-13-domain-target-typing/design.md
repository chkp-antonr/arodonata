# Design

## Context

See `proposal.md` for motivation. Current state on `master_v2 @ 7a2d1ea`:

- `normalize_domain_key()` in `core/context.py` is the existing single entry point turning `domain: str | None` into a key (`None`/blank → `"System Data"`).
- Standalone detection exists in two places: `dom_key in (SYSTEM_DOMAIN_SENTINEL, SMC_USER_DOMAIN)` and `cached_dom.uid.startswith("smc:")` in `LoginCoordinator._perform_gated_login_with_tls()`; `build_login_payload()` repeats the name check behind an `omit_domain` flag.
- `_domain_discovery.py` encodes synthesized rows through uid prefixes: `_SYNTHETIC_DOMAIN_PREFIXES = ("smc:", "global:", "domain:")`. Global is detected by `is_global or domain_type == "global" or name == "Global"` in three places.
- `target_resolver.py` branches on `domain_name == "Global"` and substitutes `"Global"` for the system key when resolving a cold cache; `client.py` branches on the system sentinel four times to choose the target IP.
- `build_login_payload()` is not exported from `arodonata` or `arodonata.adapters.checkpoint`.
- The persisted marker of a standalone server is the synthesized row's `uid` (`smc:<mgmt>`). There is no separate server-kind column.

## Goals / Non-Goals

**Goals:**

- One classifier; every other module in scope receives an already-classified target.
- Adding a fifth target kind produces `mypy` errors at every decision point.
- Zero change to stored data and public signatures.

**Non-Goals:**

- Migrating `cpcrud/`, `rulebase/`, topology, search, or MCP modules.
- Adding a server-kind column or changing `DomainInfo`.
- Changing which server a Global session is routed to.

## Decisions

### D1. Two types, not one

```python
class ServerKind(Enum):
    MDS = "mds"
    SMS = "sms"

@dataclass(frozen=True, slots=True)
class SystemData: ...
@dataclass(frozen=True, slots=True)
class GlobalDomain: ...
@dataclass(frozen=True, slots=True)
class Cma:
    name: str
@dataclass(frozen=True, slots=True)
class SmsLocal: ...

DomainTarget = SystemData | GlobalDomain | Cma | SmsLocal
```

"Standalone" is a property of the server; `SmsLocal` is the only customer-facing target such a server has. Modeling standalone as a domain variant alone would keep the collision bug: the name `SMC User` would still decide the branch. `ServerKind` is what disambiguates.

The module lives in `core/domain_target.py` because both `core/services` and `adapters/checkpoint` need it and adapters may import core, not the reverse.

Alternative considered: `Literal` strings or an `Enum` of kinds with a separate name field. Rejected: `Cma` carries data the others do not, and a union of dataclasses gives exhaustive `match` with `assert_never` under `mypy --strict` without runtime cost.

### D2. One classifier, two inputs

- `classify_domain_info(info: DomainInfo) -> DomainTarget` — the only function allowed to read `uid` prefixes, `is_global`, `domain_type`, and reserved names of a cached row.
- `classify_domain_key(dom_key: str, cached: Sequence[DomainInfo] | None) -> DomainTarget` — for a name plus the server's cached domains. Rules, in order: system key → `SystemData`; a cached row with that name → `classify_domain_info(row)`; no cached domains at all and name is `SMC_USER_DOMAIN` → `SmsLocal` (preserves today's cold-start behavior); name `"Global"` → `GlobalDomain`; otherwise `Cma(name)`.
- `server_kind(cached: Sequence[DomainInfo]) -> ServerKind | None` — `SMS` when the synthesized row is present, `MDS` when any server-issued row is present, `None` when nothing is cached.

The "no cached domains" rule is the one place where a name still decides, and it is deliberate: before discovery there is nothing else to go on, and omitting `domain` is the only choice that works on both server kinds for that name. `SCN-SESS-026-2` pins it.

### D3. Where strings stop and targets start

Port and public method signatures keep `str`. Conversion happens once at the top of each entry point in scope, and the target is passed down:

| Module | Change |
|---|---|
| `session_credentials.py` | `build_login_payload(target: DomainTarget, ...)`; `omit_domain` removed; the `domain` field comes from an exhaustive `match` |
| `sessions.py` | `LoginCoordinator` classifies once per login using the cached domains it already reads; the `smc:` prefix check and the sentinel tuple are deleted; cache-key and lock-key construction continue to use the string key |
| `target_resolver.py` | `need_mdss_for_global`, the Global fallback, and the cold-cache substitution branch on the target |
| `client.py` | the four target-IP decisions branch on the target |
| `domain_service.py`, `_domain_discovery.py` | synthesis of the standalone and Global rows stays, but detection of Global/synthetic rows goes through `classify_domain_info()` |

Strings remain the storage and wire format; `storage_key(target, original_key)` is not introduced because existing keys must stay byte-identical for cache compatibility — the original string key is carried alongside the target where a key is needed.

### D4. Guard against regression

`tests/unit/test_architecture_boundaries.py` gains an AST test over the six migrated modules that fails on comparison or membership tests against the reserved literals and on `.startswith("smc:")`, with `core/domain_target.py` as the only exemption. Constructing a row with `name="Global"` or `name=SMC_USER_DOMAIN` is not a comparison and stays allowed.

Exhaustiveness is enforced by `mypy --strict` through `assert_never`; a unit test additionally asserts each `match` site handles all four kinds at runtime, so the guarantee does not depend on a reader trusting the type checker configuration.

### D5. Order of work

Classifier first with its own tests, then one module per task from the leaf (`session_credentials.py`) upward, keeping the suite green after each. The behavior change (`SCN-SESS-026-1`) lands with the `sessions.py` step, where the classification result first differs from the old string logic.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-S1 | A standalone SMS rejects `login` carrying `domain`. | unverified | Owned by `external-assumptions-and-server-profiles` task 3.2 (remains `unverified` after offline pass without standalone SMS lab); this change preserves domainless standalone login behavior |
| EA-D1 | An MDS accepts a customer domain named `SMC User`, and logging in to it requires the `domain` field like any other customer domain. | unverified | Offline verification pass without live MDS domain creation test; left `unverified` (`SCN-SESS-026-1` keeps domainful MDS routing safe either way) |

## Risks / Trade-offs

- [A string comparison is missed and the two representations disagree] → the AST test in D4 covers every module in scope; the standalone journey matrix from `external-assumptions-and-server-profiles` exercises the end-to-end path.
- [Cache keys change by accident and invalidate stored sessions] → keys are built from the original string, never from the target; a test asserts SID-cache and lock keys are unchanged for all four kinds.
- [Tests calling `build_login_payload(dom_key=...)` break] → the function is internal; affected tests are updated in the same task.
- [Half-migrated codebase: scope modules use targets, the rest use strings] → accepted and stated; the boundary is the session layer's entry points, which already own normalization.
- [The collision fix changes behavior for someone relying on domainless login to a CMA named `SMC User`] → that login reached the wrong context; CHANGELOG records it as a fix.

## Migration Plan

Pure code change, no data migration. Rollback is a revert. Legacy cached rows with `uid="smc:<mgmt>"` and the pre-`b1e2819` name (`name=<mgmt_name>`) are classified by `uid`, so they keep working without a cache rebuild.
