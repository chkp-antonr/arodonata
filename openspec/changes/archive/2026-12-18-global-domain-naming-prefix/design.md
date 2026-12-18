# Design

## Context

See proposal.md - Why section for motivation. Current `NamingPrefixes` class in `src/arodonata/core/config.py` provides static prefixes (`host="Host_"`, `network="Net_"`, etc.) without domain awareness. The CPCRUD planner (`src/arodonata/cpcrud/planner.py`) and expression parsers (`src/arodonata/cpcrud/expressions.py`) apply these prefixes uniformly across all domains. Customers need domain-specific prefixes for the `Global` domain to distinguish Global objects from local domain objects.

## Goals / Non-Goals

**Goals:**

- Add **optional** `global_object_prefix` field to `NamingPrefixes` (single prefix for all objects, default `None` = disabled)
- Extend environment variable resolution to support `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX`
- Modify CPCRUD planner to detect `Global` domain and prepend prefix to all auto-generated names
- Ensure **zero breaking changes**: existing configurations work without modification; feature is opt-in only

**Non-Goals:**

- Dynamic domain discovery or automatic prefix generation for arbitrary domains
- Changing read-only protection logic for inherited Global entities (covered by REQ-CPCRUD-025)
- Modifying shorthand expression parsing logic beyond prefix selection

## Decisions

### Decision 1: Add single optional global_object_prefix field to NamingPrefixes

**Approach**: Extend `NamingPrefixes` Pydantic model with **one optional** field `global_object_prefix: str | None = None`. When set (e.g., `"g_"`), this prefix is prepended to **all** auto-generated object names in the `Global` domain (hosts, networks, ranges, groups, services, etc.). When `None` (default), no prefix is added.

**Rationale**:

- **Single simple field** — one env var, one config option, much easier to understand
- Applies to **all object types** uniformly (hosts, networks, ranges, groups, services)
- Optional field makes the feature **opt-in** — no behavior change unless user explicitly configures
- Avoids complexity of per-type prefixes (`global_host`, `global_network`, etc.)
- Backward compatible: `None` default means zero changes for existing users

**Alternatives Considered**:

- Domain-to-prefix mapping dictionary: Rejected because it would require runtime lookups and complicate schema validation
- Dynamic prefix generation based on domain name: Rejected because it would be unpredictable and hard to configure

### Decision 2: Environment variable naming convention

**Approach**: Use `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` (single env var for all object types). When set to e.g. `"g_"`, all auto-generated names in Global domain are prefixed with `g_` (e.g., `g_Host_1.1.1.1`, `g_Net_10.1.1.0_24`, `g_grpMyGroup`).

**Rationale**:

- **Single variable** — simple, clear, easy to remember
- Consistent with existing `ARODONATA_CPCRUD_*` naming pattern
- `GLOBAL_OBJECT_PREFIX` clearly indicates scope (all objects in Global domain)
- No need for per-type variables (`HOST_PREFIX`, `NETWORK_PREFIX`, etc.)

### Decision 3: Domain detection in planner

**Approach**: In `Planner.decide()`, check if `domain_name` resolves to `Global` using `classify_domain_key()`. When `Global` is detected, create a domain-aware `NamingPrefixes` instance by merging base prefixes with domain-specific overrides.

**Rationale**:

- Reuses existing `classify_domain_key()` from ADR-003 for consistent domain classification
- Minimal code changes: only planner needs modification
- Domain-aware prefixes are computed once per domain section, not per object

**Alternatives Considered**:

- Pass `domain_name` to every `format_*()` call: Rejected because it would require changing all call sites and complicate the API
- Apply domain prefixes in expression parsers: Rejected because parsers don't know the target domain and would need domain context threaded through

### Decision 4: Opt-in behavior and fallback

**Approach**: When domain-specific prefixes are not configured (e.g., `global_host is None`, which is the **default**), fall back to the default prefix (e.g., `host`). This ensures **zero behavior change** unless the user explicitly opts in by setting `global_*` fields or environment variables.

**Rationale**:

- **Zero breaking changes**: existing users see no difference until they explicitly enable the feature
- Domain-specific prefixes are **opt-in only**, not mandatory
- Clear upgrade path: users can add `global_*` fields when needed
- Feature can be disabled per-deployment by not setting the fields

## External Assumptions

None – this change relies on no Check Point server behavior.

## Red-Zone Threat Model

Not applicable - this change does not touch auth, secrets, TLS, SSRF, RBAC, or gateway execution.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | When domain-specific prefix fields are `None` or missing, fall back to default prefixes. When `domain_name` is blank or invalid, `classify_domain_key()` raises `ValidationError` (existing behavior). |
| Trust / Secret / Auth Boundary | No secrets, SIDs, or credentials involved. Domain detection uses existing `classify_domain_key()` which is already tested and trusted. |
| Concurrency / Cleanup / Idempotency | No shared mutable state introduced. Domain-aware prefix computation is pure and side-effect-free. |
| Real Seam Verification | Unit tests for `NamingPrefixes` field resolution, integration tests for planner with `Global` domain templates, and property tests for prefix fallback behavior. |
| ADR Trigger | Not required - this is a pure naming convention feature with no public contract changes or architectural decisions. |

## Risks / Trade-offs

**Risk**: Users may not understand when domain-specific prefixes apply (Global vs. local domains).
**Mitigation**: Clear documentation and scenario-based tests demonstrating the behavior.

**Risk**: Adding many optional fields to `NamingPrefixes` may complicate the model.
**Mitigation**: Fields are optional and default to `None`, so existing code is unaffected. Model remains backward-compatible.

**Risk**: Future domains (beyond `Global`) may need similar treatment.
**Mitigation**: Design is extensible: add new `domain_<name>` fields following the same pattern. Current implementation focuses on `Global` as the immediate customer need.
