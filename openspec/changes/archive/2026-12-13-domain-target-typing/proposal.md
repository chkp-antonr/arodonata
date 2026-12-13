# Proposal

## Why

Session and domain-routing code decides how to talk to a Check Point server by comparing bare strings: `"System Data"`, `"SMC User"`, `"Global"`, and `uid.startswith("smc:")`. There are 186 such comparisons across about 45 modules, and the type checker cannot tell when a new kind of target is left unhandled. The standalone SMS fix (`b1e2819`) had to touch four modules and left two independent ways of detecting a standalone server plus a boolean `omit_domain` flag that duplicates a check one call deeper. The sentinels are also in-band: on a real MDSM, a customer domain literally named `SMC User` is logged in without its `domain` field, which authenticates against the wrong context.

## What Changes

- Introduce a closed set of domain-target kinds (system context, Global domain, customer domain, standalone local database) and a server kind (multi-domain or standalone) in `core`, with one function that classifies a domain name or cached `DomainInfo` into a target.
- Rewrite login payload construction, session acquisition, target IP resolution, and domain discovery in the session layer to branch on the target kind with exhaustive matching, so `mypy --strict` reports any unhandled kind.
- Remove the `omit_domain` flag and the second standalone-detection path; both are subsumed by the classifier.
- Fix the in-band collision: on a multi-domain server, a customer domain named `SMC User` is treated as a regular domain and its `login` carries `domain`.
- Add an architecture test that forbids new sentinel-string comparisons in the migrated modules.
- No change to the public facade (`domain: str | None` parameters), to `DomainInfo` fields, to cache keys, or to the database schema.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `sessions-and-mdm`: Modify `REQ-SESS-025` (domainless login applies to the synthesized standalone domain, not to any domain that happens to be named `SMC User`); add `REQ-SESS-026` (domain-target classification by server kind, including the name-collision case).

## Impact

- **Code**: new `src/arodonata/core/domain_target.py`; `src/arodonata/adapters/checkpoint/session_credentials.py`, `sessions.py`, `target_resolver.py`, `client.py`; `src/arodonata/core/services/domain_service.py`, `_domain_discovery.py`. About 60 of the 186 sentinel comparisons.
- **Not touched**: `cpcrud/`, `rulebase/`, `core/services/topology/`, `core/services/search/`, `mcp/` — there `"Global"` mostly labels data ownership rather than routing; left for a later change if the pattern proves itself.
- **Tests**: `tests/unit/test_sessions.py`, `test_domain_service.py`, `test_architecture_boundaries.py`; new classifier tests.
- **Public API**: unchanged. `SMC_USER_DOMAIN`, `SYSTEM_DOMAIN_KEY`, and `SYSTEM_DOMAIN_SENTINEL` remain exported.
- **Dependencies**: none added.
- **External assumptions**: `EA-S1` (standalone SMS rejects `domain` on `login`), owned by `external-assumptions-and-server-profiles`.
- **Relationship to other changes**: best applied after `external-assumptions-and-server-profiles`, whose standalone profile and journey matrix serve as the regression net; not a hard dependency.
