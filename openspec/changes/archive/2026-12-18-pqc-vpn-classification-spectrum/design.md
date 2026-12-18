# Design

## Context

`populate_pqc_and_https_policy()` in `src/arodonata/testing/_dataset_pqc_policy.py` (377 LOC, cap 650 via `MAX_MODULE_LOC`, ADR-017 Option 3 AST import boundary) generates, per PQC-active domain (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`): 3 trusted CAs, 1 interoperable device, 3 Multiple Key Exchange objects, 1 meshed + 1 star + 1 remote-access VPN community, and an HTTPS inspection layer with 2 rules. `populate_heterogeneous_mix()` runs earlier in `generate_enterprise_raw_dataset()`, so all target gateways (`uid-branch-gw-002/003/004/006`, `uid-perim-dmz-02/04/05`, `uid-dc-pod-vm-gw-03`, `uid-dc-pod-maestro-sg-04`, `uid-part-onearm-03/04`) are already registered in `ctx.gateways_by_domain` when the PQC stage runs. `where-used` collects VPN community references via `iter_vpn_community_refs()` in `_replay_pqc_reads.py`, which only counts `multiple-key-exchanges` refs when `use-multiple-key-exchanges is True` (the stale-MKE gate proven by `SCN-ITEST-059-5`). Dataset version is pinned in `_dataset_common.py` (`DATASET_VERSION`) and asserted in 4 unit test modules.

## Goals / Non-Goals

**Goals:**

- 7 deterministic, strictly additive VPN communities covering the full downstream PQC VPN classification spectrum: quantum-safe ready (4 meshed), QSKE-disabled (1 star), R82 Kyber-draft (1 star), unused-legacy with retained hygiene blockers (1 meshed).
- Fail-closed lookup helpers `_find_domain_gateway(...)` / `_find_domain_mke(...)` raising `KeyError` on missing UIDs; refs built through the existing `_summary_ref(...)` fixture shape.
- Manifest totals `total_vpn_communities_meshed=9`, `total_vpn_communities_star=6`, `total_vpn_communities_remote_access=4`; `DATASET_VERSION` `"1.5.5"`; all other fixture counts byte-for-byte unchanged.
- Spec sync (`SCN-ITEST-059-6`, version bumps in `REQ-ITEST-059/061/064`), test sync (`SCN-ITEST-059-5` where-used update + new `SCN-ITEST-059-6` test + 4 version pins), docs sync + deterministic NotebookLM/plugin reference rebuild.

**Non-Goals:**

- No production SDK changes (`src/arodonata/adapters/`, `core/`, `rulebase/`, `client/`, `mcp/`, `reports/`), no `_replay_pqc_reads.py`, no `_dataset_logs.py`.
- No consumer-side gateway readiness tiers encoded into dataset objects; classification stays a downstream consumer concern.
- No modification of the 12 existing VPN communities, 3 MKE objects per domain, interoperable devices, CAs, HTTPS layers/rules, gateway objects, or log fixtures.
- No optional 8th dangling-reference community (keeps base dataset referential integrity 100% clean).
- No `pyproject.toml` version bump, no `CHANGELOG.md` edit, no tags, no PyPI publish, no ADR, no new `EA-*`.

## Decisions

- **Fail-closed UID lookups**: `_find_domain_gateway(ctx, dom, uid)` scans `ctx.gateways_by_domain[dom]` and raises `KeyError` when the UID is absent; `_find_domain_mke(ctx, dom, uid)` scans `ctx.multiple_key_exchanges_by_domain[dom]` identically. Rationale: generator bugs must surface as hard build failures (fail-closed) rather than silently emitting dangling references, protecting the 100% referential-integrity invariant.
- **Explicit additive block after the per-domain loop**: the 7 communities are appended in a dedicated block keyed by explicit `(domain, gateway-uid)` tuples, reusing `_summary_ref(...)` for member and MKE refs so fixture shape mirrors the existing communities exactly. Rationale: zero risk of perturbing the existing per-domain loop output (byte-for-byte stability of the 12 original communities).
- **Empty-gateways unused-legacy case**: `VPN_Meshed_DC_Pod_Unused_Legacy` carries an explicit `"gateways": []` (distinct from an omitted key) with 3DES/SHA1/DH-group-2 and `"prefer ikev2 but support ikev1"`, exercising downstream unused-community and hygiene-blocker detection without referencing any gateway.
- **QSKE-disabled and Kyber-draft key shapes**: `VPN_Star_Perimeter_QSKE_Off` sets `use-multiple-key-exchanges: false` and omits the `multiple-key-exchanges` key entirely; `VPN_Star_Branch_Kyber_Draft` omits both `use-multiple-key-exchanges` and `multiple-key-exchanges` (R82 draft posture with no MKE configured). This keeps the `where-used` stale-MKE gate (`use-multiple-key-exchanges is True`) intact for `uid-mke-<dom>-pqc1024` on even domains.
- **Spec delta as MODIFIED requirements**: `REQ-ITEST-059` is restated whole with the new `SCN-ITEST-059-6` scenario and `v1.5.5` references; `REQ-ITEST-061` and `REQ-ITEST-064` are restated with version references updated only. Scenario titles keep their existing `SCN-ITEST-059-x` identifiers so `check_spec_traceability.py` mappings stay stable.
- **Docs**: both guides move to `v1.5.5` and note 19 VPN communities (12 original + 7 spectrum) covering the PQC classification spectrum; `build_notebooklm_docs.py` regenerates `docs-notebooklm/*` and syncs plugin references deterministically.

## External Assumptions

Standard Check Point VPN community fields exercised by the new fixtures are already registered; no new `EA-*` entries are triggered.

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-041 | `vpn-community-meshed` exposes `gateways`, `encryption-method`, `encryption-suite`, `ike-phase-1`/`ike-phase-2`, and `tunnel-granularity` fields on R82.20. | Accepted | Existing meshed fixtures + `SCN-ITEST-059-1..5` tests |
| EA-042 | `vpn-community-star` exposes `center-gateways`, `satellite-gateways`, and `ike-phase-1` with optional `multiple-key-exchanges`. | Accepted | Existing star fixtures + `SCN-ITEST-059-5` stale-MKE test |
| EA-048 | `multiple-key-exchanges` objects carry `key-exchange-methods` / `additional-key-exchange-1-methods` (ML-KEM postures). | Accepted | Existing MKE fixtures + `SCN-ITEST-059-2` filter test |
| EA-049 | `use-multiple-key-exchanges` may be absent while `multiple-key-exchanges` is present (stale ref); consumers must gate on the boolean. | Accepted | `SCN-ITEST-059-5` even-domain star fixtures |

## Red-Zone Threat Model

Not applicable – offline deterministic fixture generation only; no auth, secrets, TLS, SSRF, RBAC, or gateway execution paths are touched.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | `_find_domain_gateway` / `_find_domain_mke` raise `KeyError` on missing UIDs (build fails loudly); singular lookups 404 on miss; empty `gateways: []` is explicit, never an omitted key. |
| Trust / Secret / Auth Boundary | No secrets, SIDs, or credentials in any fixture; comments are static English strings; no new imports beyond stdlib typing. |
| Concurrency / Cleanup / Idempotency | Pure deterministic dict/list appends under `DEFAULT_SEED`; regeneration is idempotent (verified zero-diff re-run); no locks, no shared mutable state beyond `ctx`. |
| Real Seam Verification | `FileReplayApiMock(enforce_api_contract=True)` on `v2.2` + `CheckPointReplayHttpServer` HTTPS seam (new `SCN-ITEST-059-6` test), plus byte-for-byte fixture regeneration diff. |
| ADR Trigger | Not required (additive fixture data within existing `EA-041/042/048/049` coverage; ADR-017 import boundary untouched). |

## Risks / Trade-offs

- **Manifest churn risk**: adding communities changes only the three VPN totals; regeneration diff is asserted to touch `manifest.json` plus 4 domains x `{meshed,star}` fixtures only – any other diff fails the change.
- **Stale-MKE gate regression**: new communities must never set `use-multiple-key-exchanges: true` on a community whose MKE must stay stale for `SCN-ITEST-059-5`; the updated test asserts both directions (meshed PQC_Ready references `uid-mke-<dom>-pqc1024`, star hub does not).
- **LOC budget**: additive block must keep `_dataset_pqc_policy.py` <= 600 LOC (well under `MAX_MODULE_LOC = 650`); enforced by `test_wave6_testing_decomposition.py`.
