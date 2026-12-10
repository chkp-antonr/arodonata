# Spec Delta

## ADDED Requirements

### Requirement: HA Multi-MDS Peer Deduplication and Explicit `show-global-domain` Payload Contract

**ID**: REQ-SESS-023\
**Intent**: Prevent duplicate cached domain trees and 70-second Check Point login rate-limit bursts when both HA MDS peers are configured, while upholding the R82.20 `show-global-domain` parameter requirement.\
**Non-goals**: Disabling explicit single-server queries (`mgmt_name=<peer>`) or modifying failover peer probing (`REQ-SESS-001`).

When multiple configured management servers belong to the same MDS HA cluster (sharing `show-mdss` member IPs or identical domain UIDs and `active_ip`), unscoped multi-server operations (`mgmt_name=None`) SHALL deduplicate active domain ownership to each domain's active MDS owner when `ArodonataSettings.deduplicate_ha_mds_domains=True`, log a `WARNING`, and every `show-global-domain` request SHALL include an explicit `name` or `uid` selector rather than `{}`.

#### Scenario: SCN-SESS-023-1 — HA MDS Peer Domain Deduplication Under Unscoped Multi-Server Sync

- **GIVEN** two configured management servers (`mds6a`, `mds6b`) forming one MDS HA cluster whose domains share identical domain UIDs and `active_ip` values
- **WHEN** domain discovery or unscoped multi-server sync (`mgmt_name=None`) runs with `deduplicate_ha_mds_domains=True`
- **THEN** each domain SHALL be assigned once to the server matching its `active_mds_ip` (or deterministic primary fallback) without triggering redundant peer logins for the same domain
- **AND** a `WARNING` message SHALL inform the operator about the deduplicated HA MDS configuration

#### Scenario: SCN-SESS-023-2 — Independent MDS Isolation and Explicit `mgmt_name` Preservation

- **GIVEN** two independent non-HA MDS servers OR an explicit call specifying `mgmt_name="mds6b"`
- **WHEN** discovery or domain-scoped operations execute
- **THEN** independent MDS servers SHALL remain isolated and explicit `mgmt_name` calls SHALL query the requested server directly

#### Scenario: SCN-SESS-023-3 — Non-Empty Selector on `show-global-domain`

- **GIVEN** global domain discovery executing against an MDS or R82.20 server that rejects empty `{}` `show-global-domain` payloads
- **WHEN** `show-global-domain` is dispatched
- **THEN** the payload SHALL always contain an explicit `name` or `uid` selector (such as `{"name": "Global", "details-level": "full"}`)
