# Spec Delta

## MODIFIED Requirements

### Requirement: ElasticXL Platform, Virtual Switch and Log Server Roles, CPVersion Normalization, and `vs_slot_obj` Linking

**ID**: REQ-CACHE-029\
**Intent**: Align asset role/platform classification, nested MDS version parsing, and cross-domain VSX slot linking with observed R81.20–R82.20 Check Point API payloads.\
**Non-goals**: Live gateway SSH/CPRID route collection target selection (`REQ-TOPO-033`).

`Asset` classification SHALL map `hardware="ElasticXL"` to `elasticxl`, Domain Log Servers (`logging-and-status=True`, `network-policy-management=False`) to `log_server`, unwrap `CPVersion` dicts, correlate `vs_slot_obj` across domains, and classify empty-IP `CpmiVsClusterNetobj`/`CpmiVsNetobj` payloads (`ipv4/ipv6-address`, `ipaddr/6`) with `isBridge=True` or `firewall="NOT_MINUS_INSTALLED"` and no active blades as `virtual_switch` (keeping Bridge VS and stubs as `virtual_system`).

#### Scenario: SCN-CACHE-029-1 — ElasticXL Platform, Domain Log Server Role, and CPVersion Dict Extraction

- **GIVEN** raw Check Point responses containing an ElasticXL gateway (`hardware="ElasticXL"`), a Domain Log Server (`logging-and-status=True`, `secondary=True`, `network-policy-management=False`), and an MDS object whose `version` field is a nested `CPVersion` dict (`{"name": "R82.20", "display-name": "R82.20", "type": "CPVersion"}`)
- **WHEN** `Asset.from_cp_dict()` normalizes and classifies those objects
- **THEN** the ElasticXL asset SHALL receive `platform_family="elasticxl"`
- **AND** the Domain Log Server SHALL receive `asset_role="log_server"` (not `"management_server"`), and the MDS `version` SHALL normalize to `"R82.20"`

#### Scenario: SCN-CACHE-029-2 — Virtual Switch Non-Policy-Target Classification

- **GIVEN** a Legacy VSX Virtual Switch (`CpmiVsClusterNetobj` or `CpmiVsNetobj`) with `ipv4-address=None`, `ipv6-address=None`, and empty `network-security-blades={}`
- **WHEN** `Asset` classification runs
- **THEN** the asset SHALL receive `asset_role="virtual_switch"`, `is_policy_target=False`, and `is_execution_target=False`

#### Scenario: SCN-CACHE-029-3 — Cross-Domain `vs_slot_obj` Asset Correlation

- **GIVEN** a cross-domain Virtual System (`CpmiVsClusterNetobj` with `parent_asset_id=None` in `Dom-App`) and a corresponding standalone `vs_slot_obj` asset linked to the parent VSX chassis in `Dom-Core`
- **WHEN** `VSXRelationshipManager.reconcile_cross_domain()` reconciles cached assets across domains for that management server
- **THEN** the cross-domain Virtual System SHALL receive the parent VSX chassis's `parent_uid`, `parent_name`, `parent_id`, and `parent_asset_id`
- **AND** the `vs_slot_obj` stub SHALL remain excluded from `is_policy_target=True`

#### Scenario: SCN-CACHE-029-4 — CPMI show-generic-objects L2 Virtual Switch classification guards Bridge-mode L2 Firewall VS and minimal stubs

- **GIVEN** CPMI `show-generic-objects` payloads for (1) an L2 Virtual Switch (`isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, `ipaddr=""`, absent `network-security-blades`), (2) a Bridge-mode L2 Firewall VS (`isBridge=True` with `firewall="INSTALLED"`, `firewall=True`, unrecognized `firewall`, active `network-security-blades`, or non-empty `ipaddr`), and (3) a minimal L3 VS stub lacking IP, `isBridge`, `firewall`, and `network-security-blades`, plus pre-existing cached VS rows
- **WHEN** `Asset` classification, `VSXRelationshipManager` generic-object merging, or cache read hydration runs
- **THEN** the CPMI L2 Virtual Switch SHALL classify (and reclassify upon generic-object merge or cache read) as `asset_role="virtual_switch"`, `is_policy_target=False`, and `is_execution_target=False`
- **AND** both the Bridge-mode L2 Firewall VS (including unrecognized `firewall` values) and the minimal L3 VS stub SHALL classify as `asset_role="virtual_system"` (`is_policy_target=True`)
