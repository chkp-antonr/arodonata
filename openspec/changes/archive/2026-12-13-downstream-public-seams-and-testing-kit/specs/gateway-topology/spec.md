# Spec Delta

## ADDED Requirements

### Requirement: Optional Internal Supernet Prefix-Length Filtering on find_affected_gateways

**ID**: REQ-TOPO-036\
**Intent**: Allow downstream topology predictors (such as `FPCR_v2`) to suppress overly broad internal IPv4 supernets during `find_affected_gateways()` without shallow-copying private `client._topology_service` or monkey-patching `_cache`.\
**Non-goals**: Changing default `find_affected_gateways()` behavior when `min_internal_prefix_len` is `None` (`REQ-TOPO-007`) or introducing redundant overlapping boolean flags such as `static_only`.

`ArodonataClient.find_affected_gateways()` and `TopologyService.find_affected_gateways()` SHALL accept an optional keyword-only `min_internal_prefix_len: int | None = None` (`0..32`, rejecting `bool` or out-of-range values with `ValidationError`). When set, internal IPv4 entries broader than `min_internal_prefix_len` SHALL be excluded prior to matching while `external` (`0.0.0.0/0`), non-internal zones, and IPv6 entries SHALL remain preserved.

#### Scenario: SCN-TOPO-036-1 — min_internal_prefix_len filters broad internal IPv4 supernets while preserving external 0.0.0.0/0 and specific internal subnets

- **GIVEN** a gateway with a broad internal IPv4 CIDR (`10.0.0.0/8`), a broad internal IPv4 range (`10.0.0.0-10.255.255.255`), a specific internal IPv4 subnet (`10.20.30.0/24`), and an external default entry (`0.0.0.0/0`, `topology_zone="external"`)
- **WHEN** a caller invokes `client.find_affected_gateways(..., source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False, include_policy_inferred=False, min_internal_prefix_len=16)`
- **THEN** both the `10.0.0.0/8` CIDR and the `10.0.0.0-10.255.255.255` range SHALL be excluded based on address span while `10.20.30.0/24` and `external` `0.0.0.0/0` SHALL remain eligible
- **AND** calling `find_affected_gateways()` with `min_internal_prefix_len=None` (default) SHALL preserve prior behavior unchanged

#### Scenario: SCN-TOPO-036-2 — Invalid min_internal_prefix_len values fail closed with ValidationError

- **WHEN** a caller passes `min_internal_prefix_len=-1`, `min_internal_prefix_len=33`, or a boolean (`True`/`False`) to `find_affected_gateways()`
- **THEN** the call SHALL raise `ValidationError` fail-closed before reading or matching topology entries
