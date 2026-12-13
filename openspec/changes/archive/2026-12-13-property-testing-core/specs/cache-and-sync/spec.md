# Spec Delta

## ADDED Requirements

### Requirement: Lossless and Idempotent Store/Load for All Cached Model Types

**ID**: REQ-CACHE-031\
**Intent**: Guarantee that no caller-settable field of a cached model is dropped or altered by persistence, for any value and for models constructed without `raw_data`.\
**Non-goals**: Changing table schemas, the documented defaulting of `original_domain` to `domain_name`, or naive-UTC timestamp normalization.

For `DomainInfo`, `CPObject`, `CPService`, `Asset`, `GatewayTopologyEntry`, topology annotations and exclusions, and every cached rulebase entry type, storing a model through `CachePort` and loading it back SHALL return a model equal to the original on all caller-settable fields. Storing the loaded model again SHALL produce an identical stored row.

#### Scenario: SCN-CACHE-031-1 — Arbitrary CPObject built without raw_data survives store and load

- **GIVEN** any valid `CPObject` constructed directly with `raw_data={}` and arbitrary `description`, `groups`, `tags`, `members`, and `application-site` fields
- **WHEN** it is stored and loaded back
- **THEN** every caller-settable field SHALL equal the original value

#### Scenario: SCN-CACHE-031-2 — Store/load is idempotent for every cached model type

- **GIVEN** any valid instance of each cached model type
- **WHEN** it is stored, loaded, and stored again
- **THEN** the second stored row SHALL be identical to the first

#### Scenario: SCN-CACHE-031-3 — Limit equals truncation of the unlimited result under an overlay

- **GIVEN** a cache holding objects, services, and assets and an active `WriteSession` overlay with pending adds, edits, and deletes
- **WHEN** a query runs with `limit=n` and again with no limit using the same filters
- **THEN** the limited result SHALL equal the first `n` items of the unlimited result
