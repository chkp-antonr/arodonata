# Spec Delta

## ADDED Requirements

### Requirement: Port-Aware TLS Pin Binding, Canonical Discovery Rate Limits, and Bounded Recovery Paging

**ID**: REQ-TRANS-010\
**Intent**: Ensure non-default management ports honor port-less TLS pins, discovery traffic shares canonical per-IP rate limits, and boundary recovery paging obeys configured ceilings.\
**Non-goals**: Changing explicit `host:port=fingerprint` parsing precedence (`REQ-TRANS-002`) or default pagination page sizes (`REQ-CONFIG-009`).

Port-less entries in `ARODONATA_TLS_FINGERPRINTS` MUST bind to `settings.mgmt_port` rather than hardcoded port `443`. MDS topology discovery MUST acquire rate-limiter slots on the resolved canonical server IP rather than raw hostnames. Boundary-swap duplicate recovery in `api_query()` MUST enforce `max_query_pages` and `max_query_objects` ceilings.

#### Scenario: SCN-TRANS-010-1 — Port-less TLS pin matches non-default mgmt_port and discovery uses resolved IP rate slot

- **GIVEN** a server configured with `mgmt_port=8443`, hostname `"mgmt.example.com"` resolving to `"10.0.0.50"`, and port-less pin `"10.0.0.50=<LEGIT_FP>"`
- **WHEN** the client connects to `"10.0.0.50:8443"` and executes MDS domain discovery
- **THEN** `TrustPolicy` SHALL bind the pin to `"10.0.0.50:8443"` and reject mismatched certificates instead of falling back to TOFU or cross-host pins
- **AND** MDS discovery SHALL acquire its `RateLimiter` slot under canonical `"10.0.0.50"` rather than `"mgmt.example.com"`

#### Scenario: SCN-TRANS-010-2 — Boundary-swap pagination recovery enforces max_query_pages and max_query_objects

- **GIVEN** `max_query_pages=2` and `max_query_objects=5` during `api_query()` pagination across concurrent modifications
- **WHEN** page 2 returns a boundary-swap duplicate UID and triggers a boundary recovery window request
- **THEN** `api_query()` SHALL count the recovery request against `max_query_pages` and check recovered items against `max_query_objects`
- **AND** exceeding either limit SHALL return `ApiQueryResult(success=False, error_code="paging_limit_exceeded")`
