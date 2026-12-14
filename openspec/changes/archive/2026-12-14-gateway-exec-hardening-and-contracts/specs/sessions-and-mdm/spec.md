# Spec Delta: sessions-and-mdm

## ADDED Requirements

### Requirement: Defensive Explicit Server IP and Normalized IP-Literal Checks in Target Resolution

**ID**: REQ-SESS-027\
**Intent**: Ensure empty explicit server overrides fail immediately with `ValidationError` before inventory refreshes and normalized IPv4/IPv6 endpoint literals never trigger unnecessary DNS lookups.\
**Non-goals**: Redesigning `target_resolver.py` architecture or altering `PinnedTarget` fields (`REQ-SESS-024`, `REQ-TRANS-016`).

`validate_explicit_server_ip()` in `arodonata.adapters.checkpoint.target_resolver` SHALL reject blank or whitespace-only `explicit_server_ip` with `ValidationError` before invoking `collect_hosts_fn` or `refresh_domain_fn`, and SHALL recognize `endpoint.host` as an IP literal using `_is_ip_literal(endpoint.host) or is_normalized_ip_literal(endpoint.host)` so bracketed, scoped, or IPv4-mapped IP literals bypass DNS resolution.

#### Scenario: SCN-SESS-027-1 — Blank explicit_server_ip fails fast and normalized IP literals skip DNS resolution

- **GIVEN** a call to `validate_explicit_server_ip()` with `explicit_server_ip="   "` or with `endpoint.host` formatted as a normalized IPv6/IPv4-mapped literal (such as `"[::ffff:10.0.0.1]"` or `"fe80::1%eth0"`)
- **WHEN** `validate_explicit_server_ip()` validates inputs and resolves endpoint addresses
- **THEN** blank `explicit_server_ip` SHALL raise `ValidationError` before `collect_hosts_fn` or `refresh_domain_fn` is called
- **AND** normalized IP literals on `endpoint.host` SHALL be treated as IP literals without invoking `_resolve_hostname_ips()`
