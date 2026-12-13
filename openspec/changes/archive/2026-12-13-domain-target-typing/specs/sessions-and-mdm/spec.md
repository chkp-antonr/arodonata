# Spec Delta

## MODIFIED Requirements

### Requirement: Standalone SmartCenter (SMS) Domain Synthesis and Domainless Login

**ID**: REQ-SESS-025\
**Intent**: Ensure standalone Check Point Security Management Servers (SMS) synthesize the canonical `"SMC User"` domain without invoking MDS-only `show-global-domain` and authenticate without sending an unsupported `"domain"` payload field.\
**Non-goals**: Altering multi-domain MDS `"domain"` login routing (`REQ-SESS-001`) or MDS `Global` domain synthesis (`REQ-SESS-023`).

When `show-domains` returns an empty object list or an unsupported-command error on a standalone SmartCenter (SMS), `DomainService` SHALL synthesize a single `DomainInfo` row named `SMC_USER_DOMAIN` (`"SMC User"`) with `uid=f"smc:{mgmt_name}"` and skip `show-global-domain`; `login` payloads SHALL omit `"domain"` for `SYSTEM_DOMAIN_KEY`, for that synthesized domain (including legacy cached `uid` `"smc:"` rows), and for `SMC_USER_DOMAIN` when the server has no cached domains.

#### Scenario: SCN-SESS-025-1 — Standalone SMS synthesizes SMC User domain and skips show-global-domain

- **GIVEN** a standalone SmartCenter server whose `show-domains` returns an empty `objects` list or `generic_err_command_not_found`
- **WHEN** `DomainService.get_domains(mgmt_name, include_global=True)` discovers domains
- **THEN** discovery SHALL synthesize one `DomainInfo` row with `name="SMC User"`, `id=f"{mgmt_name}:SMC User"`, `uid=f"smc:{mgmt_name}"`, and `is_global=False`
- **AND** `show-global-domain` SHALL NOT be called

#### Scenario: SCN-SESS-025-2 — Standalone SMS login omits domain for SMC User and legacy smc: cached rows

- **GIVEN** a standalone SmartCenter login targeting `SMC_USER_DOMAIN` (`"SMC User"`) or a legacy cached `DomainInfo` with `uid="smc:<mgmt>"`, compared against a regular MDS customer domain (e.g., `"Corp"`)
- **WHEN** `build_login_payload()` and `LoginCoordinator` execute Web API `login`
- **THEN** the `login` payload SHALL omit `"domain"` for `"SMC User"` and legacy `smc:` rows while preserving `"domain": "Corp"` for regular MDS domains

## ADDED Requirements

### Requirement: Domain-Target Classification by Server Kind

**ID**: REQ-SESS-026\
**Intent**: Make routing decisions depend on what a domain is on the server it belongs to, not on its name alone, so a customer domain whose name equals a reserved label is still handled as a customer domain.\
**Non-goals**: Changing public `domain` parameters, `DomainInfo` fields, cache keys, or Global-domain routing (`REQ-SESS-001`, `REQ-SESS-023`).

Every session and routing decision SHALL treat a domain as exactly one of: system context, Global domain, customer domain, or standalone local database. A domain SHALL be the standalone local database only when the server's cached domains contain the synthesized standalone row, or when no domains are cached and the name is `SMC_USER_DOMAIN`. On a server with discovered customer domains, a domain named `SMC User` SHALL be a customer domain.

#### Scenario: SCN-SESS-026-1 — Customer domain named SMC User on an MDS logs in with its domain

- **GIVEN** a multi-domain server whose discovered domains include a customer domain named `SMC User` with a server-issued `uid`
- **WHEN** a session is opened for that domain
- **THEN** the `login` payload SHALL contain `"domain": "SMC User"`

#### Scenario: SCN-SESS-026-2 — Cold cache keeps the standalone default for SMC User

- **GIVEN** a server with no cached domains
- **WHEN** a session is opened for `SMC_USER_DOMAIN`
- **THEN** the `login` payload SHALL omit `"domain"`

#### Scenario: SCN-SESS-026-3 — Discovery and login agree on server kind

- **GIVEN** a server whose discovery synthesized the standalone domain
- **WHEN** domains are listed and sessions are opened for `None`, `"System Data"`, and `"SMC User"`
- **THEN** no `login` SHALL carry `"domain"`
- **AND** no `show-global-domain` call SHALL be made

#### Scenario: SCN-SESS-026-4 — Global and system targets are unchanged on an MDS

- **GIVEN** a multi-domain server with a discovered Global domain
- **WHEN** sessions are opened for `"Global"`, `"System Data"`, and a regular customer domain
- **THEN** `login` SHALL carry `"domain": "Global"` routed to the server reported by `show-global-domain`, no `domain` for the system context, and the customer domain name respectively
