# Spec Delta

## ADDED Requirements

### Requirement: Replay Application-Site Group Parity and Documentation-to-Code Synchronization

**ID**: REQ-ITEST-026\
**Intent**: Ensure the replay emulator mirrors Check Point application-site group/category semantics and prevent governance/capability doc drift.\
**Non-goals**: Rewriting historical archived proposals or introducing new MkDocs theme plugins.

`FileReplayApiMock` SHALL enforce name conflicts, `where-used`, deletion referential integrity, unused-object detection, and parent `groups` membership for `application-site-group` and `application-site-category`, and repository documentation SHALL remain synchronized with the shipped database table count, MCP tool count, and security middleware names.

#### Scenario: SCN-ITEST-026-1 — Replay emulator enforces name conflicts, where-used, deletion references, unused cleanup, and parent group membership for application-site groups and categories

- **GIVEN** a `FileReplayApiMock` containing an `application-site`, `application-site-category`, and `application-site-group`
- **WHEN** `add-application-site-group(set-if-exists=True)`, `add-application-site(groups=[...])`, `where-used`, `delete-application-site`, or `delete-unused-objects` is invoked
- **THEN** duplicate names and `set-if-exists` conflicts SHALL be detected across `application-site-group` and `application-site-category`
- **AND** `where-used`, deletion blocking, unused filtering, and parent `groups` resolution SHALL recognize `application-site-group` memberships

#### Scenario: SCN-ITEST-026-2 — Documentation table counts, MCP tool counts, and security docstrings stay synchronized with shipped code

- **GIVEN** the repository's 18 `arodonata_*` tables, 20 MCP tools (`15` core + `5` CPCRUD), and `MCPBearerAuthMiddleware` implementation
- **WHEN** documentation, governance files, and doc-parity tests are evaluated
- **THEN** `docs/CAPABILITIES.md`, `docs/architecture/database-schema.md`, `README.md`, `AGENTS.md`, and generated `docs-notebooklm/*` bundles SHALL match the shipped table count, tool count, CI gates, and middleware symbols with zero drift
