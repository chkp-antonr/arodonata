# Spec Delta

## ADDED Requirements

### Requirement: Replay Mock Cross-Domain run-script Ownership Enforcement and CPMI Virtual Switch Fixture

**ID**: REQ-ITEST-051\
**Intent**: Prevent offline replay tests from masking cross-domain `run-script` domain-ownership bugs or CPMI `show-generic-objects` Virtual Switch misclassifications.\
**Non-goals**: Rejecting synthetic unit-test target names that do not exist in any domain's gateway/server inventory.

`FileReplayApiMock` `run-script` handling SHALL reject target UIDs or names owned by another domain's gateway/server inventory and absent from the request domain with HTTP 404 `generic_err_object_not_found`, while leaving synthetic ad-hoc targets unaffected. The enterprise raw replay dataset SHALL include the realistic CPMI `show-generic-objects` `vsw207` shape (`isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, `ipaddr=""`, absent `network-security-blades`).

#### Scenario: SCN-ITEST-051-1 — FileReplayApiMock rejects cross-domain run-script targets with HTTP 404 while allowing ad-hoc synthetic targets

- **GIVEN** a `FileReplayApiMock` holding a physical VSX chassis/member in `DC_Spine` and Virtual Systems in `DB_Seg` alongside an ad-hoc synthetic target name absent from all domains
- **WHEN** `run-script` executes against the `DC_Spine` physical target in `DB_Seg` vs `DC_Spine`, or against an unknown synthetic target name
- **THEN** targeting `DC_Spine`'s physical node from `DB_Seg` SHALL fail with HTTP `404` `generic_err_object_not_found` (`Requested object [<ref>] not found`), while targeting it from `DC_Spine` succeeds and unknown synthetic targets remain unaffected

#### Scenario: SCN-ITEST-051-2 — Enterprise raw dataset models CPMI L2 Virtual Switch shape and cross-domain VSX replay passes across repository, inline, and auto modes

- **GIVEN** the generated `tests/fixtures/enterprise_raw_dataset/` containing `dc-pod-vsw207` in CPMI `show-generic-objects` shape and cross-domain `DB_Seg` Virtual Systems hosted on `DC_Spine` `dc-vsx-chassis-01`
- **WHEN** `AssetRefreshService`, `TopologyService.collect_gateway_routes()`, and `GatewayExecutionService.collect_gateway_commands()` run across `repository`, `inline`, and `auto` CPRID modes
- **THEN** `dc-pod-vsw207` SHALL classify as `virtual_switch` (`is_policy_target=False`) and cross-domain `DB_Seg` VSs SHALL succeed over `DC_Spine` CPRID while persisting routes under `DB_Seg`
