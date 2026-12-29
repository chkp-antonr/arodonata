"""Unit tests for CPCRUD offline template validation (`src/arodonata/cpcrud/validator.py`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.core.errors import ConfigurationError
from arodonata.cpcrud.validator import load_cpcrud_schema, parse_template_input, validate_template


class NeverCalledApi:
    """`ApiPort` double that fails immediately if any network method is called."""

    async def api_call(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("validate() must not perform any network api_call")

    async def api_query(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("validate() must not perform any network api_query")

    async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
        raise AssertionError("validate() must not open a session")

    async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
        raise AssertionError("validate() must not call logout_sid")

    async def close(self, *, logout: bool | None = None) -> None:
        return None


def test_validate_template_valid_single_and_multi_target_yaml_and_dict() -> None:
    """`validate_template` accepts valid single-domain and multi-target templates in dict, YAML, and JSON formats."""
    single_dict: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "on_name_conflict": "update",
        "on_ip_conflict": "reuse",
        "naming_prefixes": {
            "host": "Host_",
            "network": "Net_",
            "address_range": "IPR_",
            "service_tcp": "TCP_",
            "service_udp": "UDP_",
            "service_icmp": "ICMP_",
        },
        "objects": [
            {"type": "host", "name": "web-01", "ipv4-address": "10.10.1.10"},
            {"type": "network", "name": "net-app", "subnet4": "10.10.2.0", "mask-length4": 24},
            {
                "type": "address-range",
                "name": "rng-pool",
                "ipv4-address-first": "10.10.3.10",
                "ipv4-address-last": "10.10.3.20",
            },
            {"type": "dns-domain", "name": ".example.com", "is-sub-domain": True},
        ],
        "services": [
            {"type": "service-tcp", "name": "tcp-8443", "port": "8443"},
            {"type": "service-udp", "name": "udp-5353", "port": 5353},
            {"type": "service-icmp", "name": "icmp-echo", "icmp-type": 8, "icmp-code": 0},
        ],
        "groups": [
            {"type": "group", "name": "grp-web", "members": ["web-01", "net-app"]},
            {"type": "service-group", "name": "svc-grp-web", "members": ["tcp-8443"]},
        ],
        "rules": [
            {
                "type": "access-rule",
                "layer": "Network",
                "name": "Allow Web",
                "position": {"bottom": "App Section"},
                "source": ["grp-web"],
                "destination": ["Any"],
                "service": ["svc-grp-web"],
                "rule_action": "Accept",
                "track": "Log",
            },
            {
                "type": "nat-rule",
                "package": "Standard",
                "position": "bottom",
                "method": "hide",
                "original-source": "grp-web",
                "original-destination": "Any",
                "original-service": "Any",
                "translated-source": "web-01",
                "translated-destination": "Original",
                "translated-service": "Original",
            },
        ],
    }
    assert validate_template(single_dict) == []

    multi_yaml = """
version: 1
targets:
  - mgmt_name: mds1
    domain: Corp
    objects:
      - type: host
        name: h1
        ip-address: 192.0.2.10
  - mgmt_name: mds1
    domain: Corp
    operations:
      - operation: delete
        type: host
        name: old-host
"""
    assert validate_template(multi_yaml) == []


@pytest.mark.spec("SCN-CPCRUD-001-1")
def test_validate_template_offline_errors_and_service_method(tmp_path: Path) -> None:
    """`CPCRUDService.validate` returns structured errors on invalid templates without touching API or DB."""
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    client = ArodonataClient(settings, api=NeverCalledApi())

    invalid_template: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "on_name_conflict": "invalid_policy",
        "objects": [
            {"type": "unknown-object-type", "name": "bad-obj"},
        ],
        "unknown_top_key": True,
    }
    errors = client.cpcrud.validate(invalid_template)
    assert len(errors) >= 2
    assert any("on_name_conflict" in err for err in errors)
    assert any("objects[0]" in err or "unknown_top_key" in err for err in errors)

    # Empty or non-mapping YAML strings return parse errors
    assert client.cpcrud.validate("   ") == ["Template string is empty."]
    assert "Template root must be a mapping/object" in client.cpcrud.validate("- item1\n- item2")[0]
    assert "Failed to parse YAML/JSON template" in client.cpcrud.validate("key: [unclosed")[0]

    # Custom schema_path override works
    custom_schema = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "required": ["custom_required_field"],
        "properties": {"custom_required_field": {"type": "string"}},
        "additionalProperties": False,
    }
    schema_file = tmp_path / "custom_schema.json"
    schema_file.write_text(json.dumps(custom_schema), encoding="utf-8")

    assert client.cpcrud.validate({"custom_required_field": "ok"}, schema_path=schema_file) == []
    custom_errs = client.cpcrud.validate({}, schema_path=schema_file)
    assert len(custom_errs) == 1
    assert "custom_required_field" in custom_errs[0]

    # Missing schema file raises ConfigurationError
    with pytest.raises(ConfigurationError, match="not found"):
        load_cpcrud_schema(tmp_path / "does_not_exist.json")


def test_parse_template_input_rejects_non_dict_or_str() -> None:
    """`parse_template_input` rejects unsupported input types cleanly."""
    parsed, errs = parse_template_input(12345)  # type: ignore[arg-type]
    assert parsed is None
    assert len(errs) == 1
    assert "got int" in errs[0]


def test_validate_template_application_site_in_objects_services_and_operations() -> None:
    """`validate_template` accepts `application-site` in `objects`, `services`, and `operations` and rejects missing `url-list`/`application-signature`."""
    valid_typed_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            {
                "type": "application-site",
                "name": "Site_baidu.com",
                "primary-category": "Custom_Application_Site",
                "url-list": [r"\/baidu\.com", r"\.baidu\.com"],
                "urls-defined-as-regular-expression": True,
                "description": "Baidu regex site",
                "additional-categories": ["Search_Engines"],
            }
        ],
        "services": [
            {
                "type": "application-site",
                "name": "Site_example_svc",
                "primary_category": "Custom_Application_Site",
                "url_list": ["example.org"],
                "urls_defined_as_regular_expression": False,
            }
        ],
    }
    assert validate_template(valid_typed_tpl) == []

    valid_ops_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "operations": [
            {
                "operation": "add",
                "type": "application-site",
                "name": "Site_sig_custom",
                "primary-category": "Custom_Application_Site",
                "application-signature": "http-header:X-Custom",
            },
            {
                "operation": "delete",
                "type": "application-site",
                "name": "Site_old",
            },
        ],
    }
    assert validate_template(valid_ops_tpl) == []

    # R5: action="present" (default) without url-list/application-signature is allowed by static validation
    # so existing application-site objects can be updated (comments/description/color) or checked for presence.
    present_update_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            {
                "type": "application-site",
                "name": "Site_existing",
                "description": "Updated description only",
                "comments": "Updated comments",
            }
        ],
    }
    assert validate_template(present_update_tpl) == []

    # Explicit action="add" without url-list/application-signature is rejected by static validation.
    missing_urls_add_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            {
                "action": "add",
                "type": "application-site",
                "name": "Site_empty",
                "primary-category": "Custom_Application_Site",
            }
        ],
    }
    errs = validate_template(missing_urls_add_tpl)
    assert len(errs) == 1
    assert "objects[0]" in errs[0]
    assert "url-list" in errs[0]


def test_validate_template_incremental_url_list_and_rule_cell_deltas_and_field_change_defaults() -> None:
    """`validate_template` accepts `{"add": ..., "remove": ...}` on `url-list` and all 6 rule list cells, rejecting invalid delta dicts."""
    from arodonata.cpcrud.models import FieldChange

    fc = FieldChange(field="source", old_value=["Any"], new_value=["Host_1"])
    assert fc.added_items == []
    assert fc.removed_items == []

    valid_incremental_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            {
                "operation": "set",
                "type": "application-site",
                "name": "Site__chinacloudapi.cn",
                "url-list": {"add": [r"\.partner\.cn"], "remove": [r"\/chinacloudapi\.cn"]},
            }
        ],
        "services": [
            {
                "operation": "update",
                "type": "application-site",
                "name": "Site_svc",
                "url_list": {"add": ["extra.example.com"]},
            }
        ],
        "rules": [
            {
                "operation": "set",
                "type": "access-rule",
                "layer": "Network",
                "name": "Allow App",
                "source": {"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]},
                "destination": {"add": ["Net_10.2.0.0_16"]},
                "service": {"remove": ["TCP_80"]},
                "install_on": {"add": ["gw-1"]},
            },
            {
                "operation": "set",
                "type": "threat-rule",
                "layer": "Threat Layer",
                "name": "Threat Scope",
                "protected-scope": {"add": ["Net_10.3.0.0_16"], "remove": ["Net_Old"]},
                "install-on": {"remove": ["gw-old"]},
            },
            {
                "operation": "set",
                "type": "https-rule",
                "layer": "HTTPS Layer",
                "name": "HTTPS Inspect",
                "site_category": {"add": ["Finance"], "remove": ["Social Networking"]},
                "site-category": {"add": ["Banking"]},
                "protected_scope": {"add": ["Any"]},
            },
        ],
    }
    assert validate_template(valid_incremental_tpl) == []

    # Empty {} or unknown keys inside {add, remove} must be rejected
    invalid_delta_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            {
                "operation": "set",
                "type": "application-site",
                "name": "Site_bad",
                "url-list": {},
            }
        ],
        "rules": [
            {
                "operation": "set",
                "type": "access-rule",
                "layer": "Network",
                "name": "Bad Rule",
                "source": {"add": ["Host_1"], "bogus": ["x"]},
            }
        ],
    }
    bad_errs = validate_template(invalid_delta_tpl)
    assert len(bad_errs) >= 2
    assert any("objects[0].url-list" in e for e in bad_errs)
    assert any("rules[0].source" in e for e in bad_errs)

    # action="add" on application-site with only remove (and no application-signature) fails semantic validation
    add_only_remove_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            {
                "action": "add",
                "type": "application-site",
                "name": "Site_empty_add",
                "url-list": {"remove": ["old.example.com"]},
            }
        ],
    }
    sem_errs = validate_template(add_only_remove_tpl)
    assert len(sem_errs) == 2
    assert any("requires 'url-list'" in e for e in sem_errs)
    assert any("cannot specify 'remove' in 'url-list'" in e for e in sem_errs)

    # Explicit action="add" on a rule with incremental {add, remove} cell deltas fails semantic validation
    add_rule_delta_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "rules": [
            {
                "operation": "add",
                "type": "access-rule",
                "layer": "Network",
                "name": "Bad Add Rule",
                "source": {"add": ["Host_1"]},
            }
        ],
    }
    rule_sem_errs = validate_template(add_rule_delta_tpl)
    assert len(rule_sem_errs) == 1
    assert "rules[0]" in rule_sem_errs[0]


@pytest.mark.spec("SCN-CPCRUD-014-2", "SCN-CPCRUD-014-3")
def test_schema_empty_list_and_semantic_default_type_and_is_cleanup_rule() -> None:
    """SCN-CPCRUD-014-2/3: Schema rejects empty list cells, infers omitted type, accepts check_where_used, and is_cleanup_rule checks Any/Any/Any."""
    from arodonata.core.models.rulebase import AccessRuleEntry
    from arodonata.cpcrud.differ import DiffSafetyError, compute_rule_diff
    from arodonata.cpcrud.position_helper import is_cleanup_rule

    # 1. Empty list replacement rejected by schema and compute_rule_diff
    empty_src_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "rules": [{"type": "access-rule", "layer": "Network", "name": "R1", "source": []}],
    }
    assert validate_template(empty_src_tpl) != []

    existing_acc = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="ar-1",
        position=1,
        source=["Host_1"],
        install_on=[],
    )
    with pytest.raises(DiffSafetyError, match="empty"):
        compute_rule_diff({"source": []}, existing_acc, rulebase_type="access")

    # install-on incremental delta does NOT coerce unset install-on to 'Any'
    inst_diffs, inst_upd = compute_rule_diff({"install-on": {"add": ["GW1"]}}, existing_acc, rulebase_type="access")
    assert inst_upd["install-on"] == {"add": ["GW1"]}
    assert inst_diffs["install-on"].old_value == []

    # 2. Omitted type in rules/groups still enforces add+delta/remove semantic checks and operation > action precedence
    omitted_type_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "rules": [{"operation": "add", "layer": "Network", "name": "R2", "source": {"add": ["H1"]}}],
        "groups": [{"operation": "add", "name": "G1", "members": {"remove": ["H1"]}}],
    }
    sem_errs = validate_template(omitted_type_tpl)
    assert len(sem_errs) == 2

    # 3. check_where_used is accepted on ObjectOperation
    cwu_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [{"operation": "delete", "type": "host", "name": "H_del", "check_where_used": True}],
    }
    assert validate_template(cwu_tpl) == []

    # 4. is_cleanup_rule returns False when rule named *cleanup* has narrow traffic
    narrow_cleanup = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="ar-narrow",
        name="Pre-cleanup checks",
        position=1,
        source=["Host_1"],
        destination=["Any"],
        service=["Any"],
    )
    assert is_cleanup_rule(narrow_cleanup) is False

    real_cleanup = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="ar-clean",
        name="Cleanup rule",
        position=2,
        source=["Any"],
        destination=["Any"],
        service=["Any"],
    )
    assert is_cleanup_rule(real_cleanup) is True


@pytest.mark.spec("SCN-CPCRUD-018-1")
def test_validate_template_rejects_blank_whitespace_and_duplicate_operation_ids() -> None:
    """DA-005: Blank, whitespace-only, and duplicate explicit operation IDs fail validation."""
    errs_blank = validate_template(
        {"objects": [{"id": "   ", "type": "host", "name": "h1", "ipv4-address": "1.2.3.4"}]}
    )
    assert errs_blank

    errs_dup = validate_template(
        {
            "objects": [
                {"id": "op-1", "type": "host", "name": "h1", "ipv4-address": "1.2.3.4"},
            ],
            "services": [
                {"id": " op-1 ", "type": "service-tcp", "name": "tcp-80", "port": "80"},
            ],
        }
    )
    assert any("duplicate operation id" in e for e in errs_dup)


@pytest.mark.spec("SCN-CPCRUD-024-3")
def test_validate_template_accepts_on_name_conflict_reuse_at_all_levels() -> None:
    """`validate_template` accepts `on_name_conflict='reuse'` at root, conflict_policy, target, and operation levels."""
    root_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "on_name_conflict": "reuse",
        "conflict_policy": {"on_name_conflict": "reuse", "on_ip_conflict": "reuse"},
        "objects": [
            {"type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True, "on_name_conflict": "reuse"},
        ],
        "services": [
            {"type": "service-tcp", "name": "TCP_8443", "port": "8443", "on_name_conflict": "reuse"},
        ],
        "groups": [
            {"type": "group", "name": "AllowedDomains", "members": [".baidu.com"], "on_name_conflict": "reuse"},
        ],
        "rules": [
            {
                "type": "access-rule",
                "layer": "Network",
                "name": "Allow Baidu",
                "source": ["Any"],
                "destination": ["AllowedDomains"],
                "service": ["TCP_8443"],
                "rule_action": "Accept",
                "on_name_conflict": "reuse",
            }
        ],
    }
    assert validate_template(root_tpl) == []

    target_tpl: dict[str, Any] = {
        "version": 1,
        "targets": [
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "on_name_conflict": "reuse",
                "conflict_policy": {"on_name_conflict": "reuse"},
                "operations": [
                    {
                        "operation": "present",
                        "type": "dns-domain",
                        "name": ".baidu.com",
                        "is_sub_domain": True,
                        "on_name_conflict": "reuse",
                    }
                ],
            }
        ],
    }
    assert validate_template(target_tpl) == []

    bad_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "on_name_conflict": "ignore",
        "objects": [{"type": "dns-domain", "name": ".baidu.com", "is_sub_domain": True}],
    }
    bad_errs = validate_template(bad_tpl)
    assert any("on_name_conflict" in err for err in bad_errs)


@pytest.mark.spec("SCN-CPCRUD-028-2")
def test_validate_template_ipv6_objects_icmp6_and_naming_prefixes() -> None:
    """SCN-CPCRUD-028-2: Schema validates IPv6/dual-stack object keys, generic mask_length/ip_address_first/last, and icmp6 prefix keys."""
    tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "naming_prefixes": {
            "icmp6": "ICMP6_",
            "service_icmp6": "ICMP6_",
            "service-icmp6": "ICMP6_",
        },
        "objects": [
            {"type": "host", "name": "h-ds", "ipv4-address": "10.1.0.1", "ipv6-address": "2001:db8::1"},
            {"type": "network", "name": "n6", "subnet6": "2001:db8::", "mask-length6": 64},
            {"type": "network", "name": "n6-gen", "subnet": "2001:db8:1::", "mask-length": 128},
            {
                "type": "address-range",
                "name": "r6",
                "ipv6-address-first": "2001:db8::1",
                "ipv6-address-last": "2001:db8::ff",
            },
            {
                "type": "address-range",
                "name": "r6-gen",
                "ip-address-first": "2001:db8:2::1",
                "ip-address-last": "2001:db8:2::ff",
            },
        ],
        "services": [
            {"type": "service-icmp6", "name": "ICMP6_128_0", "icmp-type": 128, "icmp-code": 0},
        ],
    }
    assert validate_template(tpl) == []

    bad_mask6 = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [{"type": "network", "name": "bad-n6", "subnet6": "2001:db8::", "mask-length6": 129}],
    }
    assert validate_template(bad_mask6)

    bad_mask4_gen = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [{"type": "network", "name": "bad-n4", "subnet4": "10.0.0.0", "mask-length": 64}],
    }
    assert any("exceeds 32" in err for err in validate_template(bad_mask4_gen))


@pytest.mark.spec("SCN-CPCRUD-031-4")
@pytest.mark.asyncio
async def test_validator_planner_bucket_exclusivity_and_group_operation_schema_flags() -> None:
    """SCN-CPCRUD-031-4 (DA-048): Shared bucket exclusivity and GroupOperation ignore_warnings/set_if_exists work end-to-end."""
    from unittest.mock import MagicMock

    from arodonata.core.errors import ValidationError
    from arodonata.cpcrud.planner import Planner
    from arodonata.cpcrud.validator import load_cpcrud_schema

    schema = load_cpcrud_schema()
    assert "RuleListCell" in schema["definitions"]

    grp_tpl = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "groups": [
            {
                "type": "group",
                "name": "G1",
                "members": ["H1"],
                "ignore_warnings": True,
                "set_if_exists": True,
            }
        ],
    }
    assert validate_template(grp_tpl) == []

    mixed_tpl = {
        "version": 1,
        "mgmt_name": "mds1",
        "targets": [{"domain": "Corp"}],
        "objects": [{"type": "host", "name": "H1", "ip-address": "10.0.0.1"}],
    }
    assert validate_template(mixed_tpl)
    planner = Planner(api=MagicMock(), cache=MagicMock(), default_mgmt_name="mds1")
    with pytest.raises(ValidationError, match="combine"):
        await planner.decide(mixed_tpl)


def test_validate_bucket_exclusivity_targets_domains_key_presence_boundary() -> None:
    """DA-026: the exclusivity error fires exactly when both 'targets' and 'domains' keys are present, even with None values."""
    from arodonata.cpcrud.validator import validate_bucket_exclusivity

    exclusivity_err = "<root>: template cannot specify both 'targets' and 'domains'."

    # Both keys present (regardless of values) -> exactly the exclusivity error.
    assert validate_bucket_exclusivity({"targets": None, "domains": None}) == [exclusivity_err]
    assert validate_bucket_exclusivity({"targets": None, "domains": [{"domain": "Corp"}]}) == [exclusivity_err]
    assert validate_bucket_exclusivity({"targets": [{"domain": "Corp"}], "domains": ["Corp"]}) == [exclusivity_err]

    # Only one key present -> no exclusivity error.
    assert validate_bucket_exclusivity({"targets": [{"domain": "Corp"}]}) == []
    assert validate_bucket_exclusivity({"domains": ["Corp"]}) == []
    assert validate_bucket_exclusivity({}) == []


@pytest.mark.spec("SCN-CPCRUD-039-1")
@pytest.mark.asyncio
async def test_unnamed_auto_namable_schema_parity_and_fail_closed_validation() -> None:
    """SCN-CPCRUD-039-1 (DA-009, DA-023): Default schema accepts unnamed auto-namable present/add specs and rejects whitespace/invalid verbs/types."""
    from arodonata import ArodonataClient, ArodonataSettings
    from arodonata.core.errors import ValidationError
    from arodonata.cpcrud.models import Outcome
    from arodonata.testing import FileReplayApiMock

    # 1. Every auto-namable type + alias accepted by schema must validate AND produce a non-empty auto_name in plan()
    unnamed_valid_objects: list[dict[str, Any]] = [
        {"type": "host", "ipv4-address": "10.1.0.1"},
        {"type": "host", "ipv4_address": "10.1.0.2"},
        {"type": "host", "ipv6-address": "2001:db8::1"},
        {"type": "host", "ipv6_address": "2001:db8::2"},
        {"type": "host", "ip-address": "10.1.0.3"},
        {"type": "host", "ip_address": "2001:db8::3"},
        {"type": "network", "subnet4": "10.2.0.0", "mask-length4": 24},
        {"type": "network", "subnet4": "10.2.1.0", "mask_length4": 24},
        {"type": "network", "subnet4": "10.2.2.0", "subnet-mask": "255.255.255.0"},
        {"type": "network", "subnet4": "10.2.3.0", "subnet_mask": "255.255.255.0"},
        {"type": "network", "subnet6": "2001:db8:1::", "mask-length6": 48},
        {"type": "network", "subnet6": "2001:db8:2::", "mask_length6": 48},
        {"type": "network", "subnet": "10.2.4.0", "mask-length": 24},
        {"type": "network", "subnet": "2001:db8:3::", "mask_length": 64},
        {"type": "address-range", "ipv4-address-first": "10.3.0.1", "ipv4-address-last": "10.3.0.9"},
        {"type": "address-range", "ipv4_address_first": "10.3.1.1", "ipv4_address_last": "10.3.1.9"},
        {"type": "address-range", "ipv6-address-first": "2001:db8::10", "ipv6-address-last": "2001:db8::1f"},
        {"type": "address-range", "ipv6_address_first": "2001:db8::20", "ipv6_address_last": "2001:db8::2f"},
        {"type": "address-range", "ip-address-first": "10.3.2.1", "ip-address-last": "10.3.2.9"},
        {"type": "address-range", "ip_address_first": "10.3.3.1", "ip_address_last": "10.3.3.9"},
    ]
    unnamed_valid_services: list[dict[str, Any]] = [
        {"type": "service-tcp", "port": "18443"},
        {"type": "service-udp", "port": 15353},
        {"type": "service-icmp", "icmp-type": 200, "icmp-code": 0},
        {"type": "service-icmp6", "icmp_type": 201, "icmp_code": 0},
        {"operation": "add", "type": "service-tcp", "port": "18444"},
    ]
    parity_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Branch",
        "objects": unnamed_valid_objects,
        "services": unnamed_valid_services,
    }
    assert validate_template(parity_tpl) == []

    api_mock = FileReplayApiMock()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="mock-key")
    async with ArodonataClient(settings=settings, api=api_mock) as client:
        plan = await client.cpcrud.plan(parity_tpl)
        assert len(plan.actions) == len(unnamed_valid_objects) + len(unnamed_valid_services)
        assert all(a.outcome == Outcome.CREATE and bool(a.name.strip()) for a in plan.actions)

        # 2. Unnamed delete/set/update/absent rejected on default CPCRUDService.plan(validate_schema=True)
        for bad_verb in ("delete", "absent", "set", "update"):
            with pytest.raises(ValidationError):
                await client.cpcrud.plan(
                    {
                        "version": 1,
                        "mgmt_name": "mds1",
                        "domain": "Branch",
                        "objects": [{"operation": bad_verb, "type": "host", "ipv4-address": "10.9.0.1"}],
                    }
                )

    # 3. Whitespace-only "name": " " rejected at schema validation time on objects, services, and groups
    for bucket, item in (
        ("objects", {"type": "host", "name": "   ", "ipv4-address": "10.1.1.1"}),
        ("services", {"type": "service-tcp", "name": "\t ", "port": "443"}),
        ("groups", {"type": "group", "name": " ", "members": ["H1"]}),
    ):
        errs = validate_template({"version": 1, "mgmt_name": "mds1", "domain": "Corp", bucket: [item]})
        assert errs, f"Expected whitespace-only name error for {bucket}"

    # 4. Unnamed non-auto-namable entity types and incomplete canonical values fail validation
    invalid_unnamed_cases: list[tuple[str, dict[str, Any]]] = [
        ("objects", {"type": "dns-domain", "is-sub-domain": True}),
        ("objects", {"type": "group", "members": ["H1"]}),
        ("objects", {"type": "application-site", "url-list": ["example.com"]}),
        ("services", {"type": "service-other", "ip-protocol": 47}),
        ("services", {"type": "service-group", "members": ["TCP_443"]}),
        ("objects", {"type": "host", "ipv4-address": "   "}),
        ("objects", {"type": "network", "subnet4": "10.1.0.0"}),
        ("objects", {"type": "address-range", "ipv4-address-first": "10.1.0.1"}),
        ("services", {"type": "service-tcp", "port": "  "}),
        ("services", {"type": "service-icmp", "icmp-code": 0}),
    ]
    for bucket, item in invalid_unnamed_cases:
        errs = validate_template({"version": 1, "mgmt_name": "mds1", "domain": "Corp", bucket: [item]})
        assert errs, f"Expected validation failure for unnamed {bucket}: {item}"


@pytest.mark.spec("SCN-CPCRUD-034-4")
def test_validate_template_rejects_url_list_remove_on_add_and_blank_groups() -> None:
    """SCN-CPCRUD-034-4 (DA-022): `application-site` add-with-remove and whitespace-only `groups` fail schema/semantic validation."""
    add_rm_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            {
                "action": "add",
                "type": "application-site",
                "name": "Site_Contradict",
                "application-signature": "Apps_Web",
                "url-list": {"add": ["dup.example"], "remove": ["dup.example"]},
            }
        ],
    }
    errs = validate_template(add_rm_tpl)
    assert any("cannot specify 'remove' in 'url-list'" in e for e in errs)

    blank_groups_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "objects": [
            {"action": "add", "type": "host", "name": "H_Blank", "ip-address": "10.0.0.5", "groups": ["  "]},
        ],
    }
    errs_grp = validate_template(blank_groups_tpl)
    assert errs_grp and any("groups" in e for e in errs_grp)

    blank_uid_rule_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "rules": [
            {"operation": "set", "type": "access-rule", "layer": "Network", "uid": " ", "comments": "x"},
        ],
    }
    errs_uid = validate_template(blank_uid_rule_tpl)
    assert errs_uid and any("uid" in e for e in errs_uid)

    blank_delta_tpl: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds1",
        "domain": "Corp",
        "groups": [
            {"operation": "set", "name": "G_Blank", "members": {"add": ["Host_1", "   "]}},
        ],
    }
    errs_delta = validate_template(blank_delta_tpl)
    assert errs_delta and any("members" in e for e in errs_delta)
