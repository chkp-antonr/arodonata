"""Unit tests for global domain object prefix application in the real `CPCRUDService.plan()` seam."""

from __future__ import annotations

from typing import Any

import pytest

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.core.config import NamingPrefixes
from arodonata.core.domain_target import GlobalDomain, classify_domain_key
from arodonata.cpcrud import Outcome
from arodonata.testing import FileReplayApiMock


def _settings() -> ArodonataSettings:
    """Build minimal settings for offline `FileReplayApiMock` planning."""
    return ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="mock-key")


@pytest.mark.spec("SCN-CPCRUD-038-1")
async def test_global_domain_host_auto_name_gets_prefix() -> None:
    """Global domain host without `name` + `global_object_prefix="g_"` plans `add-host` named `g_Host_1.1.1.1`."""
    api_mock = FileReplayApiMock()
    async with ArodonataClient(settings=_settings(), api=api_mock) as client:
        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Global",
            "naming_prefixes": {"global-object-prefix": "g_"},
            "objects": [{"type": "host", "ipv4-address": "1.1.1.1"}],
        }
        plan = await client.cpcrud.plan(template, validate_schema=False)
        assert len(plan.actions) == 1
        action = plan.actions[0]
        assert action.outcome == Outcome.CREATE
        assert action.command == "add-host"
        assert action.name == "g_Host_1.1.1.1"
        assert action.payload["name"] == "g_Host_1.1.1.1"


@pytest.mark.spec("SCN-CPCRUD-038-2")
async def test_local_domain_host_auto_name_has_no_prefix() -> None:
    """Local domain (`Branch`) host without `name` + `global_object_prefix="g_"` plans `Host_1.1.1.1` (no prefix)."""
    api_mock = FileReplayApiMock()
    async with ArodonataClient(settings=_settings(), api=api_mock) as client:
        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Branch",
            "naming_prefixes": {"global-object-prefix": "g_"},
            "objects": [{"type": "host", "ipv4-address": "1.1.1.1"}],
        }
        plan = await client.cpcrud.plan(template, validate_schema=False)
        assert len(plan.actions) == 1
        action = plan.actions[0]
        assert action.outcome == Outcome.CREATE
        assert action.command == "add-host"
        assert action.name == "Host_1.1.1.1"
        assert action.payload["name"] == "Host_1.1.1.1"


@pytest.mark.spec("SCN-CPCRUD-038-3")
async def test_global_domain_without_prefix_uses_default_names() -> None:
    """Global domain with `global_object_prefix=None` plans default `Host_1.1.1.1` / `Net_10.1.1.0_24`."""
    api_mock = FileReplayApiMock()
    async with ArodonataClient(settings=_settings(), api=api_mock) as client:
        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Global",
            "objects": [
                {"type": "host", "ipv4-address": "1.1.1.1"},
                {"type": "network", "subnet4": "10.1.1.0", "mask-length4": 24},
            ],
        }
        plan = await client.cpcrud.plan(template, validate_schema=False)
        assert [a.name for a in plan.actions] == ["Host_1.1.1.1", "Net_10.1.1.0_24"]
        assert all(a.outcome == Outcome.CREATE for a in plan.actions)


@pytest.mark.spec("SCN-CPCRUD-038-4")
async def test_global_domain_prefix_applies_to_network_range_and_service() -> None:
    """Global domain `network`, `address-range`, `service-tcp` auto-names get `g_` prefix; group shorthand via `apply_global_prefix`."""
    api_mock = FileReplayApiMock()
    async with ArodonataClient(settings=_settings(), api=api_mock) as client:
        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Global",
            "on_ip_conflict": "create_new",
            "naming_prefixes": {"global-object-prefix": "g_"},
            "objects": [
                {"type": "network", "subnet4": "10.1.1.0", "mask-length4": 24},
                {"type": "address-range", "ipv4-address-first": "10.1.1.1", "ipv4-address-last": "10.1.1.9"},
            ],
            "services": [{"type": "service-tcp", "port": "8443"}],
        }
        plan = await client.cpcrud.plan(template, validate_schema=False)
        by_command = {a.command: a for a in plan.actions}
        assert by_command["add-network"].outcome == Outcome.CREATE
        assert by_command["add-network"].name == "g_Net_10.1.1.0_24"
        assert by_command["add-address-range"].outcome == Outcome.CREATE
        assert by_command["add-address-range"].name == "g_IPR_10.1.1.1-10.1.1.9"
        assert by_command["add-service-tcp"].outcome == Outcome.CREATE
        assert by_command["add-service-tcp"].name == "g_TCP_8443"

    # Group names are never auto-generated in structured templates (schema requires `name` or `uid`),
    # so group/shorthand prefixes are verified through `NamingPrefixes.apply_global_prefix()`.
    prefixes = NamingPrefixes(global_object_prefix="g_")
    assert prefixes.apply_global_prefix("grpMyGroup") == "g_grpMyGroup"


@pytest.mark.spec("SCN-CPCRUD-038-5")
async def test_global_domain_explicit_name_is_not_prefixed() -> None:
    """Global domain host with explicit `"name": "MyHost"` + `global_object_prefix="g_"` plans `MyHost` (unprefixed)."""
    api_mock = FileReplayApiMock()
    async with ArodonataClient(settings=_settings(), api=api_mock) as client:
        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Global",
            "naming_prefixes": {"global-object-prefix": "g_"},
            "objects": [{"type": "host", "name": "MyHost", "ipv4-address": "1.1.1.1"}],
        }
        plan = await client.cpcrud.plan(template)
        assert len(plan.actions) == 1
        action = plan.actions[0]
        assert action.outcome == Outcome.CREATE
        assert action.name == "MyHost"
        assert action.payload["name"] == "MyHost"


@pytest.mark.spec("SCN-CPCRUD-038-1")
async def test_global_domain_replan_is_idempotent_with_prefixed_existing_object() -> None:
    """Re-planning a Global template whose auto-name already exists reuses the prefixed object (idempotent)."""
    api_mock = FileReplayApiMock()
    global_files = api_mock._domain_data["Global"]
    global_files["show-hosts"] = {
        "objects": [
            {"uid": "h-g-1", "name": "g_Host_1.1.1.1", "type": "host", "ipv4-address": "1.1.1.1"},
        ]
    }
    async with ArodonataClient(settings=_settings(), api=api_mock) as client:
        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Global",
            "naming_prefixes": {"global-object-prefix": "g_"},
            "objects": [{"type": "host", "ipv4-address": "1.1.1.1"}],
        }
        plan = await client.cpcrud.plan(template, validate_schema=False)
        assert len(plan.actions) == 1
        action = plan.actions[0]
        assert action.outcome == Outcome.REUSE
        assert action.name == "g_Host_1.1.1.1"
        assert action.resolved_name == "g_Host_1.1.1.1"


def test_classify_domain_key_detects_global() -> None:
    """Verify `classify_domain_key` correctly identifies the Global domain via `GlobalDomain`."""
    assert isinstance(classify_domain_key("Global", None), GlobalDomain)


def test_classify_domain_key_detects_local() -> None:
    """Verify `classify_domain_key` correctly identifies local (CMA) domains."""
    assert not isinstance(classify_domain_key("Corp", None), GlobalDomain)
