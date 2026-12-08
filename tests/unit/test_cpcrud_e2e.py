"""End-to-end CPCRUD tests for IPv6, dual-stack, `service-icmp6`, and NAT64/NAT46 rules against `FileReplayApiMock`."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.cpcrud import Outcome, validate_template
from arodonata.testing import FileReplayApiMock, FileReplayCliMock, ensure_enterprise_raw_dataset


@pytest.mark.spec("SCN-CPCRUD-027-4")
@pytest.mark.asyncio
async def test_cpcrud_ipv6_dual_stack_icmp6_and_nat64_nat46_e2e(tmp_path: Path) -> None:
    """SCN-CPCRUD-027-4: Plan, apply against FileReplayApiMock, and invert IPv6/dual-stack objects, service-icmp6, access-rule, and nat64/nat46 rules."""
    dataset_dir = ensure_enterprise_raw_dataset()
    cli_mock = FileReplayCliMock(dataset_dir)
    api_mock = FileReplayApiMock(dataset_dir, cli_mock=cli_mock)
    baseline_snap = api_mock.snapshot_state()

    settings = ArodonataSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'cpcrud_ipv6_e2e.sqlite'}",
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        mgmt_port=443,
        api_key="mock-e2e-key",
    )

    template: dict[str, Any] = {
        "version": 1,
        "mgmt_name": "mds",
        "domain": "Branch",
        "on_ip_conflict": "reuse",
        "objects": [
            {
                "type": "host",
                "name": "Host_E2E_Dual",
                "ipv4-address": "10.222.10.20",
                "ipv6-address": "2001:0DB8:222::20",
            },
            {
                "type": "network",
                "name": "Net_E2E_IPv6",
                "subnet6": "2001:db8:222::",
                "mask-length6": 64,
            },
            {
                "type": "address-range",
                "name": "Rng_E2E_IPv6",
                "ipv6-address-first": "2001:db8:222::100",
                "ipv6-address-last": "2001:db8:222::1ff",
            },
        ],
        "services": [
            {
                "type": "service-icmp6",
                "name": "ICMP6_E2E_Echo",
                "icmp-type": 128,
                "icmp-code": 0,
            }
        ],
        "rules": [
            {
                "type": "access-rule",
                "layer": "Branch_Standard_Pkg Network",
                "position": "top",
                "name": "Allow_IPv6_ICMP6",
                "source": ["Host_E2E_Dual"],
                "destination": ["Net_E2E_IPv6"],
                "service": ["ICMP6_E2E_Echo"],
                "rule_action": "Accept",
                "track": "Log",
            },
            {
                "type": "nat-rule",
                "package": "Branch_Standard_Pkg",
                "position": "top",
                "name": "NAT64_Rule",
                "method": "nat64",
                "original-source": "Net_E2E_IPv6",
                "original-destination": "Any",
                "original-service": "ICMP6_E2E_Echo",
                "translated-source": "Host_E2E_Dual",
                "translated-destination": "Original",
                "translated-service": "Original",
            },
            {
                "type": "nat-rule",
                "package": "Branch_Standard_Pkg",
                "position": "top",
                "name": "NAT46_Rule",
                "method": "nat46",
                "original-source": "Host_E2E_Dual",
                "original-destination": "Any",
                "original-service": "Any",
                "translated-source": "Rng_E2E_IPv6",
                "translated-destination": "Original",
                "translated-service": "Original",
            },
        ],
    }

    assert validate_template(template) == []

    async with ArodonataClient(settings=settings, api=api_mock, gateway_cli=cli_mock) as client:
        plan = await client.cpcrud.plan(template)
        assert len(plan.actions) == 7
        assert all(act.outcome == Outcome.CREATE for act in plan.actions)

        report = await client.cpcrud.apply(plan, no_publish=False)
        assert report.success is True
        assert "mds:Branch" in report.published_domains
        assert len(report.results) == 7
        assert all(r.success for r in report.results)

        # Verify persisted objects & rules in FileReplayApiMock
        host_show = await api_mock.api_call("mds", "show-host", {"name": "Host_E2E_Dual"}, domain="Branch")
        assert host_show.success
        assert host_show.data["ipv6-address"] == "2001:db8:222::20"

        net_show = await api_mock.api_call("mds", "show-network", {"name": "Net_E2E_IPv6"}, domain="Branch")
        assert net_show.success
        assert net_show.data["subnet6"] == "2001:db8:222::"
        assert net_show.data["mask-length6"] == 64

        icmp6_show = await api_mock.api_call("mds", "show-service-icmp6", {"name": "ICMP6_E2E_Echo"}, domain="Branch")
        assert icmp6_show.success
        assert icmp6_show.data["icmp-type"] == 128

        # Build and apply inverse rollback template in reverse dependency order
        inverse_tpl = client.cpcrud.inverse(plan, report)
        assert validate_template(inverse_tpl) == []
        ops = inverse_tpl["operations"]
        assert [op["type"] for op in ops[:3]] == ["nat-rule", "nat-rule", "access-rule"]
        assert all(op["operation"] == "delete" for op in ops)

        inv_plan = await client.cpcrud.plan(inverse_tpl)
        assert all(act.outcome == Outcome.DELETE for act in inv_plan.actions)
        inv_report = await client.cpcrud.apply(inv_plan, no_publish=False)
        assert inv_report.success is True

        # Confirm clean removal in emulator
        host_after = await api_mock.api_call("mds", "show-host", {"name": "Host_E2E_Dual"}, domain="Branch")
        assert not host_after.success

    api_mock.restore_state(baseline_snap)
