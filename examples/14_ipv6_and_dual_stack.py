"""Example 14 — End-to-end IPv6 and dual-stack automation (shorthand, CPCRUD, search, query, and rulebase filter).

Run offline against the built-in Check Point replay emulator:
    uv run examples/14_ipv6_and_dual_stack.py --mock

Run live against a Check Point IPv6 lab (auto-reverted via `guarded_session`):
    ARODONATA_LAB=ipv6 uv run examples/14_ipv6_and_dual_stack.py

Demonstrates:
1. Offline IPv6/ICMPv6 shorthand parsing (`parse_object_expression`, `parse_service_expression`)
   and JSON Schema validation (`client.cpcrud.validate`).
2. Declarative CPCRUD Pass 1 creation of IPv6 `host`, `network`, `address-range`, `group`,
   `service-icmp6`, IPv4 host, and an IPv6 access rule referencing `service-icmp6`.
3. Declarative CPCRUD Pass 2 RFC-5952 IPv6 canonical conflict detection (reusing compressed
   `2001:db8:cafe::10` when expanded `2001:0db8:cafe:0000:0000:0000:0000:0010` is requested) and
   complementary address-family dual-stack host upgrade (adding `ipv6-address` to an IPv4 host).
4. Forced cache refresh (`service-icmp6` included automatically), AF-isolated IPv6/IPv4
   `search_objects`, progressive disclosure (`describe_objects`, `query_objects`), and local
   rulebase filtering (`filter_rulebase` on `src:2001:db8:cafe::10` and `svc:icmp6/128`).
5. Compensating `client.cpcrud.inverse()` rollback and crash-safe `_session_guard.guarded_session`.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).parent))
from _session_guard import guarded_session  # noqa: E402

from arodonata import (  # noqa: E402
    ArodonataClient,
    ArodonataSettings,
    parse_object_expression,
    parse_service_expression,
)


def _load_live_env() -> None:
    """Load env files with caller env > `.env.lab.<ARODONATA_LAB>` > `.env.secrets` > `.env.lib` > `.env.test`."""
    caller_pinned = {k: v for k, v in os.environ.items() if k != "ARODONATA_LAB"}
    explicit_lab = os.environ.get("ARODONATA_LAB")
    load_dotenv(".env.test", override=False)
    load_dotenv(".env.secrets", override=True)
    lab = (explicit_lab if explicit_lab is not None else os.environ.get("ARODONATA_LAB", "")).strip()
    if lab:
        load_dotenv(f".env.lab.{lab}", override=True)
    else:
        load_dotenv(".env.lib", override=False)
    os.environ.update(caller_pinned)
    if lab:
        os.environ["ARODONATA_LAB"] = lab


def _verify_shorthand_expressions() -> dict[str, Any]:
    """Parse IPv6 and ICMPv6 shorthand expressions offline to verify normalized CPCRUD dicts."""
    parsed = {
        "host_v6": parse_object_expression("2001:db8:cafe::10"),
        "net_v6": parse_object_expression("2001:db8:cafe::/48"),
        "range_v6": parse_object_expression("2001:db8:cafe::100-2001:db8:cafe::1ff"),
        "custom_host_v6": parse_object_expression("CustomV6Host:2001:db8:cafe::20"),
        "icmp6_echo": parse_service_expression("icmp6/128/0"),
        "custom_icmp6": parse_service_expression("MyPing6:icmp6/128/0"),
    }
    assert parsed["host_v6"]["type"] == "host"
    assert parsed["net_v6"]["subnet6"] == "2001:db8:cafe::" and parsed["net_v6"]["mask-length6"] == 48
    assert parsed["range_v6"]["type"] == "address-range"
    assert parsed["custom_host_v6"]["name"] == "CustomV6Host"
    assert parsed["icmp6_echo"]["type"] == "service-icmp6" and parsed["icmp6_echo"]["icmp-type"] == 128
    assert parsed["custom_icmp6"]["name"] == "MyPing6"
    return parsed


async def _execute_ipv6_workflow(client: ArodonataClient, mgmt_name: str, domain: str) -> dict[str, Any]:
    """Run the 5-step IPv6 & dual-stack workflow against `client` inside `(mgmt_name, domain)`."""
    print(f"[Step 1/5] Verifying IPv6/ICMPv6 shorthand parsing & discovering policy layer on {mgmt_name}:{domain}...")
    shorthand = _verify_shorthand_expressions()
    print(
        "  Parsed shorthands: "
        f"host={shorthand['host_v6']['name']}, "
        f"net={shorthand['net_v6']['name']}, "
        f"range={shorthand['range_v6']['name']}, "
        f"service={shorthand['icmp6_echo']['name']}"
    )

    packages = await client.get_policy_packages(mgmt_name, domain, cache_mode="force")
    layer_name = "Network"
    for pkg in packages:
        if pkg.access_layers:
            layer_name = pkg.access_layers[0].layer_name
            break
    print(f"  Using target access layer: {layer_name!r}")

    pass1_template: dict[str, Any] = {
        "version": 1,
        "mgmt_name": mgmt_name,
        "domain": domain,
        "objects": [
            {"type": "host", "name": "Demo_V6_App", "ipv6-address": "2001:db8:cafe::10", "comments": "IPv6 app host"},
            {"type": "network", "name": "Demo_V6_Net", "subnet6": "2001:db8:cafe::", "mask-length6": 48},
            {
                "type": "address-range",
                "name": "Demo_V6_Range",
                "ipv6-address-first": "2001:db8:cafe::100",
                "ipv6-address-last": "2001:db8:cafe::1ff",
            },
            {
                "type": "host",
                "name": "Demo_DualStack_Web",
                "ipv4-address": "198.51.100.42",
                "comments": "Initial IPv4 web host",
            },
        ],
        "services": [
            {"type": "service-icmp6", "name": "Demo_ICMP6_Echo", "icmp-type": 128, "icmp-code": 0},
        ],
        "groups": [
            {"type": "group", "name": "Demo_V6_Group", "members": ["Demo_V6_App", "Demo_V6_Net"]},
        ],
        "rules": [
            {
                "type": "access-rule",
                "layer": layer_name,
                "position": "top",
                "name": "Demo_Allow_IPv6_ICMP6",
                "source": ["Demo_V6_Group"],
                "destination": ["Demo_V6_Range"],
                "service": ["Demo_ICMP6_Echo"],
                "rule_action": "Accept",
                "comments": "Example 14 IPv6 ICMPv6 rule",
            },
        ],
    }

    val_errors = client.cpcrud.validate(pass1_template)
    assert not val_errors, f"Pass 1 template validation failed: {val_errors}"

    print("\n[Step 2/5] Pass 1 CPCRUD plan/apply (IPv6 objects, service-icmp6, group, access rule)...")
    pass1_plan = await client.cpcrud.plan(pass1_template)
    pass1_report = await client.cpcrud.apply(pass1_plan, session_name="example-14-ipv6-pass1")
    assert pass1_report.success, f"Pass 1 apply failed: {pass1_report}"
    for r in pass1_report.results:
        print(f"  pass1: [{r.mgmt_name}:{r.domain_name}] {r.outcome.value:9} {r.object_type} {r.name}")

    print("\n[Step 3/5] Pass 2 CPCRUD (RFC-5952 expanded IPv6 reuse + dual-stack IPv4->IPv4+IPv6 upgrade)...")
    pass2_template: dict[str, Any] = {
        "version": 1,
        "mgmt_name": mgmt_name,
        "domain": domain,
        "on_ip_conflict": "reuse",
        "on_name_conflict": "update",
        "objects": [
            {
                "type": "host",
                "name": "Alias_Expanded_V6",
                "ipv6-address": "2001:0db8:cafe:0000:0000:0000:0000:0010",
            },
            {
                "type": "host",
                "name": "Demo_DualStack_Web",
                "ipv4-address": "198.51.100.42",
                "ipv6-address": "2001:db8:cafe::42",
                "comments": "Upgraded dual-stack web host",
            },
        ],
    }
    pass2_plan = await client.cpcrud.plan(pass2_template)
    pass2_report = await client.cpcrud.apply(pass2_plan, session_name="example-14-ipv6-pass2")
    assert pass2_report.success, f"Pass 2 apply failed: {pass2_report}"
    pass2_outcomes = {act.name: act.outcome.value for act in pass2_plan.actions}
    for r in pass2_report.results:
        print(f"  pass2: [{r.mgmt_name}:{r.domain_name}] {r.outcome.value:9} {r.object_type} {r.name}")

    print("\n[Step 4/5] Refreshing cache and running AF-isolated search, query_objects, and filter_rulebase...")
    await client.refresh_objects(
        mgmt_name=mgmt_name,
        domains=[domain],
        types=["host", "network", "address-range", "group"],
        mode="force",
    )
    await client.refresh_services(mgmt_name=mgmt_name, domains=[domain], mode="force")
    await client.refresh_rulebases(mgmt_name=mgmt_name, domains=[domain], mode="force")

    search_v6 = await client.search_objects(
        "2001:0db8:cafe::10, 2001:db8:cafe::/48",
        mgmt_name=mgmt_name,
        domains=[domain],
        cache_mode="cache",
        max_depth=2,
    )
    matched_v6_names = sorted({m.name for m in search_v6.matches})
    group_names = sorted(
        {node.name for nodes in search_v6.memberships.values() for node in nodes},
    )
    print(f"  search_objects(IPv6): matches={matched_v6_names}, parent_groups={group_names}")

    search_v4 = await client.search_objects(
        "198.51.100.42",
        mgmt_name=mgmt_name,
        domains=[domain],
        cache_mode="cache",
        max_depth=1,
    )
    matched_v4_names = sorted({m.name for m in search_v4.matches})
    print(f"  search_objects(IPv4): matches={matched_v4_names} (AF-isolated)")
    assert "Demo_DualStack_Web" in matched_v4_names and "Demo_V6_App" not in matched_v4_names

    desc = await client.describe_objects(mgmt_name=mgmt_name, domain_name=domain, include_global=False)
    for field_name in ("ipv6_address", "subnet6", "mask_length6"):
        assert field_name in desc["filterable_fields"], f"Missing {field_name} in describe_objects()"

    q_res = await client.query_objects(
        mgmt_name=mgmt_name,
        domain_name=domain,
        ip_subnet="2001:db8:cafe::/48",
        group_by=["type"],
        aggregate="count",
        cache_mode="cache",
    )
    query_counts = {row["type"]: row["count"] for row in q_res.get("groups", [])}
    print(f"  query_objects(ip_subnet='2001:db8:cafe::/48'): total={q_res['total']}, by_type={query_counts}")

    src_rules = await client.filter_rulebase(
        mgmt_name,
        domain,
        layer=layer_name,
        filter_query="src:2001:db8:cafe::10",
        cache_mode="cache",
    )
    icmp6_rules = await client.filter_rulebase(
        mgmt_name,
        domain,
        layer=layer_name,
        filter_query="svc:icmp6/128",
        cache_mode="cache",
    )
    src_hits = [r.name for r in src_rules.rules]
    icmp6_hits = [r.name for r in icmp6_rules.rules]
    print(f"  filter_rulebase(src:2001:db8:cafe::10): {src_hits}")
    print(f"  filter_rulebase(svc:icmp6/128):        {icmp6_hits}")

    print("\n[Step 5/5] Applying compensating inverse rollback (Pass 2 -> Pass 1)...")
    inverse_deleted = 0
    for label, p, rep in (("pass2", pass2_plan, pass2_report), ("pass1", pass1_plan, pass1_report)):
        inv_tmpl = client.cpcrud.inverse(p, rep)
        inv_err = client.cpcrud.validate(inv_tmpl)
        assert not inv_err, f"Inverse {label} schema validation failed: {inv_err}"
        inv_plan = await client.cpcrud.plan(inv_tmpl)
        inv_rep = await client.cpcrud.apply(inv_plan, session_name=f"example-14-inverse-{label}")
        assert inv_rep.success, f"Inverse {label} apply failed: {inv_rep}"
        inverse_deleted += inv_rep.deleted_count
        print(
            f"  inverse {label}: updated={inv_rep.updated_count} "
            f"recreated={inv_rep.created_count} deleted={inv_rep.deleted_count}"
        )

    return {
        "mgmt_name": mgmt_name,
        "domain": domain,
        "layer": layer_name,
        "pass1_created": pass1_report.created_count,
        "pass2_outcomes": pass2_outcomes,
        "search_matched_names": matched_v6_names,
        "search_parent_groups": group_names,
        "search_v4_matched_names": matched_v4_names,
        "query_counts": query_counts,
        "rule_filter_src_hits": src_hits,
        "rule_filter_icmp6_hits": icmp6_hits,
        "inverse_deleted": inverse_deleted,
    }


async def run_ipv6_demo(*, use_mock: bool = False) -> dict[str, Any]:
    """Execute Example 14 in offline `--mock` mode or guarded live lab mode and return summary metrics."""
    if use_mock:
        from arodonata.testing import FileReplayApiMock

        mgmt_name = "mds"
        domain = "Branch"
        settings = ArodonataSettings(
            mgmt_name=mgmt_name,
            mgmt_ip="127.0.0.1",
            api_key="offline-replay-placeholder",
            database_url="sqlite+aiosqlite:///:memory:",
        )
        api_mock = FileReplayApiMock()
        async with ArodonataClient(settings=settings, api=api_mock) as client:
            summary = await _execute_ipv6_workflow(client, mgmt_name, domain)
            summary["mode"] = "mock"
            return summary

    _load_live_env()
    settings = ArodonataSettings()
    mgmt_name = settings.mgmt_names[0]
    domain = os.getenv("EXAMPLE_DOMAIN") or os.getenv("TEST_DOMAIN_A", "Domain4")

    async with ArodonataClient(settings=settings) as client, guarded_session(client, mgmt_name, domains=[domain]):
        summary = await _execute_ipv6_workflow(client, mgmt_name, domain)
        summary["mode"] = "live"
        return summary


def main() -> None:
    """CLI entry point supporting `--mock` (offline emulator) and live Check Point lab execution."""
    parser = argparse.ArgumentParser(description="Arodonata v2 IPv6 and dual-stack automation example.")
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run offline against FileReplayApiMock and an in-memory SQLite cache.",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING)
    summary = asyncio.run(run_ipv6_demo(use_mock=args.mock))
    print(f"\nCompleted Example 14 ({summary['mode']}) cleanly.")


if __name__ == "__main__":
    main()
