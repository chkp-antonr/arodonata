"""Example 10 — Auditable change report evidence (`OwnedSession` pending vs published HTML/Markdown/JSON/PDF).

Run:
    ARODONATA_LAB=home uv run examples/10_change_report_evidence.py

Demonstrates:
1. Creating a baseline setup session and a change session in a lab domain (`Domain5` by default).
2. Staging newly created objects (`network`, `host`, `service-tcp`) alongside pre-existing built-in
   objects (`CP_default_Office_Mode_addresses_pool`, `https`) in a single access rule so the report
   contrasts `NEW` session objects in Object Changes against reused built-ins in Rule Changes.
3. Collecting and rendering a `ChangeReport` while the session is still unpublished using
   `OwnedSession(sid=..., server_ip=...)` (`numbering_source == "owned_session"`).
4. Publishing the session and rendering the final auditable bundle (`html`, `markdown`, `json`, `pdf`)
   to `examples/_tmp/`.
5. Reverting the domain to its original baseline via `_session_guard.guarded_session`.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv(".env.test", override=True)
load_dotenv(".env.lib", override=True)
load_dotenv(".env.secrets", override=True)
logging.basicConfig(level=logging.WARNING)

sys.path.insert(0, str(Path(__file__).parent))
from _session_guard import guarded_session  # noqa: E402

from arodonata import ArodonataClient, ArodonataSettings  # noqa: E402
from arodonata.core.errors import redact_sid  # noqa: E402
from arodonata.reports import (  # noqa: E402
    OwnedSession,
    RenderedReportBundle,
    RenderOptions,
    SessionScope,
)

OUT_DIR = Path(__file__).parent / "_tmp"


def _require_ok(resp: Any, action: str, *, known_sids: Sequence[str] = ()) -> None:
    """Raise a RuntimeError when a Check Point API call fails (without exposing secrets or SIDs)."""
    if not resp.success:
        safe_msg = redact_sid(resp.error_message or "unknown error", known_sids=known_sids)
        raise RuntimeError(f"{action} failed: {safe_msg}")


def _write_bundle(bundle: RenderedReportBundle, prefix: str) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if bundle.html is not None:
        (OUT_DIR / f"{prefix}.html").write_bytes(bundle.html)
    if bundle.markdown is not None:
        (OUT_DIR / f"{prefix}.md").write_text(bundle.markdown, encoding="utf-8")
    if bundle.json_text is not None:
        (OUT_DIR / f"{prefix}.json").write_text(bundle.json_text, encoding="utf-8")
    if bundle.pdf is not None:
        (OUT_DIR / f"{prefix}.pdf").write_bytes(bundle.pdf)

    for sess in bundle.report.sessions:
        print(
            f"{prefix}: session={sess.session_name!r} state={sess.state} "
            f"numbering_source={sess.numbering_source} "
            f"rules={len(sess.rule_changes)} objects={len(sess.object_changes)}"
        )
    print(f"  -> wrote {OUT_DIR / prefix}.{{html,md,json,pdf}}")


async def main() -> None:
    """Create a sample firewall change, generate pending and published evidence reports, and revert."""
    settings = ArodonataSettings()
    mgmt_name = settings.mgmt_names[0]
    domain = os.getenv("TEST_DOMAIN_B", "Domain5")
    tag = uuid.uuid4().hex[:6]
    options = RenderOptions(
        title="Evidence: **RITM-EXAMPLE** — *Firewall Policy Change*",
        header_fields={"RITM": "RITM-EXAMPLE", "Requester": "secops"},
    )

    print(f"[Step 1/5] Capturing baseline revision on {mgmt_name}:{domain}...", flush=True)
    async with ArodonataClient(settings=settings) as client, guarded_session(client, mgmt_name, domains=[domain]):
        print(f"[Step 2/5] Refreshing rulebase cache for {mgmt_name}:{domain}...", flush=True)
        await client.refresh_rulebases(mgmt_name=mgmt_name, domains=[domain], mode="force")
        packages = await client.get_policy_packages(mgmt_name, domain, cache_mode="cache")
        if not packages or not packages[0].access_layers:
            print(f"No policy package/access layer found in {domain}.")
            return
        layer_name = next(
            (lay.layer_name for lay in packages[0].access_layers if lay.layer_name != "Global"),
            packages[0].access_layers[0].layer_name,
        )

        print(
            f"[Step 3/5] Opening dedicated session on {mgmt_name}:{domain} and staging network, host, "
            f"TCP/1234 service, and rule referencing pre-existing CP_default_Office_Mode_addresses_pool "
            f"and https in {layer_name!r}...",
            flush=True,
        )
        sid, server_ip = await client.create_dedicated_session(
            mgmt_name,
            domain,
            session_name=f"ritm-example-{tag}",
            session_description="Change report evidence example",
        )
        try:
            s_info = await client.api_call(
                mgmt_name,
                "show-session",
                {},
                domain=domain,
                sid=sid,
                server_ip=server_ip,
            )
            _require_ok(s_info, "show-session", known_sids=(sid,))
            session_uid = str(s_info.data["uid"])

            existing_src_net = "CP_default_Office_Mode_addresses_pool"
            existing_svc = "https"
            src_net_name = f"cr-branch-net-{tag}"
            host_name = f"cr-web-{tag}"
            svc_name = f"cr-tcp-1234-{tag}"
            rule_name = f"cr-allow-web-{tag}"

            _require_ok(
                await client.api_call(
                    mgmt_name,
                    "add-network",
                    {
                        "name": src_net_name,
                        "subnet4": "203.0.113.0",
                        "mask-length4": 24,
                        "comments": "Remote branch office subnet",
                    },
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-network",
                known_sids=(sid,),
            )
            _require_ok(
                await client.api_call(
                    mgmt_name,
                    "add-host",
                    {"name": host_name, "ipv4-address": "198.51.100.245", "comments": "DMZ web server"},
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-host",
                known_sids=(sid,),
            )
            _require_ok(
                await client.api_call(
                    mgmt_name,
                    "add-service-tcp",
                    {
                        "name": svc_name,
                        "port": "1234",
                        "comments": "Custom application API port",
                        # TCP/1234 overlaps built-in Check Point `search-agent`; ignore warning in demo
                        "ignore-warnings": True,
                    },
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-service-tcp",
                known_sids=(sid,),
            )
            _require_ok(
                await client.api_call(
                    mgmt_name,
                    "add-access-rule",
                    {
                        "layer": layer_name,
                        "position": "top",
                        "name": rule_name,
                        "source": [existing_src_net, src_net_name],
                        "destination": host_name,
                        "service": [existing_svc, svc_name],
                        "action": "Accept",
                        "track": {"type": "Log"},
                        "comments": "Allow Office Mode & branch subnet to DMZ web/API (RITM-EXAMPLE)",
                    },
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-access-rule",
                known_sids=(sid,),
            )

            # 1. Pending session evidence numbered live via OwnedSession
            print("[Step 4/5] Building pending change report via OwnedSession...", flush=True)
            owned = OwnedSession(
                sid=sid,
                server_ip=server_ip,
                session_uid=session_uid,
                mgmt_name=mgmt_name,
                domain=domain,
            )
            pending_scope = SessionScope(
                mgmt_name=mgmt_name,
                domain=domain,
                session_uids=[session_uid],
                owned_sessions=owned,
            )
            pending_bundle = await client.build_change_report(
                [pending_scope],
                formats=("html", "markdown", "json", "pdf"),
                options=options,
            )
            _write_bundle(pending_bundle, "evidence-1-pending")

            # 2. Publish the session and refresh rulebase cache
            print("[Step 5/5] Publishing session and building published change report...", flush=True)
            pub_resp = await client.api_call(
                mgmt_name,
                "publish",
                {},
                domain=domain,
                sid=sid,
                server_ip=server_ip,
                wait_for_task=True,
            )
            _require_ok(pub_resp, "publish", known_sids=(sid,))
        finally:
            await client.logout_sid(mgmt_name, sid, server_ip=server_ip)

        await client.refresh_rulebases(mgmt_name=mgmt_name, domains=[domain], mode="force")
        pub_scope = SessionScope(
            mgmt_name=mgmt_name,
            domain=domain,
            session_uids=[session_uid],
        )
        pub_bundle = await client.build_change_report(
            [pub_scope],
            formats=("html", "markdown", "json", "pdf"),
            options=options,
        )
        _write_bundle(pub_bundle, "evidence-2-published")
        print(f"Reverting {mgmt_name}:{domain} to baseline revision...", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
