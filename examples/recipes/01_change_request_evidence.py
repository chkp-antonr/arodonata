"""Recipe 01 — Auditable Change Request Evidence (HTML, PDF, Markdown, JSON).

Run completely offline against the built-in enterprise replay mock:
    uv run examples/recipes/01_change_request_evidence.py --mock

Run 100% read-only against your live SmartCenter or MDSM (last 24h or specific session):
    uv run examples/recipes/01_change_request_evidence.py --hours 24
    uv run examples/recipes/01_change_request_evidence.py --domain Branch --session-uid <UID>
"""

from __future__ import annotations

import argparse
import asyncio
import os
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.core.errors import redact_sid
from arodonata.reports import OwnedSession, RangeScope, RenderedReportBundle, RenderOptions, SessionScope
from arodonata.testing import FileReplayApiMock, FileReplayCliMock

DEFAULT_OUT_DIR = Path(__file__).resolve().parents[1] / "_tmp" / "recipe_01"
ALL_FORMATS = ("html", "markdown", "json", "pdf")


def _require_ok(resp: Any, action: str, *, known_sids: Sequence[str] = ()) -> None:
    if not resp.success:
        safe_msg = redact_sid(resp.error_message or "unknown error", known_sids=known_sids)
        raise RuntimeError(f"{action} failed: {safe_msg}")


def _write_bundle(bundle: RenderedReportBundle, out_dir: Path, prefix: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    extensions = {"html": bundle.html, "md": bundle.markdown, "json": bundle.json_text, "pdf": bundle.pdf}
    for ext, content in extensions.items():
        if content is None:
            continue
        target = out_dir / f"{prefix}.{ext}"
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")

    for warn in bundle.report.warnings:
        print(f"  warning [{warn.code}]: {warn.message}")
    if not bundle.report.sessions:
        print(f"{prefix}: 0 sessions matched the requested scope.")
    for sess in bundle.report.sessions:
        print(
            f"{prefix}: session={sess.session_name!r} state={sess.state} "
            f"numbering_source={sess.numbering_source} "
            f"rules={len(sess.rule_changes)} objects={len(sess.object_changes)}"
        )
    print(f"  -> wrote {out_dir / prefix}.{{html,md,json,pdf}}")


async def run_mock(out_dir: Path) -> None:
    """Demonstrate pending (OwnedSession) and published Change Request evidence offline."""
    cli_mock = FileReplayCliMock()
    api_mock = FileReplayApiMock(cli_mock=cli_mock)
    settings = ArodonataSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        mgmt_port=8443,
        api_key="mock-key",
    )
    options = RenderOptions(
        title="Evidence: **CR-2026-1042** — *Partner API Access*",
        header_fields={"Change Request": "CR-2026-1042", "Requester": "secops"},
    )

    async with ArodonataClient(settings=settings, api=api_mock, gateway_cli=cli_mock) as client:
        mgmt, domain, layer = "mds", "Branch", "Branch_Standard_Pkg Network"
        await client.refresh_rulebases(mgmt_name=mgmt, domains=[domain], mode="force")

        sid, server_ip = await client.create_dedicated_session(
            mgmt,
            domain,
            session_name="cr-2026-1042-partner-api",
            session_description="Allow partner subnet to DMZ API over TCP/8443",
        )
        try:
            s_info = await client.api_call(mgmt, "show-session", {}, domain=domain, sid=sid, server_ip=server_ip)
            _require_ok(s_info, "show-session", known_sids=(sid,))
            session_uid = str(s_info.data["uid"])

            _require_ok(
                await client.api_call(
                    mgmt,
                    "add-network",
                    {
                        "name": "cr-partner-net",
                        "subnet4": "203.0.113.0",
                        "mask-length4": 24,
                        "comments": "Partner B2B egress subnet",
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
                    mgmt,
                    "add-host",
                    {"name": "cr-dmz-web", "ipv4-address": "198.51.100.245", "comments": "DMZ API gateway"},
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-host",
                known_sids=(sid,),
            )
            _require_ok(
                await client.api_call(
                    mgmt,
                    "add-service-tcp",
                    {"name": "cr-tcp-8443", "port": "8443", "comments": "Partner mTLS API port"},
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-service-tcp",
                known_sids=(sid,),
            )
            _require_ok(
                await client.api_call(
                    mgmt,
                    "add-access-rule",
                    {
                        "layer": layer,
                        "position": "top",
                        "name": "cr-allow-partner-api",
                        "source": ["N_Branch_001_LAN", "cr-partner-net"],
                        "destination": "cr-dmz-web",
                        "service": ["SVC_Branch_TCP_22", "cr-tcp-8443"],
                        "action": "Accept",
                        "track": {"type": "Log"},
                        "comments": "Allow Branch LAN & partner subnet to DMZ API (CR-2026-1042)",
                    },
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                ),
                "add-access-rule",
                known_sids=(sid,),
            )

            # 1. Unpublished ("pending") evidence — exact SmartConsole numbering via OwnedSession
            pending_scope = SessionScope(
                mgmt_name=mgmt,
                domain=domain,
                session_uids=[session_uid],
                owned_sessions=OwnedSession(
                    sid=sid, server_ip=server_ip, session_uid=session_uid, mgmt_name=mgmt, domain=domain
                ),
            )
            pending = await client.build_change_report([pending_scope], formats=ALL_FORMATS, options=options)
            _write_bundle(pending, out_dir, "evidence-1-pending")

            # 2. Publish and generate final post-change evidence
            _require_ok(
                await client.api_call(
                    mgmt, "publish", {}, domain=domain, sid=sid, server_ip=server_ip, wait_for_task=True
                ),
                "publish",
                known_sids=(sid,),
            )
        finally:
            await client.logout_sid(mgmt, sid, server_ip=server_ip)

        await client.refresh_rulebases(mgmt_name=mgmt, domains=[domain], mode="force")
        published_scope = SessionScope(mgmt_name=mgmt, domain=domain, session_uids=[session_uid])
        published = await client.build_change_report([published_scope], formats=ALL_FORMATS, options=options)
        _write_bundle(published, out_dir, "evidence-2-published")


async def run_live_readonly(domain: str | None, session_uid: str | None, hours: int, out_dir: Path) -> None:
    """Collect 100% read-only evidence from an existing session UID or recent published time window."""
    load_dotenv(".env", override=False)
    load_dotenv(".env.lib", override=False)
    load_dotenv(".env.secrets", override=False)

    settings = ArodonataSettings()
    mgmt = settings.mgmt_names[0]
    target_domain = (domain or os.getenv("EXAMPLE_DOMAIN") or "").strip() or None

    async with ArodonataClient(settings=settings) as client:
        if target_domain is None:
            domains = await client.get_domains(mgmt_name=mgmt)
            user_domains = [d.name for d in domains if not d.is_global and d.name not in ("System Data", "SMC User")]
            if user_domains:
                target_domain = user_domains[0]
                print(f"Auto-selected MDS domain {target_domain!r} (pass --domain to override).")

        scope: SessionScope | RangeScope
        if session_uid:
            scope = SessionScope(mgmt_name=mgmt, domain=target_domain, session_uids=[session_uid])
            title = f"Evidence: Session {session_uid}"
        else:
            now = datetime.now(UTC)
            scope = RangeScope(
                mgmt_name=mgmt, domain=target_domain, from_date=now - timedelta(hours=hours), to_date=now
            )
            title = f"Evidence: Published Changes (Last {hours}h)"

        bundle = await client.build_change_report(
            [scope],
            formats=ALL_FORMATS,
            options=RenderOptions(title=title),
        )
        _write_bundle(bundle, out_dir, "evidence-live")


def main() -> None:
    """CLI entry point for Change Request evidence generation."""
    parser = argparse.ArgumentParser(description="Generate HTML, PDF, Markdown, and JSON Change Request evidence.")
    parser.add_argument("--mock", action="store_true", help="Run offline using the built-in Check Point replay mock.")
    parser.add_argument("--domain", default=None, help="Target MDS domain (auto-detected if omitted).")
    parser.add_argument("--session-uid", default=None, help="Explicit Check Point session UID (live read-only mode).")
    parser.add_argument("--hours", type=int, default=24, help="Lookback window in hours when --session-uid is omitted.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory for report files.")
    args = parser.parse_args()

    if args.mock:
        asyncio.run(run_mock(args.out_dir))
    else:
        asyncio.run(run_live_readonly(args.domain, args.session_uid, args.hours, args.out_dir))


if __name__ == "__main__":
    main()
