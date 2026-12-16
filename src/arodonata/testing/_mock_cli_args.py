"""Pure-Python CLI argument parser and profile listing formatter for `arodonata-mock`."""

from __future__ import annotations

import argparse
from pathlib import Path

from .dataset_generator import DEFAULT_DATASET_DIR
from .profiles import (
    PROFILE_REGISTRY,
    TRANSPORT_PROFILE_REGISTRY,
    list_profiles,
    list_transport_profiles,
)


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for `arodonata-mock` / `python -m arodonata.testing.mock_server`."""
    parser = argparse.ArgumentParser(
        prog="arodonata-mock",
        description=(
            "Run the standalone Check Point Management HTTPS replay mock server "
            "serving the 10-domain enterprise raw dataset with optional profiles, overlays, and extensions."
        ),
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind address for the HTTPS server (default: 127.0.0.1; use 0.0.0.0 for all interfaces).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8443,
        help="TCP port for the HTTPS server (default: 8443; use 443 with root privileges or port forwarding).",
    )
    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=DEFAULT_DATASET_DIR,
        help="Path to the enterprise raw dataset directory (auto-generated if missing).",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help=f"Named server profile preset (available: {', '.join(list_profiles())}).",
    )
    parser.add_argument(
        "--transport",
        default=None,
        help=f"Named transport profile preset (available: {', '.join(list_transport_profiles())}).",
    )
    parser.add_argument(
        "--list-profiles",
        action="store_true",
        default=False,
        help="Print available server and transport profiles and exit 0.",
    )
    parser.add_argument(
        "--overlay-dir",
        action="append",
        type=Path,
        default=[],
        dest="overlay_dirs",
        help="Repeatable declarative dataset overlay directory layered on top of --dataset-dir.",
    )
    parser.add_argument(
        "--extension",
        action="append",
        default=[],
        dest="extensions",
        help="Repeatable MockExtension spec in 'module.path:factory' form (CLI-only, fail-closed).",
    )
    parser.add_argument(
        "--advertise-host",
        default=None,
        help="Optional IP/hostname written into show-domains server entries (defaults to request host).",
    )
    parser.add_argument(
        "--cert",
        type=Path,
        default=None,
        help="Optional path to a PEM TLS certificate file (auto-generated if omitted).",
    )
    parser.add_argument(
        "--key",
        type=Path,
        default=None,
        help="Optional path to a PEM TLS private key file (auto-generated if omitted).",
    )
    parser.add_argument(
        "--enable-test-control",
        action="store_true",
        default=False,
        help="Expose /__testing__/* state reset/snapshot/profile/fault/seed endpoints for external tests.",
    )
    parser.add_argument(
        "--test-control-token",
        default=None,
        help="Optional shared secret token for X-Arodonata-Test-Token authentication on /__testing__/* endpoints.",
    )
    return parser


def format_profiles_listing() -> str:
    """Format available server and transport profiles for `--list-profiles`."""
    lines: list[str] = ["Server profiles:"]
    for name in list_profiles():
        prof = PROFILE_REGISTRY[name]
        quirks = ",".join(sorted(q.value for q in prof.quirks)) or "none"
        transport = prof.transport.name if prof.transport is not None else "default"
        lines.append(
            f"  - {prof.name:<30} kind={prof.kind.value:<3} api={prof.api_version:<4} "
            f"transport={transport:<15} quirks={quirks}"
        )
    lines.append("")
    lines.append("Transport profiles:")
    for name in list_transport_profiles():
        tprof = TRANSPORT_PROFILE_REGISTRY[name]
        lines.append(
            f"  - {tprof.name:<18} fail_all_ssh={str(tprof.fail_all_ssh):<5} "
            f"one_time={str(tprof.allow_one_time_script):<5} "
            f"repo={str(tprof.allow_repository_script):<5} "
            f"manage_repo={tprof.manage_repository_scripts}"
        )
    return "\n".join(lines)


__all__ = [
    "build_arg_parser",
    "format_profiles_listing",
]
