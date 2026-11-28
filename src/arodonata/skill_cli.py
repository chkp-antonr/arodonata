"""Pure-stdlib CLI to locate and install the bundled ``arodonata-aibuilder`` skill into a project."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

SKILL_NAME = "arodonata-aibuilder"
TARGET_SUBDIRS: dict[str, Path] = {
    "claude": Path(".claude/skills"),
    "agents": Path(".agents/skills"),
}


def resolve_skill_source_dir(*, package_root: Path | None = None) -> Path:
    """Resolve the bundled ``arodonata-aibuilder`` skill directory (wheel first, then editable repo checkout)."""
    pkg_root = (package_root or Path(__file__).resolve().parent).resolve()
    packaged_dir = pkg_root / "_aibuilder_skill"
    if (packaged_dir / "SKILL.md").is_file():
        return packaged_dir

    # Editable checkout layout: <repo>/src/arodonata/skill_cli.py -> <repo>/plugins/...
    if len(pkg_root.parents) >= 2:
        repo_skill_dir = pkg_root.parents[1] / "plugins" / "arodonata-aibuilder" / "skills" / "arodonata-aibuilder"
        if (repo_skill_dir / "SKILL.md").is_file():
            return repo_skill_dir

    raise FileNotFoundError(
        "Bundled arodonata-aibuilder skill files not found inside this installation. "
        "Reinstall `arodonata>=2.7.1` from PyPI or run from an editable `arodonata_v2` checkout."
    )


def _remove_existing_destination(dest: Path) -> None:
    if dest.is_symlink() or dest.is_file():
        dest.unlink()
    elif dest.exists():
        shutil.rmtree(dest)


def _paths_overlap(src: Path, dest_resolved: Path) -> bool:
    return dest_resolved == src or src in dest_resolved.parents or dest_resolved in src.parents


def install_skill(
    *,
    project_dir: Path,
    target: Literal["both", "claude", "agents"] = "both",
    mode: Literal["copy", "symlink"] = "copy",
    force: bool = False,
    source_dir: Path | None = None,
) -> list[Path]:
    """Install the bundled ``arodonata-aibuilder`` skill into project-local agent directories."""
    if target not in ("both", "claude", "agents"):
        raise ValueError(f"Unsupported target: {target!r}")
    if mode not in ("copy", "symlink"):
        raise ValueError(f"Unsupported mode: {mode!r}")

    src = (source_dir or resolve_skill_source_dir()).resolve()
    if not (src / "SKILL.md").is_file():
        raise FileNotFoundError(f"Skill source directory is missing SKILL.md: {src}")

    proj = project_dir.resolve()
    target_keys = ("claude", "agents") if target == "both" else (target,)
    destinations = [proj / TARGET_SUBDIRS[key] / SKILL_NAME for key in target_keys]

    for dest in destinations:
        resolved_dest = (
            (dest.parent.resolve(strict=False) / dest.name) if dest.is_symlink() else dest.resolve(strict=False)
        )
        if _paths_overlap(src, resolved_dest):
            raise ValueError(f"Destination {dest} overlaps with skill source directory {src}")

    # Validate all targets up front before mutating the project directory.
    for dest in destinations:
        if (dest.exists() or dest.is_symlink()) and not force:
            raise FileExistsError(f"Destination already exists: {dest} (re-run with --force to update)")

    installed: list[Path] = []
    for dest in destinations:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() or dest.is_symlink():
            _remove_existing_destination(dest)
        if mode == "copy":
            shutil.copytree(src, dest)
        else:
            os.symlink(src, dest, target_is_directory=True)
        installed.append(dest)
    return installed


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser for ``arodonata-skill``."""
    parser = argparse.ArgumentParser(
        prog="arodonata-skill",
        description="Locate or install the bundled arodonata-aibuilder AI coding skill without uv or npx.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    install_cmd = sub.add_parser(
        "install",
        help="Install arodonata-aibuilder into .claude/skills and/or .agents/skills in a project.",
    )
    install_cmd.add_argument(
        "--project",
        default=".",
        help="Target project directory (default: current working directory).",
    )
    install_cmd.add_argument(
        "--target",
        choices=("both", "claude", "agents"),
        default="both",
        help="Skill target directories to populate (default: both).",
    )
    install_cmd.add_argument(
        "--mode",
        choices=("copy", "symlink"),
        default="copy",
        help="Copy standalone files (default) or create directory symlinks to the installed wheel.",
    )
    install_cmd.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing skill directories.",
    )

    sub.add_parser("path", help="Print the resolved bundled skill directory path.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for ``arodonata-skill`` and ``python -m arodonata.skill_cli``."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "path":
            print(resolve_skill_source_dir())
            return 0
        if args.command == "install":
            installed = install_skill(
                project_dir=Path(args.project),
                target=args.target,
                mode=args.mode,
                force=bool(args.force),
            )
            for path in installed:
                print(f"Installed arodonata-aibuilder ({args.mode}) -> {path}")
            return 0
    except (FileExistsError, FileNotFoundError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
