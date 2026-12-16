"""Pure-Python `MockExtension` protocol, strict CLI spec parser, and fail-closed validator."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Protocol, runtime_checkable

from ._overlays import validate_overlay_dirs

if TYPE_CHECKING:
    from .replay_mock import FileReplayApiMock

EXTENSION_SPEC_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")


@runtime_checkable
class MockExtension(Protocol):
    """Protocol for packaged mock extensions bundling overlays and API/CLI hooks."""

    name: str

    def overlay_dirs(self) -> Sequence[Path | str]:
        """Return ordered overlay directories contributed by this extension."""
        ...

    def apply(self, mock: FileReplayApiMock) -> None:
        """Register API/CLI hooks or initial state on `mock` (re-applied cleanly on `reset()`)."""
        ...


def parse_extension_spec(spec: str) -> tuple[str, str]:
    """Validate and split a CLI `--extension` spec (`module.path:factory`) fail-closed."""
    clean = str(spec or "").strip()
    if not EXTENSION_SPEC_RE.match(clean):
        raise ValueError(
            f"Invalid --extension spec {spec!r}: expected 'module.path:factory' matching {EXTENSION_SPEC_RE.pattern}."
        )
    module_path, attr_name = clean.split(":", 1)
    if ".." in module_path or module_path.startswith(".") or module_path.endswith("."):
        raise ValueError(f"Invalid --extension module path in {spec!r}.")
    return module_path, attr_name


def validate_extension(ext: Any, *, source: str = "extensions") -> MockExtension:
    """Verify `ext` satisfies `MockExtension` protocol with a non-empty `name`."""
    if not isinstance(ext, MockExtension):
        raise TypeError(
            f"Extension from {source} must implement MockExtension (name, overlay_dirs(), apply(mock)), "
            f"got {type(ext).__name__}."
        )
    if not isinstance(ext.name, str) or not ext.name.strip():
        raise ValueError(f"Extension from {source} must define a non-empty string 'name'.")
    return ext


def validate_extensions(extensions: Sequence[MockExtension] | None) -> tuple[MockExtension, ...]:
    """Validate a sequence of `MockExtension` instances."""
    if not extensions:
        return ()
    return tuple(validate_extension(ext, source=f"extensions[{idx}]") for idx, ext in enumerate(extensions))


def collect_extension_overlay_dirs(extensions: Sequence[MockExtension]) -> tuple[Path, ...]:
    """Collect and validate all overlay directories contributed by `extensions` in order."""
    collected: list[Path] = []
    for ext in extensions:
        dirs = validate_overlay_dirs(ext.overlay_dirs())
        collected.extend(dirs)
    return tuple(collected)


__all__ = [
    "EXTENSION_SPEC_RE",
    "MockExtension",
    "collect_extension_overlay_dirs",
    "parse_extension_spec",
    "validate_extension",
    "validate_extensions",
]
