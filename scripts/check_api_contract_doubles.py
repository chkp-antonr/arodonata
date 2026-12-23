"""AST ratchet gate ensuring hand-written `ApiPort` doubles in `tests/` use `ContractCheckingApiPort`.

Detection is per double class (finding ids look like ``tests/unit/test_x.py::SomeDouble``): every
`ClassDef` with an `api_call` member counts unless its name appears – directly, or through a
same-function local variable bound to `ClassName(...)`/`ClassName` – inside the argument subtree of
a `contract_checked(...)`, `ContractCheckingApiPort(...)`, or `wrap_api_double(...)` call. Module-wide
wrapper imports exempt nothing. Attribute-access doubles (`wrapper.inner`), return-value indirection
(`def mk(): return Double()`), and cross-function passing are deliberately not tracked (fail-closed).
The baseline (schema v2) lists grandfathered classes with a written justification and only shrinks.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TESTS_ROOT = REPO_ROOT / "tests"
DEFAULT_BASELINE = REPO_ROOT / "scripts" / "api_contract_baseline.json"
WRAPPER_NAMES: frozenset[str] = frozenset({"ContractCheckingApiPort", "contract_checked", "wrap_api_double"})
BASELINE_SCHEMA_VERSION = 2
PLACEHOLDER_JUSTIFICATION = "<UNJUSTIFIED: replace with a written rationale or wrap the double>"


@dataclass(frozen=True)
class BaselineEntry:
    """One grandfathered unwrapped double class with its written justification."""

    module: str
    double: str
    justification: str

    @property
    def finding(self) -> str:
        return f"{self.module}::{self.double}"


def _double_classes(tree: ast.AST) -> list[ast.ClassDef]:
    """Return every `ClassDef` (any nesting depth) defining an `api_call` member."""
    classes: list[ast.ClassDef] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "api_call":
                classes.append(node)
                break
    return classes


def _is_wrapper_call(node: ast.AST) -> bool:
    func = getattr(node, "func", None)
    if isinstance(func, ast.Name):
        return func.id in WRAPPER_NAMES
    if isinstance(func, ast.Attribute):
        return func.attr in WRAPPER_NAMES
    return False


def _call_argument_identifiers(call: ast.Call) -> set[str]:
    """Collect every `ast.Name.id` / `ast.Attribute.attr` inside the argument subtree of `call`."""
    identifiers: set[str] = set()
    argument_nodes: list[ast.AST] = [*call.args, *(keyword.value for keyword in call.keywords)]
    for argument in argument_nodes:
        for node in ast.walk(argument):
            if isinstance(node, ast.Name):
                identifiers.add(node.id)
            elif isinstance(node, ast.Attribute):
                identifiers.add(node.attr)
    return identifiers


def _walk_scope(node: ast.AST):
    """Yield descendants of `node` without descending into nested function scopes."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        yield child
        yield from _walk_scope(child)


def _scope_class_bindings(function: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, str]:
    """Map same-function local names to class names from `x = ClassName(...)` / `x: T = ClassName` assignments."""
    bindings: dict[str, str] = {}
    for node in _walk_scope(function):
        if isinstance(node, ast.Assign):
            targets: list[ast.expr] = list(node.targets)
            value: ast.expr | None = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
            value = node.value
        else:
            continue
        if value is None:
            continue
        bound_class: str | None = None
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            bound_class = value.func.id
        elif isinstance(value, ast.Name):
            bound_class = value.id
        if bound_class is None:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                bindings[target.id] = bound_class
    return bindings


def scan_unwrapped_double_classes(tests_root: Path, *, repo_root: Path = REPO_ROOT) -> list[str]:
    """Return sorted finding ids ``tests/<path>::<ClassName>`` for every unwrapped `api_call` double class."""
    findings: list[str] = []
    for path in sorted(tests_root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        classes = _double_classes(tree)
        if not classes:
            continue
        class_names = {node.name for node in classes}
        wrapped: set[str] = set()

        # Direct evidence: a class name used inside any wrapper call's argument subtree, anywhere.
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _is_wrapper_call(node):
                for identifier in _call_argument_identifiers(node):
                    if identifier in class_names:
                        wrapped.add(identifier)

        # Indirect evidence: same-function locals bound to `ClassName(...)` / `ClassName` and passed
        # into a wrapper call within that same function scope only.
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            bindings = _scope_class_bindings(node)
            if not bindings:
                continue
            for inner in _walk_scope(node):
                if not (isinstance(inner, ast.Call) and _is_wrapper_call(inner)):
                    continue
                identifiers = _call_argument_identifiers(inner)
                for local_name, bound_class in bindings.items():
                    if local_name in identifiers and bound_class in class_names:
                        wrapped.add(bound_class)

        try:
            rel = path.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            rel = path.relative_to(tests_root).as_posix()
        for node in classes:
            if node.name not in wrapped:
                findings.append(f"{rel}::{node.name}")
    return sorted(findings)


def load_baseline(baseline_path: Path) -> list[BaselineEntry]:
    """Load schema-v2 baseline entries, failing closed on unknown versions or malformed records."""
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != BASELINE_SCHEMA_VERSION:
        raise ValueError(
            f"Invalid baseline {baseline_path}: expected schema_version {BASELINE_SCHEMA_VERSION} "
            "(migrate from v1 'unwrapped_modules' by hand; silent upgrades are refused)."
        )
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise ValueError(f"Invalid baseline {baseline_path}: expected list 'entries'.")
    parsed: list[BaselineEntry] = []
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError(f"Invalid baseline entry in {baseline_path}: {item!r} is not an object.")
        module, double, justification = item.get("module"), item.get("double"), item.get("justification")
        if not all(isinstance(value, str) and value.strip() for value in (module, double, justification)):
            raise ValueError(
                f"Invalid baseline entry in {baseline_path}: {item!r} lacks non-empty string "
                "'module', 'double', and 'justification'."
            )
        parsed.append(BaselineEntry(module=module, double=double, justification=justification))
    return sorted(parsed, key=lambda entry: entry.finding)


def write_baseline(baseline_path: Path, entries: list[BaselineEntry]) -> None:
    """Write schema-v2 baseline entries sorted by finding id."""
    payload = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "entries": [
            {"module": entry.module, "double": entry.double, "justification": entry.justification}
            for entry in sorted(entries, key=lambda entry: entry.finding)
        ],
    }
    baseline_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _parse_finding(finding: str) -> BaselineEntry:
    module, _, double = finding.partition("::")
    return BaselineEntry(module=module, double=double, justification=PLACEHOLDER_JUSTIFICATION)


def check_contract_doubles(
    *,
    tests_root: Path = DEFAULT_TESTS_ROOT,
    baseline_path: Path = DEFAULT_BASELINE,
    repo_root: Path = REPO_ROOT,
) -> tuple[list[str], list[str], list[str]]:
    """Compare live unwrapped double classes against the baseline.

    Returns `(new_unwrapped, stale_baseline, unjustified)` finding ids.
    """
    current = set(scan_unwrapped_double_classes(tests_root, repo_root=repo_root))
    entries = load_baseline(baseline_path)
    baselined = {entry.finding for entry in entries}
    new_unwrapped = sorted(current - baselined)
    stale_baseline = sorted(baselined - current)
    unjustified = sorted(entry.finding for entry in entries if entry.justification == PLACEHOLDER_JUSTIFICATION)
    return new_unwrapped, stale_baseline, unjustified


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the API-contract doubles ratchet check."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tests-root", type=Path, default=DEFAULT_TESTS_ROOT)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="Overwrite baseline with current unwrapped classes (placeholder justifications must be replaced).",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root if args.repo_root is not None else args.tests_root.resolve().parent
    if args.write_baseline:
        findings = scan_unwrapped_double_classes(args.tests_root, repo_root=repo_root)
        entries = [_parse_finding(finding) for finding in findings]
        write_baseline(args.baseline, entries)
        print(
            f"Wrote {len(entries)} unwrapped double class entry(ies) to {args.baseline} "
            "with placeholder justifications – replace each placeholder with a written rationale "
            "or wrap the double before the gate can pass."
        )
        return 0

    new_unwrapped, stale_baseline, unjustified = check_contract_doubles(
        tests_root=args.tests_root,
        baseline_path=args.baseline,
        repo_root=repo_root,
    )
    if new_unwrapped:
        print("ERROR: New unwrapped ApiPort double class(es) not in baseline:", file=sys.stderr)
        for finding in new_unwrapped:
            print(f"  - {finding}", file=sys.stderr)
    if stale_baseline:
        print("ERROR: Stale baseline entries (double class now wrapped or removed):", file=sys.stderr)
        for finding in stale_baseline:
            print(f"  - {finding}", file=sys.stderr)
    if unjustified:
        print("ERROR: Baseline entries missing a written justification:", file=sys.stderr)
        for finding in unjustified:
            print(f"  - {finding}", file=sys.stderr)
    if new_unwrapped or stale_baseline or unjustified:
        return 1
    entry_count = len(load_baseline(args.baseline))
    print(f"API contract double ratchet OK ({entry_count} baseline entry(ies)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
