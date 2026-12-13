"""AST ratchet gate ensuring hand-written `ApiPort` doubles in `tests/` use `ContractCheckingApiPort`."""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TESTS_ROOT = REPO_ROOT / "tests"
DEFAULT_BASELINE = REPO_ROOT / "scripts" / "api_contract_baseline.json"
WRAPPER_NAMES: frozenset[str] = frozenset({"ContractCheckingApiPort", "contract_checked"})


def _module_has_api_call_class(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "api_call":
                    return True
    return False


def _module_uses_contract_wrapper(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.ImportFrom, ast.Import)):
            if any(alias.name in WRAPPER_NAMES for alias in node.names):
                return True
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            if any(arg.arg == "contract_checked" for arg in all_args):
                return True
    return False


def scan_unwrapped_double_modules(tests_root: Path, *, repo_root: Path = REPO_ROOT) -> list[str]:
    """Return sorted relative POSIX paths of test modules defining an unwrapped `api_call` double."""
    unwrapped: list[str] = []
    for path in sorted(tests_root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        if _module_has_api_call_class(tree) and not _module_uses_contract_wrapper(tree):
            try:
                rel = path.resolve().relative_to(repo_root.resolve()).as_posix()
            except ValueError:
                rel = path.relative_to(tests_root).as_posix()
            unwrapped.append(rel)
    return sorted(unwrapped)


def load_baseline(baseline_path: Path) -> list[str]:
    """Load `unwrapped_modules` list from `api_contract_baseline.json`."""
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    modules = data.get("unwrapped_modules")
    if not isinstance(modules, list) or not all(isinstance(item, str) for item in modules):
        raise ValueError(f"Invalid baseline schema in {baseline_path}: expected string list 'unwrapped_modules'.")
    return sorted(modules)


def write_baseline(baseline_path: Path, modules: list[str]) -> None:
    """Write sorted `unwrapped_modules` list to `api_contract_baseline.json`."""
    payload = {
        "schema_version": 1,
        "unwrapped_modules": sorted(modules),
    }
    baseline_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def check_contract_doubles(
    *,
    tests_root: Path = DEFAULT_TESTS_ROOT,
    baseline_path: Path = DEFAULT_BASELINE,
    repo_root: Path = REPO_ROOT,
) -> tuple[list[str], list[str]]:
    """Compare live unwrapped doubles against baseline, returning `(new_unwrapped, stale_baseline)`."""
    current = set(scan_unwrapped_double_modules(tests_root, repo_root=repo_root))
    baseline = set(load_baseline(baseline_path))
    new_unwrapped = sorted(current - baseline)
    stale_baseline = sorted(baseline - current)
    return new_unwrapped, stale_baseline


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the API-contract doubles ratchet check."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tests-root", type=Path, default=DEFAULT_TESTS_ROOT)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--write-baseline", action="store_true", help="Overwrite baseline with current unwrapped set.")
    args = parser.parse_args(argv)

    repo_root = args.repo_root if args.repo_root is not None else args.tests_root.resolve().parent
    if args.write_baseline:
        modules = scan_unwrapped_double_modules(args.tests_root, repo_root=repo_root)
        write_baseline(args.baseline, modules)
        print(f"Wrote {len(modules)} unwrapped double module(s) to {args.baseline}")
        return 0

    new_unwrapped, stale_baseline = check_contract_doubles(
        tests_root=args.tests_root,
        baseline_path=args.baseline,
        repo_root=repo_root,
    )
    if new_unwrapped:
        print("ERROR: New unwrapped ApiPort double module(s) not in baseline:", file=sys.stderr)
        for mod in new_unwrapped:
            print(f"  - {mod}", file=sys.stderr)
    if stale_baseline:
        print("ERROR: Stale baseline entries (module now wrapped or removed):", file=sys.stderr)
        for mod in stale_baseline:
            print(f"  - {mod}", file=sys.stderr)
    if new_unwrapped or stale_baseline:
        return 1
    current_count = len(load_baseline(args.baseline))
    print(f"API contract double ratchet OK ({current_count} grandfathered baseline module(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
