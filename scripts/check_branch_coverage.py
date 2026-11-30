"""Pure branch coverage gate checking coverage.py JSON reports."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FileBranchStats:
    """Branch coverage summary for a single source file."""

    path: str
    covered_branches: int
    num_branches: int
    missing_branches: int
    partial_branches: int

    @property
    def branch_pct(self) -> float:
        """Pure branch coverage percentage (`100.0` when `num_branches == 0`)."""
        if self.num_branches <= 0:
            return 100.0
        return 100.0 * self.covered_branches / self.num_branches


@dataclass(frozen=True)
class BranchCoverageReport:
    """Evaluated pure branch coverage report and gate result."""

    covered_branches: int
    num_branches: int
    covered_statements: int
    num_statements: int
    combined_pct: float
    branch_pct: float
    min_branch_pct: float
    min_file_branch_pct: float | None
    min_file_branches: int
    lowest_files: list[FileBranchStats]
    failing_files: list[FileBranchStats]
    passed: bool


def evaluate_branch_coverage(
    data: object,
    *,
    min_branch_pct: float = 85.0,
    min_file_branch_pct: float | None = None,
    min_file_branches: int = 20,
    top_n: int = 15,
) -> BranchCoverageReport:
    """Evaluate a parsed `coverage.py` JSON dictionary against branch thresholds."""
    if not isinstance(data, dict):
        raise ValueError("Invalid coverage JSON payload: top-level value must be a JSON object.")
    raw_files = data.get("files")
    if not isinstance(raw_files, dict):
        raise ValueError("Invalid coverage JSON payload: missing 'files' object.")

    file_stats: list[FileBranchStats] = []
    tot_cov_branches = 0
    tot_num_branches = 0
    tot_cov_stmts = 0
    tot_num_stmts = 0

    for path, entry in raw_files.items():
        if not isinstance(entry, dict):
            continue
        summary = entry.get("summary")
        if not isinstance(summary, dict):
            continue
        cov_b = int(summary.get("covered_branches", 0))
        num_b = int(summary.get("num_branches", 0))
        miss_b = int(summary.get("missing_branches", max(0, num_b - cov_b)))
        part_b = int(summary.get("num_partial_branches", 0))
        cov_s = int(summary.get("covered_lines", 0))
        num_s = int(summary.get("num_statements", 0))

        tot_cov_branches += cov_b
        tot_num_branches += num_b
        tot_cov_stmts += cov_s
        tot_num_stmts += num_s

        if num_b > 0:
            file_stats.append(
                FileBranchStats(
                    path=str(path),
                    covered_branches=cov_b,
                    num_branches=num_b,
                    missing_branches=miss_b,
                    partial_branches=part_b,
                )
            )

    branch_pct = 100.0 * tot_cov_branches / tot_num_branches if tot_num_branches > 0 else 100.0
    denom = tot_num_stmts + tot_num_branches
    combined_pct = 100.0 * (tot_cov_stmts + tot_cov_branches) / denom if denom > 0 else 100.0

    candidates = [s for s in file_stats if s.num_branches >= min_file_branches]
    candidates.sort(key=lambda s: (s.branch_pct, -s.missing_branches, s.path))
    lowest_files = candidates[: max(0, top_n)]

    failing_files: list[FileBranchStats] = []
    if min_file_branch_pct is not None:
        failing_files = [s for s in candidates if s.branch_pct < min_file_branch_pct]

    passed = branch_pct >= min_branch_pct and not failing_files
    return BranchCoverageReport(
        covered_branches=tot_cov_branches,
        num_branches=tot_num_branches,
        covered_statements=tot_cov_stmts,
        num_statements=tot_num_stmts,
        combined_pct=combined_pct,
        branch_pct=branch_pct,
        min_branch_pct=min_branch_pct,
        min_file_branch_pct=min_file_branch_pct,
        min_file_branches=min_file_branches,
        lowest_files=lowest_files,
        failing_files=failing_files,
        passed=passed,
    )


def format_report(report: BranchCoverageReport) -> str:
    """Format a human-readable summary of pure branch coverage."""
    cmp_op = ">=" if report.branch_pct >= report.min_branch_pct else "<"
    lines = [
        (
            f"Branch coverage: {report.covered_branches}/{report.num_branches} "
            f"({report.branch_pct:.2f}% {cmp_op} {report.min_branch_pct:.2f}% required) | "
            f"Statements: {report.covered_statements}/{report.num_statements} | "
            f"Combined: {report.combined_pct:.2f}%"
        )
    ]
    if report.lowest_files:
        lines.append(f"Lowest branch coverage files (>= {report.min_file_branches} branches):")
        for item in report.lowest_files:
            lines.append(
                f"  {item.branch_pct:5.1f}% ({item.covered_branches:>3}/{item.num_branches:<3}, "
                f"miss={item.missing_branches:<3}, partial={item.partial_branches:<2}) {item.path}"
            )
    if report.failing_files and report.min_file_branch_pct is not None:
        lines.append(f"Files below minimum {report.min_file_branch_pct:.1f}% branch floor:")
        for item in report.failing_files:
            lines.append(f"  FAIL {item.branch_pct:5.1f}% {item.path}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for checking a coverage.py JSON report."""
    parser = argparse.ArgumentParser(description="Verify pure branch coverage threshold from coverage JSON.")
    parser.add_argument("--json", type=Path, default=Path("coverage.json"), help="Path to coverage JSON file.")
    parser.add_argument("--min-branch", type=float, default=85.0, help="Minimum total branch coverage percentage.")
    parser.add_argument(
        "--min-file-branch",
        type=float,
        default=None,
        help="Optional minimum per-file branch coverage percentage (for files with >= --min-file-branches).",
    )
    parser.add_argument(
        "--min-file-branches",
        type=int,
        default=20,
        help="Branch count threshold for per-file reporting/enforcement.",
    )
    parser.add_argument("--top", type=int, default=15, help="Number of lowest-branch files to display.")
    args = parser.parse_args(argv)

    if not args.json.exists():
        print(f"ERROR: Coverage JSON file not found: {args.json}", file=sys.stderr)
        return 2

    try:
        payload = json.loads(args.json.read_text(encoding="utf-8"))
        report = evaluate_branch_coverage(
            payload,
            min_branch_pct=args.min_branch,
            min_file_branch_pct=args.min_file_branch,
            min_file_branches=args.min_file_branches,
            top_n=args.top,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: Failed to read or parse coverage JSON {args.json}: {exc}", file=sys.stderr)
        return 2
    print(format_report(report))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
