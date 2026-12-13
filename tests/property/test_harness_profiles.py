"""Harness, profile, determinism, replay, and smoke tests for property-based testing."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings

from tests.property.strategies import (
    access_rule_entries,
    assets,
    cp_objects,
    cp_services,
    domain_infos,
    gateway_topology_entries,
    https_rule_entries,
    nat_rule_entries,
    rulebase_layer_entries,
    rulebase_package_layer_entries,
    rulebase_section_entries,
    run_async_isolated,
    threat_rule_entries,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.property
@pytest.mark.spec("SCN-ITEST-039-1")
def test_ci_profile_runs_are_deterministic(tmp_path: Path) -> None:
    """Two CI runs on an unchanged commit generate identical Hypothesis input sequences."""
    out1 = tmp_path / "run1.txt"
    out2 = tmp_path / "run2.txt"
    script = (
        "import pathlib, sys\n"
        "import tests.conftest\n"
        "from hypothesis import given, strategies as st\n"
        "seen = []\n"
        "@given(st.integers(), st.text(max_size=8))\n"
        "def prop(x, s):\n"
        "    seen.append((x, s))\n"
        "prop()\n"
        "pathlib.Path(sys.argv[1]).write_text(repr(seen), encoding='utf-8')\n"
    )
    env = {k: v for k, v in os.environ.items() if k != "HYPOTHESIS_PROFILE"}
    env["CI"] = "true"
    subprocess.run([sys.executable, "-c", script, str(out1)], cwd=_REPO_ROOT, env=env, check=True)
    subprocess.run([sys.executable, "-c", script, str(out2)], cwd=_REPO_ROOT, env=env, check=True)
    assert out1.read_text(encoding="utf-8") == out2.read_text(encoding="utf-8")


@pytest.mark.property
@pytest.mark.spec("SCN-ITEST-039-2")
def test_failure_output_includes_minimal_input_and_replay_instruction(tmp_path: Path) -> None:
    """Failing property output prints the minimal shrunk input and an `@reproduce_failure` decorator."""
    test_file = tmp_path / "test_failing_prop_sample.py"
    test_file.write_text(
        "import tests.conftest\n"
        "from hypothesis import given, strategies as st\n"
        "\n"
        "@given(st.integers(min_value=0, max_value=1000))\n"
        "def test_always_below_ten(val: int) -> None:\n"
        "    assert val < 10\n",
        encoding="utf-8",
    )
    env = {k: v for k, v in os.environ.items() if k != "HYPOTHESIS_PROFILE"}
    env["CI"] = "true"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--noconftest", str(test_file)],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    combined = proc.stdout + proc.stderr
    assert proc.returncode != 0
    assert "Failing test case: test_always_below_ten(" in combined
    assert "val=10" in combined
    assert "@reproduce_failure(" in combined


@pytest.mark.property
@pytest.mark.spec("SCN-ITEST-039-3")
def test_thorough_profile_runs_at_least_ten_times_default_examples(tmp_path: Path) -> None:
    """Setting `HYPOTHESIS_PROFILE=thorough` executes at least 10x the default example budget."""
    script = (
        "import os; "
        "import tests.conftest; "
        "from hypothesis import given, strategies as st; "
        "count = 0\n"
        "@given(st.integers())\n"
        "def prop(_x):\n"
        "    global count\n"
        "    count += 1\n"
        "prop(); "
        "print(count)"
    )
    default_env = {k: v for k, v in os.environ.items() if k not in ("HYPOTHESIS_PROFILE", "CI")}
    thorough_env = {**default_env, "HYPOTHESIS_PROFILE": "thorough"}
    res_default = subprocess.run(
        [sys.executable, "-c", script],
        cwd=_REPO_ROOT,
        env=default_env,
        capture_output=True,
        text=True,
        check=True,
    )
    res_thorough = subprocess.run(
        [sys.executable, "-c", script],
        cwd=_REPO_ROOT,
        env=thorough_env,
        capture_output=True,
        text=True,
        check=True,
    )
    default_count = int(res_default.stdout.strip().splitlines()[-1])
    thorough_count = int(res_thorough.stdout.strip().splitlines()[-1])
    assert thorough_count >= 10 * default_count


@pytest.mark.property
@settings(max_examples=100)
@given(
    dom=domain_infos(),
    obj=cp_objects(),
    svc=cp_services(),
    asset=assets(),
    topo=gateway_topology_entries(),
    pkg_layer=rulebase_package_layer_entries(),
    layer=rulebase_layer_entries(),
    section=rulebase_section_entries(),
    access_rule=access_rule_entries(),
    nat_rule=nat_rule_entries(),
    https_rule=https_rule_entries(),
    threat_rule=threat_rule_entries(),
)
def test_strategy_smoke_builds_all_models(
    dom: object,
    obj: object,
    svc: object,
    asset: object,
    topo: object,
    pkg_layer: object,
    layer: object,
    section: object,
    access_rule: object,
    nat_rule: object,
    https_rule: object,
    threat_rule: object,
) -> None:
    """Smoke check building 100 valid instances of every shared strategy and running an isolated loop."""
    assert dom is not None
    assert obj is not None
    assert svc is not None
    assert asset is not None
    assert topo is not None
    assert all(x is not None for x in (pkg_layer, layer, section, access_rule, nat_rule, https_rule, threat_rule))

    async def _noop() -> int:
        return 1

    assert run_async_isolated(_noop) == 1
