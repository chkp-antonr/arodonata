"""Property-based Virtual System name allow-list and bash script safety tests (P2)."""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata import (
    ArodonataClient,
    ArodonataSettings,
    GatewayCommand,
    GatewayCommandBundle,
    ValidationError,
)
from arodonata.core.models.gateway_exec import validate_vs_token
from arodonata.core.models.topology import GatewayCliTarget
from arodonata.core.services.gateway_exec.compiler import (
    compile_adhoc_vs_wrapped_script,
    compile_gateway_command_bundle,
)
from arodonata.core.services.topology.route_scripts import (
    build_route_collection_script,
    format_route_collection_repository_args,
)
from arodonata.testing import FileReplayApiMock
from tests.property.strategies import run_async_isolated

_SAFE_VS_PATTERN = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$")
_ASCII_FIRST = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_."
_ASCII_REST = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"

_VALID_VS_TOKENS = st.builds(
    lambda first, rest: first + rest,
    st.sampled_from(_ASCII_FIRST),
    st.text(alphabet=_ASCII_REST, min_size=0, max_size=63),
)

_FORBIDDEN_SAMPLES = st.one_of(
    st.just(""),
    st.just("   "),
    st.just("-leading"),
    st.just("bad#name"),
    st.just("bad%name"),
    st.just("bad=name"),
    st.just("bad name"),
    st.just("nonascii-é"),
    st.just("x" * 65),
    st.builds(
        lambda prefix, ch, suffix: f"{prefix}{ch}{suffix}",
        st.text(alphabet=_ASCII_FIRST, min_size=1, max_size=6),
        st.sampled_from(list("#%= \t\n;|$`\"'\\<>()[]{}*?!") + ["é", "ü", "Я"]),
        st.text(alphabet=_ASCII_FIRST, min_size=1, max_size=6),
    ),
    st.text(alphabet=_ASCII_REST, min_size=1, max_size=16).map(lambda s: "-" + s),
    st.text(alphabet=_ASCII_FIRST, min_size=65, max_size=80),
)


class _RecordingCliTransport:
    """Test transport that records calls so pre-transport validation can be asserted."""

    def __init__(self) -> None:
        self.calls: list[Any] = []

    async def execute_command(self, target: Any, command: str, **_kwargs: Any) -> Any:
        self.calls.append((target, command))
        raise AssertionError("transport must not be called on invalid VS name")


def _check_bash_syntax(script: str) -> None:
    bash_path = shutil.which("bash")
    if bash_path is None:
        pytest.skip("bash binary unavailable")
    proc = subprocess.run([bash_path, "-n"], input=script, text=True, capture_output=True, check=False)
    assert proc.returncode == 0, f"bash -n failed: {proc.stderr}\n--- script ---\n{script}"


_REUSABLE_REPLAY_MOCK = FileReplayApiMock()


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-009-1")
@pytest.mark.invariant("INV-GWEXEC-001")
@given(bad_name=_FORBIDDEN_SAMPLES)
def test_invalid_vs_names_raise_validation_error_before_transport(bad_name: str) -> None:
    """Names outside the allow-list raise ValidationError naming the value before any transport call."""
    with pytest.raises(ValidationError) as exc_info:
        validate_vs_token(bad_name, label="vs_name")
    assert repr(bad_name) in str(exc_info.value)

    with pytest.raises(ValidationError) as scope_exc:
        GatewayCommand(command="uname", vs_scope=[bad_name])
    assert repr(bad_name) in str(scope_exc.value)

    with pytest.raises(ValidationError) as route_exc:
        build_route_collection_script(vs_name=bad_name)
    assert repr(bad_name) in str(route_exc.value)

    bad_target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw1",
        gateway_type="vsx-gateway",
        node_uid="gw-1",
        node_name="gw1",
        vs_name=bad_name,
    )
    with pytest.raises(ValidationError) as repo_exc:
        format_route_collection_repository_args(bad_target, max_routes=100)
    assert repr(bad_name) in str(repo_exc.value)

    async def _run_no_transport() -> None:
        transport = _RecordingCliTransport()
        async with ArodonataClient(
            ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="k", tls_trust="lab-memory"),
            api=_REUSABLE_REPLAY_MOCK,
            gateway_cli=transport,  # type: ignore[arg-type]
        ) as client:
            with pytest.raises(ValidationError) as cmd_exc:
                bad_bundle = GatewayCommandBundle(name="b1", commands={"u": "uname"}, vs_scope=[bad_name])
                await client.collect_gateway_commands(bad_bundle, raw_targets=["192.0.2.1"])
            assert repr(bad_name) in str(cmd_exc.value)
            assert transport.calls == []

            with pytest.raises(ValidationError) as adhoc_exc:
                await client.run_gateway_script(
                    "uname",
                    wrap_vs_context=True,
                    vs_scope=[bad_name],
                    raw_targets=["192.0.2.1"],
                )
            assert repr(bad_name) in str(adhoc_exc.value)
            assert transport.calls == []

    run_async_isolated(_run_no_transport)


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-009-2")
@given(vs_name=_VALID_VS_TOKENS.filter(lambda s: s.upper() != "VS0" and s != "0"))
def test_accepted_vs_names_compile_safely_and_tokenize_as_data(vs_name: str) -> None:
    """Every accepted VS token compiles cleanly under bash -n and appears only as an inert data token."""
    validated = validate_vs_token(vs_name)
    assert _SAFE_VS_PATTERN.fullmatch(validated)

    bundle = GatewayCommandBundle(
        name="prop-bundle",
        commands={"fw_ver": GatewayCommand(command="fw ver", vs_scope=[validated])},
        vs_scope=[validated],
    )
    bundle_script = compile_gateway_command_bundle(bundle)
    adhoc_script = compile_adhoc_vs_wrapped_script("fw ver", vs_name=validated)
    route_script = build_route_collection_script(vs_name=validated)

    for script in (bundle_script, adhoc_script, route_script):
        tokens = shlex.split(script)
        assert any(
            tok == validated or tok == f"_target_vs={validated}" or tok == f"vs_name={validated}" for tok in tokens
        ), f"Expected whole/assigned token {validated!r} in shlex output"
        _check_bash_syntax(script)

    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Corp",
        gateway_uid="gw-1",
        gateway_name="gw1",
        gateway_type="vsx-gateway",
        node_uid="gw-1",
        node_name="gw1",
        vs_name=validated,
    )
    repo_args = format_route_collection_repository_args(target, max_routes=500)
    assert shlex.split(repo_args) == ["500", "0", validated]


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-009-3")
@pytest.mark.parametrize("sample", ["VS_1", "vs-edge-01", "DMZ.vsx", "VS0", "  VS_1  ", "\tvs-edge-01\n"])
def test_conventional_vs_names_are_accepted_unchanged_after_trimming(sample: str) -> None:
    """Conventional VS names (with optional outer whitespace) validate to their trimmed form."""
    expected = sample.strip()
    assert validate_vs_token(sample) == expected
    bundle = GatewayCommandBundle(name="conv-v1", commands={"u": "uname"}, vs_scope=[sample])
    assert bundle.vs_scope == [sample]
    script = compile_adhoc_vs_wrapped_script("uname", vs_name=sample)
    if expected != "VS0":
        assert f"_target_vs={shlex.quote(expected)}" in script
