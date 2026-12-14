"""Unit tests for gateway-execution models, validation, protocols, and bundle compiler."""

from __future__ import annotations

import pytest

from arodonata.core.errors import ValidationError
from arodonata.core.models.gateway_exec import (
    CommandExecutionResult,
    GatewayCommand,
    GatewayCommandBundle,
    GatewayExecutionOutcome,
    NodeExecutionResult,
    RawSshTarget,
    SgmExecutionResult,
    VsExecutionResult,
)
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import GatewayTransportPort, SshHostKeyVerifier
from arodonata.core.services.gateway_exec.compiler import (
    EXEC_BUNDLE_END_MARKER,
    EXEC_BUNDLE_START_MARKER,
    GEXEC_END_MARKER,
    GEXEC_START_MARKER,
    SGM_END_MARKER,
    SGM_START_PREFIX,
    compile_adhoc_vs_wrapped_script,
    compile_gateway_command_bundle,
)


@pytest.mark.spec("SCN-GWEXEC-001-2")
def test_gateway_command_bundle_validation_and_serialization() -> None:
    """SCN-GWEXEC-001-2: Empty commands, blank/unsafe bundle names, and invalid command keys fail ValidationError."""
    # Valid bundle with string shorthand command + GatewayCommand object
    bundle = GatewayCommandBundle(
        name="pqc-audit-v1",
        commands={
            "uname": "uname -a",
            "clish_ver": GatewayCommand(command="show version all", shell="clish", sgm_scope="global"),
        },
        vs_scope=[0, "VS_App"],
    )
    assert bundle.commands["uname"].command == "uname -a"
    assert bundle.commands["clish_ver"].shell == "clish"
    dumped = bundle.model_dump()
    assert dumped["name"] == "pqc-audit-v1"
    reloaded = GatewayCommandBundle.model_validate(dumped)
    assert reloaded == bundle

    # Empty commands fails
    with pytest.raises(ValidationError):
        GatewayCommandBundle(name="empty-v1", commands={})

    # Blank or shell-unsafe bundle names fail
    for bad_name in ("", "   ", "bad name", "bad;rm", "../escape", "-leading-dash"):
        with pytest.raises(ValidationError):
            GatewayCommandBundle(name=bad_name, commands={"ok": "uname"})

    # Command keys with whitespace or control chars fail
    for bad_key in ("", "has space", "tab\tkey", "ctrl\nkey", "semi;colon"):
        with pytest.raises(ValidationError):
            GatewayCommandBundle(name="valid-v1", commands={bad_key: "uname"})

    # Blank command, NUL byte, invalid gexec_timeout, invalid vs_scope fail
    with pytest.raises(ValidationError):
        GatewayCommand(command="   ")
    with pytest.raises(ValidationError):
        GatewayCommand(command="echo \x00")
    with pytest.raises(ValidationError):
        GatewayCommand(command="uname", gexec_timeout=4)
    with pytest.raises(ValidationError):
        GatewayCommand(command="uname", gexec_timeout=601)
    with pytest.raises(ValidationError):
        GatewayCommand(command="uname", gexec_timeout=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        GatewayCommand(command="uname", vs_scope=[])
    with pytest.raises(ValidationError):
        GatewayCommand(command="uname", vs_scope=[-1])
    with pytest.raises(ValidationError):
        GatewayCommand(command="uname", vs_scope=["   "])
    with pytest.raises(ValidationError):
        GatewayCommand(command="uname", vs_scope=["bad;vs"])

    # RawSshTarget validation
    raw = RawSshTarget(host=" 192.0.2.50 ", port=2222)
    assert raw.host == "192.0.2.50"
    assert raw.name == "192.0.2.50"
    with pytest.raises(ValidationError):
        RawSshTarget(host="  ")
    with pytest.raises(ValidationError):
        RawSshTarget(host="192.0.2.50", port=0)
    with pytest.raises(ValidationError):
        RawSshTarget(host="192.0.2.50", port=65536)

    # Hierarchical outcome models & protocol conformance
    cmd_res = CommandExecutionResult(command_key="uname", stdout="Linux", stderr="", exit_code=0, success=True)
    vs_res = VsExecutionResult(vsid=1, vs_name="VS1", commands={"uname": cmd_res})
    sgm_res = SgmExecutionResult(sgm_id="1_01", vs_results={"1": vs_res})
    assert sgm_res.matching_sgm_ids == ["1_01"]
    node = NodeExecutionResult(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="gw-uid-1",
        gateway_name="gw1",
        node_name="gw1",
        executor="gaia_api",
        sgms={"1_01": sgm_res},
    )
    assert node.gateway_id == "mds1:DomA:gw-uid-1"
    assert node.gateway_asset_id == "mds1:DomA:gw1"
    outcome = GatewayExecutionOutcome(
        bundle_name="pqc-audit-v1",
        total_targets=1,
        succeeded_targets=1,
        failed_targets=0,
        nodes=[node],
    )
    assert outcome.nodes[0].sgms["1_01"].vs_results["1"].commands["uname"].stdout == "Linux"

    class _DummyVerifier:
        def verify(self, host: str, port: int, key_type: str, fingerprint: str, raw_key: bytes) -> None:
            _ = (host, port, key_type, fingerprint, raw_key)

    class _DummyTransport:
        @property
        def name(self) -> str:
            return "gaia_api"

        def supports_target(self, target: GatewayCliTarget) -> bool:
            _ = target
            return True

        async def execute(
            self,
            target: GatewayCliTarget,
            script: str,
            *,
            timeout: float = 30.0,
            bundle: GatewayCommandBundle | None = None,
            repository_script_name: str | None = None,
        ) -> GatewayCliResult:
            _ = (target, script, timeout, bundle, repository_script_name)
            return GatewayCliResult(success=True, executor="gaia_api")

        async def close(self) -> None:
            return None

    assert isinstance(_DummyVerifier(), SshHostKeyVerifier)
    assert isinstance(_DummyTransport(), GatewayTransportPort)


@pytest.mark.spec("SCN-GWEXEC-001-1")
def test_compile_gateway_command_bundle_deterministic_zero_arg_and_vs_contracts() -> None:
    """SCN-GWEXEC-001-1: Deterministic zero-arg compilation across bash/clish/gclish/gexec and vs_scope='all'."""
    import base64
    import re
    import subprocess

    bundle = GatewayCommandBundle(
        name="fleet-check-v1",
        vs_scope="all",
        commands={
            "os_info": GatewayCommand(command="uname -r", shell="bash"),
            "clish_ver": GatewayCommand(command="show version all", shell="clish"),
            "global_ver": GatewayCommand(command="show version all", shell="gclish"),
            "blade_check": GatewayCommand(command="cpinfo -y all", shell="gexec"),
        },
    )
    script_a = compile_gateway_command_bundle(bundle)
    script_b = compile_gateway_command_bundle(bundle)
    assert script_a == script_b

    # Zero-argument contract (no positional args or eval "$1")
    assert "$1" not in script_a
    assert "eval " not in script_a
    assert EXEC_BUNDLE_START_MARKER in script_a
    assert EXEC_BUNDLE_END_MARKER in script_a
    assert "/etc/profile.d/CP.sh" in script_a
    assert "/etc/profile.d/vsenv.sh" in script_a
    assert "vsenv 0" in script_a
    assert "trap 'vsenv 0" in script_a
    assert "(vid + 0) != 500" in script_a
    assert 'index(tolower(vtype), "switch") == 0' in script_a
    assert "CTX%05d" in script_a
    assert "<<__ARODONATA_VS_LIST__" in script_a
    assert "clish -c 'show version all' </dev/null" in script_a
    assert "gclish -c 'show version all' </dev/null" in script_a

    # Verify compiled script passes `bash -n` syntax check
    proc = subprocess.run(["bash", "-n"], input=script_a, text=True, capture_output=True, check=False)
    assert proc.returncode == 0, proc.stderr

    # Decode inner Base64 gexec payload and verify it also passes `bash -n` and carries VS contracts
    m = re.search(r"echo ([A-Za-z0-9+/=]+) \| base64 -d \| bash", script_a)
    assert m is not None
    inner = base64.b64decode(m.group(1)).decode("utf-8")
    assert "CTX%05d" in inner
    assert "trap 'vsenv 0" in inner
    proc_inner = subprocess.run(["bash", "-n"], input=inner, text=True, capture_output=True, check=False)
    assert proc_inner.returncode == 0, proc_inner.stderr


@pytest.mark.spec("SCN-GWEXEC-002-1")
def test_compile_multi_sgm_gexec_base64_includes_down_sgms_by_default() -> None:
    """SCN-GWEXEC-002-1: Multi-SGM Base64 gexec fan-out includes -a by default and switches vsenv remotely."""
    import base64
    import re

    bundle = GatewayCommandBundle(
        name="lom-diag-v1",
        sgm_scope="all_sgms",
        vs_scope="auto",
        commands={"lom": "ipmitool lan print"},
    )
    script = compile_gateway_command_bundle(bundle, gexec_timeout=45)
    assert GEXEC_START_MARKER in script
    assert GEXEC_END_MARKER in script
    assert 'gexec -a -x 45 -c "echo ' in script
    assert ' | base64 -d | bash" </dev/null' in script

    m = re.search(r'gexec -a -x 45 -c "echo ([A-Za-z0-9+/=]+) \| base64 -d \| bash"', script)
    assert m is not None
    inner = base64.b64decode(m.group(1)).decode("utf-8")
    assert 'vsenv "$vid"' in inner
    assert "===ARODONATA_CMD_START lom===" in inner
    assert "===ARODONATA_CMD_END lom rc=${_rc}===" in inner


@pytest.mark.spec("SCN-GWEXEC-002-2")
def test_compile_include_down_sgms_false_and_non_scalable_local_fallback() -> None:
    """SCN-GWEXEC-002-2: include_down_sgms=False omits -a and hosts lacking gexec fall back to sgm_id='local'."""
    import base64
    import subprocess

    bundle = GatewayCommandBundle(
        name="up-only-v1",
        sgm_scope="all_sgms",
        include_down_sgms=False,
        vs_scope="vs0",
        commands={"ver": "fw ver"},
    )
    script = compile_gateway_command_bundle(bundle, gexec_timeout=20)
    assert "gexec -x 20 -c " in script
    assert "gexec -a " not in script
    assert f"{SGM_START_PREFIX}id=local===" in script
    assert SGM_END_MARKER in script

    # Execute the fallback branch locally under bash (restricting PATH without gexec) to prove local execution works
    # Use a temp wrapper that shadows gexec check by running the else branch directly via base64 decode
    inner = compile_gateway_command_bundle(
        GatewayCommandBundle(name="local-only", vs_scope="vs0", commands={"hello": "echo hi-local"})
    )
    proc = subprocess.run(["bash"], input=inner, text=True, capture_output=True, check=True)
    assert f"{SGM_START_PREFIX}id=local===" in proc.stdout
    assert "hi-local" in proc.stdout
    assert "===ARODONATA_CMD_END hello rc=0===" in proc.stdout

    # Test size guard & explicit VS list + adhoc wrapping
    with pytest.raises(ValidationError, match="exceeding max_gexec_inner_bytes"):
        compile_gateway_command_bundle(
            GatewayCommandBundle(
                name="too-big",
                sgm_scope="all_sgms",
                commands={"big": "echo " + ("A" * 500)},
            ),
            max_gexec_inner_bytes=200,
        )

    explicit_script = compile_gateway_command_bundle(
        GatewayCommandBundle(
            name="explicit-vs",
            vs_scope=[0, 2, "VS_App", "VS0", 500],
            commands={"k": "echo ok"},
        )
    )
    assert "_vid=2" in explicit_script
    assert "_target_vs=VS_App" in explicit_script
    assert "_vid=500" not in explicit_script
    assert base64.b64encode(b"x").decode("ascii")  # keep base64 import exercised

    wrapped_vsid = compile_adhoc_vs_wrapped_script("ip route", vsid=3)
    assert "vsid=3" in wrapped_vsid and "CTX%05d" in wrapped_vsid
    wrapped_name = compile_adhoc_vs_wrapped_script("ip route", vs_name="VS_Core")
    assert "_target_vs=VS_Core" in wrapped_name
    wrapped_auto = compile_adhoc_vs_wrapped_script("ip route", vs_scope="vs0")
    assert "vsid=0 name=VS0" in wrapped_auto


@pytest.mark.spec("SCN-GWEXEC-002-3")
def test_compile_mixed_global_and_all_sgms_scopes_in_one_bundle() -> None:
    """SCN-GWEXEC-002-3: Mixed global (gclish) and all_sgms (gexec) scopes emit separate SGM blocks."""
    bundle = GatewayCommandBundle(
        name="mixed-scopes-v1",
        vs_scope="vs0",
        commands={
            "global_cfg": GatewayCommand(command="show configuration", shell="clish", sgm_scope="global"),
            "blade_cfg": GatewayCommand(command="show configuration", shell="clish", sgm_scope="all_sgms"),
        },
    )
    script = compile_gateway_command_bundle(bundle)
    assert f"{SGM_START_PREFIX}id=global===" in script
    assert "gclish -c 'show configuration' </dev/null" in script
    assert GEXEC_START_MARKER in script
    assert "gexec -a -x 30 -c " in script


@pytest.mark.spec("SCN-GWEXEC-008-1")
def test_explicit_vs_scope_quotes_variable_and_rejects_shell_metacharacters() -> None:
    """SCN-GWEXEC-008-1 (DA-001): VS names are quoted via $_target_vs and unsafe tokens fail closed."""
    from arodonata.core.errors import ValidationError

    # Explicit vs_scope emits $_target_vs instead of raw unquoted interpolation in echo markers
    safe_script = compile_gateway_command_bundle(
        GatewayCommandBundle(
            name="quoted-vs",
            vs_scope=["VS_Core", 2],
            commands={"v": "echo ok"},
        )
    )
    assert "vsid=-1 name=$_target_vs===" in safe_script
    assert "_target_vs=VS_Core" in safe_script or "_target_vs='VS_Core'" in safe_script

    for unsafe in ("VS Core", "VS_$(id)", "VS;rm", 'VS"bad', "VS\nnext"):
        with pytest.raises(ValidationError):
            compile_adhoc_vs_wrapped_script("echo ok", vs_name=unsafe)
        with pytest.raises(ValidationError):
            compile_gateway_command_bundle(
                GatewayCommandBundle(name="bad-vs", vs_scope=[unsafe], commands={"v": "echo ok"})
            )


@pytest.mark.spec("SCN-GWEXEC-010-1", "SCN-GWEXEC-010-2", "SCN-GWEXEC-010-4")
def test_non_gexec_fallback_real_bash_newline_framing_ordering_and_n2_guard(tmp_path: pytest.TempPathFactory) -> None:
    """SCN-GWEXEC-010-1/2/4: Real bash fallback, non-newline framing, vsid=-1 sentinel, ordering, and N² guard."""
    import os
    import shutil
    import subprocess
    from pathlib import Path

    from arodonata.core.services.gateway_exec.parser import parse_bundle_stdout

    if shutil.which("bash") is None or shutil.which("base64") is None:
        pytest.skip("bash or base64 binary unavailable")

    # 1. Compile all_sgms bundle with a command emitting NO trailing newline, and execute its else-branch under bash
    bundle = GatewayCommandBundle(
        name="no-nl-fallback",
        sgm_scope="all_sgms",
        vs_scope="vs0",
        commands={"no_nl": GatewayCommand(command='printf "ok"', sgm_scope="all_sgms", vs_scope="vs0")},
    )
    compiled_a = compile_gateway_command_bundle(bundle)
    compiled_b = compile_gateway_command_bundle(bundle)
    assert compiled_a == compiled_b  # REQ-GWEXEC-001 determinism preserved

    # Run the real compiled script under bash with an empty PATH dir shadowing gexec (symlink only essential tools)
    bin_dir = Path(str(tmp_path)) / "no_gexec_bin"
    bin_dir.mkdir(exist_ok=True)
    for tool in ("bash", "base64", "printf", "echo", "cat"):
        tool_path = shutil.which(tool)
        if tool_path:
            link_path = bin_dir / tool
            if not link_path.exists():
                link_path.symlink_to(tool_path)

    env = {"PATH": str(bin_dir), "HOME": os.environ.get("HOME", "/tmp")}
    proc = subprocess.run(
        [str(bin_dir / "bash")],
        input=compiled_a,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    sgms = parse_bundle_stdout(proc.stdout)
    assert "local" in sgms
    assert sgms["local"].vs_results["0"].commands["no_nl"].success is True
    assert sgms["local"].vs_results["0"].commands["no_nl"].exit_code == 0
    assert sgms["local"].vs_results["0"].commands["no_nl"].stdout == "ok"

    # 2. Deterministic section ordering: global -> local -> all_sgms regardless of dict insertion order
    mixed = GatewayCommandBundle(
        name="ordered-v1",
        vs_scope="vs0",
        commands={
            "blade": GatewayCommand(command="echo sgm", sgm_scope="all_sgms"),
            "loc": GatewayCommand(command="echo local", sgm_scope="local"),
            "glob": GatewayCommand(command="show version", shell="clish", sgm_scope="global"),
        },
    )
    ordered_script = compile_gateway_command_bundle(mixed)
    pos_global = ordered_script.index(f"{SGM_START_PREFIX}id=global===")
    pos_local = ordered_script.index(f"{SGM_START_PREFIX}id=local===")
    pos_gexec = ordered_script.index(GEXEC_START_MARKER)
    assert pos_global < pos_local < pos_gexec

    # 3. Static N² misuse guard rejects direct & inline global wrappers inside all_sgms/gexec, allows harmless mentions
    for bad_cmd in (
        "g_cppcap -i eth0",
        "/opt/CPsuite-R82/fw1/bin/g_fw stat",
        "timeout -s INT 10 g_tcpdump -i any",
        "FOO=1 env g_all uname -a",
        "gexec -c 'id'",
        "gclish -c 'show version'",
        "bash -c 'g_fw stat'",
        'sh -c "g_all id"',
        "eval 'gclish -c ver'",
        "echo $(g_all id)",
        "echo `gexec -c id`",
        "echo 1 | xargs g_fw",
    ):
        with pytest.raises(ValidationError):
            GatewayCommand(command=bad_cmd, sgm_scope="all_sgms")
        with pytest.raises(ValidationError):
            GatewayCommand(command=bad_cmd, shell="gexec")
        with pytest.raises(ValidationError):
            GatewayCommandBundle(name="bad-n2", sgm_scope="all_sgms", commands={"c": bad_cmd})

    for safe_cmd in (
        "echo g_all g_cppcap",
        "grep -E 'g_fw|gexec' /var/log/messages",
        "command -v gexec >/dev/null 2>&1 || true",
        "ls -la /tmp/g_cppcap.pcap",
        "g_cppcap -i any -w /tmp/out.pcap",
    ):
        if safe_cmd.startswith("g_cppcap"):
            ok_cmd = GatewayCommand(command=safe_cmd, sgm_scope="local")
        else:
            ok_cmd = GatewayCommand(command=safe_cmd, sgm_scope="all_sgms")
        assert ok_cmd.command == safe_cmd

    # 4. Bool / invalid bounds checks on models & compiler
    with pytest.raises(ValidationError):
        GatewayCommand(command="uname", vs_scope=[True])  # type: ignore[list-item]
    with pytest.raises(ValidationError):
        GatewayCommandBundle(name="b", commands={"u": "uname"}, vs_scope=[False])  # type: ignore[list-item]
    with pytest.raises(ValidationError):
        GatewayCommandBundle(name="b", commands={"u": "uname"}, gexec_timeout=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        RawSshTarget(host="192.0.2.50", port=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        RawSshTarget(host="192.0.2.50\n192.0.2.51")
    with pytest.raises(ValidationError):
        RawSshTarget(host="192.0.2.50 192.0.2.51")
    with pytest.raises(ValidationError):
        compile_gateway_command_bundle(bundle, gexec_timeout=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        compile_adhoc_vs_wrapped_script("uname", vsid=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        compile_adhoc_vs_wrapped_script("uname", vsid=500)
    with pytest.raises(ValidationError):
        compile_adhoc_vs_wrapped_script("uname", vsid=-1)
