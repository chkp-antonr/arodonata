"""Property-based contract invariant oracles for `GatewayExecutionService` and `ScriptRepositoryService`."""

from __future__ import annotations

import asyncio
import gc
from types import SimpleNamespace
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import ValidationError, redact_sid
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.gateway_exec import (
    GatewayCommand,
    GatewayCommandBundle,
    NodeExecutionResult,
    RawSshTarget,
    SgmExecutionResult,
    VsExecutionResult,
)
from arodonata.core.models.scripts import RepositoryScriptExecutionOutcome, ScriptTargetExecutionResult
from arodonata.core.models.topology import GatewayCliTarget
from arodonata.core.services.gateway_exec._coalescer import CoalescedFlightPayload, VsxNodeCoalescer
from arodonata.core.services.gateway_exec._cprid_executor import (
    decode_cprid_task_output,
    finalize_cli_result,
)
from arodonata.core.services.gateway_exec.compiler import compile_gateway_command_bundle
from arodonata.core.services.gateway_exec.parser import (
    extract_gexec_error_rc,
    parse_bundle_stdout,
    scrub_node_result,
    slice_sgms_for_vs,
)
from arodonata.core.services.scripts.execution import _decode_run_script_tasks

_GLOBAL_WRAPPERS = ("g_cppcap", "g_fw", "g_tcpdump", "g_all", "gexec", "gclish")
_SAFE_TOKENS = st.text(
    alphabet=st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789_-"),
    min_size=1,
    max_size=12,
)


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-GWEXEC-001")
@settings(max_examples=35)
@given(
    wrapper=st.sampled_from(_GLOBAL_WRAPPERS),
    use_inline=st.booleans(),
    prefix=st.sampled_from(["", "echo ok; ", "env A=1 ", "timeout 5 "]),
)
def test_prop_inv_gwexec_001_rejects_nested_global_wrappers_and_bool_params(
    wrapper: str,
    use_inline: bool,
    prefix: str,
) -> None:
    """INV-GWEXEC-001: Static N^2 global wrappers in all_sgms/gexec and bool params fail closed."""
    cmd_text = f"bash -c '{prefix}{wrapper} -h'" if use_inline else f"{prefix}{wrapper} -h"
    with pytest.raises((ValidationError, Exception)):
        GatewayCommandBundle(
            name="nested-prop",
            sgm_scope="all_sgms",
            commands={"c": GatewayCommand(command=cmd_text)},
        )
    with pytest.raises(ValidationError):
        compile_gateway_command_bundle(
            GatewayCommandBundle(name="ok-b", commands={"c": "uname -a"}),
            gexec_timeout=True,  # type: ignore[arg-type]
        )


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-GWEXEC-002")
@pytest.mark.asyncio
async def test_prop_inv_gwexec_002_coalescer_reclaim_zero_unretrieved_exceptions() -> None:
    """INV-GWEXEC-002: Cancelled or failed SSH/CPRID leader flights reclaim cleanly with zero unretrieved warnings."""
    t1 = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="g1",
        gateway_name="VS1",
        gateway_type="vsx",
        node_uid="chassis-1",
        node_name="chassis-1",
        vsid=1,
        vs_name="VS1",
    )
    t2 = t1.model_copy(
        update={"domain_name": "DomB", "gateway_uid": "g2", "gateway_name": "VS2", "vsid": 2, "vs_name": "VS2"}
    )

    loop = asyncio.get_running_loop()
    warnings_seen: list[str] = []
    orig = loop.get_exception_handler()
    loop.set_exception_handler(lambda _lp, ctx: warnings_seen.append(str(ctx.get("message", ""))))
    try:
        coal: VsxNodeCoalescer[str] = VsxNodeCoalescer([t1, t2], cross_domain_ssh=True)
        with pytest.raises(RuntimeError):
            await coal.run_ssh_flight(
                t1,
                leader_fn=lambda: (
                    asyncio.sleep(0, result=None) if False else (_ for _ in ()).throw(RuntimeError("fail"))
                ),  # type: ignore[arg-type]
                follower_fn=lambda p: asyncio.sleep(0, result=p.value),  # type: ignore[arg-type, return-value]
                cprid_fallback_fn=lambda: asyncio.sleep(0, result="fb"),  # type: ignore[arg-type, return-value]
                on_leader_error=lambda e: str(e),
            )
        reclaimed = await coal.run_ssh_flight(
            t2,
            leader_fn=lambda: asyncio.sleep(0, result=CoalescedFlightPayload(value="ok", leader_domain_key="domb")),  # type: ignore[arg-type, return-value]
            follower_fn=lambda p: asyncio.sleep(0, result=p.value),  # type: ignore[arg-type, return-value]
            cprid_fallback_fn=lambda: asyncio.sleep(0, result="fb"),  # type: ignore[arg-type, return-value]
            on_leader_error=lambda e: str(e),
        )
        assert reclaimed == "ok"
        del coal
        gc.collect()
        await asyncio.sleep(0)
        assert not [m for m in warnings_seen if "exception was never retrieved" in m]
    finally:
        loop.set_exception_handler(orig)


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-GWEXEC-003")
@settings(max_examples=30)
@given(
    sgm_id=st.from_regex(r"[1-9]_[0-9]{2}", fullmatch=True),
    vsid=st.integers(min_value=1, max_value=250),
    err_rc=st.integers(min_value=1, max_value=125),
    noise_prefix=st.sampled_from(["[FW1]", "[CPUpdates]", "[ERROR]"]),
)
def test_prop_inv_gwexec_003_parser_and_slice_fail_closed(
    sgm_id: str,
    vsid: int,
    err_rc: int,
    noise_prefix: str,
) -> None:
    """INV-GWEXEC-003: Strict SGM parsing, partial-SGM gexec errors, duplicate VS errors, and failed SGM slicing fail closed."""
    raw = (
        "===ARODONATA_EXEC_START===\n"
        "===ARODONATA_GEXEC_START===\n"
        f"[{sgm_id}] ===ARODONATA_SGM_START id={sgm_id}===\n"
        f"[{sgm_id}] ===ARODONATA_VS_START vsid={vsid} name=VS{vsid}===\n"
        f"[{sgm_id}] ===ARODONATA_CMD_START c===\n"
        f"[{sgm_id}] {noise_prefix} payload\n"
        f"[{sgm_id}] ===ARODONATA_CMD_END c rc=0===\n"
        f"[{sgm_id}] ===ARODONATA_VS_END===\n"
        f"[{sgm_id}] ===ARODONATA_VS_START vsid={vsid} name=VS{vsid}===\n"
        f"[{sgm_id}] ===ARODONATA_VS_ERROR vsid={vsid} name=VS{vsid} error=vsenv failed===\n"
        f"[{sgm_id}] ===ARODONATA_VS_END===\n"
        f"[{sgm_id}] ===ARODONATA_SGM_END===\n"
        f"===ARODONATA_GEXEC_ERROR rc={err_rc}===\n"
        "===ARODONATA_GEXEC_END===\n"
        "===ARODONATA_EXEC_END===\n"
    )
    sgms = parse_bundle_stdout(raw, dedupe_sgms=False)
    assert sgm_id in sgms
    assert "local" in sgms  # partial-SGM gexec_error is preserved cleanly!
    assert all(k in (sgm_id, "local") for k in sgms)  # noise lines like [FW1] are NEVER mistaken for SGM headers
    assert extract_gexec_error_rc(raw) == err_rc
    assert sgms[sgm_id].vs_results[str(vsid)].success is False
    sliced, slice_ok, _code, _msg = slice_sgms_for_vs(sgms, vsid=vsid, vs_name=f"VS{vsid}")
    assert slice_ok is False
    assert sgm_id in sliced


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-GWEXEC-004")
@settings(max_examples=25)
@given(
    sid_val=st.text(
        alphabet=st.sampled_from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"),
        min_size=12,
        max_size=24,
    )
)
def test_prop_inv_gwexec_004_unconditional_sid_redaction(sid_val: str) -> None:
    """INV-GWEXEC-004: Regex SIDs are redacted across CLI results and node fields even when known_sids is empty."""
    token = f"sid={sid_val}"
    cli_res = finalize_cli_result(
        SimpleNamespace(
            stdout=token,
            stderr=token,
            error_message=token,
            bundle_stdout=token,
            model_copy=lambda update: SimpleNamespace(
                **{**{"stdout": token, "stderr": token, "error_message": token, "bundle_stdout": token}, **update}
            ),
        ),  # type: ignore[arg-type]
        known_sids=None,
    )
    assert token not in cli_res.stdout
    assert token not in redact_sid(f"msg {token}", known_sids=None)
    node = NodeExecutionResult(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="g1",
        gateway_name="gw1",
        gateway_type="vsx",
        node_uid="n1",
        node_name="n1",
        vs_name=token,
        success=False,
        sgms={"1_01": SgmExecutionResult(sgm_id=token, vs_results={"1": VsExecutionResult(vsid=1, vs_name=token)})},
    )
    scrubbed = scrub_node_result(node, None)
    assert token not in (scrubbed.vs_name or "")
    assert token not in scrubbed.sgms["1_01"].sgm_id
    assert token not in (scrubbed.sgms["1_01"].vs_results["1"].vs_name or "")


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-GWEXEC-005")
@pytest.mark.asyncio
async def test_prop_inv_gwexec_005_closed_lifecycle_and_ceiling_enforcement() -> None:
    """INV-GWEXEC-005: Closed service rejects new calls; larger per-call cap cannot exceed shared ceiling."""
    from arodonata.core.services.gateway_exec.orchestrator import GatewayExecutionService

    class _MinApi:
        async def close(self, *, logout: bool | None = None) -> None:
            return None

    class _MinCache:
        async def get_assets(self, *args: Any, **kwargs: Any) -> list[Any]:
            return []

    class _MinAssetSvc:
        pass

    svc = GatewayExecutionService(
        settings=ArodonataSettings(gateway_ssh_concurrency=1),
        api=_MinApi(),  # type: ignore[arg-type]
        cache=_MinCache(),  # type: ignore[arg-type]
        asset_service=_MinAssetSvc(),  # type: ignore[arg-type]
    )
    active = 0
    max_active = 0

    async def _cli(_t: GatewayCliTarget, _s: str) -> str:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        await asyncio.sleep(0.01)
        active -= 1
        return "ok"

    svc.set_gateway_cli(_cli)
    out = await svc.run_gateway_script(
        "echo hi",
        raw_targets=[RawSshTarget(host="192.0.2.10"), RawSshTarget(host="192.0.2.11")],
        ssh_concurrency=8,
    )
    assert out.succeeded_targets == 2 and max_active == 1

    await svc.close()
    with pytest.raises(RuntimeError, match="closed"):
        await svc.run_gateway_script("echo after-close", raw_targets=[RawSshTarget(host="192.0.2.10")])


@pytest.mark.property
@pytest.mark.spec("SCN-GWEXEC-014-2")
@pytest.mark.invariant("INV-SCRIPT-001", "INV-SCRIPT-002", "INV-SCRIPT-003")
@settings(max_examples=25)
@given(
    sid_val=st.text(
        alphabet=st.sampled_from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"),
        min_size=12,
        max_size=24,
    ),
    empty_tasks=st.booleans(),
)
def test_prop_inv_script_001_002_003_validation_empty_tasks_and_args_redaction(
    sid_val: str,
    empty_tasks: bool,
) -> None:
    """INV-SCRIPT-001..003: Fail-closed empty/missing/failed tasks, bounds rejection, and args SID redaction."""
    token = f"sid={sid_val}"
    payload: dict[str, Any] = (
        {"tasks": []}
        if empty_tasks
        else {"tasks": [{"status": "failed", "task-details": [{"statusCode": "succeeded", "responseMessage": "b2s="}]}]}
    )
    ok_cprid, _, _ = decode_cprid_task_output(payload)
    assert ok_cprid is False

    res = ApiCallResult(success=True, status_code=200, data=payload)
    outcome = _decode_run_script_tasks(
        res,
        mgmt_name="mds1",
        dom_key="Corp",
        ref="demo",
        args_str=f"--k {token}",
        target_list=["gw1"],
        known_sids=None,
    )
    assert outcome.success is False
    assert token not in outcome.args

    out2 = RepositoryScriptExecutionOutcome(
        mgmt_name="mds1",
        domain_name="Corp",
        script_ref="demo",
        args=f"--sid {token}",
        success=True,
        targets=[ScriptTargetExecutionResult(target="gw1", target_name="gw1", status="succeeded", success=True)],
    )
    assert token not in out2.args


@pytest.mark.property
@pytest.mark.spec("SCN-TOPO-035-1")
@pytest.mark.invariant("INV-GWEXEC-002")
@settings(max_examples=20)
@given(
    same_parent=st.booleans(),
    case_variant=st.sampled_from(["Dom-Core", " Dom-Core", "Dom-Core "]),
)
@pytest.mark.asyncio
async def test_prop_inv_gwexec_002_exec_domain_coalescer_isolation_and_parent_sharing(
    same_parent: bool,
    case_variant: str,
) -> None:
    """INV-GWEXEC-002: Targets coalesce on CPRID iff `(mgmt_name, exec_domain_key, node_key)` matches."""
    from arodonata.core.services.gateway_exec._coalescer import exec_domain_key

    node_domain_b = case_variant if same_parent else "Dom-Other"
    t1 = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="Dom-App-A",
        node_domain_name="Dom-Core",
        gateway_uid="u-vs-1",
        gateway_name="VS1",
        gateway_type="CpmiVsClusterNetobj",
        node_uid="chassis-1",
        node_name="chassis-1",
        vsid=1,
        vs_name="VS1",
    )
    t2 = t1.model_copy(
        update={
            "domain_name": "Dom-App-B",
            "node_domain_name": node_domain_b,
            "gateway_uid": "u-vs-2",
            "gateway_name": "VS2",
            "vsid": 2,
            "vs_name": "VS2",
        }
    )

    coal: VsxNodeCoalescer[str] = VsxNodeCoalescer([t1, t2], cross_domain_ssh=True)
    if same_parent:
        assert coal.domain_target_count(t1) == 2
        assert coal.domain_target_count(t2) == 2
    else:
        assert coal.domain_target_count(t1) == 1
        assert coal.domain_target_count(t2) == 1

    fallback_called = False

    async def _ssh_leader() -> CoalescedFlightPayload[str]:
        return CoalescedFlightPayload(value="leader-cprid", leader_domain_key=exec_domain_key(t1), used_cprid=True)

    async def _follower(payload: CoalescedFlightPayload[str]) -> str:
        return f"shared:{payload.value}"

    async def _fallback() -> str:
        nonlocal fallback_called
        fallback_called = True
        return "isolated-fallback"

    res1, res2 = await asyncio.gather(
        coal.run_ssh_flight(
            t1,
            leader_fn=_ssh_leader,
            follower_fn=_follower,
            cprid_fallback_fn=_fallback,
            on_leader_error=lambda e: str(e),
        ),
        coal.run_ssh_flight(
            t2,
            leader_fn=_ssh_leader,
            follower_fn=_follower,
            cprid_fallback_fn=_fallback,
            on_leader_error=lambda e: str(e),
        ),
    )
    assert res1 == "leader-cprid"
    if same_parent:
        assert fallback_called is False
        assert res2 == "shared:leader-cprid"
    else:
        assert fallback_called is True
        assert res2 == "isolated-fallback"
