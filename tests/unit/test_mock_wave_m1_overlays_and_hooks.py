"""Wave M1 tests: declarative dataset overlays, API middleware hooks, unified CLI/CPRID hooks, and MockExtension."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.topology import GatewayCliTarget
from arodonata.testing import (
    CliHookResult,
    FileReplayApiMock,
    FileReplayCliMock,
    MockExtension,
    ReplayCallContext,
)
from arodonata.testing.mock_server import _load_cli_extensions, build_arg_parser


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


@pytest.mark.spec("SCN-ITEST-054-1")
@pytest.mark.asyncio
async def test_overlays_merge_collections_tombstones_details_generic_and_singletons_without_disk_mutation(
    tmp_path: Path,
) -> None:
    """Multi-overlay layering merges all JSON categories cleanly and never mutates `dataset_dir`."""
    base_mock = FileReplayApiMock()
    base_hosts_path = base_mock.dataset_dir / "domains" / "Branch" / "show-hosts.json"
    orig_bytes = base_hosts_path.read_bytes()
    base_hosts = json.loads(orig_bytes.decode("utf-8"))["objects"]
    victim = base_hosts[0]
    updated = base_hosts[1]

    ov1 = tmp_path / "ov1"
    _write_json(
        ov1 / "domains" / "Branch" / "show-hosts.json",
        {
            "objects": [
                {"uid": victim["uid"], "__delete__": True},
                {**updated, "comments": "from-ov1"},
                {"uid": "uid-ov-host-1", "name": "H_Overlay_One", "type": "host", "ipv4-address": "10.250.0.1"},
            ]
        },
    )
    _write_json(
        ov1 / "domains" / "Branch" / "show-simple-gateway.json",
        {
            "br-spb-gw-01": {"comments": "deep-merged-gw"},
            "gw-replaced": {"__replace__": True, "uid": "uid-gw-rep", "name": "gw-replaced", "version": "R82"},
        },
    )
    _write_json(
        ov1 / "domains" / "Branch" / "show-generic-objects.json",
        {
            "com.checkpoint.objects.classes.dummy.CpmiHostPlain": [
                {"uid": "uid-gen-ov-1", "name": "Gen_Ov_1", "type": "CpmiHostPlain"}
            ]
        },
    )
    _write_json(ov1 / "manifest.json", {"overlay_marker": "ov1"})

    mock = FileReplayApiMock(overlay_dirs=[ov1])
    assert base_hosts_path.read_bytes() == orig_bytes
    assert mock.manifest["overlay_marker"] == "ov1"

    sid, _ = await mock.create_dedicated_session("mds", "Branch")
    hosts_res = await mock.api_call(
        "mds", "show-hosts", {"limit": 500, "details-level": "full"}, domain="Branch", sid=sid
    )
    assert hosts_res.success
    by_uid = {o["uid"]: o for o in hosts_res.data["objects"]}
    assert victim["uid"] not in by_uid
    assert by_uid[updated["uid"]]["comments"] == "from-ov1"
    assert by_uid["uid-ov-host-1"]["name"] == "H_Overlay_One"
    assert hosts_res.data["total"] == len(base_hosts)  # -1 deleted, +1 added

    gw_res = await mock.api_call("mds", "show-simple-gateway", {"name": "br-spb-gw-01"}, domain="Branch", sid=sid)
    assert gw_res.success
    assert gw_res.data["comments"] == "deep-merged-gw"

    rep_res = await mock.api_call("mds", "show-simple-gateway", {"name": "gw-replaced"}, domain="Branch", sid=sid)
    assert rep_res.success
    assert "__replace__" not in rep_res.data
    assert rep_res.data["version"] == "R82"

    # Mutate in memory then reset() -> overlaid baseline is preserved
    await mock.api_call("mds", "delete-host", {"uid": "uid-ov-host-1"}, domain="Branch", sid=sid)
    await mock.api_call("mds", "publish", {}, domain="Branch", sid=sid)
    mock.reset()
    sid2, _ = await mock.create_dedicated_session("mds", "Branch")
    after_reset = await mock.api_call("mds", "show-host", {"uid": "uid-ov-host-1"}, domain="Branch", sid=sid2)
    assert after_reset.success
    assert base_hosts_path.read_bytes() == orig_bytes


@pytest.mark.spec("SCN-ITEST-054-2")
@pytest.mark.asyncio
async def test_overlays_discover_new_domains_schema_valid_commands_and_logs_dirs(tmp_path: Path) -> None:
    """Overlays introduce new domains, schema-valid `show-tags.json`, and record optional `logs/` directories."""
    ov = tmp_path / "ov_new_dom"
    _write_json(
        ov / "mds" / "show-domains.json",
        {"objects": [{"uid": "uid-dom-lab-new", "name": "Lab_New", "type": "domain"}]},
    )
    _write_json(
        ov / "domains" / "Lab_New" / "show-tags.json",
        {"objects": [{"uid": "uid-tag-1", "name": "pqc-ready", "type": "tag"}], "from": 1, "to": 1, "total": 1},
    )
    _write_json(
        ov / "domains" / "Lab_New" / "show-bogus-custom.json",
        {"objects": [{"uid": "uid-x", "name": "x"}]},
    )
    logs_dir = ov / "logs"
    logs_dir.mkdir(parents=True)

    mock = FileReplayApiMock(overlay_dirs=[ov], enforce_api_contract=True)
    assert logs_dir.resolve() in mock.logs_dirs

    sid, _ = await mock.create_dedicated_session("mds", "Lab_New")
    tags_res = await mock.api_call("mds", "show-tags", {}, domain="Lab_New", sid=sid)
    assert tags_res.success
    assert [t["name"] for t in tags_res.data["objects"]] == ["pqc-ready"]

    # Non-schema custom command still fails closed at ApiContractChecker
    bogus_res = await mock.api_call("mds", "show-bogus-custom", {}, domain="Lab_New", sid=sid)
    assert not bogus_res.success
    assert bogus_res.status_code == 400


@pytest.mark.spec("SCN-ITEST-054-3")
@pytest.mark.asyncio
async def test_layered_cli_resolution_precedence_and_m2_command_keyed_fixtures(tmp_path: Path) -> None:
    """Last-overlay-wins `cli/` resolution honors M2 specificity order and rejects path traversal."""
    ov1 = tmp_path / "ov1"
    ov2 = tmp_path / "ov2"
    (ov1 / "cli").mkdir(parents=True)
    (ov2 / "cli").mkdir(parents=True)

    (ov1 / "cli" / "br-spb-gw-01__cmd_fw_ver.txt").write_text("ov1-cmd\n", encoding="utf-8")
    (ov2 / "cli" / "br-spb-gw-01__cmd_fw_ver.txt").write_text("ov2-cmd\n", encoding="utf-8")
    (ov2 / "cli" / "br-spb-gw-01__vs_0__cmd_fw_ver.txt").write_text("ov2-vs0-cmd\n", encoding="utf-8")
    (ov2 / "cli" / "br-spb-gw-01__sgm_local__vs_0__cmd_fw_ver.txt").write_text("ov2-sgm-vs0-cmd\n", encoding="utf-8")

    cli = FileReplayCliMock(overlay_dirs=[ov1, ov2])
    bundle_cmd = "===ARODONATA_EXEC_BUNDLE_START===\n===ARODONATA_CMD_START fw_ver===\n"
    rendered = cli.render_exec_bundle_stdout("br-spb-gw-01", bundle_cmd, vsid=0, sgm_id="local")
    assert "ov2-sgm-vs0-cmd" in rendered

    # Path traversal token never escapes cli_dir
    assert cli.get_raw_cli_stdout("../etc/passwd", 0) is None


@pytest.mark.spec("SCN-ITEST-054-4")
def test_invalid_overlay_paths_fail_closed_and_cli_repeatable_overlay_dir(tmp_path: Path) -> None:
    """Missing or file-not-dir overlay paths fail closed; CLI accepts repeatable `--overlay-dir`."""
    missing = tmp_path / "does_not_exist"
    not_a_dir = tmp_path / "file.txt"
    not_a_dir.write_text("x", encoding="utf-8")

    with pytest.raises(FileNotFoundError):
        FileReplayApiMock(overlay_dirs=[missing])
    with pytest.raises(NotADirectoryError):
        FileReplayApiMock(overlay_dirs=[not_a_dir])

    args = build_arg_parser().parse_args(["--overlay-dir", str(tmp_path), "--overlay-dir", str(tmp_path)])
    assert len(args.overlay_dirs) == 2


@pytest.mark.spec("SCN-ITEST-055-1")
@pytest.mark.asyncio
async def test_api_middleware_hooks_compose_lifo_with_contract_first_and_secret_hygiene() -> None:
    """`register_api_hook` + `ctx.call_default()` compose LIFO strictly after `ApiContractChecker`."""
    mock = FileReplayApiMock(enforce_api_contract=True)
    trace_order: list[str] = []

    def hook_a(ctx: ReplayCallContext) -> ApiCallResult:
        trace_order.append("a:before")
        assert "secret-sid" not in repr(ctx)
        res = ctx.call_default()
        trace_order.append("a:after")
        data = dict(res.data)
        data["hook_a"] = True
        return ApiCallResult(success=res.success, status_code=res.status_code, data=data)

    def hook_b(ctx: ReplayCallContext) -> ApiCallResult | None:
        trace_order.append("b:pass")
        return None  # fallthrough

    mock.register_api_hook(hook_a, commands=("show-hosts",))
    mock.register_api_hook(hook_b, commands=("show-hosts",))

    sid, _ = await mock.create_dedicated_session("mds", "Branch")

    # Contract-violating payload MUST be rejected before any hook runs
    bad_res = await mock.api_call("mds", "show-hosts", {"bogus-unknown-param": 1}, domain="Branch", sid=sid)
    assert not bad_res.success
    assert bad_res.status_code == 400
    assert trace_order == []

    # Valid call runs hook_b (fallthrough) -> hook_a -> built-in
    ok_res = await mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid)
    assert ok_res.success
    assert ok_res.data["hook_a"] is True
    assert trace_order == ["b:pass", "a:before", "a:after"]


@pytest.mark.spec("SCN-ITEST-055-2")
@pytest.mark.asyncio
async def test_unified_ssh_and_cprid_cli_hooks_honor_exact_precedence(tmp_path: Path) -> None:
    """SSH and CPRID share the exact 5-tier precedence: cli-override > CLI hook > legacy > M2 disk > legacy disk."""
    ov = tmp_path / "ov_cli"
    (ov / "cli").mkdir(parents=True)
    (ov / "cli" / "br-spb-gw-01__cmd_ver.txt").write_text("from-m2-disk\n", encoding="utf-8")

    mock = FileReplayApiMock(overlay_dirs=[ov])
    sid, _ = await mock.create_dedicated_session("mds", "Branch")
    bundle_script = "===ARODONATA_EXEC_BUNDLE_START===\n===ARODONATA_CMD_START ver===\n"
    target = GatewayCliTarget(
        mgmt_name="mds",
        domain_name="Branch",
        gateway_uid="uid-gw-1",
        gateway_name="br-spb-gw-01",
        gateway_type="simple-gateway",
        node_uid="uid-gw-1",
        node_name="br-spb-gw-01",
    )

    # Tier 4: M2 disk fixture over both SSH and CPRID
    ssh_m2 = await mock.cli_mock.execute_command(target, bundle_script)
    assert "from-m2-disk" in ssh_m2.stdout
    cprid_m2 = await mock.api_call(
        "mds",
        "run-script",
        {"script-name": "b", "script": bundle_script, "targets": ["br-spb-gw-01"]},
        domain="Branch",
        sid=sid,
    )
    decoded_m2 = base64.b64decode(cprid_m2.data["tasks"][0]["task-details"][0]["responseMessage"]).decode("utf-8")
    assert "from-m2-disk" in decoded_m2

    # Tier 2: CLI command hook beats M2 disk and legacy overrides
    mock.cli_mock.set_bundle_stdout("br-spb-gw-01", "from-legacy-bundle\n")
    mock.cli_mock.register_cli_command_handler(
        lambda ctx: CliHookResult(stdout=f"from-hook:{ctx.transport}"),
        command_key="ver",
        node_name="br-spb-gw-01",
    )
    assert "from-hook:ssh" in (await mock.cli_mock.execute_command(target, bundle_script)).stdout
    cprid_hook = await mock.api_call(
        "mds",
        "run-script",
        {"script-name": "b", "script": bundle_script, "targets": ["br-spb-gw-01"]},
        domain="Branch",
        sid=sid,
    )
    decoded_hook = base64.b64decode(cprid_hook.data["tasks"][0]["task-details"][0]["responseMessage"]).decode("utf-8")
    assert "from-hook:cprid" in decoded_hook

    # Tier 1: Runtime cli-override beats CLI command hook
    mock.cli_mock.set_command_override(
        "br-spb-gw-01", "from-runtime-override", vsid=0, sgm_id="local", command_key="ver"
    )
    assert "from-runtime-override" in (await mock.cli_mock.execute_command(target, bundle_script)).stdout
    cprid_ov = await mock.api_call(
        "mds",
        "run-script",
        {"script-name": "b", "script": bundle_script, "targets": ["br-spb-gw-01"]},
        domain="Branch",
        sid=sid,
    )
    decoded_ov = base64.b64decode(cprid_ov.data["tasks"][0]["task-details"][0]["responseMessage"]).decode("utf-8")
    assert "from-runtime-override" in decoded_ov


class _SampleExtension:
    name = "sample_ext"

    def __init__(self, ov_dir: Path) -> None:
        self._ov_dir = ov_dir
        self.apply_count = 0

    def overlay_dirs(self) -> list[Path]:
        return [self._ov_dir]

    def apply(self, mock: FileReplayApiMock) -> None:
        self.apply_count += 1

        def _tag_hook(ctx: ReplayCallContext) -> ApiCallResult:
            res = ctx.call_default()
            data = dict(res.data)
            data["ext_applied"] = data.get("ext_applied", 0) + 1
            return ApiCallResult(success=res.success, status_code=res.status_code, data=data)

        mock.register_api_hook(_tag_hook, commands=("show-hosts",))


def _valid_cli_ext_factory() -> _SampleExtension:
    return _SampleExtension(Path(__file__).resolve().parent)


def _invalid_cli_ext_factory() -> dict[str, str]:
    return {"not": "an extension"}


@pytest.mark.spec("SCN-ITEST-055-3")
@pytest.mark.asyncio
async def test_mock_extension_survives_reset_without_stacking_and_cli_loader_fails_closed(tmp_path: Path) -> None:
    """`MockExtension` re-applies cleanly across `reset()` without duplicate hooks; CLI `--extension` fails closed."""
    ov = tmp_path / "ext_ov"
    _write_json(ov / "manifest.json", {"ext_overlay": True})
    ext = _SampleExtension(ov)
    assert isinstance(ext, MockExtension)

    mock = FileReplayApiMock(extensions=[ext])
    assert mock.manifest["ext_overlay"] is True
    assert ext.apply_count == 1

    mock.reset()
    assert ext.apply_count == 2
    sid, _ = await mock.create_dedicated_session("mds", "Branch")
    res = await mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid)
    assert res.success
    assert res.data["ext_applied"] == 1  # no duplicate hook stacking

    # CLI extension loader: valid + fail-closed invalid specs/types
    loaded = _load_cli_extensions([f"{__name__}:_valid_cli_ext_factory"])
    assert len(loaded) == 1 and loaded[0].name == "sample_ext"

    for bad_spec in ("no_colon", "bad;mod:fn", "../evil:fn", "mod:bad-fn"):
        with pytest.raises(ValueError, match="Invalid --extension"):
            _load_cli_extensions([bad_spec])

    with pytest.raises(TypeError, match="MockExtension"):
        _load_cli_extensions([f"{__name__}:_invalid_cli_ext_factory"])


@pytest.mark.spec("SCN-ITEST-055-4")
@pytest.mark.asyncio
async def test_legacy_bare_subclass_skipping_super_init_remains_compatible() -> None:
    """Legacy `FileReplayApiMock` subclass skipping `super().__init__()` works via immutable class defaults."""
    from collections import Counter

    class _BareSubclassMock(FileReplayApiMock):
        def __init__(self) -> None:
            self._sid_bindings = {}
            self._work_sessions = {}
            self._domain_data = {"Branch": {"show-hosts": {"objects": [], "from": 0, "to": 0, "total": 0}}}
            self._show_domains = {"objects": [{"uid": "uid-dom-branch", "name": "Branch"}]}
            self._show_global_domain = {"uid": "uid-dom-global", "name": "Global"}
            self._show_mdss = {"objects": []}
            self._node_uid_to_name = {}
            self.api_call_counts = Counter()
            self.command_counts = Counter()
            self.call_log = []

    sub_a = _BareSubclassMock()
    sub_b = _BareSubclassMock()
    sub_a.register_api_hook(lambda ctx: ApiCallResult(success=True, status_code=200, data={"hook_source": "sub_a"}))
    sub_a.configure_faults(api_faults=[{"command": "show-hosts", "status_code": 503, "times": 1}])

    res_a1 = await sub_a.api_call("mds", "show-hosts", {}, domain="Branch")
    assert not res_a1.success and res_a1.status_code == 503
    res_a2 = await sub_a.api_call("mds", "show-hosts", {}, domain="Branch")
    assert res_a2.success and res_a2.data["hook_source"] == "sub_a"

    # sub_b must not share mutable hook/fault state with sub_a
    res_b = await sub_b.api_call("mds", "show-hosts", {}, domain="Branch")
    assert res_b.success and "hook_source" not in res_b.data
