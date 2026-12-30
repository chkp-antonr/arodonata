"""Output demultiplexer, VS/command marker parser, SGM deduplicator, and secret scrubber."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.core.errors import redact_sid
from arodonata.core.models.gateway_exec import (
    CommandExecutionResult,
    NodeExecutionResult,
    SgmExecutionResult,
    VsExecutionResult,
)
from arodonata.core.models.topology import GatewayCliResult
from arodonata.core.services.gateway_exec.compiler import (
    EXEC_BUNDLE_END_MARKER,
    EXEC_BUNDLE_START_MARKER,
    GEXEC_END_MARKER,
    GEXEC_START_MARKER,
    SGM_END_MARKER,
    VS_END_MARKER,
    VS_ERROR_PREFIX,
)

_SGM_START_RE = re.compile(r"^===ARODONATA_SGM_START\s+id=(?P<sgm_id>[A-Za-z0-9_.-]+)===$")
_GEXEC_LINE_RE = re.compile(r"^\[(?P<sgm_id>\d+_\d+|global|local)\]\s?(?P<rest>.*)$")
_GEXEC_ERROR_RE = re.compile(r"^===ARODONATA_GEXEC_ERROR\s+rc=(?P<rc>-?\d+)===$")
_VS_START_RE = re.compile(r"^===ARODONATA_VS_START\s+vsid=(?P<vsid>-?\d+)\s+name=(?P<name>.*?)===$")
_VS_ERROR_RE = re.compile(r"^===ARODONATA_VS_ERROR\s+vsid=-?\d+\s+name=.*?\s+error=(?P<err>.*?)===$")
_CMD_START_RE = re.compile(r"^===ARODONATA_CMD_START\s+(?P<key>[A-Za-z0-9._-]+)===$")
_CMD_END_RE = re.compile(r"^===ARODONATA_CMD_END\s+(?P<key>[A-Za-z0-9._-]+)\s+rc=(?P<rc>-?\d+)===$")
_DEDUPE_HEADER_LINE_RE = re.compile(
    r"^\s*#\s*(?:Configuration of|Exported|Saved on|Generated on)\b.*$",
    re.IGNORECASE,
)


def _scrub(text: str, known_secrets: Sequence[str] | None) -> str:
    if not text:
        return text
    return redact_sid(text, known_sids=known_secrets)


def extract_gexec_error_rc(stdout: str) -> int | None:
    """Return the first non-zero `===ARODONATA_GEXEC_ERROR rc=<N>===` exit code found in `stdout`, if any."""
    if not stdout:
        return None
    for raw_line in stdout.splitlines():
        m = _GEXEC_ERROR_RE.match(raw_line.strip())
        if m:
            rc = int(m.group("rc"))
            return rc if rc != 0 else 1
    return None


def _demux_sgm_streams(stdout: str) -> dict[str, list[str]]:
    """Split raw bundle stdout into per-SGM line streams (`global`, `local`, `1_01`, ...)."""
    streams: dict[str, list[str]] = {}
    in_gexec = False
    active_sgm: str | None = None
    gexec_errors: list[int] = []

    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if stripped in (EXEC_BUNDLE_START_MARKER, EXEC_BUNDLE_END_MARKER):
            continue
        if stripped == GEXEC_START_MARKER:
            in_gexec = True
            active_sgm = None
            continue
        if stripped == GEXEC_END_MARKER:
            if gexec_errors:
                for rc in gexec_errors:
                    streams.setdefault("local", []).append(
                        f"{VS_ERROR_PREFIX}vsid=0 name=gexec error=gexec exited with rc={rc}==="
                    )
            gexec_errors.clear()
            in_gexec = False
            continue
        gerr_m = _GEXEC_ERROR_RE.match(stripped)
        if gerr_m:
            gexec_errors.append(int(gerr_m.group("rc")))
            continue
        sgm_m = _SGM_START_RE.match(stripped)
        if sgm_m:
            active_sgm = sgm_m.group("sgm_id")
            streams.setdefault(active_sgm, [])
            continue
        if stripped == SGM_END_MARKER:
            active_sgm = None
            continue

        if in_gexec:
            g_m = _GEXEC_LINE_RE.match(raw_line)
            if g_m:
                sid = g_m.group("sgm_id")
                streams.setdefault(sid, []).append(g_m.group("rest"))
            elif stripped:
                streams.setdefault("local", []).append(raw_line)
            continue

        if active_sgm is not None:
            streams.setdefault(active_sgm, []).append(raw_line)
            continue

        g_m = _GEXEC_LINE_RE.match(raw_line)
        if g_m:
            sid = g_m.group("sgm_id")
            streams.setdefault(sid, []).append(g_m.group("rest"))
        elif stripped:
            streams.setdefault("local", []).append(raw_line)

    if gexec_errors:
        for rc in gexec_errors:
            streams.setdefault("local", []).append(
                f"{VS_ERROR_PREFIX}vsid=0 name=gexec error=gexec exited with rc={rc}==="
            )

    return streams


def _parse_single_sgm_stream(
    sgm_id: str,
    lines: Sequence[str],
    *,
    known_secrets: Sequence[str] | None = None,
) -> SgmExecutionResult:
    vs_results: dict[str, VsExecutionResult] = {}
    top_commands: dict[str, CommandExecutionResult] = {}
    sgm_errors: list[str] = []

    in_vs = False
    cur_vsid = 0
    cur_vs_name = ""
    cur_vs_error: str | None = None
    cur_vs_cmds: dict[str, CommandExecutionResult] = {}
    cur_vs_raw: list[str] = []

    active_cmd_key: str | None = None
    active_cmd_lines: list[str] = []

    def _flush_cmd(rc: int) -> None:
        nonlocal active_cmd_key, active_cmd_lines
        if active_cmd_key is None:
            return
        body = _scrub("\n".join(active_cmd_lines).strip("\n"), known_secrets)
        cmd_obj = CommandExecutionResult(
            command_key=active_cmd_key,
            stdout=body,
            stderr="",
            exit_code=rc,
            success=(rc == 0),
        )
        if in_vs:
            cur_vs_cmds[active_cmd_key] = cmd_obj
        else:
            top_commands[active_cmd_key] = cmd_obj
        active_cmd_key = None
        active_cmd_lines = []

    def _flush_vs() -> None:
        nonlocal in_vs, cur_vsid, cur_vs_name, cur_vs_error, cur_vs_cmds, cur_vs_raw
        if not in_vs:
            return
        if active_cmd_key is not None:
            _flush_cmd(1)
        vs_key = f"unresolved:{cur_vs_name or 'unknown'}" if cur_vsid < 0 else str(cur_vsid)
        vs_ok = cur_vs_error is None and all(c.success for c in cur_vs_cmds.values())
        prev = vs_results.get(vs_key)
        merged_cmds = dict(prev.commands) if prev is not None else {}
        merged_cmds.update(cur_vs_cmds)
        raw_text = _scrub("\n".join(cur_vs_raw).strip("\n"), known_secrets)
        err_text = _scrub(cur_vs_error, known_secrets) if cur_vs_error else None
        if prev is not None:
            err_parts = [p for p in (prev.error, err_text) if p]
            merged_err = "; ".join(err_parts) if err_parts else None
            merged_raw = "\n".join(p for p in (prev.raw_stdout, raw_text) if p)
            merged_ok = prev.success and vs_ok and merged_err is None and all(c.success for c in merged_cmds.values())
            merged_name = prev.vs_name or cur_vs_name
        else:
            merged_err = err_text
            merged_raw = raw_text
            merged_ok = vs_ok and all(c.success for c in merged_cmds.values())
            merged_name = cur_vs_name
        vs_results[vs_key] = VsExecutionResult(
            vsid=cur_vsid,
            vs_name=merged_name,
            success=merged_ok,
            error=merged_err,
            commands=merged_cmds,
            raw_stdout=merged_raw,
        )
        in_vs = False
        cur_vsid = 0
        cur_vs_name = ""
        cur_vs_error = None
        cur_vs_cmds = {}
        cur_vs_raw = []

    for raw_line in lines:
        stripped = raw_line.strip()
        vs_start = _VS_START_RE.match(stripped)
        if vs_start:
            _flush_vs()
            in_vs = True
            cur_vsid = int(vs_start.group("vsid"))
            cur_vs_name = vs_start.group("name").strip()
            cur_vs_error = None
            cur_vs_cmds = {}
            cur_vs_raw = []
            continue

        if stripped == VS_END_MARKER:
            _flush_vs()
            continue

        vs_err = _VS_ERROR_RE.match(stripped)
        if vs_err:
            err_msg = vs_err.group("err").strip()
            if in_vs:
                cur_vs_error = f"{cur_vs_error}; {err_msg}" if cur_vs_error else err_msg
                cur_vs_raw.append(raw_line)
            else:
                sgm_errors.append(err_msg)
            continue

        cmd_start = _CMD_START_RE.match(stripped)
        if cmd_start:
            if active_cmd_key is not None:
                _flush_cmd(1)
            active_cmd_key = cmd_start.group("key")
            active_cmd_lines = []
            if in_vs:
                cur_vs_raw.append(raw_line)
            continue

        cmd_end = _CMD_END_RE.match(stripped)
        if cmd_end and active_cmd_key == cmd_end.group("key"):
            _flush_cmd(int(cmd_end.group("rc")))
            if in_vs:
                cur_vs_raw.append(raw_line)
            continue

        if active_cmd_key is not None:
            active_cmd_lines.append(raw_line)
        if in_vs:
            cur_vs_raw.append(raw_line)

    if active_cmd_key is not None:
        _flush_cmd(1)
    _flush_vs()

    raw_sgm_stdout = _scrub("\n".join(lines).strip("\n"), known_secrets)
    sgm_err_joined = _scrub("; ".join(sgm_errors), known_secrets) if sgm_errors else None
    overall_ok = (
        sgm_err_joined is None
        and all(vs.success for vs in vs_results.values())
        and all(cmd.success for cmd in top_commands.values())
    )
    return SgmExecutionResult(
        sgm_id=sgm_id,
        matching_sgm_ids=[sgm_id],
        success=overall_ok,
        error=sgm_err_joined,
        vs_results=vs_results,
        commands=top_commands,
        raw_stdout=raw_sgm_stdout,
    )


def _normalize_dedupe_text(text: str, *, normalize_headers: bool) -> str:
    if not text:
        return ""
    lines = text.splitlines()
    if normalize_headers:
        lines = [ln for ln in lines if not _DEDUPE_HEADER_LINE_RE.match(ln)]
    return "\n".join(ln.rstrip() for ln in lines).strip()


def _sgm_dedupe_signature(sgm: SgmExecutionResult, *, normalize_headers: bool) -> tuple[Any, ...]:
    vs_sig = tuple(
        (
            vs_key,
            vs.vsid,
            vs.vs_name,
            vs.success,
            vs.error or "",
            tuple(
                (
                    ck,
                    _normalize_dedupe_text(cv.stdout, normalize_headers=normalize_headers),
                    _normalize_dedupe_text(cv.stderr, normalize_headers=normalize_headers),
                    cv.exit_code,
                    cv.success,
                )
                for ck, cv in sorted(vs.commands.items())
            ),
        )
        for vs_key, vs in sorted(sgm.vs_results.items())
    )
    cmd_sig = tuple(
        (
            ck,
            _normalize_dedupe_text(cv.stdout, normalize_headers=normalize_headers),
            _normalize_dedupe_text(cv.stderr, normalize_headers=normalize_headers),
            cv.exit_code,
            cv.success,
        )
        for ck, cv in sorted(sgm.commands.items())
    )
    return (sgm.success, sgm.error or "", vs_sig, cmd_sig)


def dedupe_sgm_results(
    sgms: Mapping[str, SgmExecutionResult],
    *,
    normalize_headers: bool = True,
) -> dict[str, SgmExecutionResult]:
    """Collapse identical physical SGM slices into representative entries carrying `matching_sgm_ids`."""
    deduped: dict[str, SgmExecutionResult] = {}
    sig_to_rep_key: dict[tuple[Any, ...], str] = {}

    for sgm_id, sgm in sgms.items():
        if sgm_id == "global":
            deduped[sgm_id] = sgm.model_copy(update={"matching_sgm_ids": list(sgm.matching_sgm_ids or [sgm_id])})
            continue
        sig = _sgm_dedupe_signature(sgm, normalize_headers=normalize_headers)
        rep_key = sig_to_rep_key.get(sig)
        if rep_key is None:
            sig_to_rep_key[sig] = sgm_id
            deduped[sgm_id] = sgm.model_copy(update={"matching_sgm_ids": list(sgm.matching_sgm_ids or [sgm_id])})
        else:
            existing = deduped[rep_key]
            merged_ids = list(existing.matching_sgm_ids)
            for cand_id in sgm.matching_sgm_ids or [sgm_id]:
                if cand_id not in merged_ids:
                    merged_ids.append(cand_id)
            deduped[rep_key] = existing.model_copy(update={"matching_sgm_ids": sorted(merged_ids)})
    return deduped


def parse_bundle_stdout(
    stdout: str,
    *,
    dedupe_sgms: bool = False,
    normalize_dedupe_headers: bool = True,
    known_secrets: Sequence[str] | None = None,
) -> dict[str, SgmExecutionResult]:
    """Parse multi-SGM/multi-VS bundle output into `sgm_id -> SgmExecutionResult`."""
    if not stdout or not stdout.strip():
        return {}
    scrubbed = _scrub(stdout, known_secrets)
    streams = _demux_sgm_streams(scrubbed)
    parsed = {
        sgm_id: _parse_single_sgm_stream(sgm_id, lines, known_secrets=known_secrets)
        for sgm_id, lines in streams.items()
    }
    if dedupe_sgms:
        return dedupe_sgm_results(parsed, normalize_headers=normalize_dedupe_headers)
    return parsed


def _match_vs_in_sgm(
    sgm: SgmExecutionResult,
    *,
    vsid: int | None,
    vs_name: str | None,
) -> VsExecutionResult | None:
    if vsid is not None and int(vsid) > 0:
        target_key = str(int(vsid))
        if target_key in sgm.vs_results:
            return sgm.vs_results[target_key]
    if vs_name is not None and vs_name.strip():
        norm_name = vs_name.strip().lower()
        for vs in sgm.vs_results.values():
            if vs.vs_name.lower() == norm_name:
                return vs
        if norm_name.startswith("vs_"):
            short_name = norm_name[3:]
            for vs in sgm.vs_results.values():
                if vs.vs_name.lower() == short_name:
                    return vs
    return None


def slice_sgms_for_vs(
    sgms: Mapping[str, SgmExecutionResult],
    *,
    vsid: int | None = None,
    vs_name: str | None = None,
) -> tuple[dict[str, SgmExecutionResult], bool, str | None, str | None]:
    """Slice a coalesced multi-VS execution down to the requested Virtual System."""
    if (vsid is None or int(vsid) <= 0) and not (vs_name and vs_name.strip()):
        return dict(sgms), all(s.success for s in sgms.values()), None, None

    sliced: dict[str, SgmExecutionResult] = {}
    matched_any_vs = False
    vs_errors: list[str] = []

    for sgm_id, sgm in sgms.items():
        if sgm_id == "global":
            sliced[sgm_id] = sgm
            continue
        matched = _match_vs_in_sgm(sgm, vsid=vsid, vs_name=vs_name)
        if matched is not None:
            matched_any_vs = True
            err_parts = [p for p in (sgm.error, matched.error) if p]
            joined_err = "; ".join(err_parts) if err_parts else None
            if joined_err:
                vs_errors.append(f"{sgm_id}: {joined_err}")
            eff_vs = (
                matched.model_copy(
                    update={
                        "success": matched.success and (sgm.error is None),
                        "error": joined_err,
                    }
                )
                if err_parts
                else matched
            )
            # DA-007 / SCN-GWEXEC-010-5: decouple SGM-level health from unrelated sibling VS
            # failures. `sgm.success` conjoins ALL `vs_results`, so one broken sibling VS (e.g. an
            # untargeted VS enumerated by `vs_scope="auto"`) must not poison a healthy matched VS.
            # SGM-level errors, failed top-level commands, and missing VSs still fail closed.
            sgm_own_ok = (
                (sgm.error is None)
                and all(c.success for c in sgm.commands.values())
                and (sgm.success or any(v is not matched and not v.success for v in sgm.vs_results.values()))
            )
            sliced[sgm_id] = sgm.model_copy(
                update={
                    "vs_results": {str(matched.vsid): eff_vs},
                    "success": eff_vs.success and sgm_own_ok,
                    "error": joined_err,
                }
            )
        else:
            missing_msg = sgm.error or f"Virtual System vsid={vsid} vs_name={vs_name!r} missing on SGM {sgm_id!r}."
            vs_errors.append(f"{sgm_id}: {missing_msg}")
            sliced[sgm_id] = sgm.model_copy(
                update={
                    "vs_results": {},
                    "success": False,
                    "error": missing_msg,
                }
            )

    if not matched_any_vs:
        return (
            sliced,
            False,
            "vs_not_found_in_bundle",
            f"Virtual System vsid={vsid} vs_name={vs_name!r} not found in coalesced execution output.",
        )
    if vs_errors:
        return sliced, False, "vs_context_error", "; ".join(vs_errors)
    overall_ok = all(s.success for s in sliced.values())
    return sliced, overall_ok, None, None


def scrub_cli_result(result: GatewayCliResult, known_secrets: Sequence[str] | None) -> GatewayCliResult:
    """Scrub `known_secrets` and regex SID/secret patterns across all text fields of `GatewayCliResult`."""
    updates: dict[str, Any] = {}
    if result.stdout:
        scrubbed = _scrub(result.stdout, known_secrets)
        if scrubbed != result.stdout:
            updates["stdout"] = scrubbed
    if result.stderr:
        scrubbed = _scrub(result.stderr, known_secrets)
        if scrubbed != result.stderr:
            updates["stderr"] = scrubbed
    if result.error_message:
        scrubbed = _scrub(result.error_message, known_secrets)
        if scrubbed != result.error_message:
            updates["error_message"] = scrubbed
    if result.bundle_stdout:
        scrubbed = _scrub(result.bundle_stdout, known_secrets)
        if scrubbed != result.bundle_stdout:
            updates["bundle_stdout"] = scrubbed
    return result.model_copy(update=updates) if updates else result


def scrub_node_result(node: NodeExecutionResult, known_secrets: Sequence[str] | None) -> NodeExecutionResult:
    """Recursively scrub `known_secrets` across `NodeExecutionResult` and nested SGM/VS/Command outputs."""
    new_sgms: dict[str, SgmExecutionResult] = {}
    for sgm_id, sgm in node.sgms.items():
        clean_sgm_id = _scrub(sgm_id, known_secrets)
        clean_sgm_field = _scrub(sgm.sgm_id, known_secrets)
        clean_matching = [_scrub(mid, known_secrets) for mid in sgm.matching_sgm_ids]
        new_cmds = {
            ck: cv.model_copy(
                update={
                    "stdout": _scrub(cv.stdout, known_secrets),
                    "stderr": _scrub(cv.stderr, known_secrets),
                }
            )
            for ck, cv in sgm.commands.items()
        }
        new_vs = {}
        for vk, vv in sgm.vs_results.items():
            v_cmds = {
                ck: cv.model_copy(
                    update={
                        "stdout": _scrub(cv.stdout, known_secrets),
                        "stderr": _scrub(cv.stderr, known_secrets),
                    }
                )
                for ck, cv in vv.commands.items()
            }
            new_vs[vk] = vv.model_copy(
                update={
                    "vs_name": _scrub(vv.vs_name, known_secrets),
                    "error": _scrub(vv.error, known_secrets) if vv.error else None,
                    "raw_stdout": _scrub(vv.raw_stdout, known_secrets),
                    "commands": v_cmds,
                }
            )
        new_sgms[clean_sgm_id] = sgm.model_copy(
            update={
                "sgm_id": clean_sgm_field,
                "matching_sgm_ids": clean_matching,
                "error": _scrub(sgm.error, known_secrets) if sgm.error else None,
                "raw_stdout": _scrub(sgm.raw_stdout, known_secrets),
                "commands": new_cmds,
                "vs_results": new_vs,
            }
        )

    return node.model_copy(
        update={
            "vs_name": _scrub(node.vs_name, known_secrets) if node.vs_name else node.vs_name,
            "error_message": _scrub(node.error_message, known_secrets) if node.error_message else None,
            "stderr": _scrub(node.stderr, known_secrets),
            "raw_stdout": _scrub(node.raw_stdout, known_secrets),
            "warnings": [_scrub(w, known_secrets) for w in node.warnings],
            "sgms": new_sgms,
        }
    )


__all__ = [
    "dedupe_sgm_results",
    "parse_bundle_stdout",
    "scrub_cli_result",
    "scrub_node_result",
    "slice_sgms_for_vs",
]
