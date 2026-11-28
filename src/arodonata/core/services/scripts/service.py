"""Application-agnostic Check Point Script Repository management and execution service."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any

from arodonata.core.config import ArodonataSettings
from arodonata.core.context import WriteSession, get_write_session, normalize_domain_key, open_api_write_session
from arodonata.core.errors import (
    RepositoryScriptError,
    RepositoryScriptNotFoundError,
    RepositoryScriptPermissionError,
    RepositoryScriptUnsupportedError,
    ValidationError,
    is_unsupported_script_command_error,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.scripts import (
    EnsureRepositoryScriptResult,
    RepositoryScript,
    RepositoryScriptEnsureAction,
    RepositoryScriptExecutionOutcome,
    RepositoryScriptStatus,
    normalize_script_body,
)
from arodonata.core.ports import ApiPort
from arodonata.core.primitives import is_uuid
from arodonata.core.services.scripts.errors import _classify_api_error, _map_script_session_errors
from arodonata.core.services.scripts.execution import (
    _decode_run_script_tasks,
    _format_run_args,
    _invoke_run_script_with_session,
)
from arodonata.core.telemetry import span_attrs, traced

_SCRIPT_TRACE_MODULE = "arodonata.core.services.script_service"


def _metadata_matches(
    existing: RepositoryScript,
    *,
    comments: str | None,
    color: str | None,
    tags: Sequence[str] | None,
) -> bool:
    """Return True if all explicitly supplied metadata fields match `existing`."""
    if comments is not None and existing.comments != comments:
        return False
    if color is not None and existing.color.strip().lower() != color.strip().lower():
        return False
    if tags is not None:
        expected_tags = sorted(str(t).strip() for t in tags if str(t).strip())
        existing_tags = sorted(t.strip() for t in existing.tags if t.strip())
        if existing_tags != expected_tags:
            return False
    return True


class ScriptRepositoryService:
    """Universal Check Point Script Repository CRUD, status, and execution service."""

    def __init__(
        self,
        *,
        api: ApiPort,
        settings: ArodonataSettings | None = None,
        write_session_factory: Callable[..., AbstractAsyncContextManager[WriteSession]] | None = None,
        on_domain_invalidated: Callable[[str, str | None], None] | None = None,
    ) -> None:
        self._api = api
        self._settings = settings
        self._write_session_factory = write_session_factory
        self._on_domain_invalidated = on_domain_invalidated

    def _invalidate_domain(self, mgmt_name: str, domain: str | None) -> None:
        if self._on_domain_invalidated is not None:
            self._on_domain_invalidated(mgmt_name, domain)
        elif hasattr(self._api, "invalidate_domain"):
            self._api.invalidate_domain(mgmt_name, domain)

    @asynccontextmanager
    async def _open_write_session(
        self,
        mgmt_name: str,
        domain: str | None,
        *,
        session_name: str | None = None,
        publish_on_exit: bool = True,
    ) -> AsyncIterator[WriteSession]:
        """Open an isolated `WriteSession` via injected factory or shared `open_api_write_session`."""
        dom_key = normalize_domain_key(domain)
        if self._write_session_factory is not None:
            async with self._write_session_factory(
                mgmt_name,
                dom_key,
                session_name=session_name,
                publish_on_exit=publish_on_exit,
            ) as ws:
                yield ws
            return

        async with open_api_write_session(
            self._api,
            mgmt_name,
            dom_key,
            session_name=session_name,
            publish_on_exit=publish_on_exit,
            on_domain_invalidated=self._invalidate_domain,
        ) as ws:
            yield ws

    @staticmethod
    def _resolve_active_session_ctx(mgmt_name: str, dom_key: str) -> tuple[str | None, str | None, list[str] | None]:
        active_ws = get_write_session(mgmt_name=mgmt_name, domain_name=dom_key)
        if active_ws is None:
            return None, None, None
        known = [active_ws.sid] if active_ws.sid else None
        return active_ws.sid, active_ws.server_ip, known

    async def _execute_in_write_session[T](
        self,
        *,
        mgmt_name: str,
        dom_key: str,
        ref: str,
        initial_phase: str,
        session_name: str,
        fn: Callable[[list[str] | None, Callable[[str], None]], Awaitable[T]],
    ) -> tuple[T, bool]:
        """Run `fn(known_sids, set_phase)` inside active `WriteSession` or an auto-published isolated session."""
        active_ws = get_write_session(mgmt_name=mgmt_name, domain_name=dom_key)
        if active_ws is not None:
            active_sids = [active_ws.sid] if active_ws.sid else None
            phase = initial_phase

            def _set_active_phase(next_phase: str) -> None:
                nonlocal phase
                phase = next_phase

            async with _map_script_session_errors(
                mgmt_name=mgmt_name,
                dom_key=dom_key,
                ref=ref,
                operation=lambda: phase,
                known_sids=active_sids,
            ):
                result = await fn(active_sids, _set_active_phase)
            return result, False

        ws_sids: list[str] = []
        phase = "login"

        def _set_phase(next_phase: str) -> None:
            nonlocal phase
            phase = next_phase

        async with (
            _map_script_session_errors(
                mgmt_name=mgmt_name,
                dom_key=dom_key,
                ref=ref,
                operation=lambda: phase,
                known_sids=lambda: ws_sids or None,
            ),
            self._open_write_session(
                mgmt_name,
                dom_key,
                session_name=session_name,
                publish_on_exit=True,
            ) as opened_ws,
        ):
            if opened_ws.sid:
                ws_sids.append(opened_ws.sid)
            phase = initial_phase
            result = await fn(ws_sids, _set_phase)
            phase = "publish"
        return result, True

    @traced(module=_SCRIPT_TRACE_MODULE)
    async def get_repository_script(
        self,
        mgmt_name: str,
        script_name_or_uid: str,
        *,
        domain: str | None = None,
        details_level: str = "full",
    ) -> RepositoryScript:
        """Fetch a single repository script by name or UID (`show-repository-script`)."""
        ref = script_name_or_uid.strip()
        if not ref:
            raise ValidationError("script_name_or_uid must not be blank.")
        dom_key = normalize_domain_key(domain)
        span_attrs(mgmt_name=mgmt_name, domain=dom_key, script_ref=ref)

        payload: dict[str, Any] = {"details-level": details_level}
        if is_uuid(ref):
            payload["uid"] = ref
        else:
            payload["name"] = ref

        eff_sid, eff_ip, known_sids = self._resolve_active_session_ctx(mgmt_name, dom_key)
        async with _map_script_session_errors(
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref=ref,
            operation="show-repository-script",
            known_sids=known_sids,
        ):
            res = await self._api.api_call(
                mgmt_name,
                "show-repository-script",
                payload,
                domain=dom_key,
                sid=eff_sid,
                server_ip=eff_ip,
                wait_for_task=True,
            )
        if not res.success:
            raise _classify_api_error(
                mgmt_name,
                dom_key,
                ref,
                operation="show-repository-script",
                res=res,
                known_sids=known_sids,
            )
        return RepositoryScript.from_cp_dict(mgmt_name, dom_key, res.data)

    @traced(module=_SCRIPT_TRACE_MODULE)
    async def list_repository_scripts(
        self,
        mgmt_name: str,
        *,
        domain: str | None = None,
        details_level: str = "full",
        limit: int = 300,
    ) -> list[RepositoryScript]:
        """List repository scripts in `domain` (`show-repository-scripts`)."""
        dom_key = normalize_domain_key(domain)
        span_attrs(mgmt_name=mgmt_name, domain=dom_key, details_level=details_level)

        eff_sid, eff_ip, known_sids = self._resolve_active_session_ctx(mgmt_name, dom_key)
        async with _map_script_session_errors(
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref="*",
            operation="show-repository-scripts",
            known_sids=known_sids,
        ):
            query_res = await self._api.api_query(
                mgmt_name,
                "show-repository-scripts",
                domain=dom_key,
                sid=eff_sid,
                server_ip=eff_ip,
                details_level=details_level,
                limit=limit,
            )
        if not query_res.success:
            err_res = ApiCallResult(
                success=False,
                status_code=400,
                error_code=query_res.code,
                error_message=query_res.error_message,
            )
            raise _classify_api_error(
                mgmt_name,
                dom_key,
                "*",
                operation="show-repository-scripts",
                res=err_res,
                known_sids=known_sids,
            )
        return [RepositoryScript.from_cp_dict(mgmt_name, dom_key, item) for item in query_res.objects]

    @traced(module=_SCRIPT_TRACE_MODULE)
    async def check_repository_script(
        self,
        mgmt_name: str,
        script_name_or_uid: str,
        *,
        domain: str | None = None,
        expected_body: str | None = None,
    ) -> RepositoryScriptStatus:
        """Check whether a repository script exists and matches `expected_body` strictly read-only.

        Note: `exists=False` is also returned when permission is denied (`error_code='repository_script_permission_denied'`)
        or when the Management API does not support Script Repository commands (`error_code='repository_script_unsupported'`).
        Callers MUST inspect `error_code` before treating `exists=False` as absence of the script.
        """
        ref = script_name_or_uid.strip()
        if not ref:
            raise ValidationError("script_name_or_uid must not be blank.")
        dom_key = normalize_domain_key(domain)
        span_attrs(mgmt_name=mgmt_name, domain=dom_key, script_ref=ref)

        try:
            script = await self.get_repository_script(
                mgmt_name,
                ref,
                domain=dom_key,
                details_level="full",
            )
        except RepositoryScriptNotFoundError as exc:
            return RepositoryScriptStatus(
                mgmt_name=mgmt_name,
                domain_name=dom_key,
                script_ref=ref,
                exists=False,
                script=None,
                matches_expected=False if expected_body is not None else None,
                error_code="repository_script_not_found",
                error=exc.message,
            )
        except RepositoryScriptPermissionError as exc:
            return RepositoryScriptStatus(
                mgmt_name=mgmt_name,
                domain_name=dom_key,
                script_ref=ref,
                exists=False,
                script=None,
                matches_expected=False if expected_body is not None else None,
                error_code="repository_script_permission_denied",
                error=exc.message,
            )
        except RepositoryScriptUnsupportedError as exc:
            return RepositoryScriptStatus(
                mgmt_name=mgmt_name,
                domain_name=dom_key,
                script_ref=ref,
                exists=False,
                script=None,
                matches_expected=False if expected_body is not None else None,
                error_code="repository_script_unsupported",
                error=exc.message,
            )
        except RepositoryScriptError as exc:
            if is_unsupported_script_command_error(None, exc.message):
                return RepositoryScriptStatus(
                    mgmt_name=mgmt_name,
                    domain_name=dom_key,
                    script_ref=ref,
                    exists=False,
                    script=None,
                    matches_expected=False if expected_body is not None else None,
                    error_code="repository_script_unsupported",
                    error=exc.message,
                )
            raise

        matches: bool | None = None
        if expected_body is not None:
            matches = normalize_script_body(script.script_body) == normalize_script_body(expected_body)

        return RepositoryScriptStatus(
            mgmt_name=mgmt_name,
            domain_name=dom_key,
            script_ref=ref,
            exists=True,
            script=script,
            matches_expected=matches,
        )

    @traced(module=_SCRIPT_TRACE_MODULE)
    async def ensure_repository_script(
        self,
        mgmt_name: str,
        script_name: str,
        script_body: str,
        *,
        domain: str | None = None,
        comments: str | None = None,
        color: str | None = None,
        tags: Sequence[str] | None = None,
    ) -> EnsureRepositoryScriptResult:
        """Idempotently ensure `script_name` exists with `script_body`, avoiding writes when already matching."""
        clean_name = script_name.strip()
        if not clean_name:
            raise ValidationError("script_name must not be blank.")
        if not script_body or not script_body.strip():
            raise ValidationError("script_body must not be blank.")
        dom_key = normalize_domain_key(domain)
        span_attrs(mgmt_name=mgmt_name, domain=dom_key, script_name=clean_name)

        status = await self.check_repository_script(
            mgmt_name,
            clean_name,
            domain=dom_key,
            expected_body=script_body,
        )
        if status.error_code == "repository_script_permission_denied":
            raise RepositoryScriptPermissionError(
                mgmt_name,
                dom_key,
                clean_name,
                operation="check",
                message=status.error,
            )
        if status.error_code == "repository_script_unsupported":
            raise RepositoryScriptUnsupportedError(
                mgmt_name,
                dom_key,
                clean_name,
                operation="ensure-repository-script",
                message=status.error,
            )
        if (
            status.exists
            and status.matches_expected
            and status.script is not None
            and _metadata_matches(status.script, comments=comments, color=color, tags=tags)
        ):
            return EnsureRepositoryScriptResult(
                mgmt_name=mgmt_name,
                domain_name=dom_key,
                action="unchanged",
                script=status.script,
                published=False,
            )

        extra_fields: dict[str, Any] = {}
        if comments is not None:
            extra_fields["comments"] = comments
        if color is not None:
            extra_fields["color"] = color
        if tags is not None:
            extra_fields["tags"] = list(tags)

        async def _apply_in_session(
            session_sids: list[str] | None,
            on_phase: Callable[[str], None],
        ) -> tuple[RepositoryScriptEnsureAction, RepositoryScript]:
            eff_sid, eff_ip, ctx_sids = self._resolve_active_session_ctx(mgmt_name, dom_key)
            eff_known = session_sids or ctx_sids
            if status.exists:
                on_phase("set-repository-script")
                set_payload: dict[str, Any] = {
                    "script-body": script_body,
                    **extra_fields,
                }
                if status.script and status.script.uid:
                    set_payload["uid"] = status.script.uid
                else:
                    set_payload["name"] = clean_name
                res = await self._api.api_call(
                    mgmt_name,
                    "set-repository-script",
                    set_payload,
                    domain=dom_key,
                    sid=eff_sid,
                    server_ip=eff_ip,
                    wait_for_task=True,
                )
                if not res.success:
                    raise _classify_api_error(
                        mgmt_name,
                        dom_key,
                        clean_name,
                        operation="set-repository-script",
                        res=res,
                        known_sids=eff_known,
                    )
                return "updated", RepositoryScript.from_cp_dict(
                    mgmt_name,
                    dom_key,
                    res.data,
                    fallback_body=script_body,
                )

            on_phase("add-repository-script")
            add_payload: dict[str, Any] = {
                "name": clean_name,
                "script-body": script_body,
                **extra_fields,
            }
            res = await self._api.api_call(
                mgmt_name,
                "add-repository-script",
                add_payload,
                domain=dom_key,
                sid=eff_sid,
                server_ip=eff_ip,
                wait_for_task=True,
            )
            if not res.success:
                err_msg = (res.error_message or "").lower()
                if "already exists" in err_msg or "more than one object named" in err_msg:
                    on_phase("set-repository-script")
                    set_res = await self._api.api_call(
                        mgmt_name,
                        "set-repository-script",
                        {"name": clean_name, "script-body": script_body, **extra_fields},
                        domain=dom_key,
                        sid=eff_sid,
                        server_ip=eff_ip,
                        wait_for_task=True,
                    )
                    if not set_res.success:
                        raise _classify_api_error(
                            mgmt_name,
                            dom_key,
                            clean_name,
                            operation="set-repository-script",
                            res=set_res,
                            known_sids=eff_known,
                        )
                    return "updated", RepositoryScript.from_cp_dict(
                        mgmt_name,
                        dom_key,
                        set_res.data,
                        fallback_body=script_body,
                    )
                raise _classify_api_error(
                    mgmt_name,
                    dom_key,
                    clean_name,
                    operation="add-repository-script",
                    res=res,
                    known_sids=eff_known,
                )
            return "created", RepositoryScript.from_cp_dict(
                mgmt_name,
                dom_key,
                res.data,
                fallback_body=script_body,
            )

        (action, script_obj), published = await self._execute_in_write_session(
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref=clean_name,
            initial_phase="set-repository-script" if status.exists else "add-repository-script",
            session_name=f"arodonata-ensure-script-{clean_name}",
            fn=_apply_in_session,
        )
        return EnsureRepositoryScriptResult(
            mgmt_name=mgmt_name,
            domain_name=dom_key,
            action=action,
            script=script_obj,
            published=published,
        )

    @traced(module=_SCRIPT_TRACE_MODULE)
    async def delete_repository_script(
        self,
        mgmt_name: str,
        script_name_or_uid: str,
        *,
        domain: str | None = None,
    ) -> bool:
        """Delete a repository script from `domain` (`delete-repository-script`)."""
        ref = script_name_or_uid.strip()
        if not ref:
            raise ValidationError("script_name_or_uid must not be blank.")
        dom_key = normalize_domain_key(domain)
        span_attrs(mgmt_name=mgmt_name, domain=dom_key, script_ref=ref)

        del_payload: dict[str, Any] = {"uid": ref} if is_uuid(ref) else {"name": ref}

        async def _delete_in_session(
            session_sids: list[str] | None,
            _on_phase: Callable[[str], None],
        ) -> bool:
            eff_sid, eff_ip, ctx_sids = self._resolve_active_session_ctx(mgmt_name, dom_key)
            eff_known = session_sids or ctx_sids
            res = await self._api.api_call(
                mgmt_name,
                "delete-repository-script",
                del_payload,
                domain=dom_key,
                sid=eff_sid,
                server_ip=eff_ip,
                wait_for_task=True,
            )
            if not res.success:
                raise _classify_api_error(
                    mgmt_name,
                    dom_key,
                    ref,
                    operation="delete-repository-script",
                    res=res,
                    known_sids=eff_known,
                )
            return True

        deleted, _published = await self._execute_in_write_session(
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref=ref,
            initial_phase="delete-repository-script",
            session_name=f"arodonata-delete-script-{ref}",
            fn=_delete_in_session,
        )
        return deleted

    @traced(module=_SCRIPT_TRACE_MODULE)
    async def run_repository_script(
        self,
        mgmt_name: str,
        script_name_or_uid: str,
        targets: Sequence[str] | str,
        *,
        domain: str | None = None,
        args: Sequence[str] | str | None = None,
        comments: str | None = None,
        timeout: float | None = None,
        script_timeout: int | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        session_getter: Callable[[str, str | None], Awaitable[tuple[str, str]]] | None = None,
    ) -> RepositoryScriptExecutionOutcome:
        """Execute a pre-approved repository script via Check Point `run-script` (`script-type="repository"`).

        Forwards `targets` and `args` (`str` verbatim or space-joined sequence) without route-collection
        or VSX assumptions, running in a dedicated non-read-only session (without `publish` or `discard`)
        unless an explicit `sid` or matching active `WriteSession` is already bound.
        """
        ref = script_name_or_uid.strip()
        if not ref:
            raise ValidationError("script_name_or_uid must not be blank.")
        if isinstance(targets, str):
            target_list = [targets.strip()] if targets.strip() else []
        else:
            target_list = [str(t).strip() for t in targets if str(t).strip()]
        if not target_list:
            raise ValidationError("At least one target gateway name or UID is required.")

        dom_key = normalize_domain_key(domain)
        args_str = _format_run_args(args)
        span_attrs(mgmt_name=mgmt_name, domain=dom_key, script_ref=ref, target_count=len(target_list))

        payload: dict[str, Any] = {
            "script-type": "repository",
            "targets": target_list,
        }
        if is_uuid(ref):
            payload["uid"] = ref
        else:
            payload["script-name"] = ref
        if args_str:
            payload["args"] = args_str
        if comments is not None:
            payload["comments"] = comments
        if script_timeout is not None:
            payload["timeout"] = int(script_timeout)

        active_ws = None if sid is not None else get_write_session(mgmt_name=mgmt_name, domain_name=dom_key)
        res, known_sids = await _invoke_run_script_with_session(
            self._api,
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref=ref,
            payload=payload,
            timeout=timeout,
            sid=sid,
            server_ip=server_ip,
            active_ws=active_ws,
            session_getter=session_getter,
        )
        return _decode_run_script_tasks(
            res,
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref=ref,
            args_str=args_str,
            target_list=target_list,
            known_sids=known_sids,
        )


__all__ = [
    "ScriptRepositoryService",
    "_metadata_matches",
]
