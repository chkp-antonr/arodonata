"""Unit tests for core exceptions, secret/SID redaction, and OpenTelemetry helpers."""

from __future__ import annotations

from typing import Any

import pytest
from opentelemetry import trace

from arodonata.adapters.checkpoint.client import _update_overlay_from_command
from arodonata.core.context import SessionOverlay
from arodonata.core.errors import (
    REDACTED_PLACEHOLDER,
    AmbiguousLayerName,
    ApiTimeoutError,
    ArodonataError,
    ConfigurationError,
    InvalidCredentialsError,
    is_sensitive_key,
    redact_secret,
    redact_sid,
    sanitize_mapping,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.telemetry import (
    apply_trace_modules,
    parse_trace_modules,
    set_trace_modules,
    span_attrs,
    traced,
)


def test_redact_sid_masks_headers_json_and_known_sids() -> None:
    """Verify SID values in headers, JSON strings, and known_sids are masked."""
    raw = (
        'Request failed: X-chkp-sid: abcdef1234567890, payload={"sid": "tok_99887766", '
        '"password": "my_secret_password"}, raw_sid=custom_sid_token_42'
    )
    scrubbed = redact_sid(raw, known_sids=["custom_sid_token_42"])
    assert "abcdef1234567890" not in scrubbed
    assert "tok_99887766" not in scrubbed
    assert "my_secret_password" not in scrubbed
    assert "custom_sid_token_42" not in scrubbed
    assert REDACTED_PLACEHOLDER in scrubbed


def test_sanitize_mapping_redacts_nested_secrets() -> None:
    """Verify sanitize_mapping masks sensitive keys and nested SID strings."""
    payload: dict[str, Any] = {
        "mgmt_name": "mds1",
        "sid": "secret_sid_12345",
        "api_key": "secret_key_abc",
        "nested": {
            "password": "pw",
            "note": "session X-chkp-sid=9876543210abcdef failed",
        },
    }
    cleaned = sanitize_mapping(payload)
    assert cleaned["mgmt_name"] == "mds1"
    assert cleaned["sid"] == REDACTED_PLACEHOLDER
    assert cleaned["api_key"] == REDACTED_PLACEHOLDER
    assert cleaned["nested"]["password"] == REDACTED_PLACEHOLDER
    assert "9876543210abcdef" not in cleaned["nested"]["note"]


def test_exception_redacts_message_and_preserves_hierarchy() -> None:
    """Verify ArodonataError subclasses automatically scrub SIDs and preserve attributes."""
    err = ApiTimeoutError(
        'Read timed out for {"sid": "my_live_sid_value"}',
        phase="read",
        host="10.0.0.1",
        port=443,
        command="publish",
    )
    assert isinstance(err, TimeoutError)
    assert isinstance(err, ArodonataError)
    assert "my_live_sid_value" not in str(err)
    assert err.phase == "read"
    assert err.host == "10.0.0.1"
    assert err.port == 443
    assert err.command == "publish"

    amb = AmbiguousLayerName("Network", [("DomainA", "uid-1"), ("DomainB", "uid-2")])
    assert "DomainA" in str(amb)
    assert amb.layer_or_package == "Network"
    assert issubclass(InvalidCredentialsError, ArodonataError)
    assert redact_secret("secret") == REDACTED_PLACEHOLDER
    assert redact_secret(None) == ""
    assert is_sensitive_key("arodonata.sid")
    assert is_sensitive_key("client_api_key")


@pytest.mark.spec("SCN-CONFIG-007-2")
def test_parse_and_apply_trace_modules() -> None:
    """Verify trace_modules parsing and host rule preservation when trace_modules is empty."""
    import arlogi.otel.decorator as otel_dec

    set_trace_modules({"host.module": False})
    try:
        # Empty string must NOT overwrite existing process-global rules
        parsed_empty = apply_trace_modules("")
        assert parsed_empty == {}
        assert otel_dec._trace_modules == {"host.module": False}

        # Explicit rules parse and apply
        rules = apply_trace_modules("arodonata:on, arodonata.api.client:off")
        assert rules == {"arodonata": True, "arodonata.api.client": False}
        assert otel_dec._trace_modules == {"arodonata": True, "arodonata.api.client": False}

        with pytest.raises(ConfigurationError):
            parse_trace_modules("invalid_entry_without_colon")

        with pytest.raises(ConfigurationError):
            parse_trace_modules("arodonata:maybe")
    finally:
        set_trace_modules(None)


async def test_span_attrs_and_traced_recording(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify span_attrs namespaces non-None keys under arodonata.* and drops sensitive keys."""
    recorded: dict[str, Any] = {}

    class _FakeSpan:
        def is_recording(self) -> bool:
            return True

        def get_span_context(self) -> Any:
            return trace.INVALID_SPAN_CONTEXT

        def set_attribute(self, key: str, value: Any) -> None:
            recorded[key] = value

    monkeypatch.setattr(trace, "get_current_span", lambda *_args, **_kwargs: _FakeSpan())

    @traced
    async def sample_op() -> str:
        span_attrs(
            mgmt_name="mds1",
            domain="CMA1",
            empty_field=None,
            sid="never_record_me",
            api_key="never_record_key",
            count=3,
            tags=["host", "network"],
        )
        return "ok"

    res = await sample_op()
    assert res == "ok"
    assert recorded == {
        "arodonata.mgmt_name": "mds1",
        "arodonata.domain": "CMA1",
        "arodonata.count": 3,
        "arodonata.tags": ["host", "network"],
    }
    assert "arodonata.sid" not in recorded
    assert "arodonata.api_key" not in recorded
    assert "arodonata.empty_field" not in recorded


@pytest.mark.spec("SCN-CLIENT-007-2")
async def test_nested_list_sanitization_api_call_result_repr_overlay_and_chained_traced_exceptions() -> None:
    """Adversarial test for W23, W25, I13:
    - sanitize_mapping recurses into nested lists/tuples
    - ApiCallResult.__repr__ masks sid and secret fields
    - _update_overlay_from_command strips one-time-password, shared-secret, password, api-key
    - @traced scrubs SIDs/secrets from chained __cause__ and __context__ exceptions
    """
    nested = {
        "matrix": [
            [{"sid": "nested_sid_999", "msg": "X-chkp-sid: header_sid_888"}],
            ("raw_sid_in_tuple_777",),
        ]
    }
    cleaned = sanitize_mapping(nested, known_sids=["raw_sid_in_tuple_777"])
    assert cleaned["matrix"][0][0]["sid"] == REDACTED_PLACEHOLDER
    assert "header_sid_888" not in cleaned["matrix"][0][0]["msg"]
    assert cleaned["matrix"][1][0] == REDACTED_PLACEHOLDER

    # ApiCallResult repr redaction
    login_res = ApiCallResult(
        success=True,
        status_code=200,
        data={"sid": "live_login_sid_123456", "uid": "u-1"},
        error_message='Failed with {"password": "pw_secret"}',
    )
    assert "live_login_sid_123456" not in repr(login_res)
    assert "pw_secret" not in repr(login_res)
    assert REDACTED_PLACEHOLDER in repr(login_res)

    # SessionOverlay secret stripping
    overlay = SessionOverlay(mgmt_name="mds1", domain_name="CMA1")
    _update_overlay_from_command(
        overlay,
        "add-simple-gateway",
        {
            "name": "gw1",
            "ipv4-address": "192.0.2.1",
            "one-time-password": "sic_otp_secret_value",
            "shared-secret": "vpn_preshared_secret",
            "password": "admin_pw_value",
        },
        ApiCallResult(success=True, status_code=200, data={"uid": "gw-uid-1", "name": "gw1"}),
    )
    stored_gw = overlay.upserted_objects["gw-uid-1"]
    assert "one-time-password" not in stored_gw.raw_data
    assert "shared-secret" not in stored_gw.raw_data
    assert "password" not in stored_gw.raw_data
    assert "sic_otp_secret_value" not in repr(stored_gw)

    # @traced chained exception sanitization
    @traced
    async def failing_with_cause() -> None:
        try:
            raise RuntimeError('Low-level error with {"sid": "chained_cause_sid_55555"}')
        except RuntimeError as cause:
            raise ValueError("High-level wrapper error") from cause

    with pytest.raises(ValueError) as exc_info:
        await failing_with_cause()
    assert exc_info.value.__cause__ is not None
    assert "chained_cause_sid_55555" not in str(exc_info.value.__cause__)
    assert REDACTED_PLACEHOLDER in str(exc_info.value.__cause__)


@pytest.mark.spec("SCN-SESS-016-1")
def test_overlay_recursively_strips_nested_sensitive_keys_and_sids() -> None:
    """SCN-SESS-016-1: update_overlay_from_command strips nested sensitive keys and redacts SIDs."""
    from arodonata.core.context import SessionOverlay
    from arodonata.core.context import update_overlay_from_command as _update_overlay
    from arodonata.core.models.common import ApiCallResult

    overlay = SessionOverlay(mgmt_name="mds1", domain_name="Corp")
    _update_overlay(
        overlay,
        "add-simple-cluster",
        {
            "name": "cl1",
            "members": [
                {"name": "m1", "one-time-password": "nested_otp_secret", "note": "X-chkp-sid: nested_hdr_sid"},
            ],
            "shared-secrets": [{"external-gateway": "gw2", "shared-secret": "nested_psk_secret"}],
        },
        ApiCallResult(
            success=True,
            status_code=200,
            data={"uid": "cl-uid-1", "name": "cl1", "comments": "sid=resp_bare_sid"},
        ),
    )
    stored = overlay.upserted_objects["cl-uid-1"]
    assert "one-time-password" not in stored.raw_data["members"][0]
    assert "shared-secret" not in stored.raw_data["shared-secrets"][0]
    assert "nested_otp_secret" not in repr(stored)
    assert "nested_psk_secret" not in repr(stored)
    assert "nested_hdr_sid" not in repr(stored)
    assert "resp_bare_sid" not in repr(stored)


@pytest.mark.spec("SCN-CLIENT-022-2")
async def test_telemetry_scrubs_exception_group_and_extended_secret_keys() -> None:
    """SCN-CLIENT-022-2: _sanitize_exception_chain recurses into BaseExceptionGroup and redacts token/passwd keys."""
    assert is_sensitive_key("tokens")
    assert is_sensitive_key("refresh_token")
    assert is_sensitive_key("mcp_tokens")
    assert is_sensitive_key("client_api_keys")

    scrubbed_json = redact_sid('{"session_id": "sess_tok_12345", "passwd": "secret_pw_999"}')
    assert "sess_tok_12345" not in scrubbed_json
    assert "secret_pw_999" not in scrubbed_json

    cleaned = sanitize_mapping({"tokens": ["tok-1"], "refresh_token": "ref-secret"})
    assert cleaned["tokens"] == REDACTED_PLACEHOLDER
    assert cleaned["refresh_token"] == REDACTED_PLACEHOLDER

    @traced
    async def failing_group() -> None:
        sub1 = RuntimeError('sub1 {"session_id": "eg_secret_sid_111"}')
        sub2 = ValueError('sub2 {"passwd": "eg_secret_pw_222"}')
        raise ExceptionGroup("sync batch failed", [sub1, sub2])

    with pytest.raises(ExceptionGroup) as eg_info:
        await failing_group()
    excs = eg_info.value.exceptions
    assert "eg_secret_sid_111" not in str(excs[0])
    assert "eg_secret_pw_222" not in str(excs[1])
    assert REDACTED_PLACEHOLDER in str(excs[0])
    assert REDACTED_PLACEHOLDER in str(excs[1])


def test_transport_error_lock_diagnostics_and_retryable_readonly_command_guard() -> None:
    """Verify TransportError.retryable_readonly_read, LockAcquisitionError holder fields, and show-* retry guard."""
    from datetime import datetime

    from arodonata.core.errors import LockAcquisitionError, TransportError
    from arodonata.core.primitives import is_retryable_readonly_command

    t_default = TransportError("boom", phase="post-send", request_sent=True)
    assert t_default.retryable_readonly_read is False

    t_retryable = TransportError(
        "truncated body",
        phase="read",
        request_sent=True,
        retryable_readonly_read=True,
    )
    assert t_retryable.retryable_readonly_read is True
    assert t_retryable.phase == "read"
    assert t_retryable.request_sent is True

    exp_dt = datetime(2026, 12, 1, 15, 0, 0)
    lock_err = LockAcquisitionError(
        "Could not acquire lock",
        lock_key="sync:mds1:AMER-04:objects",
        requester_owner_id="worker-b",
        holder_owner_id="worker-a",
        holder_expires_at=exp_dt,
    )
    assert lock_err.lock_key == "sync:mds1:AMER-04:objects"
    assert lock_err.requester_owner_id == "worker-b"
    assert lock_err.holder_owner_id == "worker-a"
    assert lock_err.holder_expires_at == exp_dt

    assert is_retryable_readonly_command("show-hosts") is True
    assert is_retryable_readonly_command("show-access-rulebase") is True
    assert is_retryable_readonly_command("web_api/show-domains") is True
    for non_retryable in (
        "keepalive",
        "where-used",
        "login",
        "logout",
        "publish",
        "discard",
        "run-script",
        "add-host",
        "set-host",
        "delete-host",
        "install-policy",
        "show-hosts/../publish",
        "SHOW-HOSTS",
        " show-hosts ",
        "",
    ):
        assert is_retryable_readonly_command(non_retryable) is False


@pytest.mark.spec("SCN-CLIENT-023-1")
def test_expanded_secret_redaction_patterns() -> None:
    """SCN-CLIENT-023-1: redact_sid covers suffix keys, Basic/bare Bearer, X-API-Key, empty-user URLs."""
    from arodonata.core.errors import REDACTED_PLACEHOLDER, redact_sid

    samples = [
        "client_sid=sec123abc",
        'access_token: "tok-999"',
        "my_token: unquoted_tok_1",
        "Authorization: Basic dXNlcjpwYXNz",
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "X-API-Key: apik_live_987654321",
        "postgresql+asyncpg://:emptypw@db.internal:5432/app",
    ]
    raw_secrets = [
        "sec123abc",
        "tok-999",
        "unquoted_tok_1",
        "dXNlcjpwYXNz",
        "eyJhbGci",
        "apik_live_987654321",
        "emptypw",
    ]
    for sample, secret in zip(samples, raw_secrets, strict=True):
        redacted = redact_sid(sample)
        assert secret not in redacted, sample
        assert REDACTED_PLACEHOLDER in redacted, sample


@pytest.mark.spec("SCN-CLIENT-025-1")
def test_redact_sid_quoted_secrets_opposite_escaped_and_unclosed_linear_time() -> None:
    """DA-010: quoted secrets with opposite/escaped/unclosed quotes are redacted in linear time."""
    import time

    samples = [
        ('password="my\'secret123"', "secret123"),
        ("password='my\"secret456'", "secret456"),
        ('{"password": "my\'secret789"}', "secret789"),
        ('{"password": "my\\"secret012"}', "secret012"),
        ("{'api_key': 'part\\'secret345'}", "secret345"),
        ('{"sid": "truncated_unclosed_secret_678', "truncated_unclosed_secret_678"),
        ('password="unclosed_with_trailing_escape\\"', "unclosed_with_trailing_escape"),
    ]
    for raw, secret in samples:
        out = redact_sid(raw)
        assert secret not in out, f"Leaked {secret!r} in {out!r}"
        assert REDACTED_PLACEHOLDER in out, f"Missing placeholder in {out!r}"

    # ReDoS guard: unclosed quote with thousands of backslashes finishes in milliseconds
    adversarial = '{"password": "' + ("\\" * 5000) + "tail_secret"
    start = time.perf_counter()
    out_adv = redact_sid(adversarial)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5, f"redact_sid took too long ({elapsed:.3f}s)"
    assert "tail_secret" not in out_adv
    assert REDACTED_PLACEHOLDER in out_adv


@pytest.mark.spec("SCN-CLIENT-025-1")
def test_sanitize_mapping_redacts_keys_and_handles_collisions_deterministically() -> None:
    """DA-020: sanitize_mapping redacts dictionary keys while preserving raw is_sensitive_key checks and collisions."""
    bare_sid_a = "bare_opaque_sid_alpha_9988"
    bare_sid_b = "bare_opaque_sid_beta_7766"
    raw = {
        f"header_{bare_sid_a}": "ok",
        "note sid=inline_key_secret_1": "ok2",
        "api_key": "secret-val",
        bare_sid_a: "v1",
        bare_sid_b: "v2",
        REDACTED_PLACEHOLDER: "literal-collision",
    }
    sanitized = sanitize_mapping(raw, known_sids=[bare_sid_a, bare_sid_b])

    dumped = repr(sanitized)
    assert bare_sid_a not in dumped
    assert bare_sid_b not in dumped
    assert "inline_key_secret_1" not in dumped
    assert "secret-val" not in dumped
    assert sanitized["api_key"] == REDACTED_PLACEHOLDER
    assert sanitized[f"header_{REDACTED_PLACEHOLDER}"] == "ok"
    # Collision handling preserves all three colliding entries without silent overwrite
    assert sanitized[REDACTED_PLACEHOLDER] == "v1"
    assert sanitized[f"{REDACTED_PLACEHOLDER}#2"] == "v2"
    assert sanitized[f"{REDACTED_PLACEHOLDER}#3"] == "literal-collision"


@pytest.mark.spec("SCN-CLIENT-025-1")
def test_redact_sid_redacts_authorization_basic_short_bearer_and_custom_schemes() -> None:
    """DA-016: JSON/dict/kv Authorization Basic, short Bearer, and custom-scheme strings are redacted."""
    samples = [
        '{"Authorization": "Basic dXNlcjpwYXNz"}',
        "{'authorization': 'Bearer tok1234'}",
        "authorization=CustomScheme super_secret_token_99",
        "Authorization: Bearer tok1234",
        "Authorization: Basic dXNlcjpwYXNz",
    ]
    for raw in samples:
        out = redact_sid(raw)
        assert "dXNlcjpwYXNz" not in out, f"Leaked Basic credential in: {out}"
        assert "tok1234" not in out, f"Leaked short Bearer token in: {out}"
        assert "super_secret_token_99" not in out, f"Leaked custom scheme token in: {out}"
        assert REDACTED_PLACEHOLDER in out, f"Missing redaction placeholder in: {out}"
