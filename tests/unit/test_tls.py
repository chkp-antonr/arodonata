"""Unit tests for `TrustStore` and `TrustPolicy` (`src/arodonata/adapters/checkpoint/tls.py`)."""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import stat
from pathlib import Path
from typing import Any

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from arodonata.adapters.checkpoint import tls as tls_mod
from arodonata.adapters.checkpoint.connection_pool import VerifiedConnectionPool
from arodonata.adapters.checkpoint.connector import FingerprintTCPConnector
from arodonata.adapters.checkpoint.tls import (
    PolicyBoundSSLContext,
    TrustPolicy,
    TrustStore,
    compute_der_fingerprint,
    create_verified_ssl_context,
    format_host_port,
    normalize_fingerprint,
    parse_tls_fingerprints,
)
from arodonata.core.errors import (
    CertificateMismatchError,
    ConfigurationError,
    ServerIdentityError,
    TrustStoreError,
    UnknownServerCertificateError,
)
from arodonata.core.telemetry import set_trace_modules


def _make_der(seed: str) -> tuple[bytes, str]:
    der = f"fake-der-cert-{seed}".encode()
    digest = hashlib.sha256(der).hexdigest().upper()
    formatted = ":".join(digest[i : i + 2] for i in range(0, 64, 2))
    return der, formatted


@pytest.mark.spec("SCN-TRANS-002-1")
def test_untrusted_certificate_refused_in_pinned_mode(tmp_path: Path) -> None:
    """Scenario: Untrusted certificate refused in pinned mode."""
    known_hosts = tmp_path / "tls_known_hosts.json"
    der1, fp1 = _make_der("cert-1")
    der2, _fp2 = _make_der("cert-2")

    policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=known_hosts,
        pinned_fingerprints=f"10.0.0.1:443={fp1}",
    )

    # Matching pinned cert succeeds
    assert policy.verify_der("10.0.0.1", 443, der1) == fp1

    # Unpinned address with unknown cert raises UnknownServerCertificateError with "No request was sent."
    with pytest.raises(UnknownServerCertificateError) as exc_info:
        policy.verify_der("10.0.0.99", 443, der2)
    assert "No request was sent." in str(exc_info.value)
    assert isinstance(exc_info.value, ServerIdentityError)

    # Pinned address presenting different cert raises CertificateMismatchError with "No request was sent."
    with pytest.raises(CertificateMismatchError) as mismatch_info:
        policy.verify_der("10.0.0.1", 443, der2)
    assert "No request was sent." in str(mismatch_info.value)


@pytest.mark.spec("SCN-TRANS-003-1")
def test_first_contact_learned_in_tofu_mode_and_0600_mode(tmp_path: Path) -> None:
    """Scenario: First contact learned in TOFU mode with atomic 0600 persistence."""
    known_hosts = tmp_path / "tls_known_hosts.json"
    der1, fp1 = _make_der("tofu-1")
    der2, _fp2 = _make_der("tofu-2")

    policy = TrustPolicy(mode="tofu", known_hosts_path=known_hosts)
    learned = policy.verify_der("10.10.1.1", 443, der1)
    assert learned == fp1
    assert known_hosts.exists()

    # Check 0600 file permissions (POSIX only)
    if os.name != "nt":
        file_mode = stat.S_IMODE(os.stat(known_hosts).st_mode)
        assert file_mode == 0o600

    # Reload in a fresh TrustPolicy in pinned or tofu mode and verify persistence
    policy_reloaded = TrustPolicy(mode="tofu", known_hosts_path=known_hosts)
    assert policy_reloaded.verify_der("10.10.1.1", 443, der1) == fp1

    # Presenting a different certificate on subsequent connection raises CertificateMismatchError
    with pytest.raises(CertificateMismatchError) as exc_info:
        policy_reloaded.verify_der("10.10.1.1", 443, der2)
    assert "No request was sent." in str(exc_info.value)


@pytest.mark.spec("SCN-TRANS-002-2")
def test_known_mds_member_fingerprint_accepted_on_new_domain_ip(tmp_path: Path) -> None:
    """Scenario: Known MDS member fingerprint accepted on a new domain IP."""
    known_hosts = tmp_path / "tls_known_hosts.json"
    mds_der, mds_fp = _make_der("mds-member-cert")

    # 1. TOFU mode: first contact on MDS IP 10.0.0.1, then domain IP 10.0.0.15 presents same cert
    tofu_policy = TrustPolicy(mode="tofu", known_hosts_path=known_hosts)
    tofu_policy.verify_der("10.0.0.1", 443, mds_der)
    assert tofu_policy.verify_der("10.0.0.15", 443, mds_der) == mds_fp

    entry = tofu_policy.trust_store.get("10.0.0.15", 443)
    assert entry is not None
    assert entry.fingerprint == mds_fp
    assert entry.source == "known-identity"

    # 2. Pinned mode: pinned for 10.0.0.1, accepted on domain IP 10.0.0.25 presenting same cert
    pinned_policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "empty.json",
        pinned_fingerprints={"10.0.0.1:443": mds_fp},
    )
    assert pinned_policy.verify_der("10.0.0.25", 443, mds_der) == mds_fp


@pytest.mark.spec("SCN-TRANS-002-3")
def test_lab_memory_mode_restricted_to_lab_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario: Lab-memory mode restricted to lab environment."""
    monkeypatch.delenv("ARODONATA_LAB", raising=False)
    with pytest.raises(ConfigurationError, match="ARODONATA_LAB"):
        TrustPolicy(mode="lab-memory", known_hosts_path=tmp_path / "never.json")

    monkeypatch.setenv("ARODONATA_LAB", "1")
    policy = TrustPolicy(mode="lab-memory", known_hosts_path=tmp_path / "never.json")
    der1, fp1 = _make_der("lab-cert-1")
    der2, _ = _make_der("lab-cert-2")

    assert policy.verify_der("192.168.1.10", 443, der1) == fp1
    assert not (tmp_path / "never.json").exists()

    # Still detects mismatch within the same process session
    with pytest.raises(CertificateMismatchError):
        policy.verify_der("192.168.1.10", 443, der2)


def test_fingerprint_normalization_and_corrupt_store(tmp_path: Path) -> None:
    """Verify fingerprint formats and corrupt trust store handling."""
    der, fp = _make_der("norm")
    raw_hex = fp.replace(":", "").lower()
    assert normalize_fingerprint(f"SHA256:{raw_hex}") == fp
    assert compute_der_fingerprint(der) == fp

    with pytest.raises(ConfigurationError):
        normalize_fingerprint("invalid-short-hex")

    corrupt_path = tmp_path / "corrupt.json"
    corrupt_path.write_text("{not-valid-json", encoding="utf-8")
    os.chmod(corrupt_path, 0o600)
    store = TrustStore(path=corrupt_path)
    with pytest.raises(TrustStoreError) as exc_info:
        store.load()
    assert "No request was sent." in str(exc_info.value)


@pytest.mark.spec("SCN-TRANS-003-1", "SCN-TRANS-003-2")
def test_trust_store_concurrent_tofu_merge_permission_check_and_ipv6(tmp_path: Path) -> None:
    """Adversarial test for W3 and I9:
    - Two TrustStore instances pointing to the same file merge TOFU entries without losing sibling writes
    - Conflicting concurrent TOFU fingerprint raises CertificateMismatchError
    - Group/world-writable trust store file is rejected on load
    - IPv6 literals ([2001:db8::1]:443, 2001:db8::1, [::1]:8443) normalize without splitting internal colons
    """
    known_hosts = tmp_path / "shared_known_hosts.json"
    der1, fp1 = _make_der("proc-1")
    der2, fp2 = _make_der("proc-2")
    der_conflict, _ = _make_der("proc-conflict")

    policy_a = TrustPolicy(mode="tofu", known_hosts_path=known_hosts)
    policy_b = TrustPolicy(mode="tofu", known_hosts_path=known_hosts)

    # Both load initially when file doesn't exist
    assert policy_a.trust_store.entries == {}
    assert policy_b.trust_store.entries == {}

    # Process A learns 10.0.0.1, then Process B learns 10.0.0.2
    policy_a.verify_der("10.0.0.1", 443, der1)
    policy_b.verify_der("10.0.0.2", 443, der2)

    # Reload a third store and confirm BOTH entries are preserved on disk
    store_c = TrustStore(path=known_hosts)
    assert store_c.get("10.0.0.1", 443) is not None
    assert store_c.get("10.0.0.1", 443).fingerprint == fp1  # type: ignore[union-attr]
    assert store_c.get("10.0.0.2", 443) is not None
    assert store_c.get("10.0.0.2", 443).fingerprint == fp2  # type: ignore[union-attr]

    # If a stale in-memory store tries to record a conflicting fingerprint for 10.0.0.1, merge rejects it
    stale_store = TrustStore(path=known_hosts)
    stale_store._loaded = True
    stale_store._entries = {}
    with pytest.raises(CertificateMismatchError):
        stale_store.record("10.0.0.1", 443, compute_der_fingerprint(der_conflict))

    # Unsafe file permissions (0666 / world-writable) must be rejected on load (POSIX only)
    if os.name != "nt":
        os.chmod(known_hosts, 0o666)
        unsafe_store = TrustStore(path=known_hosts)
        with pytest.raises(TrustStoreError, match="Unsafe permissions"):
            unsafe_store.load()
        os.chmod(known_hosts, 0o600)

    # IPv6 key formatting and pin parsing
    assert format_host_port("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert format_host_port("[2001:db8:0:0::1]:8443", 443) == "[2001:db8::1]:8443"
    pins = parse_tls_fingerprints(f"[2001:db8::1]:8443={fp1},2001:db8::2={fp2}")
    assert pins["[2001:db8::1]:8443"] == fp1
    assert pins["[2001:db8::2]:443"] == fp2

    ipv6_policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=known_hosts,
        pinned_fingerprints=pins,
    )
    assert ipv6_policy.verify_der("2001:db8::1", 8443, der1) == fp1
    assert ipv6_policy.verify_der("[2001:db8::2]", 443, der2) == fp2


@pytest.mark.spec("SCN-TRANS-002-6")
def test_tls_tofu_audit_warning_span_tls_decision_and_policy_bound_ssl_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> None:
    """SCN-TRANS-002-6: Verify TOFU/lab-memory WARNING audit logs, tls_decision span attrs, and TrustPolicy SSLContext binding."""
    set_trace_modules(None)
    exporter = InMemorySpanExporter()
    proc = SimpleSpanProcessor(exporter)
    existing_provider = trace.get_tracer_provider()
    if hasattr(existing_provider, "add_span_processor"):
        existing_provider.add_span_processor(proc)
    else:
        provider = TracerProvider()
        provider.add_span_processor(proc)
        trace.set_tracer_provider(provider)
    request.addfinalizer(proc.shutdown)
    exporter.clear()

    warn_logs: list[tuple[str, dict[str, Any]]] = []
    err_logs: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(tls_mod.logger, "warning", lambda msg, **kw: warn_logs.append((str(msg), dict(kw))))
    monkeypatch.setattr(tls_mod.logger, "error", lambda msg, **kw: err_logs.append((str(msg), dict(kw))))

    der_tofu, fp_tofu = _make_der("audit-tofu")
    der_other, _ = _make_der("audit-other")
    der_lab, fp_lab = _make_der("audit-lab")
    der_pin, fp_pin = _make_der("audit-pin")

    # 1. TOFU first contact -> WARNING audit log + tls_decision="tofu_first_contact"
    tofu_policy = TrustPolicy(mode="tofu", known_hosts_path=tmp_path / "tofu.json")
    assert tofu_policy.verify_der("10.20.0.1", 443, der_tofu) == fp_tofu
    assert len(warn_logs) == 1
    w_msg, w_kw = warn_logs[0]
    assert w_msg == "tls_tofu_first_contact"
    assert w_kw == {
        "event": "tls_tofu_first_contact",
        "host": "10.20.0.1",
        "port": 443,
        "fingerprint": fp_tofu,
        "mode": "tofu",
    }

    # Second contact on same host -> no extra first-contact warning, tls_decision="tofu_match"
    warn_logs.clear()
    assert tofu_policy.verify_der("10.20.0.1", 443, der_tofu) == fp_tofu
    assert warn_logs == []

    # Same fingerprint on new MDS member IP -> tls_decision="known_identity_match"
    assert tofu_policy.verify_der("10.20.0.2", 443, der_tofu) == fp_tofu

    # Mismatch on TOFU stored entry -> ERROR log + tls_decision="mismatch"
    with pytest.raises(CertificateMismatchError):
        tofu_policy.verify_der("10.20.0.1", 443, der_other)
    assert any(
        msg == "tls_certificate_mismatch" and kw.get("event") == "tls_certificate_mismatch" for msg, kw in err_logs
    )

    # 2. Lab-memory first contact -> WARNING audit log + tls_decision="lab_memory_first_contact" -> "lab_memory_match"
    monkeypatch.setenv("ARODONATA_LAB", "1")
    warn_logs.clear()
    lab_policy = TrustPolicy(mode="lab-memory", known_hosts_path=tmp_path / "unused.json")
    assert lab_policy.verify_der("10.30.0.1", 443, der_lab) == fp_lab
    assert len(warn_logs) == 1
    assert warn_logs[0][1]["event"] == "tls_tofu_first_contact"
    assert warn_logs[0][1]["mode"] == "lab-memory"
    assert lab_policy.verify_der("10.30.0.1", 443, der_lab) == fp_lab

    # 3. Pinned match, unpinned rejection, and missing DER cert
    warn_logs.clear()
    err_logs.clear()
    pinned_policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "pinned.json",
        pinned_fingerprints=f"10.40.0.1:443={fp_pin}",
    )
    assert pinned_policy.verify_der("10.40.0.1", 443, der_pin) == fp_pin
    with pytest.raises(UnknownServerCertificateError):
        pinned_policy.verify_der("10.40.0.99", 443, der_other)
    assert any(kw.get("event") == "tls_unpinned_certificate_rejected" for _, kw in warn_logs)
    with pytest.raises(TrustStoreError):
        pinned_policy.verify_der("10.40.0.1", 443, None)
    assert any(kw.get("event") == "tls_missing_peer_certificate" for _, kw in err_logs)

    # Verify OpenTelemetry span attributes across all tls_decision outcomes
    decisions = [
        (sp.attributes or {}).get("arodonata.tls_decision")
        for sp in exporter.get_finished_spans()
        if (sp.attributes or {}).get("arodonata.tls_decision") is not None
    ]
    for expected in (
        "tofu_first_contact",
        "tofu_match",
        "known_identity_match",
        "mismatch",
        "lab_memory_first_contact",
        "lab_memory_match",
        "pinned_match",
        "unpinned_rejected",
        "missing_cert",
    ):
        assert expected in decisions

    # 4. Verify TrustPolicy.create_ssl_context() and create_verified_ssl_context(policy)
    for policy in (tofu_policy, pinned_policy):
        ctx = policy.create_ssl_context()
        assert isinstance(ctx, PolicyBoundSSLContext)
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx is create_verified_ssl_context(policy)
        assert ctx is policy.create_ssl_context()
        assert ctx.trust_policy_mode == policy.mode
        assert ctx.trust_policy is policy
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
        assert ctx.verify_mode == ssl.CERT_NONE
        assert ctx.check_hostname is False
        assert bool(ctx.options & ssl.OP_NO_COMPRESSION)

    with pytest.raises(ConfigurationError, match="TrustPolicy"):
        create_verified_ssl_context(object())  # type: ignore[arg-type]


@pytest.mark.spec("SCN-TRANS-002-6", "SCN-TRANS-003-1")
def test_tls_concurrent_tofu_rollback_legacy_stored_decision_and_connector_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> None:
    """Verify atomic TrustStore rollback on mismatch/OSError, legacy 'stored_match' spans, and connector Policy check."""
    set_trace_modules(None)
    exporter = InMemorySpanExporter()
    proc = SimpleSpanProcessor(exporter)
    existing_provider = trace.get_tracer_provider()
    if hasattr(existing_provider, "add_span_processor"):
        existing_provider.add_span_processor(proc)
    else:
        provider = TracerProvider()
        provider.add_span_processor(proc)
        trace.set_tracer_provider(provider)
    request.addfinalizer(proc.shutdown)
    exporter.clear()

    # 1. F1: Concurrent TOFU merge mismatch must NOT poison self._entries in memory
    kh_path = tmp_path / "race_known_hosts.json"
    der_real, fp_real = _make_der("concurrent-real")
    der_evil, fp_evil = _make_der("concurrent-evil")

    policy_a = TrustPolicy(mode="tofu", known_hosts_path=kh_path)
    policy_b = TrustPolicy(mode="tofu", known_hosts_path=kh_path)

    # Simulate sibling Process A winning the write race right after Process B's store.get() saw None
    orig_b_get = policy_b.trust_store.get
    race_fired = False

    def _racy_get(host: str, port: int = 443) -> Any:
        nonlocal race_fired
        res = orig_b_get(host, port)
        if not race_fired and res is None:
            race_fired = True
            assert policy_a.verify_der(host, port, der_real) == fp_real
        return res

    monkeypatch.setattr(policy_b.trust_store, "get", _racy_get)

    with pytest.raises(CertificateMismatchError, match="concurrent TOFU merge"):
        policy_b.verify_der("10.50.0.1", 443, der_evil)

    # Second connection attempt on Process B with attacker cert must STILL fail (never tofu_match!)
    with pytest.raises(CertificateMismatchError):
        policy_b.verify_der("10.50.0.1", 443, der_evil)
    assert policy_b.verify_der("10.50.0.1", 443, der_real) == fp_real

    # Write failure (OSError) during persist must also leave _entries clean
    err_kh = tmp_path / "err_known_hosts.json"
    store_err = TrustStore(path=err_kh)

    def _boom_replace(_src: Path | str, _dst: Path | str) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", _boom_replace)
    with pytest.raises(TrustStoreError, match="Failed to persist TLS trust store"):
        store_err.record("10.50.0.2", 443, fp_real, source="tofu", persist=True)
    assert store_err.get("10.50.0.2", 443) is None

    # 2. F4: Legacy flat known-hosts file reports tls_decision='stored_match', never 'pinned_match'
    legacy_kh = tmp_path / "legacy_known_hosts.json"
    der_leg, fp_leg = _make_der("legacy-flat")
    legacy_kh.write_text(json.dumps({"10.60.0.1:443": fp_leg}) + "\n", encoding="utf-8")
    os.chmod(legacy_kh, 0o600)

    exporter.clear()
    legacy_policy = TrustPolicy(mode="tofu", known_hosts_path=legacy_kh)
    assert legacy_policy.verify_der("10.60.0.1", 443, der_leg) == fp_leg
    decisions = [
        (sp.attributes or {}).get("arodonata.tls_decision")
        for sp in exporter.get_finished_spans()
        if (sp.attributes or {}).get("arodonata.tls_decision") is not None
    ]
    assert "stored_match" in decisions
    assert "pinned_match" not in decisions

    # 3. F6: FingerprintTCPConnector rejects non-TrustPolicy upfront
    with pytest.raises(ConfigurationError, match="TrustPolicy"):
        FingerprintTCPConnector(
            trust_policy=object(),  # type: ignore[arg-type]
            connection_pool=VerifiedConnectionPool(),
        )


@pytest.mark.spec("SCN-TRANS-003-3")
def test_trust_store_symlink_parent_dir_and_configmap_permissions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-TRANS-003-3: Enforce 0700 parent creation, symlink refusal, safe writable-dir check, and ConfigMap compat."""
    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX file modes and symlinks required")

    _der, fp = _make_der("sec-check")

    # 1. New parent directories are created with mode 0700 and file with 0600
    nested_store_path = tmp_path / "new_secure_dir" / "sub" / "tls_known_hosts.json"
    store_new = TrustStore(path=nested_store_path, trust_mode="tofu")
    store_new.record("10.0.0.1", 443, fp, source="tofu", persist=True)
    assert (os.stat(nested_store_path.parent).st_mode & 0o777) == 0o700
    assert (os.stat(nested_store_path.parent.parent).st_mode & 0o777) == 0o700
    assert (os.stat(nested_store_path).st_mode & 0o777) == 0o600

    # 2. Symlinked trust store (both valid and dangling) rejected with TrustStoreError
    target_file = tmp_path / "real_hosts.json"
    target_file.write_text("{}", encoding="utf-8")
    os.chmod(target_file, 0o600)
    symlink_store_path = tmp_path / "sym_known_hosts.json"
    symlink_store_path.symlink_to(target_file)
    with pytest.raises(TrustStoreError, match="symlink"):
        TrustStore(path=symlink_store_path).load()

    dangling_path = tmp_path / "dangling_known_hosts.json"
    dangling_path.symlink_to(tmp_path / "does_not_exist.json")
    with pytest.raises(TrustStoreError, match="symlink"):
        TrustStore(path=dangling_path).load()

    # 3. Symlinked lock file rejected before acquiring lock or writing
    lock_dir = tmp_path / "lock_sym_dir"
    lock_dir.mkdir(mode=0o700)
    (lock_dir / ".known_hosts.json.lock").symlink_to(tmp_path / "other.lock")
    with pytest.raises(TrustStoreError, match="symlink"):
        TrustStore(path=lock_dir / "known_hosts.json").record("10.0.0.1", 443, fp, persist=True)

    # 4. Unsafe non-sticky group/world-writable parent directory rejected; sticky directory allowed
    unsafe_dir = tmp_path / "world_writable_dir"
    unsafe_dir.mkdir()
    os.chmod(unsafe_dir, 0o777)
    try:
        unsafe_kh = unsafe_dir / "known_hosts.json"
        unsafe_kh.write_text("{}", encoding="utf-8")
        os.chmod(unsafe_kh, 0o600)
        with pytest.raises(TrustStoreError, match="non-sticky"):
            TrustStore(path=unsafe_kh).load()
    finally:
        os.chmod(unsafe_dir, 0o700)

    sticky_dir = tmp_path / "sticky_dir"
    sticky_dir.mkdir()
    os.chmod(sticky_dir, 0o1777)
    try:
        sticky_kh = sticky_dir / "known_hosts.json"
        sticky_kh.write_text(json.dumps({"10.0.0.1:443": fp}), encoding="utf-8")
        os.chmod(sticky_kh, 0o600)
        assert TrustStore(path=sticky_kh).get("10.0.0.1", 443) is not None
    finally:
        os.chmod(sticky_dir, 0o700)

    # 5. Over-readable euid-owned TOFU file (0644) emits WARNING without failing
    warn_events: list[str] = []
    monkeypatch.setattr(tls_mod.logger, "warning", lambda msg, **_kw: warn_events.append(str(msg)))
    readable_dir = tmp_path / "readable_dir"
    readable_dir.mkdir(mode=0o700)
    readable_kh = readable_dir / "known_hosts.json"
    readable_kh.write_text(json.dumps({"10.0.0.1:443": fp}), encoding="utf-8")
    os.chmod(readable_kh, 0o644)
    if os.geteuid() != 0:
        assert TrustStore(path=readable_kh, trust_mode="tofu").get("10.0.0.1", 443) is not None
        assert "tls_trust_store_over_readable" in warn_events

    # 6. uid=0 read-only ConfigMap mount (0444/0644) works cleanly without warning or error for non-root euid
    warn_events.clear()
    orig_lstat = os.lstat

    def _mock_root_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        real_st = orig_lstat(path, *args, **kwargs)
        p = Path(path)
        if p == readable_kh:
            import stat as _stat

            return os.stat_result(
                (
                    _stat.S_IFREG | 0o444,
                    real_st.st_ino,
                    real_st.st_dev,
                    real_st.st_nlink,
                    0,  # uid=0 ConfigMap mount
                    real_st.st_gid,
                    real_st.st_size,
                    real_st.st_atime,
                    real_st.st_mtime,
                    real_st.st_ctime,
                )
            )
        if p == readable_dir:
            import stat as _stat

            return os.stat_result(
                (
                    _stat.S_IFDIR | 0o755,
                    real_st.st_ino,
                    real_st.st_dev,
                    real_st.st_nlink,
                    0,  # uid=0 mounted parent directory
                    real_st.st_gid,
                    real_st.st_size,
                    real_st.st_atime,
                    real_st.st_mtime,
                    real_st.st_ctime,
                )
            )
        return real_st

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(os, "lstat", _mock_root_lstat)
    assert TrustStore(path=readable_kh, trust_mode="tofu").get("10.0.0.1", 443) is not None
    assert warn_events == []


@pytest.mark.spec("SCN-SESS-014-1")
def test_trust_policy_binds_both_resolved_ip_and_identity_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SCN-SESS-014-1: First-contact TOFU/lab-memory/known-identity binds both IP and identity_host."""
    der_a, fp_a = _make_der("host-a")
    der_rogue, _ = _make_der("rogue")

    # 1. TOFU first contact via resolved IP + identity_host binds BOTH keys
    tofu_kh = tmp_path / "tofu_id.json"
    tofu = TrustPolicy(mode="tofu", known_hosts_path=tofu_kh)
    assert tofu.verify_der("10.0.0.50", 443, der_a, identity_host="mgmt.example.com") == fp_a
    assert tofu.trust_store.get("10.0.0.50", 443) is not None
    assert tofu.trust_store.get("mgmt.example.com", 443) is not None
    # Connecting to second resolved IP with same identity_host rejects rogue cert
    with pytest.raises(CertificateMismatchError):
        tofu.verify_der("10.0.0.51", 443, der_rogue, identity_host="mgmt.example.com")
    # Connecting to second resolved IP with matching cert binds 10.0.0.51 as known-identity
    assert tofu.verify_der("10.0.0.51", 443, der_a, identity_host="mgmt.example.com") == fp_a
    second_entry = tofu.trust_store.get("10.0.0.51", 443)
    assert second_entry is not None and second_entry.source == "known-identity"

    # 2. Pre-trusted fingerprint elsewhere binds both host and id_host on first contact
    der_b, fp_b = _make_der("host-b")
    assert tofu.verify_der("10.0.0.60", 443, der_b) == fp_b
    assert tofu.verify_der("10.0.0.61", 443, der_b, identity_host="alt.example.com") == fp_b
    assert tofu.trust_store.get("10.0.0.61", 443) is not None
    assert tofu.trust_store.get("alt.example.com", 443) is not None

    # 3. lab-memory also binds both IP and identity_host
    monkeypatch.setenv("ARODONATA_LAB", "1")
    lab = TrustPolicy(mode="lab-memory", known_hosts_path=tmp_path / "unused_lab.json")
    assert lab.verify_der("10.1.0.10", 443, der_a, identity_host="lab.example.com") == fp_a
    assert lab.trust_store.get("10.1.0.10", 443) is not None
    assert lab.trust_store.get("lab.example.com", 443) is not None


@pytest.mark.spec("SCN-TRANS-008-1")
def test_atomic_multi_key_tofu_and_symmetric_hostname_binding(tmp_path: Path) -> None:
    """SCN-TRANS-008-1: Conflicting dual-key TOFU writes fail atomically; existing IP binds identity_host."""
    der_legit, fp_legit = _make_der("legit-cert")
    der_mitm, fp_mitm = _make_der("mitm-cert")

    # 1. Atomic multi-key TOFU: Worker 1 pins (10.0.0.50, mgmt.example.com);
    #    Worker 2 with stale memory tries (10.0.0.51, mgmt.example.com) with FP_MITM and must NOT persist 10.0.0.51.
    known_hosts = tmp_path / "atomic_tofu.json"
    worker1 = TrustPolicy(mode="tofu", known_hosts_path=known_hosts)
    worker2 = TrustPolicy(mode="tofu", known_hosts_path=known_hosts)
    # Prime worker2's cache before worker1 writes
    assert worker2.trust_store.entries == {}

    assert worker1.verify_der("10.0.0.50", 443, der_legit, identity_host="mgmt.example.com") == fp_legit
    with pytest.raises(CertificateMismatchError):
        worker2.trust_store.record_many(
            [("10.0.0.51", 443), ("mgmt.example.com", 443)],
            fp_mitm,
            source="tofu",
            persist=True,
        )

    fresh_store = TrustStore(path=known_hosts)
    assert fresh_store.get("10.0.0.51", 443) is None
    assert fresh_store.get("10.0.0.50", 443) is not None
    assert fresh_store.get("mgmt.example.com", 443) is not None
    assert not fresh_store.has_fingerprint_anywhere(fp_mitm)

    # 2. Symmetric hostname binding: when (resolved_ip, port) already exists, connecting via identity_host binds it.
    sym_hosts = tmp_path / "sym_tofu.json"
    sym_policy = TrustPolicy(mode="tofu", known_hosts_path=sym_hosts)
    assert sym_policy.verify_der("10.0.0.80", 443, der_legit) == fp_legit
    assert sym_policy.trust_store.get("mds.example.com", 443) is None

    assert sym_policy.verify_der("10.0.0.80", 443, der_legit, identity_host="mds.example.com") == fp_legit
    bound_id = TrustStore(path=sym_hosts).get("mds.example.com", 443)
    assert bound_id is not None
    assert bound_id.fingerprint == fp_legit

    # Subsequent IP change to 10.0.0.81 presenting rogue cert must fail closed due to bound hostname entry
    with pytest.raises(CertificateMismatchError):
        sym_policy.verify_der("10.0.0.81", 443, der_mitm, identity_host="mds.example.com")


@pytest.mark.spec("SCN-TRANS-009-1")
def test_tls_case_insensitive_hostname_pins_and_trust_store(tmp_path: Path) -> None:
    """SCN-TRANS-009-1: Mixed-case DNS hostnames normalize to lowercase RFC-1035 pin/store keys."""
    from arodonata.adapters.checkpoint.tls import format_host_port

    der_legit = b"legit-mgmt-cert-case-test"
    der_rogue = b"rogue-mgmt-cert-case-test"
    fp_legit = compute_der_fingerprint(der_legit)

    assert format_host_port("MGMT.EXAMPLE.COM", 443) == "mgmt.example.com:443"
    assert format_host_port("[2001:0DB8::1]:8443", 443) == "[2001:db8::1]:8443"

    pinned_policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "pinned_case.json",
        pinned_fingerprints=f"mgmt.example.com:443={fp_legit}",
    )
    assert pinned_policy.verify_der("MGMT.EXAMPLE.COM", 443, der_legit) == fp_legit
    assert pinned_policy.verify_der("10.0.0.50", 443, der_legit, identity_host="MGMT.EXAMPLE.COM") == fp_legit
    with pytest.raises(CertificateMismatchError):
        pinned_policy.verify_der("MGMT.EXAMPLE.COM", 443, der_rogue)
    with pytest.raises(CertificateMismatchError):
        pinned_policy.verify_der("10.0.0.50", 443, der_rogue, identity_host="MGMT.EXAMPLE.COM")

    tofu_path = tmp_path / "tofu_case.json"
    tofu_policy = TrustPolicy(mode="tofu", known_hosts_path=tofu_path)
    assert tofu_policy.verify_der("10.0.0.50", 443, der_legit, identity_host="MGMT.EXAMPLE.COM") == fp_legit
    store = TrustStore(path=tofu_path)
    assert "mgmt.example.com:443" in store.entries
    assert "MGMT.EXAMPLE.COM:443" not in store.entries
    assert store.get("MGMT.EXAMPLE.COM", 443) is not None


@pytest.mark.spec("SCN-TRANS-010-1")
async def test_port_less_tls_pin_binds_mgmt_port_and_discovery_uses_sys_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-TRANS-010-1: Port-less TLS pins bind to settings.mgmt_port and MDS discovery uses sys_ip rate slots."""
    from arodonata.adapters.checkpoint.client import AMgmtClient
    from arodonata.adapters.checkpoint.transport import ApiTransport
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.models.common import ApiCallResult

    der_legit = b"legit-port-8443-cert"
    der_rogue = b"rogue-other-host-cert"
    fp_legit = compute_der_fingerprint(der_legit)
    fp_rogue = compute_der_fingerprint(der_rogue)

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="mgmt.example.com",
        mgmt_port=8443,
        api_key="secret-key",
        tls_trust="pinned",
        tls_known_hosts_path=str(tmp_path / "known.json"),
        tls_fingerprints=f"10.0.0.50={fp_legit},10.0.0.99:443={fp_rogue}",
        database_url="sqlite+aiosqlite:///:memory:",
    )

    transport = ApiTransport(settings)
    assert transport.trust_policy.pinned_fingerprints["10.0.0.50:8443"] == fp_legit
    assert transport.trust_policy.verify_der("10.0.0.50", 8443, der_legit) == fp_legit
    with pytest.raises(CertificateMismatchError):
        transport.trust_policy.verify_der("10.0.0.50", 8443, der_rogue)

    client = AMgmtClient(settings)
    assert client.trust_policy.pinned_fingerprints["10.0.0.50:8443"] == fp_legit
    await client._db.initialize()
    monkeypatch.setattr("socket.getaddrinfo", lambda *_a, **_k: [(2, 1, 6, "", ("10.0.0.50", 8443))])

    slot_keys: list[str] = []
    orig_slot = client.rate_limiter.slot

    def _recording_slot(server_ip: str, timeout: float | None = None) -> Any:
        slot_keys.append(server_ip)
        return orig_slot(server_ip, timeout=timeout)

    monkeypatch.setattr(client.rate_limiter, "slot", _recording_slot)

    async def _fake_exec(host: str, command: str, payload: Any = None, **_kw: Any) -> ApiCallResult:
        if command == "login":
            return ApiCallResult(success=True, status_code=200, data={"sid": "sys-sid-1", "uid": "u1"})
        if command == "show-domains":
            return ApiCallResult(
                success=True,
                status_code=200,
                data={
                    "objects": [
                        {
                            "uid": "d1",
                            "name": "Corp",
                            "domain-type": "domain",
                            "servers": [{"ipv4-address": "10.0.0.51", "active": True}],
                        }
                    ]
                },
            )
        return ApiCallResult(success=True, status_code=200, data={})

    monkeypatch.setattr(client.transport, "execute", _fake_exec)
    dom = await client.login_coordinator.refresh_domain_active_ip("mds1", "Corp")
    assert dom is not None
    assert dom.active_ip == "10.0.0.51"
    assert slot_keys and all(k == "10.0.0.50" for k in slot_keys)
    await client.close()


@pytest.mark.spec("SCN-TRANS-011-1")
def test_bare_tls_fingerprint_global_anchor_vs_host_bound_pin_in_pinned_mode(tmp_path: Path) -> None:
    """SCN-TRANS-011-1: Bare SHA-256 fingerprint acts as global *:<idx> anchor in pinned mode; keyed pin stays host-bound."""
    from arodonata.core.errors import ServerIdentityError

    der_cluster, fp_cluster = _make_der("mds-cluster-anchor")
    der_host_pin, fp_host_pin = _make_der("host-specific-pin")
    der_unknown, _fp_unknown = _make_der("unknown-rogue")

    # 1. Bare fingerprint registers as global *:0 anchor accepted on any managed host:port in pinned mode
    bare_policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "bare_pinned.json",
        pinned_fingerprints=fp_cluster,
    )
    assert bare_policy.pinned_fingerprints == {"*:0": fp_cluster}
    assert bare_policy.verify_der("10.99.0.1", 443, der_cluster) == fp_cluster
    assert bare_policy.verify_der("10.99.0.2", 8443, der_cluster) == fp_cluster
    # Unknown certificate fingerprint on that host is still rejected with ServerIdentityError
    with pytest.raises(ServerIdentityError):
        bare_policy.verify_der("10.99.0.1", 443, der_unknown)

    # 2. Keyed host:port=FINGERPRINT stays strictly bound to its host and port (rejecting mismatched certs on that host)
    keyed_policy = TrustPolicy(
        mode="pinned",
        known_hosts_path=tmp_path / "keyed_pinned.json",
        pinned_fingerprints=f"10.99.0.1:443={fp_host_pin},{fp_cluster}",
    )
    assert keyed_policy.verify_der("10.99.0.1", 443, der_host_pin) == fp_host_pin
    # Even though fp_cluster is a bare global anchor, 10.99.0.1:443 is strictly bound to fp_host_pin
    with pytest.raises(CertificateMismatchError):
        keyed_policy.verify_der("10.99.0.1", 443, der_cluster)
    # Meanwhile another unpinned host accepts the bare global cluster anchor, and rejects unknown certs
    assert keyed_policy.verify_der("10.99.0.2", 443, der_cluster) == fp_cluster
    with pytest.raises(ServerIdentityError):
        keyed_policy.verify_der("10.99.0.2", 443, der_unknown)


@pytest.mark.spec("SCN-TRANS-013-1")
def test_explicit_tls_pin_validates_and_symmetrically_binds_counterpart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-TRANS-013-1: Explicit pin validates store conflicts and binds unpinned counterpart in tofu/lab-memory."""
    der_legit, fp_legit = _make_der("explicit-pin-legit")
    der_rogue, fp_rogue = _make_der("explicit-pin-rogue")

    # 1. TOFU mode with hostname pin binds resolved IP symmetrically in TrustStore
    kh_host = tmp_path / "pin_host_tofu.json"
    pol_host = TrustPolicy(
        mode="tofu",
        known_hosts_path=kh_host,
        pinned_fingerprints=f"mgmt.example.com:443={fp_legit}",
    )
    assert pol_host.verify_der("10.0.0.50", 443, der_legit, identity_host="mgmt.example.com") == fp_legit
    bound_ip = TrustStore(path=kh_host).get("10.0.0.50", 443)
    assert bound_ip is not None
    assert bound_ip.fingerprint == fp_legit
    assert bound_ip.source == "known-identity"
    with pytest.raises(CertificateMismatchError):
        pol_host.verify_der("10.0.0.50", 443, der_rogue)

    # 2. TOFU mode with IP pin checks TrustStore conflict on hostname and binds missing hostname symmetrically
    kh_ip = tmp_path / "pin_ip_tofu.json"
    pol_ip = TrustPolicy(
        mode="tofu",
        known_hosts_path=kh_ip,
        pinned_fingerprints=f"10.0.0.60:443={fp_legit}",
    )
    assert pol_ip.verify_der("10.0.0.60", 443, der_legit, identity_host="alt.example.com") == fp_legit
    bound_id = TrustStore(path=kh_ip).get("alt.example.com", 443)
    assert bound_id is not None and bound_id.fingerprint == fp_legit

    # Conflicting pre-existing TrustStore entry on unpinned counterpart raises CertificateMismatchError
    kh_conflict = tmp_path / "pin_conflict_tofu.json"
    TrustStore(path=kh_conflict, trust_mode="tofu").record("stale.example.com", 443, fp_rogue, source="tofu")
    pol_conflict = TrustPolicy(
        mode="tofu",
        known_hosts_path=kh_conflict,
        pinned_fingerprints=f"10.0.0.70:443={fp_legit}",
    )
    with pytest.raises(CertificateMismatchError):
        pol_conflict.verify_der("10.0.0.70", 443, der_legit, identity_host="stale.example.com")

    # 3. lab-memory binds counterpart in-memory without persisting; pinned stays read-only
    monkeypatch.setenv("ARODONATA_LAB", "1")
    lab_kh = tmp_path / "lab_unused.json"
    pol_lab = TrustPolicy(
        mode="lab-memory",
        known_hosts_path=lab_kh,
        pinned_fingerprints=f"lab.example.com:443={fp_legit}",
    )
    assert pol_lab.verify_der("10.2.0.1", 443, der_legit, identity_host="lab.example.com") == fp_legit
    assert pol_lab.trust_store.get("10.2.0.1", 443) is not None
    assert not lab_kh.exists()

    pinned_kh = tmp_path / "pinned_ro.json"
    pol_pinned = TrustPolicy(
        mode="pinned",
        known_hosts_path=pinned_kh,
        pinned_fingerprints=f"ro.example.com:443={fp_legit}",
    )
    assert pol_pinned.verify_der("10.3.0.1", 443, der_legit, identity_host="ro.example.com") == fp_legit
    assert pol_pinned.trust_store.get("10.3.0.1", 443) is None
    assert not pinned_kh.exists()


@pytest.mark.spec("SCN-TRANS-013-2")
def test_trust_store_validates_nearest_existing_ancestor_before_mkdir(tmp_path: Path) -> None:
    """SCN-TRANS-013-2: TrustStore rejects symlink or non-sticky world-writable ancestor before mkdir."""
    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX file modes and symlinks required")

    _der, fp = _make_der("ancestor-check")
    real_root = tmp_path / "real_root"
    real_root.mkdir(mode=0o700)
    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(real_root)
    missing_nested = sym_root / "missing_a" / "missing_b" / "known_hosts.json"
    with pytest.raises(TrustStoreError, match="symlink"):
        TrustStore(path=missing_nested, trust_mode="tofu").record("10.0.0.1", 443, fp, persist=True)
    assert not (real_root / "missing_a").exists()

    unsafe_root = tmp_path / "unsafe_root"
    unsafe_root.mkdir()
    os.chmod(unsafe_root, 0o777)
    try:
        unsafe_nested = unsafe_root / "missing_c" / "known_hosts.json"
        with pytest.raises(TrustStoreError, match="non-sticky"):
            TrustStore(path=unsafe_nested, trust_mode="tofu").record("10.0.0.1", 443, fp, persist=True)
        assert not (unsafe_root / "missing_c").exists()
    finally:
        os.chmod(unsafe_root, 0o700)


@pytest.mark.spec("SCN-TRANS-014-3")
async def test_trust_store_bounded_flock_mtime_miss_and_async_offload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-TRANS-014-3: Bounded LOCK_NB timeout, stat-gated miss re-reads, TrustPolicy.from_settings, and async offload."""
    import threading

    from arodonata.core.config import ArodonataSettings

    der, fp = _make_der("async-offload")
    kh = tmp_path / "known_hosts.json"
    store = TrustStore(path=kh, trust_mode="tofu", lock_timeout_seconds=0.05)
    store.record("10.0.0.1", 443, fp, persist=True)

    # 1. Miss on unchanged stat signature does NOT re-read disk
    read_calls = 0
    orig_read = store._read_entries_from_disk

    def _counting_read() -> dict[str, Any]:
        nonlocal read_calls
        read_calls += 1
        return orig_read()

    monkeypatch.setattr(store, "_read_entries_from_disk", _counting_read)
    assert store.get("10.0.0.99", 443) is None
    assert store.get("10.0.0.99", 443) is None
    assert read_calls == 0

    # Sibling update modifies stat signature -> triggers one re-read
    sibling = TrustStore(path=kh, trust_mode="tofu")
    sibling.record("10.0.0.99", 443, fp, persist=True)
    assert store.get("10.0.0.99", 443) is not None
    assert read_calls == 1

    # 2. Contended LOCK_NB times out cleanly with TrustStoreError on POSIX
    if os.name != "nt":
        import fcntl

        lock_path = kh.parent / f".{kh.name}.lock"
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with pytest.raises(TrustStoreError, match="Timed out waiting"):
                store.record("10.0.0.2", 443, fp, persist=True)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    # 3. TrustPolicy.from_settings + verify_der_async runs off the event loop thread
    settings = ArodonataSettings(
        tls_trust="pinned",
        tls_known_hosts_path=str(kh),
        tls_fingerprints=f"10.0.0.1:443={fp}",
    )
    pol = TrustPolicy.from_settings(settings)
    loop_tid = threading.get_ident()
    seen_tids: list[int] = []
    orig_verify = pol.verify_der

    def _spy_verify(host: str, port: int, der_cert: bytes | None, *, identity_host: str | None = None) -> str:
        seen_tids.append(threading.get_ident())
        return orig_verify(host, port, der_cert, identity_host=identity_host)

    monkeypatch.setattr(pol, "verify_der", _spy_verify)
    assert await pol.verify_der_async("10.0.0.1", 443, der) == fp
    assert seen_tids and seen_tids[0] != loop_tid


@pytest.mark.spec("SCN-TRANS-015-1")
async def test_trust_store_concurrent_thread_serialization_and_malformed_key_error(tmp_path: Path) -> None:
    """SCN-TRANS-015-1 (DA-008, DA-036): RLock serializes worker threads and malformed keys raise TrustStoreError."""
    import asyncio
    import json

    _, fp = _make_der("concurrent-rlock")
    kh = tmp_path / "concurrent_kh.json"
    store = TrustStore(path=kh, trust_mode="tofu")

    async def _worker(idx: int) -> None:
        await asyncio.to_thread(store.record, f"10.10.0.{idx}", 443, fp, persist=True)
        assert await asyncio.to_thread(store.has_fingerprint_anywhere, fp) is True
        assert await asyncio.to_thread(store.get, f"10.10.0.{idx}", 443) is not None
        _ = await asyncio.to_thread(lambda: store.entries)

    await asyncio.gather(*(_worker(i) for i in range(1, 12)))
    assert len(store.entries) == 11

    bad_kh = tmp_path / "bad_key_kh.json"
    bad_kh.write_text(json.dumps({"hosts": {"[::1": fp}}), encoding="utf-8")
    os.chmod(bad_kh, 0o600)
    with pytest.raises(TrustStoreError, match="No request was sent"):
        TrustStore(path=bad_kh, trust_mode="strict").load()


@pytest.mark.spec("SCN-TRANS-017-3")
def test_known_host_source_normalization_and_tls_decision_enums(tmp_path: Path) -> None:
    """SCN-TRANS-017-3: KnownHostEntry normalizes unknown legacy sources on disk and in memory; TlsDecision is closed."""
    import json

    from arodonata.adapters.checkpoint.tls import (
        KnownHostEntry,
        KnownHostSource,
        TlsDecision,
        _decision_for_source,
    )

    _der, fp = _make_der("legacy-source-test")
    kh = tmp_path / "legacy_sources.json"
    kh.write_text(
        json.dumps(
            {
                "hosts": {
                    "10.0.0.1:443": {"fingerprint": fp, "source": "legacy-custom-source"},
                    "10.0.0.2:443": {"fingerprint": fp, "source": "TOFU"},
                }
            }
        ),
        encoding="utf-8",
    )
    os.chmod(kh, 0o600)
    store = TrustStore(path=kh, trust_mode="tofu")
    entry_unknown = store.get("10.0.0.1", 443)
    entry_tofu = store.get("10.0.0.2", 443)
    assert entry_unknown is not None and entry_unknown.source == KnownHostSource.STORED
    assert entry_tofu is not None and entry_tofu.source == KnownHostSource.TOFU

    # In-memory KnownHostEntry construction also coerces unknown/non-string sources safely
    mem_unknown = KnownHostEntry(fingerprint=fp, source="custom-in-memory")  # type: ignore[arg-type]
    mem_none = KnownHostEntry(fingerprint=fp, source=None)  # type: ignore[arg-type]
    assert mem_unknown.source is KnownHostSource.STORED
    assert mem_none.source is KnownHostSource.STORED

    # Exhaustive source -> TlsDecision mapping and closed TrustStoreError fallback
    assert _decision_for_source(KnownHostSource.TOFU) is TlsDecision.TOFU_MATCH
    assert _decision_for_source(KnownHostSource.STORED) is TlsDecision.STORED_MATCH
    assert _decision_for_source(KnownHostSource.LAB_MEMORY) is TlsDecision.LAB_MEMORY_MATCH
    assert _decision_for_source(KnownHostSource.KNOWN_IDENTITY) is TlsDecision.KNOWN_IDENTITY_MATCH
    assert _decision_for_source(KnownHostSource.PINNED) is TlsDecision.PINNED_MATCH
    with pytest.raises(TrustStoreError, match="Unsupported KnownHostSource"):
        _decision_for_source("bypassed-invalid")  # type: ignore[arg-type]
