"""Deterministic built-in Check Point log fixtures (Dataset v1.5.2) with relative-age timestamps."""

from __future__ import annotations

from typing import Any

from ._dataset_common import POLICY_GW_TYPES, USER_DOMAINS, DatasetBuildContext

PQC_ACTIVE_DOMAINS: tuple[str, ...] = ("Branch", "Perimeter", "DC_Pod", "Partner_DMZ")

# Spread deterministically across all rolling-window buckets:
# last-hour (20, 480, 1800), today/last-24-hours (7200, 21600, 43200),
# yesterday (95000, 125000), last-7-days (220000, 380000), last-30-days (850000, 1400000).
_AGE_BUCKETS_SECONDS: tuple[int, ...] = (
    20,
    480,
    1800,
    7200,
    21600,
    43200,
    95000,
    125000,
    220000,
    380000,
    850000,
    1400000,
)

_DOMAIN_OCTET: dict[str, int] = {
    "Branch": 10,
    "Regional": 20,
    "WAN_Core": 30,
    "Perimeter": 40,
    "Transit": 50,
    "DC_Spine": 60,
    "DC_Pod": 70,
    "DB_Seg": 80,
    "Partner_DMZ": 90,
}

_HTTPS_POSTURES: tuple[dict[str, str], ...] = (
    # 2x both_legs_pqc
    {
        "posture": "both_legs_pqc",
        "c2g_ver": "TLSv1.3",
        "c2g_cipher": "TLS_AES_256_GCM_SHA384",
        "c2g_kex": "X25519MLKEM768",
        "g2s_ver": "TLSv1.3",
        "g2s_cipher": "TLS_AES_256_GCM_SHA384",
        "g2s_kex": "X25519MLKEM768",
        "resource": "api.quantum-cloud.example",
        "dst": "198.51.100.11",
    },
    {
        "posture": "both_legs_pqc",
        "c2g_ver": "TLSv1.3",
        "c2g_cipher": "TLS_AES_256_GCM_SHA384",
        "c2g_kex": "X25519MLKEM768",
        "g2s_ver": "TLSv1.3",
        "g2s_cipher": "TLS_AES_256_GCM_SHA384",
        "g2s_kex": "X25519MLKEM768",
        "resource": "vault.pqc-partner.example",
        "dst": "198.51.100.12",
    },
    # 2x gw_upgrades_to_pqc
    {
        "posture": "gw_upgrades_to_pqc",
        "c2g_ver": "TLSv1.3",
        "c2g_cipher": "TLS_AES_256_GCM_SHA384",
        "c2g_kex": "X25519",
        "g2s_ver": "TLSv1.3",
        "g2s_cipher": "TLS_AES_256_GCM_SHA384",
        "g2s_kex": "X25519MLKEM768",
        "resource": "idp.enterprise-saas.example",
        "dst": "198.51.100.21",
    },
    {
        "posture": "gw_upgrades_to_pqc",
        "c2g_ver": "TLSv1.3",
        "c2g_cipher": "TLS_AES_128_GCM_SHA256",
        "c2g_kex": "X25519",
        "g2s_ver": "TLSv1.3",
        "g2s_cipher": "TLS_AES_256_GCM_SHA384",
        "g2s_kex": "X25519MLKEM768",
        "resource": "storage.enterprise-saas.example",
        "dst": "198.51.100.22",
    },
    # 2x gw_downgrades_from_pqc
    {
        "posture": "gw_downgrades_from_pqc",
        "c2g_ver": "TLSv1.3",
        "c2g_cipher": "TLS_AES_256_GCM_SHA384",
        "c2g_kex": "X25519MLKEM768",
        "g2s_ver": "TLSv1.3",
        "g2s_cipher": "TLS_AES_256_GCM_SHA384",
        "g2s_kex": "X25519",
        "resource": "legacy-api.vendor.example",
        "dst": "198.51.100.31",
    },
    {
        "posture": "gw_downgrades_from_pqc",
        "c2g_ver": "TLSv1.3",
        "c2g_cipher": "TLS_AES_256_GCM_SHA384",
        "c2g_kex": "X25519MLKEM768",
        "g2s_ver": "TLSv1.2",
        "g2s_cipher": "ECDHE-RSA-AES256-GCM-SHA384",
        "g2s_kex": "secp256r1",
        "resource": "erp-gateway.vendor.example",
        "dst": "198.51.100.32",
    },
    # 2x both_legs_classical (TLSv1.3 + TLSv1.2)
    {
        "posture": "both_legs_classical",
        "c2g_ver": "TLSv1.3",
        "c2g_cipher": "TLS_AES_256_GCM_SHA384",
        "c2g_kex": "X25519",
        "g2s_ver": "TLSv1.3",
        "g2s_cipher": "TLS_AES_256_GCM_SHA384",
        "g2s_kex": "X25519",
        "resource": "cdn.classical-web.example",
        "dst": "198.51.100.41",
    },
    {
        "posture": "both_legs_classical",
        "c2g_ver": "TLSv1.2",
        "c2g_cipher": "ECDHE-RSA-AES256-GCM-SHA384",
        "c2g_kex": "secp256r1",
        "g2s_ver": "TLSv1.2",
        "g2s_cipher": "ECDHE-RSA-AES256-GCM-SHA384",
        "g2s_kex": "secp256r1",
        "resource": "legacy-portal.classical.example",
        "dst": "198.51.100.42",
    },
)


def _policy_gateway_names(ctx: DatasetBuildContext, domain: str) -> list[str]:
    """Return deterministic policy-enforcing gateway names for `domain` (excluding L2 bridges/vsw)."""
    names: list[str] = []
    for gw in ctx.gateways_by_domain[domain]:
        g_type = str(gw.get("type") or "")
        if g_type not in POLICY_GW_TYPES:
            continue
        if bool(gw.get("isBridge")):
            continue
        name = str(gw.get("name") or "").strip()
        if name:
            names.append(name)
    return names or [f"{domain.lower()}-gw-01"]


def _build_https_inspection_logs(domain: str, gws: list[str], octet: int) -> list[dict[str, Any]]:
    """Build 12 deterministic HTTPS Inspection logs for a PQC-active domain."""
    slug = domain.lower()
    inspect_rule = f"{domain}_HTTPS_Inspect_Outbound"
    bypass_rule = f"{domain}_HTTPS_Bypass_Financial"
    rule_uid = f"uid-arule-{slug}-0001"
    rule_name = f"{domain}_Rule_001"
    entries: list[dict[str, Any]] = []

    for idx, spec in enumerate(_HTTPS_POSTURES):
        gw = gws[idx % len(gws)]
        age = _AGE_BUCKETS_SECONDS[idx]
        entries.append(
            {
                "id": f"log-{slug}-https-{idx + 1:03d}",
                "relative_age_seconds": age,
                "orig": gw,
                "blade": "HTTPS Inspection",
                "type": "Connection",
                "action": "Accept",
                "src": f"10.{octet}.10.{20 + idx}",
                "dst": spec["dst"],
                "proxied_server_ip": spec["dst"],
                "service": "443",
                "proto": "6",
                "resource": spec["resource"],
                "rule_uid": rule_uid,
                "rule_name": rule_name,
                "HTTPS_inspection_rule_name": inspect_rule,
                "https_inspection_action": "Inspect",
                "client_to_gateway_tls_version": spec["c2g_ver"],
                "client_to_gateway_ciphers": spec["c2g_cipher"],
                "client_to_gateway_group": spec["c2g_kex"],
                "gateway_to_server_tls_version": spec["g2s_ver"],
                "gateway_to_server_ciphers": spec["g2s_cipher"],
                "gateway_to_server_group": spec["g2s_kex"],
                "message": f"HTTPS Inspection ({spec['posture']}) on {spec['resource']}",
            }
        )

    # 2x Bypass logs
    for b_idx, (sni, dst_ip, reason) in enumerate(
        (
            ("banking.finserv.example", "198.51.100.81", "Category Bypass: Financial Services"),
            ("treasury.finserv.example", "198.51.100.82", "Category Bypass: Financial Services"),
        ),
        start=8,
    ):
        gw = gws[b_idx % len(gws)]
        entries.append(
            {
                "id": f"log-{slug}-https-{b_idx + 1:03d}",
                "relative_age_seconds": _AGE_BUCKETS_SECONDS[b_idx],
                "orig": gw,
                "blade": "HTTPS Inspection",
                "type": "Session",
                "action": "Accept",
                "src": f"10.{octet}.10.{40 + b_idx}",
                "dst": dst_ip,
                "proxied_server_ip": dst_ip,
                "service": "443",
                "proto": "6",
                "resource": sni,
                "rule_uid": rule_uid,
                "rule_name": rule_name,
                "HTTPS_inspection_rule_name": bypass_rule,
                "https_inspection_action": "Bypass",
                "bypass_reason": reason,
                "message": f"HTTPS Inspection bypassed for {sni}",
            }
        )

    # 1x TLS validation/failure alert
    entries.append(
        {
            "id": f"log-{slug}-https-011",
            "relative_age_seconds": _AGE_BUCKETS_SECONDS[10],
            "orig": gws[0],
            "blade": "HTTPS Inspection",
            "type": "Connection",
            "action": "Drop",
            "src": f"10.{octet}.10.61",
            "dst": "198.51.100.91",
            "proxied_server_ip": "198.51.100.91",
            "service": "443",
            "proto": "6",
            "resource": "untrusted-cert.external.example",
            "rule_uid": rule_uid,
            "rule_name": rule_name,
            "HTTPS_inspection_rule_name": inspect_rule,
            "https_inspection_action": "Inspect",
            "failure_details": "Certificate validation failed: untrusted issuer",
            "message": "HTTPS Inspection blocked connection due to untrusted server certificate",
        }
    )

    # 1x Control record (filtered out by `blade:"HTTPS Inspection" AND NOT type:Control`)
    entries.append(
        {
            "id": f"log-{slug}-https-012",
            "relative_age_seconds": _AGE_BUCKETS_SECONDS[11],
            "orig": gws[0],
            "blade": "HTTPS Inspection",
            "type": "Control",
            "action": "Accept",
            "src": f"10.{octet}.10.1",
            "dst": f"10.{octet}.10.2",
            "service": "443",
            "proto": "6",
            "rule_uid": rule_uid,
            "rule_name": rule_name,
            "HTTPS_inspection_rule_name": inspect_rule,
            "https_inspection_action": "Inspect",
            "message": "HTTPS Inspection policy status control heartbeat",
        }
    )
    return entries


def _build_core_blade_logs(domain: str, gws: list[str], octet: int) -> list[dict[str, Any]]:
    """Build 12 deterministic Firewall, VPN, IPS, Application Control, and Audit logs."""
    slug = domain.lower()
    r1_uid, r1_name = f"uid-arule-{slug}-0001", f"{domain}_Rule_001"
    r105_uid, r105_name = f"uid-arule-{slug}-0105", f"{domain}_Rule_105"

    templates: tuple[dict[str, Any], ...] = (
        {
            "suffix": "fw-001",
            "blade": "Firewall",
            "type": "Log",
            "action": "Accept",
            "src": f"10.{octet}.1.10",
            "dst": "10.200.1.10",
            "service": "443",
            "proto": "6",
            "rule_uid": r1_uid,
            "rule_name": r1_name,
            "message": "Permitted HTTPS management traffic",
        },
        {
            "suffix": "fw-002",
            "blade": "Firewall",
            "type": "Log",
            "action": "Drop",
            "src": f"203.0.113.{octet}",
            "dst": f"10.{octet}.1.50",
            "service": "22",
            "proto": "6",
            "rule_uid": r105_uid,
            "rule_name": r105_name,
            "message": "Dropped unauthorized SSH probe on cleanup rule",
        },
        {
            "suffix": "fw-003",
            "blade": "Firewall",
            "type": "Log",
            "action": "Reject",
            "src": f"10.{octet}.2.15",
            "dst": f"10.{octet}.9.99",
            "service": "23",
            "proto": "6",
            "rule_uid": r105_uid,
            "rule_name": r105_name,
            "message": "Rejected legacy telnet connection",
        },
        {
            "suffix": "fw-004",
            "blade": "Firewall",
            "type": "Log",
            "action": "Accept",
            "src": f"10.{octet}.1.25",
            "dst": "10.250.0.53",
            "service": "53",
            "proto": "17",
            "rule_uid": r1_uid,
            "rule_name": r1_name,
            "message": "Permitted internal DNS lookup",
        },
        {
            "suffix": "vpn-001",
            "blade": "VPN-1 & FireWall-1",
            "type": "Log",
            "action": "Encrypt",
            "src": f"10.{octet}.3.10",
            "dst": "10.240.3.10",
            "service": "4500",
            "proto": "17",
            "rule_uid": r1_uid,
            "rule_name": r1_name,
            "message": "Site-to-site IPsec IKEv2 tunnel encrypted",
        },
        {
            "suffix": "vpn-002",
            "blade": "VPN-1 & FireWall-1",
            "type": "Log",
            "action": "Decrypt",
            "src": "10.240.3.10",
            "dst": f"10.{octet}.3.10",
            "service": "4500",
            "proto": "17",
            "rule_uid": r1_uid,
            "rule_name": r1_name,
            "message": "Site-to-site IPsec IKEv2 tunnel decrypted",
        },
        {
            "suffix": "ips-001",
            "blade": "IPS",
            "type": "Log",
            "action": "Detect",
            "src": f"198.51.100.{octet}",
            "dst": f"10.{octet}.4.20",
            "service": "80",
            "proto": "6",
            "rule_uid": r1_uid,
            "rule_name": r1_name,
            "message": "HTTP Header Anomaly detected in monitor mode",
        },
        {
            "suffix": "ips-002",
            "blade": "IPS",
            "type": "Log",
            "action": "Drop",
            "src": f"203.0.113.{octet + 1}",
            "dst": f"10.{octet}.4.21",
            "service": "443",
            "proto": "6",
            "rule_uid": r105_uid,
            "rule_name": r105_name,
            "message": "Blocked SQL injection signature attempt",
        },
        {
            "suffix": "app-001",
            "blade": "Application Control",
            "type": "Log",
            "action": "Accept",
            "src": f"10.{octet}.5.11",
            "dst": "198.51.100.120",
            "service": "443",
            "proto": "6",
            "resource": "github.com",
            "rule_uid": r1_uid,
            "rule_name": r1_name,
            "message": "Allowed developer SaaS application",
        },
        {
            "suffix": "app-002",
            "blade": "Application Control",
            "type": "Log",
            "action": "Drop",
            "src": f"10.{octet}.5.12",
            "dst": "198.51.100.121",
            "service": "443",
            "proto": "6",
            "resource": "anonymizer-proxy.example",
            "rule_uid": r105_uid,
            "rule_name": r105_name,
            "message": "Blocked anonymizer proxy application",
        },
        {
            "suffix": "audit-001",
            "blade": "Security Management",
            "type": "Audit",
            "action": "Accept",
            "src": "10.250.0.10",
            "dst": f"10.{octet}.0.1",
            "service": "443",
            "proto": "6",
            "rule_uid": r1_uid,
            "rule_name": r1_name,
            "message": f"Administrator published policy session in {domain}",
        },
        {
            "suffix": "audit-002",
            "blade": "Security Management",
            "type": "Audit",
            "action": "Accept",
            "src": "10.250.0.10",
            "dst": f"10.{octet}.0.1",
            "service": "443",
            "proto": "6",
            "rule_uid": r105_uid,
            "rule_name": r105_name,
            "message": f"Policy verification succeeded for {domain}",
        },
    )

    entries: list[dict[str, Any]] = []
    for idx, tpl in enumerate(templates):
        gw = gws[idx % len(gws)]
        row = dict(tpl)
        suffix = row.pop("suffix")
        row["id"] = f"log-{slug}-{suffix}"
        row["relative_age_seconds"] = _AGE_BUCKETS_SECONDS[idx]
        row["orig"] = gw
        entries.append(row)
    return entries


def _build_vpn_ike_logs(domain: str, gws: list[str], octet: int, dom_idx: int) -> list[dict[str, Any]]:
    """Build 5 deterministic R82.20 `blade: "VPN"` IKE negotiation logs for a PQC-active domain."""
    slug = domain.lower()
    rule_uid = f"uid-arule-{slug}-0001"
    rule_name = f"{domain}_Rule_001"
    peer_ip = f"198.51.101.{10 + dom_idx}"
    peer_gw = f"Peer_{domain}_External_GW_01"

    pqc_gw = gws[0]
    pqc_src = f"10.{octet}.0.1"
    pqc_cookiei = f"{dom_idx:02x}a1b2c3d4e5f601"
    pqc_srckeyid = f"0x{dom_idx:02x}11aa01"
    pqc_dstkeyid = f"0x{dom_idx:02x}22bb01"
    pqc_comm = f"VPN_Meshed_{domain}_PQC"

    cls_gw = gws[1 % len(gws)]
    cls_src = f"10.{octet}.0.2"
    cls_cookiei = f"{dom_idx:02x}f0e1d2c3b4a502"
    cls_srckeyid = f"0x{dom_idx:02x}33cc02"
    cls_dstkeyid = f"0x{dom_idx:02x}44dd02"
    cls_comm = f"VPN_Star_{domain}_Hub"

    return [
        # Hybrid PQC tunnel: Initial -> Intermediate (AKE1: ML-KEM 1024.) -> Auth
        {
            "id": f"log-{slug}-vpn-ike-001",
            "relative_age_seconds": 120,
            "orig": pqc_gw,
            "blade": "VPN",
            "type": "Log",
            "action": "Key Install",
            "src": pqc_src,
            "dst": peer_ip,
            "service": "500",
            "proto": "17",
            "rule_uid": rule_uid,
            "rule_name": rule_name,
            "cookiei": pqc_cookiei,
            "ike_version": "IKEv2",
            "ike_phase": "Initial",
            "ike_methods": "IKE: AES-256 + SHA256 + DH Group 14 (2048 bit)",
            "community": pqc_comm,
            "peer_gateway": peer_gw,
            "message": "IKEv2 IKE_SA_INIT negotiation completed (DH Group 14)",
        },
        {
            "id": f"log-{slug}-vpn-ike-002",
            "relative_age_seconds": 115,
            "orig": pqc_gw,
            "blade": "VPN",
            "type": "Log",
            "action": "Key Install",
            "src": pqc_src,
            "dst": peer_ip,
            "service": "500",
            "proto": "17",
            "rule_uid": rule_uid,
            "rule_name": rule_name,
            "cookiei": pqc_cookiei,
            "ike_version": "IKEv2",
            "ike_phase": "Intermediate",
            "ike_methods": "AKE1: ML-KEM 1024.",
            "community": pqc_comm,
            "peer_gateway": peer_gw,
            "message": "IKEv2 IKE_INTERMEDIATE additional key exchange completed. AKE1: ML-KEM 1024.",
        },
        {
            "id": f"log-{slug}-vpn-ike-003",
            "relative_age_seconds": 110,
            "orig": pqc_gw,
            "blade": "VPN",
            "type": "Log",
            "action": "Key Install",
            "src": pqc_src,
            "dst": peer_ip,
            "service": "500",
            "proto": "17",
            "rule_uid": rule_uid,
            "rule_name": rule_name,
            "cookiei": pqc_cookiei,
            "srckeyid": pqc_srckeyid,
            "dstkeyid": pqc_dstkeyid,
            "ike_version": "IKEv2",
            "ike_phase": "Auth",
            "ike_methods": "ESP: AES-256 + SHA256 + PFS (Group 14)",
            "community": pqc_comm,
            "peer_gateway": peer_gw,
            "message": f"IKEv2 IKE_AUTH completed for {pqc_comm} (SPI {pqc_srckeyid}/{pqc_dstkeyid})",
        },
        # Classical IKEv2 tunnel: Initial -> Auth (no Intermediate)
        {
            "id": f"log-{slug}-vpn-ike-004",
            "relative_age_seconds": 240,
            "orig": cls_gw,
            "blade": "VPN",
            "type": "Log",
            "action": "Key Install",
            "src": cls_src,
            "dst": peer_ip,
            "service": "500",
            "proto": "17",
            "rule_uid": rule_uid,
            "rule_name": rule_name,
            "cookiei": cls_cookiei,
            "ike_version": "IKEv2",
            "ike_phase": "Initial",
            "ike_methods": "IKE: AES-256 + SHA384 + DH Group 19 (256 bit ECP)",
            "community": cls_comm,
            "peer_gateway": peer_gw,
            "message": "IKEv2 IKE_SA_INIT negotiation completed (DH Group 19 / ECP)",
        },
        {
            "id": f"log-{slug}-vpn-ike-005",
            "relative_age_seconds": 235,
            "orig": cls_gw,
            "blade": "VPN",
            "type": "Log",
            "action": "Key Install",
            "src": cls_src,
            "dst": peer_ip,
            "service": "500",
            "proto": "17",
            "rule_uid": rule_uid,
            "rule_name": rule_name,
            "cookiei": cls_cookiei,
            "srckeyid": cls_srckeyid,
            "dstkeyid": cls_dstkeyid,
            "ike_version": "IKEv2",
            "ike_phase": "Auth",
            "ike_methods": "ESP: AES-256 + SHA384",
            "community": cls_comm,
            "peer_gateway": peer_gw,
            "message": f"IKEv2 IKE_AUTH completed for {cls_comm} (SPI {cls_srckeyid}/{cls_dstkeyid})",
        },
    ]


def populate_logs_dataset(ctx: DatasetBuildContext) -> dict[str, int]:
    """Populate deterministic per-domain log fixtures and return additive manifest log counts."""
    total_logs = 0
    total_https_inspection_logs = 0
    total_audit_logs = 0
    total_vpn_ike_logs = 0
    pqc_dom_idx = {d: i for i, d in enumerate(PQC_ACTIVE_DOMAINS, start=1)}

    for dom in USER_DOMAINS:
        gws = _policy_gateway_names(ctx, dom)
        octet = _DOMAIN_OCTET[dom]
        dom_logs: list[dict[str, Any]] = []
        if dom in PQC_ACTIVE_DOMAINS:
            https_logs = _build_https_inspection_logs(dom, gws, octet)
            dom_logs.extend(https_logs)
            total_https_inspection_logs += len(https_logs)
            vpn_ike_logs = _build_vpn_ike_logs(dom, gws, octet, pqc_dom_idx[dom])
            dom_logs.extend(vpn_ike_logs)
            total_vpn_ike_logs += len(vpn_ike_logs)
        core_logs = _build_core_blade_logs(dom, gws, octet)
        dom_logs.extend(core_logs)
        total_audit_logs += sum(1 for item in dom_logs if item.get("type") == "Audit")
        total_logs += len(dom_logs)
        ctx.logs_by_domain[dom] = dom_logs

    return {
        "total_logs": total_logs,
        "total_https_inspection_logs": total_https_inspection_logs,
        "total_audit_logs": total_audit_logs,
        "total_vpn_ike_logs": total_vpn_ike_logs,
    }
