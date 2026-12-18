"""Deterministic PQC, HTTPS Inspection, VPN Community, PKI CA, and Interoperable Device fixtures."""

from __future__ import annotations

from typing import Any

from arodonata.core.models.sentinels import ANY_UID, LOG_TRACK_UID

from ._dataset_common import ALL_DOMAINS, DOMAIN_PKG_NAMES, DatasetBuildContext

_PQC_ACTIVE_DOMAINS: tuple[str, ...] = ("Branch", "Perimeter", "DC_Pod", "Partner_DMZ")


def _domain_meta(dom: str) -> dict[str, str]:
    return {
        "uid": f"uid-dom-{dom.lower()}",
        "name": dom,
        "domain-type": "global domain" if dom == "Global" else "domain",
    }


def _pick_domain_gateways(ctx: DatasetBuildContext, dom: str, *, limit: int = 2) -> list[dict[str, Any]]:
    chosen: list[dict[str, Any]] = []
    for gw in ctx.gateways_by_domain[dom]:
        g_type = str(gw.get("type") or "")
        if g_type in ("simple-gateway", "simple-cluster", "CpmiGatewayCluster", "CpmiVsNetobj"):
            if gw.get("isBridge"):
                continue
            chosen.append(gw)
            if len(chosen) >= limit:
                break
    return chosen


def _summary_ref(obj: dict[str, Any], dom: str) -> dict[str, Any]:
    return {
        "uid": str(obj["uid"]),
        "name": str(obj["name"]),
        "type": str(obj.get("type") or "object"),
        "domain": _domain_meta(dom),
    }


def _find_domain_gateway(ctx: DatasetBuildContext, dom: str, uid: str) -> dict[str, Any]:
    """Return the domain gateway registered under `uid`, failing closed with `KeyError` when missing."""
    for gw in ctx.gateways_by_domain[dom]:
        if str(gw.get("uid") or "") == uid:
            return gw
    raise KeyError(f"gateway uid {uid!r} not found in domain {dom!r}")


def _find_domain_mke(ctx: DatasetBuildContext, dom: str, uid: str) -> dict[str, Any]:
    """Return the domain Multiple Key Exchanges object registered under `uid`, failing closed with `KeyError`."""
    for mke in ctx.multiple_key_exchanges_by_domain[dom]:
        if str(mke.get("uid") or "") == uid:
            return mke
    raise KeyError(f"multiple-key-exchanges uid {uid!r} not found in domain {dom!r}")


def populate_pqc_and_https_policy(ctx: DatasetBuildContext) -> dict[str, int]:
    """Populate deterministic HTTPS, Multiple Key Exchanges, VPN, CA, and Interoperable fixtures."""
    totals: dict[str, int] = {
        "total_https_layers": 0,
        "total_https_rules": 0,
        "total_multiple_key_exchanges": 0,
        "total_vpn_communities_meshed": 0,
        "total_vpn_communities_star": 0,
        "total_vpn_communities_remote_access": 0,
        "total_trusted_cas": 0,
        "total_external_trusted_cas": 0,
        "total_opsec_trusted_cas": 0,
        "total_interoperable_devices": 0,
    }

    for dom_idx, dom in enumerate(_PQC_ACTIVE_DOMAINS, start=1):
        d_slug = dom.lower()
        dom_meta = _domain_meta(dom)

        # 1. Trusted, External, and OPSEC CAs (synthetic metadata only; zero secrets)
        ca_https = {
            "uid": f"uid-tca-{d_slug}-https-inspect",
            "name": f"CA_{dom}_HTTPS_Inspect",
            "type": "trusted-ca",
            "domain": dom_meta,
            "status": "valid",
            "subject": f"CN=CA_{dom}_HTTPS_Inspect,O=Enterprise Corp",
            "issuer": "CN=Enterprise Root CA,O=Enterprise Corp",
            "valid-from": {"iso-8601": "2025-01-01T00:00:00Z", "posix": 1735689600000},
            "valid-to": {"iso-8601": "2030-01-01T00:00:00Z", "posix": 1893456000000},
            "signature-algorithm": "SHA-256 with RSA",
            "key-size": 4096,
            "comments": f"Enterprise outbound HTTPS inspection CA for {dom}",
        }
        ca_vpn = {
            "uid": f"uid-tca-{d_slug}-vpn-root",
            "name": f"CA_{dom}_VPN_Root",
            "type": "trusted-ca",
            "domain": dom_meta,
            "status": "valid",
            "subject": f"CN=CA_{dom}_VPN_Root,O=Enterprise Corp",
            "issuer": "CN=Enterprise Root CA,O=Enterprise Corp",
            "valid-from": {"iso-8601": "2025-01-01T00:00:00Z", "posix": 1735689600000},
            "valid-to": {"iso-8601": "2031-01-01T00:00:00Z", "posix": 1924992000000},
            "signature-algorithm": "SHA-384 with ECDSA",
            "key-size": 384,
            "comments": f"Enterprise VPN IKEv2 certificate authority for {dom}",
        }
        ctx.trusted_cas_by_domain[dom].extend([ca_https, ca_vpn])
        totals["total_trusted_cas"] += 2

        ext_ca = {
            "uid": f"uid-extca-{d_slug}-partner",
            "name": f"ExtCA_{dom}_Partner_Root",
            "type": "external-trusted-ca",
            "domain": dom_meta,
            "status": "valid",
            "subject": f"CN=Partner_{dom}_Root_CA,O=Partner Org",
            "issuer": f"CN=Partner_{dom}_Root_CA,O=Partner Org",
            "comments": f"External partner root CA for {dom} B2B VPN",
        }
        ctx.external_trusted_cas_by_domain[dom].append(ext_ca)
        totals["total_external_trusted_cas"] += 1

        opsec_ca = {
            "uid": f"uid-opsecca-{d_slug}-siem",
            "name": f"OPSEC_CA_{dom}_SIEM",
            "type": "opsec-trusted-ca",
            "domain": dom_meta,
            "status": "valid",
            "subject": f"CN=OPSEC_{dom}_SIEM,O=Enterprise Corp",
            "comments": f"OPSEC PKI CA for {dom} telemetry relay",
        }
        ctx.opsec_trusted_cas_by_domain[dom].append(opsec_ca)
        totals["total_opsec_trusted_cas"] += 1

        # 2. Interoperable Device (external VPN peer in non-colliding TEST-NET-2/3 range)
        peer_ip = f"198.51.101.{10 + dom_idx}"
        peer_dev = {
            "uid": f"uid-interop-{d_slug}-peer-01",
            "name": f"Peer_{dom}_External_GW_01",
            "type": "interoperable-device",
            "domain": dom_meta,
            "ipv4-address": peer_ip,
            "interfaces": [
                {
                    "name": "eth0",
                    "ipv4-address": peer_ip,
                    "ipv4-mask-length": 24,
                    "topology": "external",
                }
            ],
            "comments": f"External interoperable VPN peer for {dom}",
        }
        ctx.interoperable_devices_by_domain[dom].append(peer_dev)
        totals["total_interoperable_devices"] += 1

        # 3. Multiple Key Exchanges objects (classical DH + hybrid PQC ML-KEM-768 / ML-KEM-1024)
        mke_classical = {
            "uid": f"uid-mke-{d_slug}-dh14",
            "name": f"MKE_{dom}_Classical_DH14",
            "type": "multiple-key-exchanges",
            "domain": dom_meta,
            "key-exchange-methods": "group-14",
            "additional-key-exchange-1-methods": "none",
            "comments": "Classical DH Group 14 (2048 bit)",
        }
        mke_pqc_768 = {
            "uid": f"uid-mke-{d_slug}-pqc768",
            "name": f"MKE_{dom}_Hybrid_DH14_MLKEM768",
            "type": "multiple-key-exchanges",
            "domain": dom_meta,
            "key-exchange-methods": "group-14",
            "additional-key-exchange-1-methods": "kyber-768",
            "comments": "Hybrid PQC Group 14 (2048 bit) + ML-KEM-768",
        }
        mke_pqc_1024 = {
            "uid": f"uid-mke-{d_slug}-pqc1024",
            "name": f"MKE_{dom}_Hybrid_ECP256_MLKEM1024",
            "type": "multiple-key-exchanges",
            "domain": dom_meta,
            "key-exchange-methods": "group-19",
            "additional-key-exchange-1-methods": "kyber-1024",
            "comments": "Hybrid PQC Group 19 (256 bit ECP) + ML-KEM-1024",
        }
        ctx.multiple_key_exchanges_by_domain[dom].extend([mke_classical, mke_pqc_768, mke_pqc_1024])
        totals["total_multiple_key_exchanges"] += 3

        # 4. VPN Communities (Meshed, Star, Remote Access) referencing dataset gateways + peer + MKE
        dom_gws = _pick_domain_gateways(ctx, dom, limit=2)
        gw_refs = [_summary_ref(g, dom) for g in dom_gws]
        peer_ref = _summary_ref(peer_dev, dom)
        mke_768_ref = _summary_ref(mke_pqc_768, dom)
        mke_1024_ref = _summary_ref(mke_pqc_1024, dom)

        meshed_comm = {
            "uid": f"uid-vpn-meshed-{d_slug}-pqc",
            "name": f"VPN_Meshed_{dom}_PQC",
            "type": "vpn-community-meshed",
            "domain": dom_meta,
            "gateways": [*gw_refs, peer_ref],
            "encryption-method": "ikev2 only",
            "encryption-suite": "custom",
            "ike-phase-1": {
                "encryption-algorithm": "aes-256",
                "data-integrity": "sha256",
                "diffie-hellman-group": "group-14",
                "use-multiple-key-exchanges": True,
                "multiple-key-exchanges": mke_768_ref,
            },
            "ike-phase-2": {
                "encryption-algorithm": "aes-256",
                "data-integrity": "sha256",
                "use-multiple-key-exchanges": True,
                "multiple-key-exchanges": mke_768_ref,
            },
            "tunnel-granularity": "per-subnet",
            "comments": f"Hybrid PQC meshed VPN community in {dom}",
        }
        ctx.vpn_meshed_by_domain[dom].append(meshed_comm)
        totals["total_vpn_communities_meshed"] += 1

        center_gws = gw_refs[:1]
        sat_gws = [*gw_refs[1:], peer_ref]
        star_comm = {
            "uid": f"uid-vpn-star-{d_slug}-hub",
            "name": f"VPN_Star_{dom}_Hub",
            "type": "vpn-community-star",
            "domain": dom_meta,
            "center-gateways": center_gws,
            "satellite-gateways": sat_gws,
            "encryption-method": "ikev2 only",
            "encryption-suite": "custom",
            "ike-phase-1": {
                "encryption-algorithm": "aes-256",
                "data-integrity": "sha384",
                "diffie-hellman-group": "group-19",
                "use-multiple-key-exchanges": (dom_idx % 2 == 1),
                "multiple-key-exchanges": mke_1024_ref,
            },
            "comments": f"Star VPN community for {dom} ({'hybrid PQC' if dom_idx % 2 == 1 else 'classical IKEv2'})",
        }
        ctx.vpn_star_by_domain[dom].append(star_comm)
        totals["total_vpn_communities_star"] += 1

        ra_comm = {
            "uid": f"uid-vpn-ra-{d_slug}-users",
            "name": f"VPN_RemoteAccess_{dom}",
            "type": "vpn-community-remote-access",
            "domain": dom_meta,
            "gateways": gw_refs[:1],
            "user-groups": [{"uid": f"uid-ugrp-{d_slug}-remote", "name": f"All_{dom}_Users", "type": "user-group"}],
            "encryption": {
                "encryption-method": "ikev2 only",
                "ike-phase-1": {
                    "encryption-algorithm": "aes-256",
                    "data-integrity": "sha256",
                    "diffie-hellman-group": "group-14",
                    "use-multiple-key-exchanges": False,
                },
                "ike-phase-2": {
                    "encryption-algorithm": "aes-256",
                    "data-integrity": "sha256",
                    "ike-p2-use-pfs": True,
                    "ike-p2-pfs-dh-grp": "group-14",
                    "use-multiple-key-exchanges": False,
                },
            },
            "comments": f"Remote access VPN community in {dom}",
        }
        ctx.vpn_remote_access_by_domain[dom].append(ra_comm)
        totals["total_vpn_communities_remote_access"] += 1

        # 5. HTTPS Inspection Layer & Rulebase (<PackageName> HTTPS; never collides with "Branch_HTTPS")
        pkg_name = DOMAIN_PKG_NAMES[dom]
        https_layer_uid = f"uid-https-layer-{d_slug}"
        https_layer_name = f"{pkg_name} HTTPS"
        https_layer_obj = {
            "uid": https_layer_uid,
            "name": https_layer_name,
            "type": "https-layer",
            "domain": dom_meta,
            "shared": False,
            "comments": f"HTTPS Inspection policy layer for {pkg_name}",
        }
        ctx.https_layers_by_domain[dom].append(https_layer_obj)
        totals["total_https_layers"] += 1

        for pkg in ctx.packages_by_domain[dom]:
            if pkg.get("name") == pkg_name:
                pkg["https-layers"] = [
                    {"uid": https_layer_uid, "name": https_layer_name, "type": "https-layer", "position": 1}
                ]
                break

        # Reference ONLY already-referenced objects (indices 1..3, never index 0 / uid-perimeter-bulk-host-001)
        dom_hosts = ctx.hosts_by_domain[dom]
        dom_nets = ctx.networks_by_domain[dom]
        dom_svcs = ctx.services_tcp_by_domain[dom]
        src_host_1 = dom_hosts[1] if len(dom_hosts) > 1 else {"uid": ANY_UID, "name": "Any", "type": "CpmiAnyObject"}
        src_host_2 = dom_hosts[2] if len(dom_hosts) > 2 else src_host_1
        dst_net_1 = dom_nets[1] if len(dom_nets) > 1 else {"uid": ANY_UID, "name": "Any", "type": "CpmiAnyObject"}
        svc_https = dom_svcs[0] if dom_svcs else {"uid": ANY_UID, "name": "Any", "type": "CpmiAnyObject"}
        install_gw = gw_refs[0]["uid"] if gw_refs else ANY_UID

        https_rules = [
            {
                "uid": f"uid-hrule-{d_slug}-001",
                "name": f"{dom}_HTTPS_Inspect_Outbound",
                "type": "https-rule",
                "rule-number": 1,
                "enabled": True,
                "action": "Inspect",
                "blade": ["IPS", "Application Control", "URL Filtering"],
                "certificate": ca_https["uid"],
                "site-category": ["Any"],
                "source": [src_host_1["uid"]],
                "destination": [dst_net_1["uid"]],
                "service": [svc_https["uid"]],
                "install-on": [install_gw],
                "track": {"type": LOG_TRACK_UID},
                "comments": f"Inspect outbound HTTPS traffic for {dom}",
            },
            {
                "uid": f"uid-hrule-{d_slug}-002",
                "name": f"{dom}_HTTPS_Bypass_Financial",
                "type": "https-rule",
                "rule-number": 2,
                "enabled": True,
                "action": "Bypass",
                "blade": ["All"],
                "certificate": ca_https["uid"],
                "site-category": ["Financial Services", "Health"],
                "source": [src_host_2["uid"]],
                "destination": [ANY_UID],
                "service": [svc_https["uid"]],
                "install-on": [ANY_UID],
                "track": {"type": LOG_TRACK_UID},
                "comments": f"Bypass regulated categories in {dom}",
            },
        ]
        totals["total_https_rules"] += len(https_rules)

        https_obj_dict: list[dict[str, Any]] = [
            {"uid": ANY_UID, "name": "Any", "type": "CpmiAnyObject"},
            {"uid": LOG_TRACK_UID, "name": "Log", "type": "Track"},
            ca_https,
            src_host_1,
            src_host_2,
            dst_net_1,
            svc_https,
            *(gw_refs[:1]),
        ]
        dedup_dict: list[dict[str, Any]] = []
        seen_uids: set[str] = set()
        for entry in https_obj_dict:
            u = str(entry.get("uid") or "")
            if u and u not in seen_uids:
                seen_uids.add(u)
                dedup_dict.append(entry)

        ctx.https_rulebases_by_domain[dom][https_layer_uid] = {
            "uid": https_layer_uid,
            "name": https_layer_name,
            "rulebase": [
                {
                    "uid": f"uid-hsec-{d_slug}-01",
                    "name": f"{dom} HTTPS Inspection Policy",
                    "type": "https-section",
                    "from": 1,
                    "to": len(https_rules),
                    "rulebase": https_rules,
                }
            ],
            "objects-dictionary": dedup_dict,
            "from": 1,
            "to": len(https_rules),
            "total": len(https_rules),
        }

    # 6. Additive PQC VPN classification spectrum (7 communities; strictly additive – the 12 existing
    #    communities above stay byte-for-byte identical). Covers quantum-safe ready, QSKE-disabled,
    #    R82 Kyber-draft, and unused-legacy postures for downstream consumer classification testing.
    pqc_ready_specs: tuple[tuple[str, tuple[str, str], str], ...] = (
        ("Branch", ("uid-branch-gw-004", "uid-branch-gw-006"), "uid-mke-branch-pqc1024"),
        ("Perimeter", ("uid-perim-dmz-02", "uid-perim-dmz-04"), "uid-mke-perimeter-pqc1024"),
        ("DC_Pod", ("uid-dc-pod-vm-gw-03", "uid-dc-pod-maestro-sg-04"), "uid-mke-dc_pod-pqc1024"),
        (
            "Partner_DMZ",
            ("uid-part-onearm-03", "uid-part-onearm-04"),
            "uid-mke-partner_dmz-pqc1024",
        ),
    )
    for dom, gw_uids, mke_uid in pqc_ready_specs:
        d_slug = dom.lower()
        gw_refs_pqc = [_summary_ref(_find_domain_gateway(ctx, dom, u), dom) for u in gw_uids]
        mke_ref = _summary_ref(_find_domain_mke(ctx, dom, mke_uid), dom)
        meshed_ready = {
            "uid": f"uid-vpn-meshed-{d_slug}-pqc-ready",
            "name": f"VPN_Meshed_{dom}_PQC_Ready",
            "type": "vpn-community-meshed",
            "domain": _domain_meta(dom),
            "gateways": gw_refs_pqc,
            "encryption-method": "ikev2 only",
            "encryption-suite": "custom",
            "ike-phase-1": {
                "encryption-algorithm": "aes-256",
                "data-integrity": "sha384",
                "diffie-hellman-group": "group-20",
                "use-multiple-key-exchanges": True,
                "multiple-key-exchanges": mke_ref,
            },
            "ike-phase-2": {
                "encryption-algorithm": "aes-256",
                "data-integrity": "sha384",
                "use-multiple-key-exchanges": True,
                "multiple-key-exchanges": mke_ref,
            },
            "tunnel-granularity": "per-subnet",
            "comments": "Hybrid PQC meshed – ML-KEM ready members, no external peers (quantum-safe)",
        }
        ctx.vpn_meshed_by_domain[dom].append(meshed_ready)
        totals["total_vpn_communities_meshed"] += 1

    qske_center = _summary_ref(_find_domain_gateway(ctx, "Perimeter", "uid-perim-dmz-05"), "Perimeter")
    qske_sat = [_summary_ref(_find_domain_gateway(ctx, "Perimeter", "uid-perim-dmz-04"), "Perimeter")]
    star_qske_off = {
        "uid": "uid-vpn-star-perimeter-qske-off",
        "name": "VPN_Star_Perimeter_QSKE_Off",
        "type": "vpn-community-star",
        "domain": _domain_meta("Perimeter"),
        "center-gateways": [qske_center],
        "satellite-gateways": qske_sat,
        "encryption-method": "ikev2 only",
        "encryption-suite": "custom",
        "ike-phase-1": {
            "encryption-algorithm": "aes-256",
            "data-integrity": "sha384",
            "diffie-hellman-group": "group-19",
            "use-multiple-key-exchanges": False,
        },
        "comments": "Classical star – ML-KEM ready members with QSKE explicitly disabled",
    }
    ctx.vpn_star_by_domain["Perimeter"].append(star_qske_off)
    totals["total_vpn_communities_star"] += 1

    kyber_center = _summary_ref(_find_domain_gateway(ctx, "Branch", "uid-branch-gw-002"), "Branch")
    kyber_sat = [_summary_ref(_find_domain_gateway(ctx, "Branch", "uid-branch-gw-003"), "Branch")]
    star_kyber_draft = {
        "uid": "uid-vpn-star-branch-kyber-draft",
        "name": "VPN_Star_Branch_Kyber_Draft",
        "type": "vpn-community-star",
        "domain": _domain_meta("Branch"),
        "center-gateways": [kyber_center],
        "satellite-gateways": kyber_sat,
        "encryption-method": "ikev2 only",
        "encryption-suite": "custom",
        "ike-phase-1": {
            "encryption-algorithm": "aes-256",
            "data-integrity": "sha256",
            "diffie-hellman-group": "group-19",
        },
        "comments": "Star VPN – R82 Kyber-768 draft members, no MKE configured",
    }
    ctx.vpn_star_by_domain["Branch"].append(star_kyber_draft)
    totals["total_vpn_communities_star"] += 1

    meshed_unused_legacy = {
        "uid": "uid-vpn-meshed-dc_pod-unused-legacy",
        "name": "VPN_Meshed_DC_Pod_Unused_Legacy",
        "type": "vpn-community-meshed",
        "domain": _domain_meta("DC_Pod"),
        "gateways": [],
        "encryption-method": "prefer ikev2 but support ikev1",
        "encryption-suite": "custom",
        "ike-phase-1": {
            "encryption-algorithm": "3des",
            "data-integrity": "sha1",
            "diffie-hellman-group": "group-2",
        },
        "tunnel-granularity": "per-subnet",
        "comments": "Unused legacy meshed VPN – empty gateways retaining 3DES/SHA1/DH-group-2 "
        "and IKEv1 hygiene blockers",
    }
    ctx.vpn_meshed_by_domain["DC_Pod"].append(meshed_unused_legacy)
    totals["total_vpn_communities_meshed"] += 1

    # Ensure every domain key exists in all accumulators
    for dom in ALL_DOMAINS:
        ctx.https_layers_by_domain.setdefault(dom, [])
        ctx.https_rulebases_by_domain.setdefault(dom, {})
        ctx.multiple_key_exchanges_by_domain.setdefault(dom, [])
        ctx.vpn_meshed_by_domain.setdefault(dom, [])
        ctx.vpn_star_by_domain.setdefault(dom, [])
        ctx.vpn_remote_access_by_domain.setdefault(dom, [])
        ctx.trusted_cas_by_domain.setdefault(dom, [])
        ctx.external_trusted_cas_by_domain.setdefault(dom, [])
        ctx.opsec_trusted_cas_by_domain.setdefault(dom, [])
        ctx.interoperable_devices_by_domain.setdefault(dom, [])

    return totals
