"""Unit tests for EU CRA Art.14 24h/72h/14d SLA clocks, SHA-256 chain, and ENISA SRP exporter."""

from dataclasses import replace

import pytest

from cra_sla_vault.sbom_kev_matcher import KevMatch
from cra_sla_vault.sla_clock import (
    IncidentType,
    SlaAuditChain,
    compute_article_14_deadlines,
)
from cra_sla_vault.srp_dossier import (
    EU_CSIRT_DIRECTORY,
    SrpStage,
    build_srp_dossier,
    render_customer_advisory_markdown,
    render_srp_markdown,
)


def test_article_14_deadlines_and_status_transitions() -> None:
    schedule = compute_article_14_deadlines(
        incident_id="CRA-2026-001",
        awareness_utc="2026-12-30T10:00:00Z",
        incident_type=IncidentType.ACTIVELY_EXPLOITED_VULNERABILITY,
        corrective_measure_available_utc="2027-01-02T10:00:00Z",
    )
    assert schedule.early_warning_24h.due_utc == "2026-12-31T10:00:00Z"
    assert schedule.notification_72h.due_utc == "2027-01-02T10:00:00Z"
    assert schedule.final_report.due_utc == "2027-01-16T10:00:00Z"
    assert schedule.final_report.provisional is False

    assert schedule.early_warning_24h.status_at("2026-12-30T12:00:00Z") == "ON_TRACK"
    assert schedule.early_warning_24h.status_at("2026-12-31T06:00:00Z") == "WARNING_LT_6H"
    assert schedule.early_warning_24h.status_at("2026-12-31T10:00:01Z") == "BREACHED"


def test_sha256_audit_chain_detects_tampering() -> None:
    chain = SlaAuditChain("CRA-2026-001")
    chain.append("AWARENESS_LOGGED", "2026-12-30T10:00:00Z", "secops@example.com", {"cve": "CVE-2024-3094"})
    chain.append("EARLY_WARNING_EXPORTED", "2026-12-30T18:30:00Z", "secops@example.com", {"csirt": "DE"})

    ok, msg = chain.verify_chain()
    assert ok is True
    assert "Verified 2 events" in msg

    # Round-trip JSON serialization
    restored = SlaAuditChain.from_json(chain.to_json())
    assert restored.verify_chain()[0] is True
    assert restored.tip_hash == chain.tip_hash

    # Tamper with event 1 payload and ensure verification fails
    tampered_ev1 = replace(chain.events[0], payload={"cve": "CVE-0000-FAKE"})
    tampered_chain = SlaAuditChain("CRA-2026-001", [tampered_ev1, chain.events[1]])
    ok_tampered, reason = tampered_chain.verify_chain()
    assert ok_tampered is False
    assert "Tampered event_hash" in reason


def test_build_and_render_enisa_srp_dossier() -> None:
    schedule = compute_article_14_deadlines(
        incident_id="CRA-2026-002",
        awareness_utc="2026-12-30T08:00:00Z",
    )
    chain = SlaAuditChain("CRA-2026-002")
    chain.append("AWARENESS_LOGGED", "2026-12-30T08:00:00Z", "ciso@example.com", {"source": "cisa_kev"})

    matches = [
        KevMatch(
            cve_id="CVE-2024-3094",
            component_bom_ref="comp-xz",
            component_name="xz-utils",
            component_version="5.6.0",
            component_purl="pkg:deb/debian/xz-utils@5.6.0",
            match_reason="purl_match:pkg:deb/debian/xz-utils@5.6.0",
            date_added="2024-03-29",
            due_date="2024-04-19",
            known_ransomware_campaign_use="Unknown",
        )
    ]

    packet = build_srp_dossier(
        stage=SrpStage.EARLY_WARNING_24H,
        manufacturer_name="Acme Embedded GmbH",
        manufacturer_contact_email="security@example.com",
        product_name="Acme Gateway Pro",
        product_version="2.4.1",
        coordinator_country_code="DE",
        affected_member_states=["DE", "FR", "NL"],
        schedule=schedule,
        audit_chain=chain,
        kev_matches=matches,
        summary="Actively exploited vulnerability detected in shipped SBOM component.",
        mitigation_or_corrective_action="Hotfix 2.4.2 building; advisory drafted for customers.",
    )

    assert packet.coordinator_csirt_name == "CERT-Bund / BSI (Germany)"
    assert packet.statutory_deadline_utc == "2026-12-31T08:00:00Z"
    assert packet.audit_chain_verified is True
    assert "does not currently expose a public automated submission API" in packet.submission_mode_notice

    md = render_srp_markdown(packet)
    assert "CERT-Bund / BSI (Germany)" in md
    assert "CVE-2024-3094" in md
    assert chain.tip_hash in md


def test_srp_dossier_rejects_unknown_member_state() -> None:
    schedule = compute_article_14_deadlines("CRA-2026-003", "2026-12-30T08:00:00Z")
    chain = SlaAuditChain("CRA-2026-003")
    with pytest.raises(ValueError, match="Unsupported EU Member State"):
        build_srp_dossier(
            stage=SrpStage.EARLY_WARNING_24H,
            manufacturer_name="Acme",
            manufacturer_contact_email="sec@example.com",
            product_name="Prod",
            product_version="1.0",
            coordinator_country_code="US",
            affected_member_states=["US"],
            schedule=schedule,
            audit_chain=chain,
            kev_matches=[],
            summary="Test",
            mitigation_or_corrective_action="Test",
        )


def test_eu_csirt_directory_covers_all_27_member_states() -> None:
    expected_codes = {
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI",
        "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU",
        "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
    }
    assert len(EU_CSIRT_DIRECTORY) == 27
    assert set(EU_CSIRT_DIRECTORY.keys()) == expected_codes
    expected_substrings = {
        "BE": "CCB / CERT.be",
        "BG": "CERT Bulgaria",
        "HR": "National CERT Croatia (CARNET)",
        "CY": "CSIRT-CY",
        "CZ": "NUKIB / GovCERT.CZ",
        "DK": "CFCS / DKCERT",
        "EE": "CERT-EE (RIA)",
        "GR": "GR-CSIRT / NCSA",
        "HU": "NBSZ NKI",
        "LV": "CERT.LV",
        "LT": "NKSC / CERT-LT",
        "LU": "CIRCL / GOVCERT.LU",
        "MT": "CSIRTMalta",
        "PT": "CNCS / CERT.PT",
        "RO": "DNSC / CERT-RO",
        "SK": "SK-CERT (NBU)",
        "SI": "SI-CERT",
        "DE": "CERT-Bund / BSI (Germany)",
    }
    for code, snippet in expected_substrings.items():
        assert snippet in EU_CSIRT_DIRECTORY[code], f"{code}: {EU_CSIRT_DIRECTORY[code]}"


def test_render_customer_advisory_markdown() -> None:
    schedule = compute_article_14_deadlines("CRA-ADV-001", "2026-12-30T08:00:00Z")
    chain = SlaAuditChain("CRA-ADV-001")
    chain.append("AWARENESS_LOGGED", "2026-12-30T08:00:00Z", "psirt@example.com", {"source": "cisa_kev"})
    matches = [
        KevMatch(
            cve_id="CVE-2024-3094",
            component_bom_ref="comp-xz",
            component_name="xz-utils",
            component_version="5.6.0",
            component_purl="pkg:deb/debian/xz-utils@5.6.0",
            match_reason="purl_match:pkg:deb/debian/xz-utils@5.6.0",
            date_added="2024-03-29",
            due_date="2024-04-19",
            known_ransomware_campaign_use="Unknown",
        )
    ]
    packet = build_srp_dossier(
        stage=SrpStage.NOTIFICATION_72H,
        manufacturer_name="Acme Embedded GmbH",
        manufacturer_contact_email="security@example.com",
        product_name="Acme Gateway Pro",
        product_version="2.4.1",
        coordinator_country_code="BE",
        affected_member_states=["BE", "DE", "RO"],
        schedule=schedule,
        audit_chain=chain,
        kev_matches=matches,
        summary="Actively exploited backdoor identified in bundled compression library.",
        mitigation_or_corrective_action="Upgrade firmware to 2.4.2 immediately and disable exposed SSH ports.",
    )
    advisory = render_customer_advisory_markdown(packet)
    assert "Customer Security Advisory" in advisory
    assert "Acme Gateway Pro" in advisory
    assert "2.4.1" in advisory
    assert "CVE-2024-3094" in advisory
    assert "pkg:deb/debian/xz-utils@5.6.0" in advisory
    assert "Upgrade firmware to 2.4.2" in advisory
    assert "Regulation (EU) 2024/2847 Article 14" in advisory
    assert chain.tip_hash in advisory
