"""Boundary and edge-case tests covering validation, tampering, and CLI error paths."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cra_sla_vault.billing_adapter import (
    MorProvider,
    PlanTier,
    build_dual_mor_checkout_session,
    issue_offline_entitlement_token,
    normalize_webhook_entitlement,
    verify_offline_entitlement_token,
    verify_webhook_hmac,
)
from cra_sla_vault.cli import main as cli_main
from cra_sla_vault.sbom_kev_matcher import (
    match_cyclonedx_against_kev,
    parse_cisa_kev_feed,
    parse_cyclonedx_components,
    parse_purl,
)
from cra_sla_vault.sla_clock import (
    IncidentType,
    SlaAuditChain,
    compute_article_14_deadlines,
    parse_utc,
)
from cra_sla_vault.srp_dossier import (
    SrpStage,
    build_srp_dossier,
)
from cra_sla_vault.x402_gateway import (
    USDC_ASSET_CONTRACTS,
    X402Network,
    X402PaymentProof,
    build_x402_requirement,
    decode_payment_required_header,
    encode_payment_signature_header,
    usd_to_usdc_atomic,
    validate_evm_address,
    verify_and_settle_x402_payment,
)


def test_parse_utc_and_deadline_submission_statuses() -> None:
    naive = datetime(2027, 1, 1, 8, 0, 0)
    assert parse_utc(naive).tzinfo == timezone.utc

    schedule = compute_article_14_deadlines(
        incident_id="CRA-EDGE-01",
        awareness_utc="2027-01-01T08:00:00Z",
        incident_type=IncidentType.SEVERE_INCIDENT,
        early_warning_submitted_utc="2027-01-02T07:59:59Z",
        notification_submitted_utc="2027-01-04T08:05:00Z",
    )
    assert schedule.final_report.provisional is False
    assert schedule.final_report.due_utc == "2027-01-31T08:00:00Z"
    assert schedule.early_warning_24h.status_at("2027-01-03T00:00:00Z") == "SUBMITTED_ON_TIME"
    assert schedule.notification_72h.status_at("2027-01-05T00:00:00Z") == "SUBMITTED_LATE"
    assert schedule.final_report.remaining_seconds("2027-01-30T08:00:00Z") == 86400


def test_audit_chain_detects_seq_incident_and_prev_hash_tampering() -> None:
    chain = SlaAuditChain("CRA-EDGE-02")
    chain.append("AWARENESS_LOGGED", "2027-01-01T08:00:00Z", "psirt@example.com", {"k": 1})
    chain.append("NOTIFICATION_SENT", "2027-01-02T08:00:00Z", "psirt@example.com", {"k": 2})

    bad_seq = SlaAuditChain("CRA-EDGE-02", [replace(chain.events[0], seq=9)])
    assert bad_seq.verify_chain()[0] is False

    bad_inc = SlaAuditChain("CRA-EDGE-02", [replace(chain.events[0], incident_id="OTHER")])
    assert bad_inc.verify_chain()[0] is False

    bad_prev = SlaAuditChain("CRA-EDGE-02", [chain.events[0], replace(chain.events[1], prev_hash="f" * 64)])
    assert bad_prev.verify_chain()[0] is False

    schedule = compute_article_14_deadlines("CRA-EDGE-02", "2027-01-01T08:00:00Z")
    with pytest.raises(ValueError, match="tampered audit chain"):
        build_srp_dossier(
            stage=SrpStage.EARLY_WARNING_24H,
            manufacturer_name="Example GmbH",
            manufacturer_contact_email="psirt@example.com",
            product_name="EdgeBox",
            product_version="1.0.0",
            coordinator_country_code="DE",
            affected_member_states=["XX"],
            schedule=schedule,
            audit_chain=bad_prev,
            kev_matches=[],
            summary="Test",
            mitigation_or_corrective_action="Test",
        )


def test_sbom_and_purl_edge_cases() -> None:
    with pytest.raises(ValueError, match="missing type/name"):
        parse_purl("pkg:pypi")
    with pytest.raises(ValueError, match="missing package name"):
        parse_purl("pkg:pypi/")
    with pytest.raises(ValueError, match="Unsupported SBOM format"):
        parse_cyclonedx_components({"bomFormat": "SPDX"})

    nested = {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "name": "parent",
                "version": "1.0.0",
                "purl": "not-a-valid-purl",
                "components": [{"name": "child", "version": "2.0.0", "purl": "pkg:pypi/child@2.0.0"}],
            }
        ],
    }
    comps = parse_cyclonedx_components(nested)
    assert {c.name for c in comps} == {"parent", "child"}

    entries = parse_cisa_kev_feed(
        {
            "vulnerabilities": [
                {"cveID": ""},
                {
                    "cveID": "CVE-2026-4242",
                    "vendorProject": "Example",
                    "product": "child",
                    "affectedPurls": ["invalid-purl", "pkg:pypi/child@2.0.0"],
                },
            ]
        }
    )
    matches = match_cyclonedx_against_kev(nested, entries)
    assert len(matches) == 1
    assert matches[0].cve_id == "CVE-2026-4242"


def test_billing_and_x402_validation_edge_cases() -> None:
    with pytest.raises(ValueError, match="FREE_ACTION"):
        build_dual_mor_checkout_session(
            tier=PlanTier.FREE_ACTION,
            customer_email="ops@example.com",
            creem_product_id="p1",
            waffo_product_id="w1",
        )
    assert verify_webhook_hmac(b"body", "", "secret") is False
    with pytest.raises(ValueError, match="Unsupported MoR"):
        normalize_webhook_entitlement(MorProvider.X402_AGENT, {})
    with pytest.raises(ValueError, match="missing required"):
        normalize_webhook_entitlement(MorProvider.CREEM, {"object": {}})
    with pytest.raises(ValueError, match="Invalid Creem 5x5"):
        normalize_webhook_entitlement(
            MorProvider.CREEM,
            {
                "object": {
                    "id": "sub_1",
                    "customer_email": "ops@example.com",
                    "current_period_end_epoch": 1900000000,
                    "license_key": "BAD-KEY",
                }
            },
        )
    with pytest.raises(ValueError, match="Malformed"):
        verify_offline_entitlement_token("bad.token", "secret")
    grant = normalize_webhook_entitlement(
        MorProvider.CREEM,
        {
            "object": {
                "id": "sub_2",
                "customer_email": "ops@example.com",
                "current_period_end_epoch": 1900000000,
            }
        },
    )
    tok = issue_offline_entitlement_token(grant, "secret-a")
    with pytest.raises(ValueError, match="signature"):
        verify_offline_entitlement_token(tok, "secret-b")

    with pytest.raises(ValueError, match="Invalid EVM"):
        validate_evm_address("0x1234")
    with pytest.raises(ValueError, match="positive"):
        usd_to_usdc_atomic(0)
    with pytest.raises(ValueError, match="amount_atomic"):
        build_x402_requirement(
            recipient_wallet="0x" + "1" * 40,
            resource="/api/scan",
            amount_atomic=0,
        )
    with pytest.raises(ValueError, match="Invalid x402"):
        decode_payment_required_header("e30=")

    req = build_x402_requirement(
        recipient_wallet="0x" + "1" * 40,
        resource="/api/scan",
        network=X402Network.BASE,
    )
    base_kwargs = dict(
        scheme="exact",
        network=X402Network.BASE,
        payer="0x" + "2" * 40,
        recipient="0x" + "1" * 40,
        asset_contract=USDC_ASSET_CONTRACTS[X402Network.BASE],
        amount_atomic=250_000,
        valid_until_epoch=1_800_000_500,
        nonce="n1",
        signature="0xsig",
    )
    for bad_override, match_msg in [
        ({"scheme": "other"}, "Unsupported x402 scheme"),
        ({"network": X402Network.POLYGON}, "network mismatch"),
        ({"asset_contract": "0x" + "9" * 40}, "asset contract mismatch"),
        ({"valid_until_epoch": 1_700_000_000}, "expired"),
        ({"signature": ""}, "missing signature"),
    ]:
        bad_proof = X402PaymentProof(**{**base_kwargs, **bad_override})
        with pytest.raises(ValueError, match=match_msg):
            verify_and_settle_x402_payment(
                payment_signature_header=encode_payment_signature_header(bad_proof),
                requirement=req,
                facilitator_verifier=lambda p, r: (True, "0x" + "a" * 64),
                now_epoch=1_800_000_000,
            )


def test_cli_export_json_and_verify_license(capsys: pytest.CaptureFixture[str]) -> None:
    rc_json = cli_main(
        [
            "export-srp",
            "--stage",
            "early_warning",
            "--incident-id",
            "CRA-JSON-01",
            "--awareness",
            "2027-01-01T08:00:00Z",
            "--manufacturer",
            "Example GmbH",
            "--email",
            "psirt@example.com",
            "--product",
            "EdgeBox",
            "--version",
            "1.0.0",
            "--country",
            "DE",
            "--states",
            "DE,FR",
            "--format",
            "json",
        ]
    )
    assert rc_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["affected_member_states"] == ["DE", "FR"]

    grant = normalize_webhook_entitlement(
        MorProvider.CREEM,
        {
            "object": {
                "id": "sub_cli",
                "customer_email": "ops@example.com",
                "current_period_end_epoch": 1900000000,
            }
        },
    )
    token = issue_offline_entitlement_token(grant, "cli-secret")
    rc_ok = cli_main(["verify-license", "--token", token, "--secret", "cli-secret", "--now-epoch", "1800000000"])
    assert rc_ok == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    rc_bad = cli_main(["verify-license", "--token", "bad", "--secret", "cli-secret"])
    assert rc_bad == 1
    assert json.loads(capsys.readouterr().err)["valid"] is False
