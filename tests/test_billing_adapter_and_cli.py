"""Unit & CLI integration tests for Dual-MoR billing_adapter (Creem.io + Waffo Pancake) and cra-vault CLI."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from cra_sla_vault import __version__
from cra_sla_vault.billing_adapter import (
    MorProvider,
    PlanTier,
    build_dual_mor_checkout_session,
    issue_offline_entitlement_token,
    normalize_webhook_entitlement,
    validate_creem_license_key_format,
    verify_offline_entitlement_token,
    verify_webhook_hmac,
)
from cra_sla_vault.cli import main as cli_main


def test_creem_5x5_key_validation_and_checkout_failover() -> None:
    assert validate_creem_license_key_format("AB12C-99XYZ-K7M3P-Q2W4E-R8T6Y") is True
    assert validate_creem_license_key_format("invalid-key") is False

    primary = build_dual_mor_checkout_session(
        tier=PlanTier.SOLO_VENDOR,
        customer_email="compliance@example.com",
        creem_product_id="prod_creem_29",
        waffo_product_id="prod_waffo_29",
        creem_healthy=True,
    )
    assert primary.provider == MorProvider.CREEM
    assert primary.failover_used is False
    assert "/api/checkout/creem" in primary.target_uri
    assert "prod_creem_29" in primary.target_uri
    assert "14-day unconditional full refund" in primary.refund_policy_notice

    failover = build_dual_mor_checkout_session(
        tier=PlanTier.SOLO_VENDOR,
        customer_email="compliance@example.com",
        creem_product_id="prod_creem_29",
        waffo_product_id="prod_waffo_29",
        creem_healthy=False,
    )
    assert failover.provider == MorProvider.WAFFO_PANCAKE
    assert failover.failover_used is True
    assert "/api/checkout/waffo" in failover.target_uri
    assert "prod_waffo_29" in failover.target_uri


def test_creem_and_waffo_webhooks_and_offline_token_roundtrip() -> None:
    secret = "whsec_test_dual_mor"
    creem_payload = {
        "object": {
            "id": "sub_creem_001",
            "customer_email": "ciso@example.com",
            "current_period_end_epoch": 1900000000,
            "license_key": "CRA27-EU999-VAULT-55KEY-2027A",
            "metadata": {"tier": "solo_vendor"},
        }
    }
    raw = json.dumps(creem_payload).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    assert verify_webhook_hmac(raw, f"sha256={sig}", secret) is True
    assert verify_webhook_hmac(raw, "sha256=deadbeef", secret) is False

    grant = normalize_webhook_entitlement(MorProvider.CREEM, creem_payload)
    assert grant.tier == PlanTier.SOLO_VENDOR
    assert grant.provider == MorProvider.CREEM
    assert grant.creem_license_key == "CRA27-EU999-VAULT-55KEY-2027A"

    waffo_grant = normalize_webhook_entitlement(
        MorProvider.WAFFO_PANCAKE,
        {
            "data": {
                "buyer_email": "ops@example.com",
                "subscription_id": "wf_sub_88",
                "period_end_unix": 1900000000,
                "custom_fields": {"tier": "team_compliance"},
            }
        },
    )
    assert waffo_grant.tier == PlanTier.TEAM_COMPLIANCE
    assert waffo_grant.provider == MorProvider.WAFFO_PANCAKE

    token = issue_offline_entitlement_token(grant, "offline_signing_key")
    verified = verify_offline_entitlement_token(token, "offline_signing_key", now_epoch=1800000000)
    assert verified == grant

    with pytest.raises(ValueError, match="expired"):
        verify_offline_entitlement_token(token, "offline_signing_key", now_epoch=1900000001)


def test_cli_end_to_end_scan_chain_and_srp_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sbom_file = tmp_path / "sbom.json"
    kev_file = tmp_path / "kev.json"
    chain_file = tmp_path / "chain.json"

    sbom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "bom-ref": "xz-1",
                        "name": "xz-utils",
                        "version": "5.6.0",
                        "purl": "pkg:deb/debian/xz-utils@5.6.0",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    kev_file.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-3094",
                        "vendorProject": "Tukaani",
                        "product": "XZ Utils",
                        "vulnerabilityName": "XZ Backdoor",
                        "dateAdded": "2024-03-29",
                        "dueDate": "2024-04-19",
                        "affectedPurls": ["pkg:deb/debian/xz-utils@5.6.0"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    rc_scan = cli_main(["scan", "--sbom", str(sbom_file), "--kev", str(kev_file), "--fail-on-kev"])
    assert rc_scan == 2
    scan_out = json.loads(capsys.readouterr().out)
    assert scan_out["match_count"] == 1

    rc_open = cli_main(
        [
            "open-incident",
            "--incident-id",
            "CRA-CLI-01",
            "--awareness",
            "2026-12-31T01:00:00Z",
            "--actor",
            "sec@example.com",
            "--chain-out",
            str(chain_file),
        ]
    )
    assert rc_open == 0
    capsys.readouterr()

    rc_ver = cli_main(["verify-chain", "--chain", str(chain_file)])
    assert rc_ver == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["verified"] is True

    rc_srp = cli_main(
        [
            "export-srp",
            "--stage",
            "early_warning",
            "--incident-id",
            "CRA-CLI-01",
            "--awareness",
            "2026-12-31T01:00:00Z",
            "--manufacturer",
            "IoT Works GmbH",
            "--email",
            "sec@example.com",
            "--product",
            "EdgeBox",
            "--version",
            "1.2.0",
            "--country",
            "DE",
            "--chain",
            str(chain_file),
            "--sbom",
            str(sbom_file),
            "--kev",
            str(kev_file),
        ]
    )
    assert rc_srp == 0
    srp_md = capsys.readouterr().out
    assert "CERT-Bund / BSI (Germany)" in srp_md
    assert "CVE-2024-3094" in srp_md


def test_cli_export_srp_advisory_format(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sbom_file = tmp_path / "sbom.json"
    kev_file = tmp_path / "kev.json"
    sbom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "bom-ref": "xz-1",
                        "name": "xz-utils",
                        "version": "5.6.0",
                        "purl": "pkg:deb/debian/xz-utils@5.6.0",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    kev_file.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-3094",
                        "vendorProject": "Tukaani",
                        "product": "XZ Utils",
                        "vulnerabilityName": "XZ Backdoor",
                        "dateAdded": "2024-03-29",
                        "dueDate": "2024-04-19",
                        "affectedPurls": ["pkg:deb/debian/xz-utils@5.6.0"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    rc = cli_main(
        [
            "export-srp",
            "--stage",
            "notification",
            "--incident-id",
            "CRA-ADV-CLI",
            "--awareness",
            "2026-12-31T01:00:00Z",
            "--manufacturer",
            "IoT Works GmbH",
            "--email",
            "sec@example.com",
            "--product",
            "EdgeBox",
            "--version",
            "1.2.0",
            "--country",
            "RO",
            "--sbom",
            str(sbom_file),
            "--kev",
            str(kev_file),
            "--format",
            "advisory",
        ]
    )
    assert rc == 0
    advisory_md = capsys.readouterr().out
    assert "Customer Security Advisory" in advisory_md
    assert "CVE-2024-3094" in advisory_md
    assert "EdgeBox" in advisory_md
    assert "DNSC / CERT-RO" in advisory_md


def test_cli_version_flag_exits_zero() -> None:
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    src_path = str(root / "src")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_path
    proc = subprocess.run(
        [sys.executable, "-m", "cra_sla_vault.cli", "--version"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert __version__ in proc.stdout
    assert proc.returncode == 0

    proc_short = subprocess.run(
        [sys.executable, "-m", "cra_sla_vault.cli", "-V"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert __version__ in proc_short.stdout
