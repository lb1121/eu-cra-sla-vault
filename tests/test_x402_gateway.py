"""Tests for x402 HTTP 402 AI Agent auto-payment gateway."""

from __future__ import annotations

import pytest

from cra_sla_vault.billing_adapter import (
    MorProvider,
    PlanTier,
    verify_offline_entitlement_token,
)
from cra_sla_vault.cli import main as cli_main
from cra_sla_vault.x402_gateway import (
    USDC_ASSET_CONTRACTS,
    X402Network,
    X402PaymentProof,
    build_x402_requirement,
    decode_payment_required_header,
    encode_payment_required_header,
    encode_payment_signature_header,
    verify_and_settle_x402_payment,
)

MERCHANT_WALLET = "0x1111111111111111111111111111111111111111"
AGENT_WALLET = "0x2222222222222222222222222222222222222222"


def test_x402_header_roundtrip_and_pricing() -> None:
    req = build_x402_requirement(
        recipient_wallet=MERCHANT_WALLET,
        resource="/api/v1/cra/entitlement/solo",
        tier=PlanTier.SOLO_VENDOR,
        network=X402Network.BASE,
    )
    assert req.amount_atomic == 29_000_000
    assert req.asset == "USDC"

    hdr = encode_payment_required_header(req)
    decoded = decode_payment_required_header(hdr)
    assert decoded["x402Version"] == 1
    assert decoded["accepts"][0]["payTo"] == MERCHANT_WALLET
    assert decoded["accepts"][0]["maxAmountRequired"] == "29000000"


def test_x402_verified_agent_payment_issues_offline_entitlement_token() -> None:
    req = build_x402_requirement(
        recipient_wallet=MERCHANT_WALLET,
        resource="/api/v1/cra/entitlement/solo",
        tier=PlanTier.SOLO_VENDOR,
        network=X402Network.BASE,
    )
    proof = X402PaymentProof(
        scheme="exact",
        network=X402Network.BASE,
        payer=AGENT_WALLET,
        recipient=MERCHANT_WALLET,
        asset_contract=USDC_ASSET_CONTRACTS[X402Network.BASE],
        amount_atomic=29_000_000,
        valid_until_epoch=1_800_000_500,
        nonce="agent-nonce-001",
        signature="0xsigned_eip3009_authorization_demo",
    )
    sig_hdr = encode_payment_signature_header(proof)

    result = verify_and_settle_x402_payment(
        payment_signature_header=sig_hdr,
        requirement=req,
        facilitator_verifier=lambda p, r: (True, "0x" + "ab" * 32),
        signing_secret="cra-x402-secret-key",
        grant_tier=PlanTier.SOLO_VENDOR,
        now_epoch=1_800_000_000,
    )
    assert result.settled is True
    assert result.entitlement_token is not None
    assert result.entitlement_token.startswith("crav1.")

    grant = verify_offline_entitlement_token(
        result.entitlement_token,
        signing_secret="cra-x402-secret-key",
        now_epoch=1_800_000_100,
    )
    assert grant.provider == MorProvider.X402_AGENT
    assert grant.tier == PlanTier.SOLO_VENDOR
    assert AGENT_WALLET.lower() in grant.customer_email


def test_x402_rejects_underpayment_and_wrong_recipient() -> None:
    req = build_x402_requirement(
        recipient_wallet=MERCHANT_WALLET,
        resource="/api/v1/cra/scan",
        network=X402Network.POLYGON,
    )
    underpaid = X402PaymentProof(
        scheme="exact",
        network=X402Network.POLYGON,
        payer=AGENT_WALLET,
        recipient=MERCHANT_WALLET,
        asset_contract=USDC_ASSET_CONTRACTS[X402Network.POLYGON],
        amount_atomic=100_000,
        valid_until_epoch=1_800_000_500,
        nonce="n-2",
        signature="0xsig",
    )
    with pytest.raises(ValueError, match="Insufficient x402 USDC payment"):
        verify_and_settle_x402_payment(
            payment_signature_header=encode_payment_signature_header(underpaid),
            requirement=req,
            facilitator_verifier=lambda p, r: (True, "tx1"),
            now_epoch=1_800_000_000,
        )

    wrong_recipient = X402PaymentProof(
        scheme="exact",
        network=X402Network.POLYGON,
        payer=AGENT_WALLET,
        recipient="0x3333333333333333333333333333333333333333",
        asset_contract=USDC_ASSET_CONTRACTS[X402Network.POLYGON],
        amount_atomic=250_000,
        valid_until_epoch=1_800_000_500,
        nonce="n-3",
        signature="0xsig",
    )
    with pytest.raises(ValueError, match="recipient wallet mismatch"):
        verify_and_settle_x402_payment(
            payment_signature_header=encode_payment_signature_header(wrong_recipient),
            requirement=req,
            facilitator_verifier=lambda p, r: (True, "tx2"),
            now_epoch=1_800_000_000,
        )


def test_cli_x402_quote(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(
        [
            "x402-quote",
            "--wallet",
            MERCHANT_WALLET,
            "--tier",
            "solo_vendor",
            "--network",
            "base",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "PAYMENT-REQUIRED" in out
    assert MERCHANT_WALLET in out
