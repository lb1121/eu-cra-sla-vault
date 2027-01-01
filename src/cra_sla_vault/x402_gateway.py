"""x402 (HTTP 402 Payment Required) AI Agent auto-payment gateway for EU CRA SLA Vault.

Enables autonomous AI Agents to pay per-scan USDC micro-payments or 30-day Solo/Team
entitlements directly to a self-custody EVM 0x wallet on Base or Polygon without bank
accounts, user registration, or interactive checkout.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

from .billing_adapter import (
    PLAN_CATALOG,
    EntitlementGrant,
    MorProvider,
    PlanTier,
    issue_offline_entitlement_token,
)

EVM_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
TX_HASH_RE = re.compile(r"^0x[a-fA-F0-9]{64}$")
USDC_DECIMALS = 6
DEFAULT_SCAN_PRICE_USDC_ATOMIC = 250_000  # $0.25 USDC per on-demand CRA SBOM+SRP scan


class X402Network(str, Enum):
    BASE = "base"
    BASE_SEPOLIA = "base-sepolia"
    POLYGON = "polygon"


# Canonical USDC contract addresses per supported network
USDC_ASSET_CONTRACTS: dict[X402Network, str] = {
    X402Network.BASE: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    X402Network.BASE_SEPOLIA: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    X402Network.POLYGON: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
}


@dataclass(frozen=True)
class X402PaymentRequirement:
    scheme: str
    network: X402Network
    asset: str
    asset_contract: str
    amount_atomic: int
    recipient: str
    resource: str
    description: str
    max_timeout_seconds: int
    facilitator_endpoint: str

    def to_protocol_dict(self) -> dict[str, Any]:
        return {
            "x402Version": 1,
            "accepts": [
                {
                    "scheme": self.scheme,
                    "network": self.network.value,
                    "asset": self.asset,
                    "assetContract": self.asset_contract,
                    "maxAmountRequired": str(self.amount_atomic),
                    "payTo": self.recipient,
                    "resource": self.resource,
                    "description": self.description,
                    "maxTimeoutSeconds": self.max_timeout_seconds,
                    "facilitator": self.facilitator_endpoint,
                }
            ],
        }


@dataclass(frozen=True)
class X402PaymentProof:
    scheme: str
    network: X402Network
    payer: str
    recipient: str
    asset_contract: str
    amount_atomic: int
    valid_until_epoch: int
    nonce: str
    signature: str
    settlement_tx_hash: str | None = None


@dataclass(frozen=True)
class X402SettlementResult:
    settled: bool
    network: X402Network
    payer: str
    amount_atomic: int
    settlement_ref: str
    payment_response_header: str
    entitlement_token: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["network"] = self.network.value
        return data


def validate_evm_address(address: str) -> str:
    cleaned = address.strip()
    if not EVM_ADDRESS_RE.match(cleaned):
        raise ValueError(f"Invalid EVM 0x wallet address: {address!r}")
    return cleaned


def usd_to_usdc_atomic(usd_amount: float) -> int:
    if usd_amount <= 0:
        raise ValueError("USD amount must be positive")
    return int(round(usd_amount * (10**USDC_DECIMALS)))


def build_x402_requirement(
    *,
    recipient_wallet: str,
    resource: str,
    tier: PlanTier | None = None,
    amount_atomic: int | None = None,
    network: X402Network = X402Network.BASE,
    description: str | None = None,
    max_timeout_seconds: int = 300,
    facilitator_endpoint: str | None = None,
) -> X402PaymentRequirement:
    """Create a standard x402 HTTP 402 Payment Required quote for a tier or per-scan call."""
    recipient = validate_evm_address(recipient_wallet)
    if amount_atomic is None:
        if tier is not None and tier != PlanTier.FREE_ACTION:
            spec = PLAN_CATALOG[tier]
            amount_atomic = usd_to_usdc_atomic(spec.monthly_usd)
            desc = description or f"EU CRA SLA Vault {tier.value} 30-day Agent entitlement (USDC)"
        else:
            amount_atomic = DEFAULT_SCAN_PRICE_USDC_ATOMIC
            desc = description or "EU CRA Article 14 on-demand SBOM/KEV scan & SRP dossier export"
    else:
        if amount_atomic <= 0:
            raise ValueError("amount_atomic must be > 0")
        desc = description or f"EU CRA SLA Vault x402 payment for {resource}"

    facilitator = facilitator_endpoint or os.environ.get(
        "X402_FACILITATOR_URL", "/api/x402/facilitator"
    )
    return X402PaymentRequirement(
        scheme="exact",
        network=network,
        asset="USDC",
        asset_contract=USDC_ASSET_CONTRACTS[network],
        amount_atomic=amount_atomic,
        recipient=recipient,
        resource=resource,
        description=desc,
        max_timeout_seconds=max_timeout_seconds,
        facilitator_endpoint=facilitator,
    )


def encode_payment_required_header(requirement: X402PaymentRequirement) -> str:
    """Encode an X402PaymentRequirement into a Base64 `PAYMENT-REQUIRED` HTTP header."""
    raw = json.dumps(
        requirement.to_protocol_dict(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def decode_payment_required_header(header_value: str) -> dict[str, Any]:
    raw = base64.b64decode(header_value.strip().encode("ascii"))
    obj = json.loads(raw.decode("utf-8"))
    if obj.get("x402Version") != 1 or not obj.get("accepts"):
        raise ValueError("Invalid x402 PAYMENT-REQUIRED payload")
    return obj


def encode_payment_signature_header(proof: X402PaymentProof) -> str:
    payload = {
        "x402Version": 1,
        "scheme": proof.scheme,
        "network": proof.network.value,
        "payer": proof.payer,
        "recipient": proof.recipient,
        "assetContract": proof.asset_contract,
        "amountAtomic": str(proof.amount_atomic),
        "validUntilEpoch": proof.valid_until_epoch,
        "nonce": proof.nonce,
        "signature": proof.signature,
    }
    if proof.settlement_tx_hash:
        payload["settlementTxHash"] = proof.settlement_tx_hash
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def decode_payment_signature_header(header_value: str) -> X402PaymentProof:
    raw = base64.b64decode(header_value.strip().encode("ascii"))
    obj = json.loads(raw.decode("utf-8"))
    return X402PaymentProof(
        scheme=str(obj["scheme"]),
        network=X402Network(obj["network"]),
        payer=validate_evm_address(str(obj["payer"])),
        recipient=validate_evm_address(str(obj["recipient"])),
        asset_contract=validate_evm_address(str(obj["assetContract"])),
        amount_atomic=int(obj["amountAtomic"]),
        valid_until_epoch=int(obj["validUntilEpoch"]),
        nonce=str(obj["nonce"]),
        signature=str(obj["signature"]),
        settlement_tx_hash=obj.get("settlementTxHash"),
    )


def verify_and_settle_x402_payment(
    *,
    payment_signature_header: str,
    requirement: X402PaymentRequirement,
    facilitator_verifier: Callable[[X402PaymentProof, X402PaymentRequirement], tuple[bool, str]],
    signing_secret: str | None = None,
    grant_tier: PlanTier | None = None,
    now_epoch: int | None = None,
) -> X402SettlementResult:
    """Verify an AI Agent's `PAYMENT-SIGNATURE` header and optionally issue an offline token."""
    proof = decode_payment_signature_header(payment_signature_header)
    ts = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch

    if proof.scheme != requirement.scheme:
        raise ValueError(f"Unsupported x402 scheme: {proof.scheme!r}")
    if proof.network != requirement.network:
        raise ValueError(
            f"x402 network mismatch: expected {requirement.network.value}, got {proof.network.value}"
        )
    if proof.recipient.lower() != requirement.recipient.lower():
        raise ValueError("x402 recipient wallet mismatch")
    if proof.asset_contract.lower() != requirement.asset_contract.lower():
        raise ValueError("x402 USDC asset contract mismatch")
    if proof.amount_atomic < requirement.amount_atomic:
        raise ValueError(
            f"Insufficient x402 USDC payment: required {requirement.amount_atomic}, got {proof.amount_atomic}"
        )
    if proof.valid_until_epoch < ts:
        raise ValueError("x402 payment authorization has expired")
    if not proof.signature.strip() or not proof.nonce.strip():
        raise ValueError("x402 payment proof missing signature or nonce")

    ok, settlement_ref = facilitator_verifier(proof, requirement)
    if not ok or not settlement_ref:
        raise ValueError(f"x402 facilitator rejected payment: {settlement_ref or 'unverified'}")

    token: str | None = None
    if signing_secret and grant_tier and grant_tier != PlanTier.FREE_ACTION:
        grant = EntitlementGrant(
            customer_email=f"agent+{proof.payer.lower()}@x402.local",
            tier=grant_tier,
            provider=MorProvider.X402_AGENT,
            external_subscription_id=f"x402:{proof.network.value}:{settlement_ref}",
            expires_epoch=ts + 30 * 86400,
        )
        token = issue_offline_entitlement_token(grant, signing_secret)

    response_payload = {
        "x402Version": 1,
        "settled": True,
        "network": proof.network.value,
        "payer": proof.payer,
        "amountAtomic": str(proof.amount_atomic),
        "settlementRef": settlement_ref,
    }
    response_hdr = base64.b64encode(
        json.dumps(response_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")

    return X402SettlementResult(
        settled=True,
        network=proof.network,
        payer=proof.payer,
        amount_atomic=proof.amount_atomic,
        settlement_ref=settlement_ref,
        payment_response_header=response_hdr,
        entitlement_token=token,
    )
