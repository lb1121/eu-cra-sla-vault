"""Provider-agnostic Dual-MoR entitlement & webhook adapter (Creem.io + Waffo Pancake)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from urllib.parse import urlencode

CREEM_5X5_KEY_RE = re.compile(r"^[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}$")


class MorProvider(str, Enum):
    CREEM = "creem"
    WAFFO_PANCAKE = "waffo_pancake"
    X402_AGENT = "x402_agent"


class PlanTier(str, Enum):
    FREE_ACTION = "free_action"
    SOLO_VENDOR = "solo_vendor"
    TEAM_COMPLIANCE = "team_compliance"


@dataclass(frozen=True)
class PlanSpec:
    tier: PlanTier
    monthly_usd: float
    max_monitored_products: int
    continuous_kev_watch: bool
    immutable_sla_vault: bool
    enisa_srp_export: bool
    refund_window_days: int = 14


PLAN_CATALOG: dict[PlanTier, PlanSpec] = {
    PlanTier.FREE_ACTION: PlanSpec(
        tier=PlanTier.FREE_ACTION,
        monthly_usd=0.0,
        max_monitored_products=1,
        continuous_kev_watch=False,
        immutable_sla_vault=False,
        enisa_srp_export=False,
    ),
    PlanTier.SOLO_VENDOR: PlanSpec(
        tier=PlanTier.SOLO_VENDOR,
        monthly_usd=29.0,
        max_monitored_products=3,
        continuous_kev_watch=True,
        immutable_sla_vault=True,
        enisa_srp_export=True,
    ),
    PlanTier.TEAM_COMPLIANCE: PlanSpec(
        tier=PlanTier.TEAM_COMPLIANCE,
        monthly_usd=69.0,
        max_monitored_products=15,
        continuous_kev_watch=True,
        immutable_sla_vault=True,
        enisa_srp_export=True,
    ),
}


@dataclass(frozen=True)
class CheckoutSessionSpec:
    provider: MorProvider
    tier: PlanTier
    endpoint_or_path: str
    query_params: dict[str, str]
    failover_used: bool
    refund_policy_notice: str

    @property
    def target_uri(self) -> str:
        qs = urlencode(self.query_params)
        sep = "&" if "?" in self.endpoint_or_path else "?"
        return f"{self.endpoint_or_path}{sep}{qs}" if qs else self.endpoint_or_path


@dataclass(frozen=True)
class EntitlementGrant:
    customer_email: str
    tier: PlanTier
    provider: MorProvider
    external_subscription_id: str
    expires_epoch: int
    creem_license_key: str | None = None

    def is_active_at(self, now_epoch: int | None = None) -> bool:
        ts = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
        return ts <= self.expires_epoch

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["tier"] = self.tier.value
        data["provider"] = self.provider.value
        return data


def validate_creem_license_key_format(key: str) -> bool:
    """Validate Creem.io native 5x5 uppercase alphanumeric license key format."""
    return bool(CREEM_5X5_KEY_RE.match(key.strip().upper()))


def build_dual_mor_checkout_session(
    *,
    tier: PlanTier,
    customer_email: str,
    creem_product_id: str,
    waffo_product_id: str,
    creem_healthy: bool = True,
    creem_endpoint: str | None = None,
    waffo_endpoint: str | None = None,
    return_path: str = "/billing/success",
) -> CheckoutSessionSpec:
    """Route checkout session parameters to Creem.io primary rail, failing over to Waffo Pancake."""
    if tier == PlanTier.FREE_ACTION:
        raise ValueError("FREE_ACTION tier does not require paid MoR checkout")

    notice = "14-day unconditional full refund and one-click cancel-anytime subscription terms apply."
    primary_ep = creem_endpoint or os.environ.get("CREEM_CHECKOUT_ENDPOINT", "/api/checkout/creem")
    backup_ep = waffo_endpoint or os.environ.get("WAFFO_CHECKOUT_ENDPOINT", "/api/checkout/waffo")

    if creem_healthy:
        return CheckoutSessionSpec(
            provider=MorProvider.CREEM,
            tier=tier,
            endpoint_or_path=primary_ep,
            query_params={
                "product_id": creem_product_id,
                "email": customer_email.strip(),
                "return_path": return_path,
            },
            failover_used=False,
            refund_policy_notice=notice,
        )

    return CheckoutSessionSpec(
        provider=MorProvider.WAFFO_PANCAKE,
        tier=tier,
        endpoint_or_path=backup_ep,
        query_params={
            "item": waffo_product_id,
            "customer_email": customer_email.strip(),
            "return_path": return_path,
        },
        failover_used=True,
        refund_policy_notice=notice,
    )


def verify_webhook_hmac(raw_body: bytes, signature_hex: str, webhook_secret: str) -> bool:
    """Constant-time HMAC-SHA256 verification for Creem.io and Waffo Pancake webhooks."""
    if not signature_hex or not webhook_secret:
        return False
    cleaned_sig = signature_hex.strip().lower()
    if cleaned_sig.startswith("sha256="):
        cleaned_sig = cleaned_sig.split("=", 1)[1]
    expected = hmac.new(webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, cleaned_sig)


def normalize_webhook_entitlement(
    provider: MorProvider,
    payload: dict[str, Any],
) -> EntitlementGrant:
    """Normalize Creem.io or Waffo Pancake subscription webhook payloads into an EntitlementGrant."""
    if provider == MorProvider.CREEM:
        obj = payload.get("object", payload)
        email = str(obj.get("customer_email") or obj.get("customer", {}).get("email", "")).strip()
        tier_raw = str(obj.get("metadata", {}).get("tier", PlanTier.SOLO_VENDOR.value))
        sub_id = str(obj.get("subscription_id") or obj.get("id", "")).strip()
        expires = int(obj.get("current_period_end_epoch", 0))
        license_key = obj.get("license_key")
    elif provider == MorProvider.WAFFO_PANCAKE:
        data = payload.get("data", payload)
        email = str(data.get("buyer_email") or data.get("email", "")).strip()
        tier_raw = str(data.get("custom_fields", {}).get("tier", PlanTier.SOLO_VENDOR.value))
        sub_id = str(data.get("order_id") or data.get("subscription_id", "")).strip()
        expires = int(data.get("period_end_unix", 0))
        license_key = None
    else:
        raise ValueError(f"Unsupported MoR provider: {provider!r}")

    if not email or not sub_id or expires <= 0:
        raise ValueError("Webhook payload missing required customer_email, subscription_id, or expiry")

    tier = PlanTier(tier_raw)
    if license_key is not None and not validate_creem_license_key_format(str(license_key)):
        raise ValueError(f"Invalid Creem 5x5 license key format: {license_key!r}")

    return EntitlementGrant(
        customer_email=email,
        tier=tier,
        provider=provider,
        external_subscription_id=sub_id,
        expires_epoch=expires,
        creem_license_key=str(license_key).upper() if license_key else None,
    )


def issue_offline_entitlement_token(grant: EntitlementGrant, signing_secret: str) -> str:
    """Issue a compact HMAC-SHA256 signed token usable by offline CI/CLI runners."""
    body_bytes = json.dumps(grant.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    body_b64 = base64.urlsafe_b64encode(body_bytes).decode("ascii").rstrip("=")
    sig = hmac.new(signing_secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"crav1.{body_b64}.{sig}"


def verify_offline_entitlement_token(
    token: str,
    signing_secret: str,
    now_epoch: int | None = None,
) -> EntitlementGrant:
    """Verify an offline `crav1.<payload>.<sig>` entitlement token without network calls."""
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != "crav1":
        raise ValueError("Malformed CRA entitlement token header")
    _, body_b64, sig_hex = parts
    expected = hmac.new(signing_secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig_hex.lower()):
        raise ValueError("Invalid CRA entitlement token signature")

    padding = "=" * (-len(body_b64) % 4)
    raw = base64.urlsafe_b64decode((body_b64 + padding).encode("ascii"))
    obj = json.loads(raw.decode("utf-8"))
    grant = EntitlementGrant(
        customer_email=obj["customer_email"],
        tier=PlanTier(obj["tier"]),
        provider=MorProvider(obj["provider"]),
        external_subscription_id=obj["external_subscription_id"],
        expires_epoch=int(obj["expires_epoch"]),
        creem_license_key=obj.get("creem_license_key"),
    )
    if not grant.is_active_at(now_epoch):
        raise ValueError("CRA entitlement token has expired")
    return grant
