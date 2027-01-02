import {
  issueCuShieldLicenseToken,
  issueEntitlementToken,
  jsonResponse,
  optionsResponse,
  verifyHmacHex,
  verifyWaffoRsaSignature,
} from "../_crypto.js";

const CREEM_5X5_RE = /^[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}$/;

const REVOKE_EVENTS = new Set([
  "subscription.expired",
  "subscription.paused",
  "refund.created",
]);

const ACK_ONLY_EVENTS = new Set([
  "subscription.canceled",
  "subscription.scheduled_cancel",
  "subscription.past_due",
  "subscription.unpaid",
  "subscription.update",
  "dispute.created",
]);

function normalizeProvider(raw) {
  const lower = String(raw || "").trim().toLowerCase();
  if (lower === "creem") return "creem";
  if (lower === "waffo" || lower === "waffo_pancake") return "waffo_pancake";
  return "";
}

function inferTierFromProduct(obj, env) {
  const prodId = String(
    obj?.product?.id || obj?.product_id || obj?.order?.product || "",
  ).trim();
  if (!prodId) return "";
  if (prodId === env.CREEM_PRODUCT_SOLO) return "solo_vendor";
  if (prodId === env.CREEM_PRODUCT_TEAM) return "team_compliance";
  if (prodId === env.CREEM_PRODUCT_CU_PRO) return "cu_shield_pro";
  if (prodId === env.CREEM_PRODUCT_CU_TEAM) return "cu_shield_team";
  return "";
}

function resolveCreemExpiry(obj, eventType, tier) {
  const directEpoch = Number(
    obj.current_period_end_epoch || obj.subscription?.current_period_end_epoch || 0,
  );
  if (directEpoch > 0) return directEpoch;

  const isoStr =
    obj.current_period_end_date ||
    obj.subscription?.current_period_end_date ||
    obj.currentPeriodEndDate ||
    obj.subscription?.currentPeriodEndDate ||
    obj.period_end ||
    "";
  if (isoStr) {
    const parsedMs = Date.parse(String(isoStr));
    if (!Number.isNaN(parsedMs) && parsedMs > 0) {
      return Math.floor(parsedMs / 1000);
    }
  }

  if (eventType) {
    const nowSec = Math.floor(Date.now() / 1000);
    const isOneTime =
      tier === "cu_shield_pro" ||
      String(obj.order?.type || obj.product?.billing_type || "").toLowerCase() === "onetime";
    return nowSec + (isOneTime ? 3650 * 86400 : 32 * 86400);
  }

  return 0;
}

function parseGrant(provider, payload, env = {}) {
  if (provider === "creem") {
    const eventType = String(payload?.eventType || payload?.event_type || "").trim();
    const obj = payload?.object || payload || {};
    const email = String(
      obj.customer_email || obj.customer?.email || obj.order?.customer_email || "",
    ).trim();
    const subId = String(
      obj.subscription?.id || obj.subscription_id || obj.order?.id || obj.id || "",
    ).trim();
    const tier = String(
      obj.metadata?.tier ||
        obj.subscription?.metadata?.tier ||
        obj.order?.metadata?.tier ||
        inferTierFromProduct(obj, env) ||
        "solo_vendor",
    ).trim();
    const expires = resolveCreemExpiry(obj, eventType, tier);

    let licenseKey = null;
    if (obj.license_key) {
      const candidate = String(obj.license_key).trim().toUpperCase();
      if (!CREEM_5X5_RE.test(candidate)) {
        throw new Error("Invalid Creem 5x5 license key format");
      }
      licenseKey = candidate;
    } else if (obj.license?.key) {
      licenseKey = String(obj.license.key).trim();
    } else if (Array.isArray(obj.licenses) && obj.licenses[0]?.key) {
      licenseKey = String(obj.licenses[0].key).trim();
    }

    return {
      external_subscription_id: subId,
      customer_email: email,
      tier,
      provider,
      creem_license_key: licenseKey,
      expires_epoch: expires,
    };
  }

  const data = payload?.data || payload || {};
  const waffoEvent = String(payload?.eventType || payload?.event_type || "").trim();
  const prodName = String(data.productName || "").toLowerCase();
  const inferredWaffoTier =
    data.orderMetadata?.tier ||
    data.productMetadata?.tier ||
    data.custom_fields?.tier ||
    (prodName.includes("cu screen") && prodName.includes("team")
      ? "cu_shield_team"
      : prodName.includes("cu screen")
        ? "cu_shield_pro"
        : prodName.includes("team")
          ? "team_compliance"
          : "solo_vendor");
  const tierVal = String(inferredWaffoTier).trim();
  let expEpoch = Number(data.period_end_unix || 0);
  if (!expEpoch && data.currentPeriodEnd) {
    const ms = Date.parse(String(data.currentPeriodEnd));
    if (!Number.isNaN(ms) && ms > 0) expEpoch = Math.floor(ms / 1000) + 86400;
  }
  if (!expEpoch && waffoEvent) {
    const nowSec = Math.floor(Date.now() / 1000);
    expEpoch = nowSec + (tierVal === "cu_shield_pro" || waffoEvent === "order.completed" ? 3650 * 86400 : 32 * 86400);
  }
  return {
    external_subscription_id: String(data.orderId || data.order_id || data.subscription_id || payload?.id || "").trim(),
    customer_email: String(data.buyerEmail || data.buyer_email || data.email || "").trim(),
    tier: tierVal,
    provider,
    creem_license_key: null,
    expires_epoch: expEpoch,
  };
}

export async function onRequestOptions() {
  return optionsResponse();
}

export async function onRequestPost({ request, params = {}, env = {} }) {
  const provider = normalizeProvider(params.provider);
  if (!provider) {
    return jsonResponse({ error: "Unsupported webhook provider" }, 404);
  }

  const rawBody = await request.text();
  const signature =
    request.headers.get("x-creem-signature") ||
    request.headers.get("creem-signature") ||
    request.headers.get("x-waffo-signature") ||
    request.headers.get("x-webhook-signature") ||
    "";

  if (provider === "creem") {
    if (!env.CREEM_WEBHOOK_SECRET) {
      return jsonResponse({ error: "creem webhook secret not configured" }, 503);
    }
    const valid = await verifyHmacHex(env.CREEM_WEBHOOK_SECRET, rawBody, signature);
    if (!valid) {
      return jsonResponse({ error: "Invalid webhook HMAC signature" }, 401);
    }
  } else {
    const prodPem = env.WAFFO_WEBHOOK_PUBLIC_KEY || "";
    const testPem = env.WAFFO_TEST_WEBHOOK_PUBLIC_KEY || "";
    const legacyHmac = env.WAFFO_WEBHOOK_SECRET || "";
    if (!prodPem && !testPem && !legacyHmac) {
      return jsonResponse({ error: "waffo_pancake webhook key not configured" }, 503);
    }
    const isTestEnv = (request.headers.get("x-environment") || "").toLowerCase() === "test";
    const rsaOk =
      (isTestEnv && testPem && (await verifyWaffoRsaSignature(testPem, rawBody, signature))) ||
      (prodPem && (await verifyWaffoRsaSignature(prodPem, rawBody, signature))) ||
      (testPem && (await verifyWaffoRsaSignature(testPem, rawBody, signature)));
    const hmacOk = !rsaOk && legacyHmac && (await verifyHmacHex(legacyHmac, rawBody, signature));
    if (!rsaOk && !hmacOk) {
      return jsonResponse({ error: "Invalid Waffo webhook signature" }, 401);
    }
    if (isTestEnv) {
      return jsonResponse({ ok: true, provider, mode: "test", action: "test_event_verified" });
    }
  }

  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ error: "Invalid JSON webhook payload" }, 400);
  }

  const eventType = String(payload?.eventType || payload?.event_type || "").trim();
  if (provider === "waffo_pancake" && payload?.mode === "test") {
    return jsonResponse({ ok: true, provider, mode: "test", event_type: eventType, action: "test_event_verified" });
  }
  if (provider === "waffo_pancake" && eventType) {
    const waffoAckOnly = new Set([
      "subscription.payment_succeeded",
      "subscription.canceling",
      "subscription.uncanceled",
      "subscription.plan_change_scheduled",
      "subscription.plan_change_failed",
      "subscription.past_due",
      "checkout.completed",
      "checkout.expired",
      "refund.failed",
      "dispute.created",
      "dispute.updated",
      "dispute.message_received",
    ]);
    const waffoRevoke = new Set(["subscription.canceled", "refund.succeeded", "chargeback.filed"]);
    if (waffoAckOnly.has(eventType)) {
      return jsonResponse({ ok: true, provider, event_type: eventType, action: "acknowledged" });
    }
    if (waffoRevoke.has(eventType)) {
      const revokeId = String(payload?.data?.orderId || payload?.id || "").trim();
      if (env.CRA_VAULT_DB && revokeId) {
        await env.CRA_VAULT_DB.prepare(
          "UPDATE entitlements SET expires_epoch = 0 WHERE external_subscription_id = ?",
        ).bind(revokeId).run();
      }
      return jsonResponse({ ok: true, provider, event_type: eventType, action: "revoked" });
    }
  }
  if (provider === "creem" && eventType) {
    if (ACK_ONLY_EVENTS.has(eventType)) {
      return jsonResponse({ ok: true, provider, event_type: eventType, action: "acknowledged" });
    }
    if (REVOKE_EVENTS.has(eventType)) {
      const obj = payload?.object || {};
      const revokeId = String(
        obj.subscription?.id || obj.subscription_id || obj.order?.id || obj.id || "",
      ).trim();
      if (env.CRA_VAULT_DB && revokeId) {
        await env.CRA_VAULT_DB.prepare(
          "UPDATE entitlements SET expires_epoch = 0 WHERE external_subscription_id = ?",
        )
          .bind(revokeId)
          .run();
      }
      return jsonResponse({ ok: true, provider, event_type: eventType, action: "revoked" });
    }
  }

  let grant;
  try {
    grant = parseGrant(provider, payload, env);
  } catch (err) {
    return jsonResponse({ error: err instanceof Error ? err.message : String(err) }, 400);
  }

  if (!grant.customer_email || !grant.external_subscription_id || grant.expires_epoch <= 0) {
    return jsonResponse({ error: "Missing customer_email, subscription_id, or expiry" }, 400);
  }

  let persisted = false;
  if (env.CRA_VAULT_DB) {
    await env.CRA_VAULT_DB.prepare(
      `INSERT INTO entitlements
        (external_subscription_id, customer_email, tier, mor_provider, creem_license_key, expires_epoch, created_at_utc)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(external_subscription_id) DO UPDATE SET
         tier = excluded.tier,
         expires_epoch = excluded.expires_epoch,
         creem_license_key = excluded.creem_license_key`,
    )
      .bind(
        grant.external_subscription_id,
        grant.customer_email,
        grant.tier,
        grant.provider,
        grant.creem_license_key,
        grant.expires_epoch,
        new Date().toISOString(),
      )
      .run();
    persisted = true;
  }

  let entitlementToken = null;
  if (env.OFFLINE_TOKEN_SIGNING_SECRET) {
    entitlementToken = await issueEntitlementToken(grant, env.OFFLINE_TOKEN_SIGNING_SECRET);
  }

  let cuShieldLicenseToken = null;
  if (grant.tier.startsWith("cu_shield_") && env.CU_SHIELD_ED25519_PKCS8_HEX) {
    cuShieldLicenseToken = await issueCuShieldLicenseToken(
      grant,
      env.CU_SHIELD_ED25519_PKCS8_HEX,
    );
  }

  return jsonResponse({
    ok: true,
    persisted_to_d1: persisted,
    provider,
    external_subscription_id: grant.external_subscription_id,
    tier: grant.tier,
    entitlement_token: entitlementToken,
    cu_shield_license_token: cuShieldLicenseToken,
  });
}
