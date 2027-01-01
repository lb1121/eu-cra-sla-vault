import {
  issueCuShieldLicenseToken,
  issueEntitlementToken,
  jsonResponse,
  optionsResponse,
  verifyHmacHex,
} from "../_crypto.js";

const CREEM_5X5_RE = /^[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}$/;

function normalizeProvider(raw) {
  const lower = String(raw || "").trim().toLowerCase();
  if (lower === "creem") return "creem";
  if (lower === "waffo" || lower === "waffo_pancake") return "waffo_pancake";
  return "";
}

function parseGrant(provider, payload) {
  if (provider === "creem") {
    const obj = payload?.object || payload || {};
    const email = String(obj.customer_email || obj.customer?.email || "").trim();
    const subId = String(obj.subscription_id || obj.id || "").trim();
    const expires = Number(obj.current_period_end_epoch || 0);
    const tier = String(obj.metadata?.tier || "solo_vendor").trim();
    const licenseKey = obj.license_key ? String(obj.license_key).trim().toUpperCase() : null;
    if (licenseKey && !CREEM_5X5_RE.test(licenseKey)) {
      throw new Error("Invalid Creem 5x5 license key format");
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
  return {
    external_subscription_id: String(data.order_id || data.subscription_id || "").trim(),
    customer_email: String(data.buyer_email || data.email || "").trim(),
    tier: String(data.custom_fields?.tier || "solo_vendor").trim(),
    provider,
    creem_license_key: null,
    expires_epoch: Number(data.period_end_unix || 0),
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

  const secret =
    provider === "creem" ? env.CREEM_WEBHOOK_SECRET : env.WAFFO_WEBHOOK_SECRET;
  if (!secret) {
    return jsonResponse({ error: `${provider} webhook secret not configured` }, 503);
  }

  const rawBody = await request.text();
  const signature =
    request.headers.get("x-creem-signature") ||
    request.headers.get("creem-signature") ||
    request.headers.get("x-waffo-signature") ||
    request.headers.get("x-webhook-signature") ||
    "";

  const valid = await verifyHmacHex(secret, rawBody, signature);
  if (!valid) {
    return jsonResponse({ error: "Invalid webhook HMAC signature" }, 401);
  }

  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ error: "Invalid JSON webhook payload" }, 400);
  }

  let grant;
  try {
    grant = parseGrant(provider, payload);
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
