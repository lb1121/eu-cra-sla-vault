import {
  DEFAULT_SUPPORT_EMAIL,
  DEFAULT_X402_WALLET,
  jsonResponse,
  optionsResponse,
} from "./_crypto.js";

const TIER_CONFIG = {
  solo_vendor: {
    price_usd: 29,
    billing: "monthly",
    creemEnv: "CREEM_PRODUCT_SOLO",
    waffoEnv: "WAFFO_PRODUCT_SOLO",
    label: "CRA SLA Vault — Solo Vendor ($29/mo)",
  },
  team_compliance: {
    price_usd: 69,
    billing: "monthly",
    creemEnv: "CREEM_PRODUCT_TEAM",
    waffoEnv: "WAFFO_PRODUCT_TEAM",
    label: "CRA SLA Vault — Team Compliance ($69/mo)",
  },
  cu_shield_pro: {
    price_usd: 39,
    billing: "one_time",
    creemEnv: "CREEM_PRODUCT_CU_PRO",
    waffoEnv: "WAFFO_PRODUCT_CU_PRO",
    label: "CU Screen Shield — Pro Solo ($39 one-time)",
  },
  cu_shield_team: {
    price_usd: 29,
    billing: "monthly",
    creemEnv: "CREEM_PRODUCT_CU_TEAM",
    waffoEnv: "WAFFO_PRODUCT_CU_TEAM",
    label: "CU Screen Shield — Team Compliance Pack ($29/mo)",
  },
};

function buildCheckoutUrl(baseUrl, params) {
  const url = new URL(baseUrl);
  for (const [k, v] of Object.entries(params)) {
    if (v) url.searchParams.set(k, v);
  }
  return url.toString();
}

function resolveCheckout(tier, email, env) {
  const spec = TIER_CONFIG[tier];
  if (!spec) {
    return jsonResponse(
      { error: `Unsupported tier: ${tier}`, allowed_tiers: Object.keys(TIER_CONFIG) },
      400,
    );
  }

  const supportEmail = env.SUPPORT_EMAIL || DEFAULT_SUPPORT_EMAIL;
  const x402Wallet = env.X402_RECIPIENT_WALLET || DEFAULT_X402_WALLET;
  const refundNotice =
    "14-day unconditional full refund guarantee and one-click cancel-anytime subscription terms apply.";

  const creemBase = env.CREEM_CHECKOUT_URL;
  const creemProduct = env[spec.creemEnv];
  if (creemBase && creemProduct) {
    return jsonResponse({
      status: "ready",
      provider: "creem",
      failover_used: false,
      tier,
      price_usd: spec.price_usd,
      billing: spec.billing,
      checkout_url: buildCheckoutUrl(creemBase, {
        product_id: creemProduct,
        email,
        tier,
      }),
      x402_supported: true,
      x402_wallet: x402Wallet,
      x402_quote_url: `/api/x402/quote?tier=${encodeURIComponent(tier)}`,
      support_email: supportEmail,
      refund_policy_notice: refundNotice,
    });
  }

  const waffoBase = env.WAFFO_CHECKOUT_URL;
  const waffoProduct = env[spec.waffoEnv];
  if (waffoBase && waffoProduct) {
    return jsonResponse({
      status: "ready",
      provider: "waffo_pancake",
      failover_used: true,
      tier,
      price_usd: spec.price_usd,
      billing: spec.billing,
      checkout_url: buildCheckoutUrl(waffoBase, {
        item: waffoProduct,
        customer_email: email,
        tier,
      }),
      x402_supported: true,
      x402_wallet: x402Wallet,
      x402_quote_url: `/api/x402/quote?tier=${encodeURIComponent(tier)}`,
      support_email: supportEmail,
      refund_policy_notice: refundNotice,
    });
  }

  return jsonResponse({
    status: "onboarding_pending",
    provider: "creem",
    tier,
    label: spec.label,
    price_usd: spec.price_usd,
    billing: spec.billing,
    support_email: supportEmail,
    x402_supported: true,
    x402_wallet: x402Wallet,
    x402_quote_url: `/api/x402/quote?tier=${encodeURIComponent(tier)}`,
    message:
      "Live MoR card checkout is finalizing merchant onboarding. Use instant x402 USDC settlement on Base/Polygon or email support for priority onboarding.",
    refund_policy_notice: refundNotice,
  });
}

export async function onRequestOptions() {
  return optionsResponse();
}

export async function onRequestGet({ request, env = {} }) {
  const url = new URL(request.url);
  const tier = (url.searchParams.get("tier") || "").trim();
  const email = (url.searchParams.get("email") || "").trim();
  return resolveCheckout(tier, email, env);
}

export async function onRequestPost({ request, env = {} }) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON request body" }, 400);
  }
  const tier = String(payload?.tier || "").trim();
  const email = String(payload?.email || "").trim();
  return resolveCheckout(tier, email, env);
}
