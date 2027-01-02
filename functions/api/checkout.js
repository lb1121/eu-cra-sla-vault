import {
  DEFAULT_SUPPORT_EMAIL,
  DEFAULT_X402_WALLET,
  jsonResponse,
  optionsResponse,
} from "./_crypto.js";

const DEMO_PLACEHOLDER_EMAIL = "psirt@acme-embedded.de";

const TIER_CONFIG = {
  solo_vendor: {
    price_usd: 29,
    billing: "monthly",
    creemEnv: "CREEM_PRODUCT_SOLO",
    waffoEnv: "WAFFO_PRODUCT_SOLO",
    successPath: "/",
    label: "CRA SLA Vault — Solo Vendor ($29/mo)",
  },
  team_compliance: {
    price_usd: 69,
    billing: "monthly",
    creemEnv: "CREEM_PRODUCT_TEAM",
    waffoEnv: "WAFFO_PRODUCT_TEAM",
    successPath: "/",
    label: "CRA SLA Vault — Team Compliance ($69/mo)",
  },
  cu_shield_pro: {
    price_usd: 39,
    billing: "one_time",
    creemEnv: "CREEM_PRODUCT_CU_PRO",
    waffoEnv: "WAFFO_PRODUCT_CU_PRO",
    successPath: "/cu-screen-shield.html",
    label: "CU Screen Shield — Pro Solo ($39 one-time)",
  },
  cu_shield_team: {
    price_usd: 29,
    billing: "monthly",
    creemEnv: "CREEM_PRODUCT_CU_TEAM",
    waffoEnv: "WAFFO_PRODUCT_CU_TEAM",
    successPath: "/cu-screen-shield.html",
    label: "CU Screen Shield — Team Compliance Pack ($29/mo)",
  },
};

function sanitizeEmail(raw) {
  const clean = String(raw || "").trim();
  if (!clean || clean.toLowerCase() === DEMO_PLACEHOLDER_EMAIL) {
    return "";
  }
  return clean;
}

function buildCheckoutUrl(baseUrl, params) {
  const trimmed = String(baseUrl || "").replace(/\/+$/, "");
  if (trimmed.endsWith("/product") && params.product_id) {
    return `${trimmed}/${encodeURIComponent(params.product_id)}`;
  }
  const url = new URL(baseUrl);
  for (const [k, v] of Object.entries(params)) {
    if (v) url.searchParams.set(k, v);
  }
  return url.toString();
}

async function createCreemApiCheckout(productId, tier, cleanEmail, spec, env) {
  const apiKey = String(env.CREEM_API_KEY || "").trim();
  if (!apiKey || !productId) return null;

  const apiBase = apiKey.startsWith("creem_test_")
    ? "https://test-api.creem.io"
    : "https://api.creem.io";
  const domain = String(env.MERCHANT_DOMAIN || "shieldlab.top").trim();
  const successUrl = `https://${domain}${spec.successPath}?checkout=success&tier=${encodeURIComponent(tier)}`;

  const body = {
    product_id: productId,
    success_url: successUrl,
    metadata: { tier },
  };
  if (cleanEmail && cleanEmail.includes("@")) {
    body.customer = { email: cleanEmail };
  }

  try {
    const res = await fetch(`${apiBase}/v1/checkouts`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
      },
      body: JSON.stringify(body),
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data.checkout_url || data.checkoutUrl || null;
  } catch {
    return null;
  }
}

async function resolveCheckout(tier, email, env) {
  const spec = TIER_CONFIG[tier];
  if (!spec) {
    return jsonResponse(
      { error: `Unsupported tier: ${tier}`, allowed_tiers: Object.keys(TIER_CONFIG) },
      400,
    );
  }

  const cleanEmail = sanitizeEmail(email);
  const supportEmail = env.SUPPORT_EMAIL || DEFAULT_SUPPORT_EMAIL;
  const x402Wallet = env.X402_RECIPIENT_WALLET || DEFAULT_X402_WALLET;
  const refundNotice =
    "14-day unconditional full refund guarantee and one-click cancel-anytime subscription terms apply.";

  const creemBase = env.CREEM_CHECKOUT_URL;
  const creemProduct = env[spec.creemEnv];

  if (env.CREEM_API_KEY && creemProduct) {
    const sessionUrl = await createCreemApiCheckout(creemProduct, tier, cleanEmail, spec, env);
    if (sessionUrl) {
      return jsonResponse({
        status: "ready",
        provider: "creem",
        failover_used: false,
        tier,
        price_usd: spec.price_usd,
        billing: spec.billing,
        checkout_url: sessionUrl,
        x402_supported: true,
        x402_wallet: x402Wallet,
        x402_quote_url: `/api/x402/quote?tier=${encodeURIComponent(tier)}`,
        support_email: supportEmail,
        refund_policy_notice: refundNotice,
      });
    }
  }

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
        email: cleanEmail,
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
  const waffoProduct = String(env[spec.waffoEnv] || "").trim();
  const waffoDirectUrl = waffoProduct.includes("://")
    ? buildCheckoutUrl(waffoProduct, { buyerEmail: cleanEmail, tier })
    : waffoBase && waffoProduct
      ? buildCheckoutUrl(waffoBase, { product_id: waffoProduct, buyerEmail: cleanEmail, tier })
      : "";
  if (waffoDirectUrl) {
    return jsonResponse({
      status: "ready",
      provider: "waffo_pancake",
      failover_used: true,
      tier,
      price_usd: spec.price_usd,
      billing: spec.billing,
      checkout_url: waffoDirectUrl,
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
