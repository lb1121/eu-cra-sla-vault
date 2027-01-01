import {
  DEFAULT_X402_WALLET,
  encodeBase64,
  jsonResponse,
  optionsResponse,
} from "../_crypto.js";

const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const USDC_POLYGON = "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359";

const X402_QUOTES = {
  cra_scan: {
    usd: 0.25,
    atomic: "250000",
    resource: "/api/vault/sbom",
    description: "EU CRA Article 14 on-demand SBOM/KEV scan & SRP dossier quote (USDC)",
  },
  solo_vendor: {
    usd: 29,
    atomic: "29000000",
    resource: "/api/entitlement/solo_vendor",
    description: "EU CRA SLA Vault solo_vendor 30-day Agent entitlement (USDC)",
  },
  team_compliance: {
    usd: 69,
    atomic: "69000000",
    resource: "/api/entitlement/team_compliance",
    description: "EU CRA SLA Vault team_compliance 30-day Agent entitlement (USDC)",
  },
  cu_shield_pro: {
    usd: 39,
    atomic: "39000000",
    resource: "/api/entitlement/cu_shield_pro",
    description: "CU Screen Shield Pro Solo compliance policy pack (USDC)",
  },
  cu_shield_team: {
    usd: 29,
    atomic: "29000000",
    resource: "/api/entitlement/cu_shield_team",
    description: "CU Screen Shield Team 30-day compliance pack (USDC)",
  },
};

export async function onRequestOptions() {
  return optionsResponse();
}

export async function onRequestGet({ request, env = {} }) {
  const url = new URL(request.url);
  const tier = (url.searchParams.get("tier") || "cra_scan").trim();
  const quote = X402_QUOTES[tier];
  if (!quote) {
    return jsonResponse(
      { error: `Unknown x402 tier: ${tier}`, allowed_tiers: Object.keys(X402_QUOTES) },
      400,
    );
  }

  const payTo = env.X402_RECIPIENT_WALLET || DEFAULT_X402_WALLET;
  const facilitator = env.X402_FACILITATOR_URL || "/api/x402/facilitator";
  const requirement = {
    x402Version: 1,
    tier,
    priceUsd: quote.usd,
    accepts: [
      {
        scheme: "exact",
        network: "base",
        asset: "USDC",
        assetContract: USDC_BASE,
        maxAmountRequired: quote.atomic,
        payTo,
        resource: quote.resource,
        description: quote.description,
        maxTimeoutSeconds: 300,
        facilitator,
      },
      {
        scheme: "exact",
        network: "polygon",
        asset: "USDC",
        assetContract: USDC_POLYGON,
        maxAmountRequired: quote.atomic,
        payTo,
        resource: quote.resource,
        description: quote.description,
        maxTimeoutSeconds: 300,
        facilitator,
      },
    ],
  };

  const encoded = encodeBase64(JSON.stringify(requirement));
  return jsonResponse(requirement, 402, {
    "PAYMENT-REQUIRED": encoded,
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED",
    "Cache-Control": "no-store",
  });
}
