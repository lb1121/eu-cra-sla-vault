// Shared WebCrypto HMAC-SHA256 & CORS helpers for Cloudflare Pages Functions.

export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, PAYMENT-SIGNATURE",
};

export const DEFAULT_X402_WALLET = "0xB0337b1E52ee4e36f1514B5440889397544Bce1A";
export const DEFAULT_SUPPORT_EMAIL = "support@shieldlab.top";

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

export function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

export function optionsResponse() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function encodeBase64(str) {
  return bytesToBase64(ENCODER.encode(str));
}

export function encodeBase64Url(str) {
  return encodeBase64(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function decodeBase64Url(b64url) {
  const normalized = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  return DECODER.decode(base64ToBytes(normalized + pad));
}

export function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function hmacSha256Hex(secret, message) {
  const rawMessage = typeof message === "string" ? ENCODER.encode(message) : message;
  const key = await crypto.subtle.importKey(
    "raw",
    ENCODER.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, rawMessage);
  return bytesToHex(new Uint8Array(signature));
}

export async function verifyHmacHex(secret, rawBody, signatureHeader) {
  if (!secret || !signatureHeader) {
    return false;
  }
  let cleaned = String(signatureHeader).trim().toLowerCase();
  if (cleaned.startsWith("sha256=")) {
    cleaned = cleaned.slice("sha256=".length);
  }
  const expected = await hmacSha256Hex(secret, rawBody);
  return constantTimeEqual(expected, cleaned);
}

// Sorted-key compact JSON matching Python billing_adapter.issue_offline_entitlement_token.
function canonicalGrantJson(grant) {
  return JSON.stringify({
    creem_license_key: grant.creem_license_key ?? null,
    customer_email: grant.customer_email,
    expires_epoch: Number(grant.expires_epoch),
    external_subscription_id: grant.external_subscription_id,
    provider: grant.provider,
    tier: grant.tier,
  });
}

export async function issueEntitlementToken(grant, signingSecret) {
  if (!signingSecret) {
    throw new Error("OFFLINE_TOKEN_SIGNING_SECRET is not configured");
  }
  const bodyB64 = encodeBase64Url(canonicalGrantJson(grant));
  const sig = await hmacSha256Hex(signingSecret, bodyB64);
  return `crav1.${bodyB64}.${sig}`;
}

export async function verifyEntitlementToken(token, signingSecret, nowEpoch = null) {
  if (!signingSecret) {
    throw new Error("OFFLINE_TOKEN_SIGNING_SECRET is not configured");
  }
  const parts = String(token || "").trim().split(".");
  if (parts.length !== 3 || parts[0] !== "crav1") {
    throw new Error("Malformed entitlement token header");
  }
  const [, bodyB64, sigHex] = parts;
  const expected = await hmacSha256Hex(signingSecret, bodyB64);
  if (!constantTimeEqual(expected, sigHex.toLowerCase())) {
    throw new Error("Invalid entitlement token signature");
  }
  const grant = JSON.parse(decodeBase64Url(bodyB64));
  const ts = nowEpoch === null ? Math.floor(Date.now() / 1000) : Number(nowEpoch);
  if (!grant.customer_email || !grant.external_subscription_id || Number(grant.expires_epoch) < ts) {
    throw new Error("Entitlement token has expired or is incomplete");
  }
  return grant;
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim();
  if (clean.length % 2 !== 0) {
    throw new Error("Invalid hex length");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    const byte = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new Error("Invalid hex character");
    }
    out[i] = byte;
  }
  return out;
}

/**
 * Issue a WebCrypto Ed25519-signed `cuss1.<payload_hex>.<sig_hex>` license token
 * directly compatible with `cu-screen-shield` (`src/license.rs` OfflineLicenseClaims).
 */
export async function issueCuShieldLicenseToken(grant, pkcs8Hex) {
  if (!pkcs8Hex) {
    throw new Error("CU_SHIELD_ED25519_PKCS8_HEX is not configured");
  }
  const isTeam = grant.tier === "cu_shield_team" || grant.tier === "team_compliance";
  const claims = {
    licensee_email: grant.customer_email,
    edition: isTeam ? "TeamCompliance" : "ProSolo",
    mor_provider: grant.provider,
    external_order_ref: grant.external_subscription_id,
    expires_epoch: Number(grant.expires_epoch),
    max_seats: isTeam ? 10 : 1,
    features: isTeam
      ? ["pro_policy_packs", "ed25519_audit_receipts", "team_compliance_bundle"]
      : ["pro_policy_packs", "ed25519_audit_receipts"],
  };
  const payloadBytes = ENCODER.encode(JSON.stringify(claims));
  const pkcs8Bytes = hexToBytes(pkcs8Hex);
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8Bytes,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, key, payloadBytes);
  return `cuss1.${bytesToHex(payloadBytes)}.${bytesToHex(new Uint8Array(sigBuf))}`;
}

function pemToDerBytes(pem) {
  const b64 = String(pem || "")
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
  return base64ToBytes(b64);
}

export async function verifyWaffoRsaSignature(publicKeyPem, rawBody, signatureHeader, maxSkewMs = 45 * 60 * 1000) {
  if (!publicKeyPem || !signatureHeader) return false;
  const parts = {};
  for (const pair of String(signatureHeader).split(",")) {
    const idx = pair.indexOf("=");
    if (idx > 0) {
      parts[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
    }
  }
  const t = parts.t;
  const v1 = parts.v1;
  if (!t || !v1) return false;
  const ts = Number(t);
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > maxSkewMs) return false;
  try {
    const spki = pemToDerBytes(publicKeyPem);
    const key = await crypto.subtle.importKey(
      "spki",
      spki,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const sigBytes = base64ToBytes(v1);
    const msgBytes = ENCODER.encode(`${t}.${rawBody}`);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigBytes, msgBytes);
  } catch {
    return false;
  }
}
