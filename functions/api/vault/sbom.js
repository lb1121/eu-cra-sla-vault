import {
  jsonResponse,
  optionsResponse,
  verifyEntitlementToken,
} from "../_crypto.js";

const SHA256_RE = /^[a-f0-9]{64}$/i;

async function authenticate(request, env) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) {
    throw new Error("Missing Bearer crav1 entitlement token");
  }
  const token = auth.slice("Bearer ".length).trim();
  return verifyEntitlementToken(token, env.OFFLINE_TOKEN_SIGNING_SECRET);
}

export async function onRequestOptions() {
  return optionsResponse();
}

export async function onRequestGet({ request, env = {} }) {
  let grant;
  try {
    grant = await authenticate(request, env);
  } catch (err) {
    return jsonResponse({ error: err instanceof Error ? err.message : "Unauthorized" }, 401);
  }

  if (!env.CRA_VAULT_DB) {
    return jsonResponse({
      customer_email: grant.customer_email,
      tier: grant.tier,
      storage_mode: "ephemeral_no_d1_binding",
      releases: [],
    });
  }

  const res = await env.CRA_VAULT_DB.prepare(
    `SELECT release_id, product_name, product_version, cyclonedx_sha256, component_count, uploaded_at_utc
     FROM sbom_releases
     WHERE customer_email = ?
     ORDER BY uploaded_at_utc DESC
     LIMIT 100`,
  )
    .bind(grant.customer_email)
    .all();

  return jsonResponse({
    customer_email: grant.customer_email,
    tier: grant.tier,
    releases: res.results || [],
  });
}

export async function onRequestPost({ request, env = {} }) {
  let grant;
  try {
    grant = await authenticate(request, env);
  } catch (err) {
    return jsonResponse({ error: err instanceof Error ? err.message : "Unauthorized" }, 401);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON payload" }, 400);
  }

  const releaseId = String(body?.release_id || `rel-${Date.now()}`).trim();
  const productName = String(body?.product_name || "").trim();
  const productVersion = String(body?.product_version || "").trim();
  const digest = String(body?.cyclonedx_sha256 || "").trim().toLowerCase();
  const componentCount = Number(body?.component_count || 0);
  const uploadedAt = new Date().toISOString();

  if (!productName || !productVersion || !SHA256_RE.test(digest)) {
    return jsonResponse(
      { error: "Required: product_name, product_version, and 64-char hex cyclonedx_sha256" },
      400,
    );
  }

  if (env.CRA_VAULT_DB) {
    await env.CRA_VAULT_DB.prepare(
      `INSERT INTO sbom_releases
        (release_id, customer_email, product_name, product_version, cyclonedx_sha256, component_count, uploaded_at_utc)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(release_id) DO UPDATE SET
         cyclonedx_sha256 = excluded.cyclonedx_sha256,
         component_count = excluded.component_count,
         uploaded_at_utc = excluded.uploaded_at_utc`,
    )
      .bind(
        releaseId,
        grant.customer_email,
        productName,
        productVersion,
        digest,
        Math.max(0, Math.floor(componentCount)),
        uploadedAt,
      )
      .run();

    if (body?.awareness_event && body.awareness_event.incident_id && body.awareness_event.event_hash) {
      const ev = body.awareness_event;
      await env.CRA_VAULT_DB.prepare(
        `INSERT OR IGNORE INTO sla_audit_events
          (incident_id, seq, event_type, timestamp_utc, actor, payload_json, prev_hash, event_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          String(ev.incident_id),
          Number(ev.seq || 1),
          String(ev.event_type || "AWARENESS_LOGGED"),
          String(ev.timestamp_utc || uploadedAt),
          String(ev.actor || grant.customer_email),
          JSON.stringify(ev.payload || {}),
          String(ev.prev_hash || "0".repeat(64)),
          String(ev.event_hash),
        )
        .run();
    }
  }

  return jsonResponse(
    {
      ok: true,
      release_id: releaseId,
      customer_email: grant.customer_email,
      product_name: productName,
      product_version: productVersion,
      cyclonedx_sha256: digest,
      component_count: Math.max(0, Math.floor(componentCount)),
      uploaded_at_utc: uploadedAt,
      persisted_to_d1: Boolean(env.CRA_VAULT_DB),
    },
    201,
  );
}
