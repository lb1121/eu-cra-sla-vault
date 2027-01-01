import { jsonResponse, optionsResponse } from "./_crypto.js";

const DEFAULT_CISA_KEV_FEED =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

export async function onRequestOptions() {
  return optionsResponse();
}

export async function onRequestGet({ env = {} }) {
  const sourceUrl = env.CISA_KEV_FEED_URL || DEFAULT_CISA_KEV_FEED;
  try {
    const upstream = await fetch(sourceUrl, {
      cf: { cacheTtl: 3600 },
      headers: { Accept: "application/json", "User-Agent": "ShieldLab-CRA-Vault/1.0" },
    });
    if (!upstream.ok) {
      return jsonResponse(
        { error: `Upstream CISA KEV feed returned HTTP ${upstream.status}`, source: sourceUrl },
        502,
      );
    }
    const raw = await upstream.json();
    const rawList = Array.isArray(raw.vulnerabilities) ? raw.vulnerabilities : [];
    const vulnerabilities = rawList
      .filter((v) => v && v.cveID)
      .map((v) => ({
        cveID: String(v.cveID).trim(),
        vendorProject: String(v.vendorProject || "").trim(),
        product: String(v.product || "").trim(),
        vulnerabilityName: String(v.vulnerabilityName || "").trim(),
        dateAdded: String(v.dateAdded || "").trim(),
        dueDate: String(v.dueDate || "").trim(),
        knownRansomwareCampaignUse: String(v.knownRansomwareCampaignUse || "Unknown").trim(),
        shortDescription: String(v.shortDescription || "").trim(),
      }));

    return jsonResponse(
      {
        source: sourceUrl,
        catalogVersion: raw.catalogVersion || null,
        dateReleased: raw.dateReleased || null,
        count: vulnerabilities.length,
        vulnerabilities,
      },
      200,
      { "Cache-Control": "public, max-age=3600" },
    );
  } catch (err) {
    return jsonResponse(
      {
        error: "Failed to fetch upstream CISA KEV feed",
        detail: err instanceof Error ? err.message : String(err),
      },
      502,
    );
  }
}
