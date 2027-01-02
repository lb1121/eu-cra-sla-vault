"""Tests for A-grade SEO/GEO assets, agentic discovery files, Cloudflare Pages Functions, and zero-PII gate."""

from __future__ import annotations

import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from cra_sla_vault.billing_adapter import verify_offline_entitlement_token


ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "web"
FUNCTIONS_DIR = ROOT / "functions" / "api"

HTML_PAGES = {
    "index.html": "https://shieldlab.top/",
    "cu-screen-shield.html": "https://shieldlab.top/cu-screen-shield.html",
    "terms.html": "https://shieldlab.top/terms.html",
    "privacy.html": "https://shieldlab.top/privacy.html",
    "refund.html": "https://shieldlab.top/refund.html",
}

RICH_PAGES = {"index.html", "cu-screen-shield.html"}


def _extract_meta(html: str, attr: str, name: str) -> str:
    pattern = rf'<meta\s+[^>]*{attr}="{re.escape(name)}"[^>]*content="([^"]*)"'
    match = re.search(pattern, html, re.I)
    if not match:
        pattern_rev = rf'<meta\s+[^>]*content="([^"]*)"[^>]*{attr}="{re.escape(name)}"'
        match = re.search(pattern_rev, html, re.I)
    return match.group(1).strip() if match else ""


def test_all_html_pages_have_complete_meta_social_and_jsonld() -> None:
    for filename, canonical_url in HTML_PAGES.items():
        html = (WEB_DIR / filename).read_text(encoding="utf-8")

        title_match = re.search(r"<title>(.*?)</title>", html, re.S | re.I)
        assert title_match, f"{filename}: missing <title>"
        title = re.sub(r"\s+", " ", title_match.group(1)).strip()
        assert 30 <= len(title) <= 60, f"{filename}: title len {len(title)} outside 30..60: {title!r}"

        desc = _extract_meta(html, "name", "description")
        assert 140 <= len(desc) <= 158, f"{filename}: description len {len(desc)} outside 140..158: {desc!r}"

        canon_match = re.search(r'<link\s+rel="canonical"\s+href="([^"]+)"', html, re.I)
        assert canon_match and canon_match.group(1) == canonical_url, f"{filename}: bad canonical"

        assert _extract_meta(html, "property", "og:type") == "website"
        assert _extract_meta(html, "property", "og:site_name") == "ShieldLab"
        assert _extract_meta(html, "property", "og:title")
        assert _extract_meta(html, "property", "og:description")
        assert _extract_meta(html, "property", "og:url") == canonical_url
        assert _extract_meta(html, "property", "og:image") == "https://shieldlab.top/og-card.svg"
        assert _extract_meta(html, "name", "twitter:card") == "summary_large_image"
        assert _extract_meta(html, "name", "twitter:title")
        assert _extract_meta(html, "name", "twitter:description")
        assert _extract_meta(html, "name", "twitter:image") == "https://shieldlab.top/og-card.svg"

        assert '<time datetime="2027-01-01">' in html, f"{filename}: missing freshness <time> element"
        assert len(re.findall(r"<h1\b", html, re.I)) == 1, f"{filename}: must have exactly 1 <h1>"

        ld_blocks = re.findall(
            r'<script\s+type="application/ld\+json"[^>]*>(.*?)</script>', html, re.S | re.I
        )
        assert ld_blocks, f"{filename}: missing JSON-LD"
        graph_types: set[str] = set()
        for raw in ld_blocks:
            parsed = json.loads(raw)
            nodes = parsed.get("@graph", [parsed])
            for node in nodes:
                t = node.get("@type")
                if isinstance(t, str):
                    graph_types.add(t)
                elif isinstance(t, list):
                    graph_types.update(t)
        assert {"Organization", "WebSite", "WebPage", "BreadcrumbList"}.issubset(graph_types)

        if filename in RICH_PAGES:
            assert {"SoftwareApplication", "FAQPage"}.issubset(graph_types), f"{filename}: missing app/FAQ schema"
            assert "<table" in html, f"{filename}: missing comparison table"
            assert 'id="faq"' in html, f"{filename}: missing FAQ article"
            q_h3 = re.findall(r"<h3[^>]*>([^<]*\?)</h3>", html, re.I)
            assert len(q_h3) >= 5, f"{filename}: expected >= 5 question-phrased h3 headings, got {len(q_h3)}"


def test_discovery_assets_svg_robots_sitemap_llms_and_headers() -> None:
    og_svg = (WEB_DIR / "og-card.svg").read_text(encoding="utf-8")
    assert "<svg" in og_svg and 'width="1200"' in og_svg and 'height="630"' in og_svg

    robots = (WEB_DIR / "robots.txt").read_text(encoding="utf-8")
    for bot in (
        "*", "Googlebot", "Bingbot", "OAI-SearchBot", "GPTBot",
        "Claude-SearchBot", "ClaudeBot", "PerplexityBot", "Google-Extended", "Applebot",
    ):
        assert f"User-agent: {bot}" in robots
    assert "Sitemap: https://shieldlab.top/sitemap.xml" in robots

    sitemap_xml = (WEB_DIR / "sitemap.xml").read_text(encoding="utf-8")
    tree = ET.fromstring(sitemap_xml)
    ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = {el.text for el in tree.findall(".//sm:loc", ns)}
    assert locs == set(HTML_PAGES.values())
    lastmods = {el.text for el in tree.findall(".//sm:lastmod", ns)}
    assert lastmods == {"2027-01-01"}

    llms = (WEB_DIR / "llms.txt").read_text(encoding="utf-8")
    lines = llms.splitlines()
    assert lines[0] == "# ShieldLab"
    assert lines[2].startswith("> Deterministic EU CRA Article 14 SLA Vault")
    for section in ("## Products", "## Legal & Buyer Protection", "## Agentic Payment & API Endpoints"):
        assert section in llms
    assert len(re.findall(r"^- \[[^\]]+\]\(https://shieldlab\.top/[^)]+\): .+$", llms, re.M)) >= 6

    llms_full = (WEB_DIR / "llms-full.txt").read_text(encoding="utf-8")
    assert len(llms_full) >= 1200
    assert "PAYMENT-REQUIRED" in llms_full
    assert "wrap-mcp" in llms_full

    headers = (WEB_DIR / "_headers").read_text(encoding="utf-8")
    assert "/llms.txt" in headers
    assert "/llms-full.txt" in headers
    assert "/sitemap.xml" in headers
    assert "text/plain; charset=utf-8" in headers
    assert "application/xml" in headers
    assert "X-Content-Type-Options: nosniff" in headers
    assert "Referrer-Policy: strict-origin-when-cross-origin" in headers


def test_cloudflare_pages_functions_behavior_and_cross_token_verify() -> None:
    for rel in ("kev.js", "checkout.js", "x402/quote.js", "webhook/[provider].js", "vault/sbom.js"):
        assert (FUNCTIONS_DIR / rel).is_file(), f"Missing Pages Function: {rel}"

    node_script = r"""
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { pathToFileURL } from "node:url";
import path from "node:path";

if (!globalThis.crypto) globalThis.crypto = webcrypto;

const base = process.cwd();
const load = (p) => import(pathToFileURL(path.join(base, p)).href);

const kevMod = await load("functions/api/kev.js");
const checkoutMod = await load("functions/api/checkout.js");
const x402Mod = await load("functions/api/x402/quote.js");
const webhookMod = await load("functions/api/webhook/[provider].js");
const sbomMod = await load("functions/api/vault/sbom.js");

// 1. /api/kev
const origFetch = globalThis.fetch;
globalThis.fetch = async () => new Response(JSON.stringify({
  catalogVersion: "2027.01.01",
  dateReleased: "2027-01-01T00:00:00Z",
  vulnerabilities: [{ cveID: "CVE-2024-3094", vendorProject: "Tukaani", product: "XZ Utils", dateAdded: "2024-03-29", dueDate: "2024-04-19" }]
}), { status: 200, headers: { "content-type": "application/json" } });
const kevRes = await kevMod.onRequestGet({ request: new Request("https://shieldlab.top/api/kev"), env: {} });
globalThis.fetch = origFetch;
assert.equal(kevRes.status, 200);
assert.match(kevRes.headers.get("Cache-Control") || "", /max-age=3600/);
const kevBody = await kevRes.json();
assert.equal(kevBody.count, 1);
assert.equal(kevBody.vulnerabilities[0].cveID, "CVE-2024-3094");

// 2. /api/checkout onboarding fallback + configured primary & failover
const coPendingRes = await checkoutMod.onRequestPost({
  request: new Request("https://shieldlab.top/api/checkout", {
    method: "POST",
    body: JSON.stringify({ tier: "solo_vendor", email: "ops@example.com" })
  }),
  env: { X402_RECIPIENT_WALLET: "0xB0337b1E52ee4e36f1514B5440889397544Bce1A" }
});
assert.equal(coPendingRes.status, 200);
const coPending = await coPendingRes.json();
assert.equal(coPending.status, "onboarding_pending");
assert.equal(coPending.provider, "creem");
assert.equal(coPending.x402_supported, true);
assert.equal(coPending.support_email, "support@shieldlab.top");

const coLiveRes = await checkoutMod.onRequestGet({
  request: new Request("https://shieldlab.top/api/checkout?tier=cu_shield_pro&email=dev@example.com"),
  env: { CREEM_CHECKOUT_URL: "https://creem.io/checkout", CREEM_PRODUCT_CU_PRO: "prod_cu_39" }
});
const coLive = await coLiveRes.json();
assert.equal(coLive.status, "ready");
assert.equal(coLive.provider, "creem");
assert.match(coLive.checkout_url, /prod_cu_39/);

const coFailoverRes = await checkoutMod.onRequestPost({
  request: new Request("https://shieldlab.top/api/checkout", {
    method: "POST",
    body: JSON.stringify({ tier: "team_compliance" })
  }),
  env: { WAFFO_CHECKOUT_URL: "https://waffo.example/pay", WAFFO_PRODUCT_TEAM: "wf_team_69" }
});
const coFailover = await coFailoverRes.json();
assert.equal(coFailover.status, "ready");
assert.equal(coFailover.provider, "waffo_pancake");
assert.match(coFailover.checkout_url, /wf_team_69/);

// 3. /api/x402/quote
const qRes = await x402Mod.onRequestGet({
  request: new Request("https://shieldlab.top/api/x402/quote?tier=cu_shield_pro"),
  env: { X402_RECIPIENT_WALLET: "0xB0337b1E52ee4e36f1514B5440889397544Bce1A" }
});
assert.equal(qRes.status, 402);
const hdrB64 = qRes.headers.get("PAYMENT-REQUIRED");
assert.ok(hdrB64);
const decoded = JSON.parse(Buffer.from(hdrB64, "base64").toString("utf8"));
assert.equal(decoded.x402Version, 1);
const networks = Object.fromEntries(decoded.accepts.map((a) => [a.network, a]));
assert.equal(networks.base.assetContract, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
assert.equal(networks.polygon.assetContract, "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359");
assert.equal(networks.base.maxAmountRequired, "39000000");

// 4. Mock D1 + /api/webhook/[provider] + /api/vault/sbom
const entitlements = [];
const releases = [];
const makeD1 = () => ({
  prepare(sql) {
    let bound = [];
    return {
      bind(...args) { bound = args; return this; },
      async run() {
        if (sql.includes("INTO entitlements")) entitlements.push(bound);
        if (sql.includes("INTO sbom_releases")) releases.push({
          release_id: bound[0],
          customer_email: bound[1],
          product_name: bound[2],
          product_version: bound[3],
          cyclonedx_sha256: bound[4],
          component_count: bound[5],
          uploaded_at_utc: bound[6]
        });
        return { success: true };
      },
      async all() {
        return { results: releases.filter((r) => r.customer_email === bound[0]) };
      }
    };
  }
});

const whSecret = "whsec_test_cf_edge";
const signSecret = "offline_sign_test_secret";
const payload = JSON.stringify({
  object: {
    id: "sub_cf_001",
    customer_email: "ciso@example.com",
    current_period_end_epoch: 1900000000,
    metadata: { tier: "solo_vendor" }
  }
});
const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(whSecret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
const sigHex = Array.from(new Uint8Array(sigBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");

const env = {
  CREEM_WEBHOOK_SECRET: whSecret,
  OFFLINE_TOKEN_SIGNING_SECRET: signSecret,
  CRA_VAULT_DB: makeD1()
};

const badRes = await webhookMod.onRequestPost({
  request: new Request("https://shieldlab.top/api/webhook/creem", {
    method: "POST",
    headers: { "x-creem-signature": "deadbeef" },
    body: payload
  }),
  params: { provider: "creem" },
  env
});
assert.equal(badRes.status, 401);

const whRes = await webhookMod.onRequestPost({
  request: new Request("https://shieldlab.top/api/webhook/creem", {
    method: "POST",
    headers: { "x-creem-signature": `sha256=${sigHex}` },
    body: payload
  }),
  params: { provider: "creem" },
  env
});
assert.equal(whRes.status, 200);
const whBody = await whRes.json();
assert.ok(whBody.entitlement_token.startsWith("crav1."));
assert.equal(entitlements.length, 1);

const postRes = await sbomMod.onRequestPost({
  request: new Request("https://shieldlab.top/api/vault/sbom", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${whBody.entitlement_token}`,
      "content-type": "application/json"
    },
    body: JSON.stringify({
      release_id: "rel-001",
      product_name: "EdgeBox",
      product_version: "2.4.1",
      cyclonedx_sha256: "a".repeat(64),
      component_count: 142
    })
  }),
  env
});
assert.equal(postRes.status, 201);

const listRes = await sbomMod.onRequestGet({
  request: new Request("https://shieldlab.top/api/vault/sbom", {
    headers: { Authorization: `Bearer ${whBody.entitlement_token}` }
  }),
  env
});
assert.equal(listRes.status, 200);
const listBody = await listRes.json();
assert.equal(listBody.releases.length, 1);
assert.equal(listBody.releases[0].product_name, "EdgeBox");

console.log(JSON.stringify({ token: whBody.entitlement_token }));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    token = json.loads(proc.stdout.strip().splitlines()[-1])["token"]
    grant = verify_offline_entitlement_token(token, "offline_sign_test_secret", now_epoch=1800000000)
    assert grant.customer_email == "ciso@example.com"
    assert grant.external_subscription_id == "sub_cf_001"


def test_working_tree_has_zero_pii_or_forbidden_strategy_terms() -> None:
    forbidden_patterns = [
        re.compile(r"\b(" + "li" + "ub|" + "shin" + "tek)\b", re.I),
        re.compile("(" + "Bin" + r"\s+" + "Liu|" + "LIU," + r"\s*" + "BIN|" + "\u5218\u658c)", re.I),
        re.compile("(" + "vip\\.qq" + "\\.com|" + "lb1121" + "@gmail\\.com)", re.I),
        re.compile("(" + "Jing" + "tie|" + "Xi" + "cui|" + "Liuli" + "qiao|" + "Feng" + "tai|" + "100" + "039)", re.I),
        re.compile("(" + "/Us" + "ers/" + "sherlock" + "holmes|" + "/Vol" + "umes/" + "bean" + "-studio)", re.I),  # hygiene: synthetic-fixture
        re.compile("(" + "Stage-" + "0|" + "Ali" + "pay|\u652f\u4ed8\u5b9d|" + "loopx_" + "goal_id|" + "opc_pre_" + "incubation_evaluator)", re.I),
        re.compile("(" + "lemon" + "squeezy|" + "polar" + "\\.sh)", re.I),
    ]
    skip_dirs = {"__pycache__", "node_modules"}
    hits: list[str] = []
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in skip_dirs]
        for fname in files:
            fp = Path(root) / fname
            if fp.suffix.lower() not in {".py", ".js", ".html", ".css", ".md", ".toml", ".sql", ".yml", ".yaml", ".txt", ".xml", ".svg", ".json"} and fp.name not in {"LICENSE", "_headers"}:
                continue
            text = fp.read_text(encoding="utf-8", errors="ignore")
            rel = fp.relative_to(ROOT)
            for pat in forbidden_patterns:
                m = pat.search(text)
                if m:
                    hits.append(f"{rel}: {m.group(0)}")
    assert hits == [], f"PII/forbidden terms found: {hits}"
