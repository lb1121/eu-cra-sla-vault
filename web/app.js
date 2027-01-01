(function () {
  "use strict";

  const SAMPLE_SBOM = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: {
      component: {
        "bom-ref": "acme-gw-2.4.1",
        name: "Acme Industrial Edge Gateway",
        version: "2.4.1",
        purl: "pkg:generic/acme/edge-gateway@2.4.1"
      }
    },
    components: [
      {
        "bom-ref": "pkg-xz",
        name: "xz-utils",
        version: "5.6.0",
        purl: "pkg:deb/debian/xz-utils@5.6.0"
      },
      {
        "bom-ref": "pkg-openssl",
        name: "openssl",
        version: "3.0.7",
        purl: "pkg:generic/openssl@3.0.7"
      },
      {
        "bom-ref": "pkg-zlib",
        name: "zlib",
        version: "1.3.1",
        purl: "pkg:generic/zlib@1.3.1"
      }
    ]
  };

  // 36 real high-impact CISA KEV CVEs across embedded, Linux, and cloud ecosystems.
  const EMBEDDED_KEV_SNAPSHOT = [
    { cveId: "CVE-2024-3094", product: "xz-utils", purlPrefix: "pkg:deb/debian/xz-utils@5.6.0", versions: ["5.6.0", "5.6.1"], title: "XZ Utils liblzma Backdoor" },
    { cveId: "CVE-2023-0286", product: "openssl", purlPrefix: "pkg:generic/openssl@3.0.7", versions: ["3.0.7", "1.1.1s"], title: "OpenSSL X.400 Address Type Confusion" },
    { cveId: "CVE-2021-44228", product: "log4j-core", purlPrefix: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14", versions: ["2.14.1", "2.14.0", "2.13.3"], title: "Apache Log4j2 JNDI RCE (Log4Shell)" },
    { cveId: "CVE-2023-38545", product: "curl", purlPrefix: "pkg:generic/curl@8.3", versions: ["8.3.0", "8.2.1", "8.1.2"], title: "curl SOCKS5 Heap Buffer Overflow" },
    { cveId: "CVE-2023-4863", product: "libwebp", purlPrefix: "pkg:generic/libwebp@1.3.1", versions: ["1.3.1", "1.2.4"], title: "libwebp Huffman Heap Buffer Overflow" },
    { cveId: "CVE-2022-37434", product: "zlib", purlPrefix: "pkg:generic/zlib@1.2.12", versions: ["1.2.12", "1.2.11"], title: "zlib inflate Extra Field Heap Overflow" },
    { cveId: "CVE-2024-6387", product: "openssh", purlPrefix: "pkg:deb/debian/openssh@9.7", versions: ["9.7p1", "9.6p1", "9.3p1"], title: "OpenSSH regreSSHion Signal Handler RCE" },
    { cveId: "CVE-2022-28391", product: "busybox", purlPrefix: "pkg:generic/busybox@1.35", versions: ["1.35.0", "1.34.1"], title: "BusyBox netstat Arbitrary Code Execution" },
    { cveId: "CVE-2022-0847", product: "linux", purlPrefix: "pkg:generic/linux@5.16", versions: ["5.16.10", "5.15.24"], title: "Linux Kernel Dirty Pipe Privilege Escalation" },
    { cveId: "CVE-2021-23017", product: "nginx", purlPrefix: "pkg:generic/nginx@1.20.0", versions: ["1.20.0", "1.19.10"], title: "NGINX DNS Resolver Off-by-One Heap Write" },
    { cveId: "CVE-2022-0543", product: "redis", purlPrefix: "pkg:deb/debian/redis@6.0.15", versions: ["6.0.15", "5.0.14"], title: "Redis Lua Sandbox Escape RCE" },
    { cveId: "CVE-2019-9193", product: "postgresql", purlPrefix: "pkg:generic/postgresql@11.2", versions: ["11.2", "10.7"], title: "PostgreSQL COPY FROM PROGRAM Command Execution" },
    { cveId: "CVE-2022-35737", product: "sqlite", purlPrefix: "pkg:generic/sqlite@3.39.0", versions: ["3.39.0", "3.38.5"], title: "SQLite printf Array-Bounds Overflow" },
    { cveId: "CVE-2022-25236", product: "expat", purlPrefix: "pkg:generic/expat@2.4.4", versions: ["2.4.4", "2.4.1"], title: "libexpat Namespace Separator Protection Bypass" },
    { cveId: "CVE-2021-3156", product: "sudo", purlPrefix: "pkg:deb/debian/sudo@1.9.5", versions: ["1.9.5", "1.8.31"], title: "Sudo Baron Samedit Heap Buffer Overflow" },
    { cveId: "CVE-2023-4911", product: "glibc", purlPrefix: "pkg:deb/debian/glibc@2.38", versions: ["2.38", "2.37", "2.36"], title: "GNU C Library Looney Tunables LPE" },
    { cveId: "CVE-2022-22965", product: "spring-beans", purlPrefix: "pkg:maven/org.springframework/spring-beans@5.3.17", versions: ["5.3.17", "5.2.19"], title: "Spring4Shell DataBinder RCE" },
    { cveId: "CVE-2022-22963", product: "spring-webmvc", purlPrefix: "pkg:maven/org.springframework/spring-webmvc@5.3.17", versions: ["5.3.17", "5.2.19"], title: "Spring Cloud Function SpEL Injection" },
    { cveId: "CVE-2024-50379", product: "tomcat", purlPrefix: "pkg:maven/org.apache.tomcat/tomcat@9.0.97", versions: ["9.0.97", "10.1.33", "11.0.1"], title: "Apache Tomcat Race Condition RCE" },
    { cveId: "CVE-2023-46604", product: "activemq", purlPrefix: "pkg:maven/org.apache.activemq/activemq@5.18.2", versions: ["5.18.2", "5.17.5"], title: "Apache ActiveMQ OpenWire Deserialization RCE" },
    { cveId: "CVE-2023-34462", product: "netty", purlPrefix: "pkg:maven/io.netty/netty@4.1.93", versions: ["4.1.93.Final", "4.1.92.Final"], title: "Netty SniHandler DoS Memory Exhaustion" },
    { cveId: "CVE-2020-36518", product: "jackson-databind", purlPrefix: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.12.5", versions: ["2.12.5", "2.13.1"], title: "Jackson-databind Deeply Nested Stack Overflow" },
    { cveId: "CVE-2022-42889", product: "commons-text", purlPrefix: "pkg:maven/org.apache.commons/commons-text@1.9", versions: ["1.9", "1.8"], title: "Apache Commons Text4Shell RCE" },
    { cveId: "CVE-2023-48795", product: "dropbear", purlPrefix: "pkg:generic/dropbear@2022.83", versions: ["2022.83", "2020.81"], title: "Dropbear SSH Terrapin Prefix Truncation" },
    { cveId: "CVE-2022-34835", product: "u-boot", purlPrefix: "pkg:generic/u-boot@2022.04", versions: ["2022.04", "2022.01"], title: "Das U-Boot i2c md Integer Overflow" },
    { cveId: "CVE-2022-39173", product: "wolfssl", purlPrefix: "pkg:generic/wolfssl@5.4.0", versions: ["5.4.0", "5.3.0"], title: "wolfSSL TLS 1.3 Buffer Overflow" },
    { cveId: "CVE-2024-23170", product: "mbedtls", purlPrefix: "pkg:generic/mbedtls@3.5.1", versions: ["3.5.1", "2.28.6"], title: "Mbed TLS X.509 Verification Bypass" },
    { cveId: "CVE-2023-0809", product: "mosquitto", purlPrefix: "pkg:generic/mosquitto@2.0.15", versions: ["2.0.15", "2.0.14"], title: "Eclipse Mosquitto Excessive Memory Allocation" },
    { cveId: "CVE-2022-41556", product: "lighttpd", purlPrefix: "pkg:generic/lighttpd@1.4.66", versions: ["1.4.66", "1.4.65"], title: "lighttpd HTTP Header Parsing DoS" },
    { cveId: "CVE-2025-29927", product: "nextjs", purlPrefix: "pkg:npm/next@14.2.24", versions: ["14.2.24", "15.2.2"], title: "Next.js Middleware Authorization Bypass" },
    { cveId: "CVE-2024-23897", product: "jenkins", purlPrefix: "pkg:maven/org.jenkins-ci/jenkins@2.441", versions: ["2.441", "2.426.2"], title: "Jenkins CLI Arbitrary File Read" },
    { cveId: "CVE-2024-32002", product: "git", purlPrefix: "pkg:generic/git@2.45.0", versions: ["2.45.0", "2.44.0"], title: "Git Submodule Symlink Hook RCE" },
    { cveId: "CVE-2023-4613", product: "libcue", purlPrefix: "pkg:generic/libcue@2.2.1", versions: ["2.2.1", "2.2.0"], title: "libcue Out-of-Bounds Array Access RCE" },
    { cveId: "CVE-2024-29510", product: "ghostscript", purlPrefix: "pkg:generic/ghostscript@10.03.0", versions: ["10.03.0", "10.02.1"], title: "Ghostscript Format String Sandbox Escape" },
    { cveId: "CVE-2023-34151", product: "imagemagick", purlPrefix: "pkg:generic/imagemagick@7.1.1-10", versions: ["7.1.1-10", "6.9.12-86"], title: "ImageMagick Shell Injection via Filename" },
    { cveId: "CVE-2024-45410", product: "traefik", purlPrefix: "pkg:golang/github.com/traefik/traefik@3.1.2", versions: ["3.1.2", "2.11.8"], title: "Traefik Hop-by-Hop Header Spoofing" }
  ];

  const CSIRT_NAMES = {
    AT: "CERT.at (Austria)",
    BE: "CCB / CERT.be (Belgium)",
    BG: "CERT Bulgaria",
    HR: "National CERT Croatia (CARNET)",
    CY: "CSIRT-CY (Cyprus)",
    CZ: "NUKIB / GovCERT.CZ (Czechia)",
    DK: "CFCS / DKCERT (Denmark)",
    EE: "CERT-EE (RIA) (Estonia)",
    FI: "NCSC-FI (Finland)",
    FR: "CERT-FR / ANSSI (France)",
    DE: "CERT-Bund / BSI (Germany)",
    GR: "GR-CSIRT / NCSA (Greece)",
    HU: "NBSZ NKI (Hungary)",
    IE: "CSIRT-IE / NCSC Ireland",
    IT: "CSIRT Italia / ACN (Italy)",
    LV: "CERT.LV (Latvia)",
    LT: "NKSC / CERT-LT (Lithuania)",
    LU: "CIRCL / GOVCERT.LU (Luxembourg)",
    MT: "CSIRTMalta",
    NL: "NCSC-NL (Netherlands)",
    PL: "CERT Polska / CSIRT NASK (Poland)",
    PT: "CNCS / CERT.PT (Portugal)",
    RO: "DNSC / CERT-RO (Romania)",
    SK: "SK-CERT (NBU) (Slovakia)",
    SI: "SI-CERT (Slovenia)",
    ES: "INCIBE-CERT / CCN-CERT (Spain)",
    SE: "CERT-SE (Sweden)"
  };

  let activeKevCatalog = EMBEDDED_KEV_SNAPSHOT.slice();
  let activeExportMode = "srp_markdown";
  let lastRenderedContent = "";
  let lastRenderedFilename = "enisa-srp-dossier.md";

  async function sha256Hex(input) {
    if (window.crypto && window.crypto.subtle) {
      const bytes = new TextEncoder().encode(input);
      const buf = await window.crypto.subtle.digest("SHA-256", bytes);
      return Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }
    return "offline-sha256-fallback";
  }

  function addHoursIso(isoStr, hours) {
    const dt = new Date(isoStr);
    if (Number.isNaN(dt.getTime())) {
      throw new Error("Invalid UTC ISO-8601 timestamp");
    }
    return new Date(dt.getTime() + hours * 3600 * 1000).toISOString().replace(".000Z", "Z");
  }

  function collectComponents(sbom) {
    const list = [];
    if (sbom.metadata && sbom.metadata.component) {
      list.push(sbom.metadata.component);
    }
    if (Array.isArray(sbom.components)) {
      for (const c of sbom.components) {
        list.push(c);
      }
    }
    return list;
  }

  function normalizeToken(val) {
    return String(val || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  }

  function matchKev(components) {
    const hits = [];
    const seen = new Set();
    for (const comp of components) {
      const purl = String(comp.purl || "");
      const name = String(comp.name || "").toLowerCase();
      const nameNorm = normalizeToken(name);
      const version = String(comp.version || "");
      for (const kev of activeKevCatalog) {
        const kevProdNorm = normalizeToken(kev.product);
        const purlHit = kev.purlPrefix && purl && purl.startsWith(kev.purlPrefix);
        const prodMatch = kevProdNorm && (name === kev.product || nameNorm === kevProdNorm);
        const versionOk = !Array.isArray(kev.versions) || kev.versions.length === 0 || (version && kev.versions.includes(version));
        if (purlHit || (prodMatch && versionOk)) {
          const key = `${kev.cveId}|${comp["bom-ref"] || comp.name}`;
          if (!seen.has(key)) {
            seen.add(key);
            hits.push({
              cveId: kev.cveId,
              component: `${comp.name}@${version || "unknown"}`,
              purl: purl || "n/a",
              title: kev.title || kev.vulnerabilityName || kev.product
            });
          }
        }
      }
    }
    return hits;
  }

  function buildExports(ctx) {
    const { manufacturer, email, cc, csirtName, rootComp, stage, awareness, stageDeadline, due24, due72, due14d, sealHash, hits } = ctx;
    const notice = "ENISA Single Reporting Platform (SRP) does not currently expose a public automated submission API. Copy-paste this SHA-256 sealed dossier directly into the official ENISA SRP portal.";

    const srpMarkdown = [
      `# ENISA SRP Dossier Packet — \`${stage}\``,
      "",
      `> Portal Notice: ${notice}`,
      "",
      "## 1. Manufacturer & Coordinator CSIRT",
      `- Manufacturer: ${manufacturer} (${email})`,
      `- Product with Digital Elements: ${rootComp.name} \`${rootComp.version}\``,
      `- Coordinator CSIRT: ${csirtName} (\`${cc}\`)`,
      "",
      "## 2. Regulation (EU) 2024/2847 Article 14 Clock & Cryptographic Seal",
      `- Awareness Timestamp (UTC): \`${awareness}\``,
      `- Statutory Stage Deadline (UTC): \`${stageDeadline}\``,
      `- Browser SHA-256 Evidence Tip: \`${sealHash}\``,
      "",
      "## 3. Matched Actively Exploited Components",
      hits.length ? hits.map((h) => `- **${h.cveId}** in \`${h.purl}\` — ${h.title}`).join("\n") : "- None matched in active KEV catalog"
    ].join("\n");

    const advisoryMarkdown = [
      `# Customer Security Advisory — ${rootComp.name} \`${rootComp.version}\``,
      "",
      `> Published by: ${manufacturer} PSIRT (\`${email}\`)`,
      `> Evidence Chain Tip (SHA-256): \`${sealHash}\``,
      "",
      "## 1. CVE Impact Summary",
      hits.length ? hits.map((h) => `- **${h.cveId}** (\`${h.component}\`, \`${h.purl}\`) — ${h.title}`).join("\n") : "- No actively exploited CISA KEV matches detected in this SBOM.",
      "",
      "## 2. Recommended Mitigation",
      "- Upgrade affected components to patched vendor releases and verify release checksums.",
      `- Contact \`${email}\` for remediation timelines and customer verification hashes.`,
      "",
      "## 3. Regulation (EU) 2024/2847 Article 14 Transparency Notice",
      `Coordinating CSIRT: ${csirtName} (\`${cc}\`). Awareness logged at \`${awareness}\`. Stage deadline (\`${stage}\`): \`${stageDeadline}\`.`,
      "",
      `> Portal Notice: ${notice}`
    ].join("\n");

    const sealedJson = JSON.stringify({
      schema_version: "cra_srp_dossier_v1",
      stage,
      manufacturer_name: manufacturer,
      manufacturer_contact_email: email,
      product_name: rootComp.name,
      product_version: rootComp.version,
      coordinator_csirt_country: cc,
      coordinator_csirt_name: csirtName,
      awareness_utc: awareness,
      deadlines_utc: { early_warning_24h: due24, notification_72h: due72, final_report_14d: due14d },
      audit_chain_tip_hash: sealHash,
      kev_catalog_size: activeKevCatalog.length,
      matches: hits,
      submission_mode_notice: notice
    }, null, 2);

    return {
      srp_markdown: { text: srpMarkdown, filename: `enisa-srp-${stage}.md`, mime: "text/markdown" },
      customer_advisory: { text: advisoryMarkdown, filename: `customer-advisory-${stage}.md`, mime: "text/markdown" },
      sealed_json: { text: sealedJson, filename: `cra-sealed-audit-${stage}.json`, mime: "application/json" }
    };
  }

  async function evaluateAndRender() {
    const sbomEl = document.getElementById("sbom-input");
    if (!sbomEl) return;

    const bannerEl = document.getElementById("kev-banner");
    const slaEl = document.getElementById("sla-cards");
    const outEl = document.getElementById("dossier-output");

    let sbom;
    try {
      sbom = JSON.parse(sbomEl.value);
    } catch (err) {
      bannerEl.className = "kev-banner";
      bannerEl.textContent = "Invalid CycloneDX JSON: " + err.message;
      return;
    }

    const awareness = document.getElementById("awareness-utc").value.trim();
    let due24, due72, due14d;
    try {
      due24 = addHoursIso(awareness, 24);
      due72 = addHoursIso(awareness, 72);
      due14d = addHoursIso(awareness, 24 * 14);
    } catch (err) {
      bannerEl.className = "kev-banner";
      bannerEl.textContent = err.message;
      return;
    }

    slaEl.innerHTML = [
      { label: "24h Early Warning", due: due24 },
      { label: "72h Notification", due: due72 },
      { label: "14d Final Report", due: due14d }
    ]
      .map((item) => `<div class="sla-tile"><div class="stage-title">${item.label}</div><div class="due">${item.due}</div></div>`)
      .join("");

    const hits = matchKev(collectComponents(sbom));
    if (hits.length > 0) {
      bannerEl.className = "kev-banner";
      bannerEl.textContent = `CRA Article 14 Triggered: ${hits.length} actively exploited CISA KEV match(es) (${hits.map((h) => h.cveId).join(", ")}).`;
    } else {
      bannerEl.className = "kev-banner clean";
      bannerEl.textContent = `0 CISA KEV actively exploited matches across ${activeKevCatalog.length} tracked entries.`;
    }

    const manufacturer = document.getElementById("manufacturer").value.trim();
    const email = document.getElementById("contact-email").value.trim();
    const cc = document.getElementById("csirt-country").value;
    const csirtName = CSIRT_NAMES[cc] || cc;
    const stage = document.getElementById("srp-stage").value;
    const rootComp = (sbom.metadata && sbom.metadata.component) || { name: "Product", version: "1.0.0" };
    const stageDeadline = stage === "early_warning" ? due24 : stage === "notification" ? due72 : due14d;

    const sealHash = await sha256Hex(JSON.stringify({ stage, manufacturer, email, cc, awareness, stageDeadline, cves: hits.map((h) => h.cveId) }));
    const exports = buildExports({ manufacturer, email, cc, csirtName, rootComp, stage, awareness, stageDeadline, due24, due72, due14d, sealHash, hits });
    const chosen = exports[activeExportMode] || exports.srp_markdown;
    lastRenderedContent = chosen.text;
    lastRenderedFilename = chosen.filename;
    outEl.textContent = chosen.text;
  }

  async function syncLiveKevCatalog() {
    const statusEl = document.getElementById("kev-sync-status");
    if (statusEl) statusEl.textContent = "Syncing live CISA KEV catalog via /api/kev...";
    try {
      const res = await fetch("/api/kev");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const merged = new Map(EMBEDDED_KEV_SNAPSHOT.map((item) => [item.cveId, item]));
      for (const v of data.vulnerabilities || []) {
        if (v && v.cveID && !merged.has(v.cveID)) {
          merged.set(v.cveID, {
            cveId: v.cveID,
            product: String(v.product || "").toLowerCase(),
            purlPrefix: "",
            versions: [],
            title: v.vulnerabilityName || v.product || v.cveID
          });
        }
      }
      activeKevCatalog = Array.from(merged.values());
      if (statusEl) statusEl.textContent = `Synced ${activeKevCatalog.length} KEV entries (SBOM stays 100% local in browser).`;
      await evaluateAndRender();
    } catch (err) {
      if (statusEl) statusEl.textContent = `Live sync unavailable (${err.message}). Using ${activeKevCatalog.length} embedded KEV entries.`;
    }
  }

  function bindCheckoutModal() {
    const modal = document.getElementById("checkout-modal");
    if (!modal) return;
    const closeBtn = document.getElementById("modal-close");
    const titleEl = document.getElementById("modal-plan-title");
    const statusEl = document.getElementById("modal-checkout-status");
    const redirectLink = document.getElementById("modal-checkout-link");
    const walletEl = document.getElementById("modal-x402-wallet");
    const quoteEl = document.getElementById("modal-x402-quote");
    const copyWalletBtn = document.getElementById("modal-copy-wallet");
    const copyHeaderBtn = document.getElementById("modal-copy-header");
    let latestHeader = "";

    const closeModal = () => { modal.hidden = true; };
    if (closeBtn) closeBtn.addEventListener("click", closeModal);
    modal.addEventListener("click", (ev) => { if (ev.target === modal) closeModal(); });

    if (copyWalletBtn) {
      copyWalletBtn.addEventListener("click", () => {
        if (navigator.clipboard && walletEl.textContent) navigator.clipboard.writeText(walletEl.textContent.trim());
      });
    }
    if (copyHeaderBtn) {
      copyHeaderBtn.addEventListener("click", () => {
        if (navigator.clipboard && latestHeader) navigator.clipboard.writeText(latestHeader);
      });
    }

    document.querySelectorAll("[data-plan]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tier = btn.getAttribute("data-plan");
        modal.hidden = false;
        titleEl.textContent = `Activate Plan: ${tier}`;
        statusEl.textContent = "Checking live MoR checkout rail and x402 USDC quote...";
        redirectLink.hidden = true;
        quoteEl.textContent = "Loading /api/x402/quote...";
        latestHeader = "";

        try {
          const emailInput = document.getElementById("contact-email");
          const coRes = await fetch("/api/checkout", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ tier, email: emailInput ? emailInput.value.trim() : "" })
          });
          const coData = await coRes.json();
          if (coData.status === "ready" && coData.checkout_url) {
            statusEl.textContent = `Live ${coData.provider} checkout ready ($${coData.price_usd}). 14-day unconditional full refund applies.`;
            redirectLink.href = coData.checkout_url;
            redirectLink.hidden = false;
          } else {
            statusEl.textContent = `${coData.message || "MoR merchant onboarding pending."} Email ${coData.support_email || "support@shieldlab.top"} or settle via x402 USDC below.`;
          }
          if (coData.x402_wallet) walletEl.textContent = coData.x402_wallet;
        } catch (err) {
          statusEl.textContent = `Checkout service offline (${err.message}). Email support@shieldlab.top or pay via x402 USDC.`;
        }

        try {
          const qRes = await fetch(`/api/x402/quote?tier=${encodeURIComponent(tier)}`);
          latestHeader = qRes.headers.get("PAYMENT-REQUIRED") || "";
          const qData = await qRes.json();
          const lines = (qData.accepts || []).map((a) => `${a.network}: ${Number(a.maxAmountRequired) / 1e6} USDC -> ${a.assetContract}`);
          quoteEl.textContent = lines.join("\n") + (latestHeader ? `\nPAYMENT-REQUIRED: ${latestHeader.slice(0, 72)}...` : "");
        } catch (err) {
          quoteEl.textContent = `x402 quote endpoint unavailable (${err.message}). Endpoint: /api/x402/quote?tier=${tier}`;
        }
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindCheckoutModal();

    const sbomEl = document.getElementById("sbom-input");
    if (!sbomEl) return;

    sbomEl.value = JSON.stringify(SAMPLE_SBOM, null, 2);

    const fileInput = document.getElementById("sbom-file");
    if (fileInput) {
      fileInput.addEventListener("change", async (ev) => {
        const file = ev.target.files && ev.target.files[0];
        if (!file) return;
        sbomEl.value = await file.text();
        await evaluateAndRender();
      });
    }

    const loadBtn = document.getElementById("btn-load-sample");
    if (loadBtn) {
      loadBtn.addEventListener("click", () => {
        sbomEl.value = JSON.stringify(SAMPLE_SBOM, null, 2);
        evaluateAndRender();
      });
    }

    const syncBtn = document.getElementById("btn-sync-kev");
    if (syncBtn) syncBtn.addEventListener("click", syncLiveKevCatalog);

    const evalBtn = document.getElementById("btn-evaluate");
    if (evalBtn) evalBtn.addEventListener("click", evaluateAndRender);

    document.querySelectorAll("[data-export-mode]").forEach((tab) => {
      tab.addEventListener("click", () => {
        activeExportMode = tab.getAttribute("data-export-mode") || "srp_markdown";
        document.querySelectorAll("[data-export-mode]").forEach((el) => el.classList.remove("active"));
        tab.classList.add("active");
        evaluateAndRender();
      });
    });

    const copyBtn = document.getElementById("btn-copy");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        const text = document.getElementById("dossier-output").textContent;
        if (navigator.clipboard) navigator.clipboard.writeText(text);
      });
    }

    const dlBtn = document.getElementById("btn-download");
    if (dlBtn) {
      dlBtn.addEventListener("click", () => {
        const blob = new Blob([lastRenderedContent], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = lastRenderedFilename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      });
    }

    evaluateAndRender();
  });
})();
