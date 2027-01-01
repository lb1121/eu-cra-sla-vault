"""Tests for interactive web previewer, 27 EU CSIRTs, 36 KEVs, companion page, and MoR disclosures."""

from __future__ import annotations

import re
from pathlib import Path


WEB_DIR = Path(__file__).resolve().parents[1] / "web"

EU_27_CODES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI",
    "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU",
    "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
}

REQUIRED_KEV_ECOSYSTEMS = [
    "xz-utils", "openssl", "log4j-core", "curl", "libwebp", "zlib",
    "openssh", "busybox", "linux", "nginx", "redis", "postgresql",
    "sqlite", "expat", "sudo", "glibc", "spring-beans", "spring-webmvc",
    "tomcat", "activemq", "netty", "jackson-databind", "commons-text",
    "dropbear", "u-boot", "wolfssl", "mbedtls", "mosquitto", "lighttpd",
    "nextjs", "jenkins", "git", "libcue", "ghostscript", "imagemagick",
    "traefik",
]


def test_web_previewer_assets_exist_and_include_mandatory_mor_disclosures() -> None:
    html = " ".join((WEB_DIR / "index.html").read_text(encoding="utf-8").split())
    js = " ".join((WEB_DIR / "app.js").read_text(encoding="utf-8").split())
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

    assert len(css) > 1000
    assert "14-day unconditional full refund" in html
    assert "cancel-anytime" in html
    assert "does not currently expose a public automated submission API" in html
    assert "does not currently expose a public automated submission API" in js
    assert "Zero-Upload" in html
    assert "crypto.subtle.digest" in js


def test_web_index_and_js_cover_all_27_eu_csirts_and_36_kevs() -> None:
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    select_match = re.search(r'<select[^>]*id="csirt-country"[^>]*>(.*?)</select>', html, re.S)
    assert select_match, "Missing #csirt-country select element"
    option_codes = set(re.findall(r'<option[^>]*value="([A-Z]{2})"', select_match.group(1)))
    assert option_codes == EU_27_CODES

    csirt_obj = re.search(r"const CSIRT_NAMES\s*=\s*\{(.*?)\};", js, re.S)
    assert csirt_obj, "Missing CSIRT_NAMES map in app.js"
    js_codes = set(re.findall(r"\b([A-Z]{2})\s*:", csirt_obj.group(1)))
    assert js_codes == EU_27_CODES

    kev_block = re.search(r"const EMBEDDED_KEV_SNAPSHOT\s*=\s*\[(.*?)\];", js, re.S)
    assert kev_block, "Missing EMBEDDED_KEV_SNAPSHOT array in app.js"
    cve_ids = re.findall(r'cveId:\s*"CVE-\d{4}-\d+"', kev_block.group(1))
    assert len(cve_ids) >= 36, f"Expected >= 36 embedded KEV CVEs, got {len(cve_ids)}"
    for pkg in REQUIRED_KEV_ECOSYSTEMS:
        assert f'"{pkg}"' in kev_block.group(1), f"Missing ecosystem in EMBEDDED_KEV_SNAPSHOT: {pkg}"


def test_web_index_supports_upload_live_kev_3_exports_and_x402_modal() -> None:
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    assert 'type="file"' in html
    assert 'accept=".json' in html
    assert "/api/kev" in js
    assert "Sync Live CISA KEV Catalog" in html
    assert "ENISA SRP Dossier" in html
    assert "Customer Security Advisory" in html
    assert "Sealed Audit JSON" in html
    assert "btn-download" in html
    assert "checkout-modal" in html
    assert "/api/checkout" in js
    assert "/api/x402/quote" in js
    assert "data-plan=\"solo_vendor\"" in html
    assert "data-plan=\"team_compliance\"" in html


def test_cu_screen_shield_page_and_legal_brand_scrub() -> None:
    cu_html = (WEB_DIR / "cu-screen-shield.html").read_text(encoding="utf-8")
    assert "CU Screen Shield" in cu_html
    assert "0.141ms" in cu_html
    assert "wrap-mcp" in cu_html
    assert "MIT" in cu_html
    assert "data-plan=\"cu_shield_pro\"" in cu_html
    assert "data-plan=\"cu_shield_team\"" in cu_html
    assert "14-day unconditional full refund" in cu_html
    assert "<table" in cu_html
    assert "checkout-modal" in cu_html
    assert "./index.html" in cu_html or 'href="/"' in cu_html

    for page_name in ("index.html", "cu-screen-shield.html", "terms.html", "privacy.html", "refund.html"):
        text = (WEB_DIR / page_name).read_text(encoding="utf-8")
        assert "shieldlab.top" in text
        assert "support@shieldlab.top" in text
        assert "operated by ShieldLab" in text if page_name == "terms.html" else True
