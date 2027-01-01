"""Unit tests for CycloneDX 1.5/1.6 SBOM parsing and CISA KEV active-exploitation matching."""

import pytest

from cra_sla_vault.sbom_kev_matcher import (
    KevCatalogEntry,
    match_cyclonedx_against_kev,
    parse_cisa_kev_feed,
    parse_cyclonedx_components,
    parse_purl,
)


SAMPLE_CYCLONEDX_16 = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {
        "component": {
            "bom-ref": "root-edge-gw",
            "name": "acme-industrial-gateway",
            "version": "2.4.1",
            "purl": "pkg:generic/acme/industrial-gateway@2.4.1",
        }
    },
    "components": [
        {
            "bom-ref": "comp-openssl",
            "name": "openssl",
            "version": "3.0.7",
            "purl": "pkg:generic/openssl@3.0.7",
            "cpe": "cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*",
            "supplier": {"name": "OpenSSL"},
        },
        {
            "bom-ref": "comp-xz",
            "name": "xz-utils",
            "version": "5.6.0",
            "purl": "pkg:deb/debian/xz-utils@5.6.0?arch=amd64",
        },
        {
            "bom-ref": "comp-safe",
            "name": "zlib",
            "version": "1.3.1",
            "purl": "pkg:generic/zlib@1.3.1",
        },
    ],
}


def test_parse_purl_with_namespace_and_qualifiers() -> None:
    parsed = parse_purl("pkg:deb/debian/xz-utils@5.6.0?arch=amd64#src")
    assert parsed.pkg_type == "deb"
    assert parsed.namespace == "debian"
    assert parsed.name == "xz-utils"
    assert parsed.version == "5.6.0"
    assert parsed.canonical_name == "debian/xz-utils"


def test_parse_purl_rejects_invalid_prefix() -> None:
    with pytest.raises(ValueError, match="missing pkg: prefix"):
        parse_purl("openssl@3.0.7")


def test_parse_cyclonedx_components_includes_metadata_and_children() -> None:
    comps = parse_cyclonedx_components(SAMPLE_CYCLONEDX_16)
    names = {c.name for c in comps}
    assert names == {"acme-industrial-gateway", "openssl", "xz-utils", "zlib"}


def test_match_cyclonedx_against_kev_purl_and_product() -> None:
    kev_feed = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-3094",
                "vendorProject": "Tukaani",
                "product": "XZ Utils",
                "vulnerabilityName": "XZ Utils Backdoor",
                "dateAdded": "2024-03-29",
                "dueDate": "2024-04-19",
                "knownRansomwareCampaignUse": "Unknown",
                "affectedPurls": ["pkg:deb/debian/xz-utils@5.6.0"],
            },
            {
                "cveID": "CVE-2023-0286",
                "vendorProject": "OpenSSL",
                "product": "openssl",
                "vulnerabilityName": "OpenSSL X.400 Type Confusion",
                "dateAdded": "2023-02-07",
                "dueDate": "2023-02-28",
                "knownRansomwareCampaignUse": "Known",
                "affectedVersions": ["3.0.7"],
            },
            {
                "cveID": "CVE-2025-99999",
                "vendorProject": "OtherVendor",
                "product": "unrelated-pkg",
                "vulnerabilityName": "Unrelated",
                "dateAdded": "2025-01-01",
                "dueDate": "2025-01-22",
            },
        ]
    }
    entries = parse_cisa_kev_feed(kev_feed)
    matches = match_cyclonedx_against_kev(SAMPLE_CYCLONEDX_16, entries)
    assert len(matches) == 2
    by_cve = {m.cve_id: m for m in matches}
    assert set(by_cve.keys()) == {"CVE-2023-0286", "CVE-2024-3094"}
    assert by_cve["CVE-2024-3094"].match_reason.startswith("purl_match:")
    assert by_cve["CVE-2023-0286"].cra_article_14_triggered is True


def test_match_respects_version_filter_no_false_positive() -> None:
    entry = KevCatalogEntry(
        cve_id="CVE-2026-0001",
        vendor_project="OpenSSL",
        product="openssl",
        vulnerability_name="Patched in 3.0.7",
        date_added="2026-01-01",
        due_date="2026-01-22",
        affected_versions=("3.0.1", "3.0.2"),
    )
    assert match_cyclonedx_against_kev(SAMPLE_CYCLONEDX_16, [entry]) == []
