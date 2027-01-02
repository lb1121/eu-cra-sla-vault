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


def _reference_brute_force_match(sbom: dict, kev_entries: list[KevCatalogEntry]) -> list:
    """Reference O(C*K) matcher matching original pre-index semantics verbatim."""
    from cra_sla_vault.sbom_kev_matcher import KevMatch, _normalize_token

    components = parse_cyclonedx_components(sbom)
    matches = []
    seen_pairs: set[tuple[str, str]] = set()
    for comp in components:
        parsed_comp_purl = None
        if comp.purl:
            try:
                parsed_comp_purl = parse_purl(comp.purl)
            except ValueError:
                parsed_comp_purl = None
        comp_name_norm = _normalize_token(comp.name)
        comp_cpe_lower = comp.cpe.lower()
        for kev in kev_entries:
            reason = ""
            if parsed_comp_purl and kev.affected_purls:
                for target_raw in kev.affected_purls:
                    try:
                        target_purl = parse_purl(target_raw)
                    except ValueError:
                        continue
                    same_pkg = (
                        target_purl.pkg_type == parsed_comp_purl.pkg_type
                        and target_purl.canonical_name == parsed_comp_purl.canonical_name
                    )
                    if same_pkg and (not target_purl.version or target_purl.version == parsed_comp_purl.version):
                        reason = f"purl_match:{target_raw}"
                        break
            if not reason and kev.product:
                kev_prod_norm = _normalize_token(kev.product)
                kev_vendor_norm = _normalize_token(kev.vendor_project)
                name_hit = (
                    (kev_prod_norm and comp_name_norm == kev_prod_norm)
                    or (kev_prod_norm and len(kev_prod_norm) >= 4 and kev_prod_norm in comp_cpe_lower)
                )
                vendor_ok = (
                    not kev_vendor_norm
                    or not comp.supplier
                    or _normalize_token(comp.supplier) == kev_vendor_norm
                    or kev_vendor_norm in comp_cpe_lower
                )
                version_ok = (
                    not kev.affected_versions
                    or (comp.version and comp.version in kev.affected_versions)
                )
                if name_hit and vendor_ok and version_ok:
                    reason = f"product_match:{kev.vendor_project}/{kev.product}"
            if reason:
                pair = (kev.cve_id, comp.bom_ref)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    matches.append(
                        KevMatch(
                            cve_id=kev.cve_id,
                            component_bom_ref=comp.bom_ref,
                            component_name=comp.name,
                            component_version=comp.version,
                            component_purl=comp.purl,
                            match_reason=reason,
                            date_added=kev.date_added,
                            due_date=kev.due_date,
                            known_ransomware_campaign_use=kev.known_ransomware_campaign_use,
                        )
                    )
    return sorted(matches, key=lambda m: (m.cve_id, m.component_bom_ref))


def test_match_empty_inputs_and_invalid_format() -> None:
    empty_sbom = {"bomFormat": "CycloneDX", "components": []}
    sample_kev = [
        KevCatalogEntry("CVE-2026-1000", "Acme", "Widget", "Test", "2026-01-01", "2026-01-22")
    ]
    assert match_cyclonedx_against_kev(empty_sbom, sample_kev) == []
    assert match_cyclonedx_against_kev(SAMPLE_CYCLONEDX_16, []) == []
    with pytest.raises(ValueError, match="Unsupported SBOM format"):
        match_cyclonedx_against_kev({"bomFormat": "SPDX", "components": []}, [])


def test_match_indexed_parity_with_reference_edge_cases() -> None:
    edge_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            # Case sensitivity, qualifiers, subpath, encoded namespace
            {
                "bom-ref": "c-purl-case",
                "name": "Requests",
                "version": "2.31.0",
                "purl": "pkg:PYPI/Requests@2.31.0?repository_url=https://pypi.example.com#sub/dir",
            },
            # Encoded scoped npm package
            {
                "bom-ref": "c-npm-scope",
                "name": "core",
                "version": "1.2.3",
                "purl": "pkg:npm/%40acme/core@1.2.3?vcs_url=git+https://example.com/repo",
            },
            # Unversioned component PURL vs unversioned/versioned KEV PURL
            {
                "bom-ref": "c-unver",
                "name": "busybox",
                "version": "",
                "purl": "pkg:generic/busybox",
            },
            # Short product name (< 4 chars) only matches exact normalized name, not CPE
            {
                "bom-ref": "c-short-name",
                "name": "jq",
                "version": "1.7",
                "cpe": "cpe:2.3:a:other:libgo:1.0:*:*:*:*:*:*:*",
            },
            # CPE substring match (product >= 4 chars) with vendor mismatch vs CPE vendor match
            {
                "bom-ref": "c-cpe-hit",
                "name": "custom-bundle",
                "version": "3.0.7",
                "cpe": "cpe:2.3:a:openssl:libopenssl-fips:3.0.7:*:*:*:*:*:*:*",
                "supplier": {"name": "WrongSupplier"},
            },
            # Punctuation-only supplier must still fail vendor check when vendor not in CPE
            {
                "bom-ref": "c-punct-supplier",
                "name": "alpha-lib",
                "version": "1.0.0",
                "supplier": {"name": "---"},
            },
            # Empty version should not match affected_versions=("",)
            {
                "bom-ref": "c-empty-ver",
                "name": "beta-lib",
                "version": "",
            },
            # Component matching same CVE via both PURL and product, plus duplicate CVE entries
            {
                "bom-ref": "c-dup-cve",
                "name": "dup-pkg",
                "version": "2.0.0",
                "purl": "pkg:pypi/dup-pkg@2.0.0",
                "supplier": {"name": "DupVendor"},
            },
            # Unversioned + versioned PURLs in same KEV entry
            {
                "bom-ref": "c-multi-purl",
                "name": "multi-pkg",
                "version": "4.5.6",
                "purl": "pkg:cargo/multi-pkg@4.5.6",
            },
        ],
    }

    kev_entries = [
        KevCatalogEntry(
            cve_id="CVE-2026-0010",
            vendor_project="PSF",
            product="requests",
            vulnerability_name="Case/qualifier/subpath PURL",
            date_added="2026-01-01",
            due_date="2026-01-22",
            affected_purls=("bad-purl", "pkg:pypi/requests@2.31.0?os=linux#other"),
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0011",
            vendor_project="Acme",
            product="core",
            vulnerability_name="Scoped npm PURL",
            date_added="2026-01-01",
            due_date="2026-01-22",
            affected_purls=("pkg:npm/@acme/core@1.2.3",),
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0012",
            vendor_project="BusyBox",
            product="busybox",
            vulnerability_name="Unversioned PURL match",
            date_added="2026-01-01",
            due_date="2026-01-22",
            affected_purls=("pkg:generic/busybox@1.36.0", "pkg:generic/busybox"),
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0013",
            vendor_project="jqlang",
            product="jq",
            vulnerability_name="Short name match",
            date_added="2026-01-01",
            due_date="2026-01-22",
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0014",
            vendor_project="Google",
            product="go",
            vulnerability_name="Short name must not match CPE substring",
            date_added="2026-01-01",
            due_date="2026-01-22",
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0015",
            vendor_project="OpenSSL",
            product="Open-SSL",
            vulnerability_name="CPE substring + vendor in CPE",
            date_added="2026-01-01",
            due_date="2026-01-22",
            affected_versions=("3.0.7",),
        ),
        # Shares 4-char CPE prefix ("open") with c-cpe-hit but full product does not match.
        KevCatalogEntry(
            cve_id="CVE-2026-0022",
            vendor_project="OpenSSL",
            product="openldap",
            vulnerability_name="4-char CPE prefix collision rejected",
            date_added="2026-01-01",
            due_date="2026-01-22",
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0016",
            vendor_project="AlphaVendor",
            product="alpha-lib",
            vulnerability_name="Punctuation-only supplier rejected",
            date_added="2026-01-01",
            due_date="2026-01-22",
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0017",
            vendor_project="BetaVendor",
            product="beta-lib",
            vulnerability_name="Empty version rejected",
            date_added="2026-01-01",
            due_date="2026-01-22",
            affected_versions=("",),
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0018",
            vendor_project="---",
            product="---",
            vulnerability_name="Punctuation-only product ignored",
            date_added="2026-01-01",
            due_date="2026-01-22",
        ),
        # Duplicate CVE ID: entry 0 matches by product_match, entry 1 matches by purl_match.
        # Original loop yields entry 0 (product_match).
        KevCatalogEntry(
            cve_id="CVE-2026-0019",
            vendor_project="DupVendor",
            product="dup-pkg",
            vulnerability_name="First dup entry (product)",
            date_added="2026-01-01",
            due_date="2026-01-22",
        ),
        KevCatalogEntry(
            cve_id="CVE-2026-0019",
            vendor_project="DupVendor",
            product="dup-pkg",
            vulnerability_name="Second dup entry (purl)",
            date_added="2026-01-02",
            due_date="2026-01-23",
            affected_purls=("pkg:pypi/dup-pkg@2.0.0",),
        ),
        # Single entry matching both versioned and unversioned PURLs + product: first matching PURL wins.
        KevCatalogEntry(
            cve_id="CVE-2026-0020",
            vendor_project="Multi",
            product="multi-pkg",
            vulnerability_name="Multi PURL precedence",
            date_added="2026-01-01",
            due_date="2026-01-22",
            affected_purls=("pkg:cargo/multi-pkg@4.5.6", "pkg:cargo/multi-pkg"),
        ),
        # Unversioned listed before versioned: unversioned must win because it appears earlier.
        KevCatalogEntry(
            cve_id="CVE-2026-0021",
            vendor_project="Multi",
            product="multi-pkg",
            vulnerability_name="Unversioned before versioned",
            date_added="2026-01-01",
            due_date="2026-01-22",
            affected_purls=("pkg:cargo/multi-pkg", "pkg:cargo/multi-pkg@4.5.6"),
        ),
    ]

    actual = match_cyclonedx_against_kev(edge_sbom, kev_entries)
    expected = _reference_brute_force_match(edge_sbom, kev_entries)
    assert actual == expected

    by_cve = {m.cve_id: m for m in actual}
    assert by_cve["CVE-2026-0010"].match_reason == "purl_match:pkg:pypi/requests@2.31.0?os=linux#other"
    assert by_cve["CVE-2026-0011"].match_reason == "purl_match:pkg:npm/@acme/core@1.2.3"
    assert by_cve["CVE-2026-0012"].match_reason == "purl_match:pkg:generic/busybox"
    assert by_cve["CVE-2026-0013"].match_reason == "product_match:jqlang/jq"
    assert "CVE-2026-0014" not in by_cve
    assert by_cve["CVE-2026-0015"].match_reason == "product_match:OpenSSL/Open-SSL"
    assert "CVE-2026-0022" not in by_cve
    assert "CVE-2026-0016" not in by_cve
    assert "CVE-2026-0017" not in by_cve
    assert "CVE-2026-0018" not in by_cve
    assert by_cve["CVE-2026-0019"].match_reason == "product_match:DupVendor/dup-pkg"
    assert by_cve["CVE-2026-0020"].match_reason == "purl_match:pkg:cargo/multi-pkg@4.5.6"
    assert by_cve["CVE-2026-0021"].match_reason == "purl_match:pkg:cargo/multi-pkg"



SPDX_23_SAMPLE = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "sample-project",
    "packages": [
        {
            "SPDXID": "SPDXRef-OpenSSL",
            "name": "openssl",
            "versionInfo": "3.0.7",
            "supplier": "Organization: OpenSSL",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:generic/openssl@3.0.7",
                },
                {
                    "referenceCategory": "SECURITY",
                    "referenceType": "cpe23Type",
                    "referenceLocator": "cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*",
                },
            ],
        },
        {
            "SPDXID": "SPDXRef-XZ",
            "name": "xz-utils",
            "versionInfo": "5.6.0",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:deb/debian/xz-utils@5.6.0",
                },
                {
                    "referenceCategory": "SECURITY",
                    "referenceType": "cpe22Type",
                    "referenceLocator": "cpe:/a:tukaani:xz:5.6.0",
                },
            ],
        },
        {"SPDXID": "SPDXRef-Minimal", "name": "minimal-package"},
    ],
}


def test_parse_spdx_components_extracts_package_metadata_and_external_refs() -> None:
    from cra_sla_vault.sbom_kev_matcher import parse_spdx_components

    components = parse_spdx_components(SPDX_23_SAMPLE)
    by_name = {component.name: component for component in components}
    assert set(by_name) == {"openssl", "xz-utils", "minimal-package"}
    assert by_name["openssl"].bom_ref == "SPDXRef-OpenSSL"
    assert by_name["openssl"].version == "3.0.7"
    assert by_name["openssl"].supplier == "Organization: OpenSSL"
    assert by_name["openssl"].purl == "pkg:generic/openssl@3.0.7"
    assert by_name["openssl"].cpe.startswith("cpe:2.3:")
    assert by_name["xz-utils"].purl == "pkg:deb/debian/xz-utils@5.6.0"
    assert by_name["xz-utils"].cpe == "cpe:/a:tukaani:xz:5.6.0"
    assert by_name["minimal-package"].version == ""
    assert by_name["minimal-package"].purl == ""
    assert by_name["minimal-package"].cpe == ""


def test_parse_spdx_components_ignores_malformed_optional_external_refs() -> None:
    from cra_sla_vault.sbom_kev_matcher import parse_spdx_components

    sbom = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "SPDXID": "SPDXRef-One",
                "name": "one",
                "externalRefs": [
                    None,
                    {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl"},
                    {"referenceCategory": "OTHER", "referenceType": "purl", "referenceLocator": "pkg:pypi/one"},
                ],
            },
            {"name": "", "SPDXID": "SPDXRef-Empty"},
        ],
    }
    components = parse_spdx_components(sbom)
    assert len(components) == 1
    assert components[0].purl == ""


def test_parse_sbom_auto_detects_spdx_and_cyclonedx() -> None:
    from cra_sla_vault.sbom_kev_matcher import parse_sbom_components

    assert len(parse_sbom_components(SPDX_23_SAMPLE)) == 3
    assert len(parse_sbom_components(SAMPLE_CYCLONEDX_16)) == 4


def test_match_spdx_against_kev_uses_existing_purl_and_cpe_matching() -> None:
    from cra_sla_vault.sbom_kev_matcher import match_sbom_against_kev

    kev_entries = [
        KevCatalogEntry(
            cve_id="CVE-2024-3094",
            vendor_project="Tukaani",
            product="xz-utils",
            vulnerability_name="XZ Utils",
            date_added="2024-03-29",
            due_date="2024-04-19",
            affected_purls=("pkg:deb/debian/xz-utils@5.6.0",),
        ),
        KevCatalogEntry(
            cve_id="CVE-2023-0286",
            vendor_project="OpenSSL",
            product="openssl",
            vulnerability_name="OpenSSL",
            date_added="2023-02-07",
            due_date="2023-02-28",
            affected_versions=("3.0.7",),
        ),
    ]
    matches = match_sbom_against_kev(SPDX_23_SAMPLE, kev_entries)
    assert {match.cve_id for match in matches} == {"CVE-2023-0286", "CVE-2024-3094"}
    assert next(match for match in matches if match.cve_id == "CVE-2024-3094").match_reason.startswith("purl_match:")


def test_parse_spdx_rejects_unsupported_version_and_format() -> None:
    from cra_sla_vault.sbom_kev_matcher import parse_sbom_components

    with pytest.raises(ValueError, match="Unsupported SPDX version"):
        parse_sbom_components({"spdxVersion": "SPDX-3.0", "packages": []})
    with pytest.raises(ValueError, match="Unsupported SBOM format"):
        parse_sbom_components({"documentType": "unknown"})


def test_match_spdx_against_kev_uses_cpe_fallback() -> None:
    from cra_sla_vault.sbom_kev_matcher import match_sbom_against_kev

    sbom = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "SPDXID": "SPDXRef-CPE-only",
                "name": "openssl-wrapper",
                "versionInfo": "3.0.7",
                "externalRefs": [
                    {
                        "referenceCategory": "SECURITY",
                        "referenceType": "cpe23Type",
                        "referenceLocator": "cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*",
                    }
                ],
            }
        ],
    }
    kev = KevCatalogEntry(
        cve_id="CVE-2023-0286",
        vendor_project="OpenSSL",
        product="openssl",
        vulnerability_name="OpenSSL CPE fallback",
        date_added="2023-02-07",
        due_date="2023-02-28",
        affected_versions=("3.0.7",),
    )
    matches = match_sbom_against_kev(sbom, [kev])
    assert len(matches) == 1
    assert matches[0].match_reason == "product_match:OpenSSL/openssl"
