"""CycloneDX 1.5/1.6 SBOM parser and CISA KEV / active-exploitation matcher."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import unquote


@dataclass(frozen=True)
class ParsedPurl:
    raw: str
    pkg_type: str
    namespace: str
    name: str
    version: str

    @property
    def canonical_name(self) -> str:
        return f"{self.namespace}/{self.name}".lower() if self.namespace else self.name.lower()


@dataclass(frozen=True)
class SbomComponent:
    bom_ref: str
    name: str
    version: str
    purl: str
    cpe: str = ""
    supplier: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KevCatalogEntry:
    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: str
    due_date: str
    short_description: str = ""
    known_ransomware_campaign_use: str = "Unknown"
    affected_purls: tuple[str, ...] = field(default_factory=tuple)
    affected_versions: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class KevMatch:
    cve_id: str
    component_bom_ref: str
    component_name: str
    component_version: str
    component_purl: str
    match_reason: str
    date_added: str
    due_date: str
    known_ransomware_campaign_use: str
    actively_exploited: bool = True
    cra_article_14_triggered: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_purl(purl: str) -> ParsedPurl:
    """Parse a Package URL (pkg:type/[namespace/]name[@version][?qualifiers][#subpath])."""
    cleaned = purl.strip()
    if not cleaned.startswith("pkg:"):
        raise ValueError(f"Invalid PURL (missing pkg: prefix): {purl!r}")
    body = cleaned[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        raise ValueError(f"Invalid PURL (missing type/name separator): {purl!r}")
    pkg_type, rest = body.split("/", 1)
    if "@" in rest:
        path_part, version = rest.rsplit("@", 1)
    else:
        path_part, version = rest, ""
    segments = [unquote(seg) for seg in path_part.split("/") if seg]
    if not segments:
        raise ValueError(f"Invalid PURL (missing package name): {purl!r}")
    if len(segments) == 1:
        namespace, name = "", segments[0]
    else:
        namespace, name = "/".join(segments[:-1]), segments[-1]
    return ParsedPurl(
        raw=cleaned,
        pkg_type=pkg_type.lower(),
        namespace=namespace.lower(),
        name=name.lower(),
        version=unquote(version),
    )


def parse_cyclonedx_components(sbom: dict[str, Any]) -> list[SbomComponent]:
    """Extract normalized components from a CycloneDX 1.5/1.6 JSON document."""
    bom_format = str(sbom.get("bomFormat", ""))
    if bom_format and bom_format.lower() != "cyclonedx":
        raise ValueError(f"Unsupported SBOM format: {bom_format!r} (expected CycloneDX)")

    components: list[SbomComponent] = []
    seen_refs: set[str] = set()

    def _collect(item: dict[str, Any]) -> None:
        name = str(item.get("name", "")).strip()
        version = str(item.get("version", "")).strip()
        purl = str(item.get("purl", "")).strip()
        bom_ref = str(item.get("bom-ref", "")).strip() or purl or f"{name}@{version}"
        if name and bom_ref not in seen_refs:
            seen_refs.add(bom_ref)
            supplier_obj = item.get("supplier")
            supplier = str(supplier_obj.get("name", "")).strip() if isinstance(supplier_obj, dict) else ""
            components.append(
                SbomComponent(
                    bom_ref=bom_ref,
                    name=name,
                    version=version,
                    purl=purl,
                    cpe=str(item.get("cpe", "")).strip(),
                    supplier=supplier,
                )
            )
        for sub in item.get("components", []) or []:
            if isinstance(sub, dict):
                _collect(sub)

    metadata_comp = sbom.get("metadata", {}).get("component")
    if isinstance(metadata_comp, dict):
        _collect(metadata_comp)
    for comp in sbom.get("components", []) or []:
        if isinstance(comp, dict):
            _collect(comp)

    return components


def _normalize_token(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def parse_cisa_kev_feed(raw_feed: dict[str, Any]) -> list[KevCatalogEntry]:
    """Normalize a CISA KEV JSON catalog dictionary into KevCatalogEntry objects."""
    entries: list[KevCatalogEntry] = []
    for vuln in raw_feed.get("vulnerabilities", []) or []:
        cve_id = str(vuln.get("cveID", "")).strip()
        if not cve_id:
            continue
        entries.append(
            KevCatalogEntry(
                cve_id=cve_id,
                vendor_project=str(vuln.get("vendorProject", "")).strip(),
                product=str(vuln.get("product", "")).strip(),
                vulnerability_name=str(vuln.get("vulnerabilityName", "")).strip(),
                date_added=str(vuln.get("dateAdded", "")).strip(),
                due_date=str(vuln.get("dueDate", "")).strip(),
                short_description=str(vuln.get("shortDescription", "")).strip(),
                known_ransomware_campaign_use=str(vuln.get("knownRansomwareCampaignUse", "Unknown")).strip(),
                affected_purls=tuple(vuln.get("affectedPurls", ()) or ()),
                affected_versions=tuple(vuln.get("affectedVersions", ()) or ()),
            )
        )
    return entries


def match_cyclonedx_against_kev(
    sbom: dict[str, Any],
    kev_entries: list[KevCatalogEntry],
) -> list[KevMatch]:
    """Match CycloneDX SBOM components against CISA KEV actively exploited vulnerabilities."""
    components = parse_cyclonedx_components(sbom)
    if not components or not kev_entries:
        return []

    # Pre-index KEV entries once before scanning components.
    purl_exact: dict[tuple[str, str, str], list[tuple[int, int, str]]] = {}
    purl_any: dict[tuple[str, str], list[tuple[int, int, str]]] = {}
    prod_by_name: dict[str, list[tuple[int, str, str, frozenset[str] | None]]] = {}
    prod_by_cpe_prefix: dict[str, list[tuple[int, str, str, frozenset[str] | None]]] = {}

    for idx, kev in enumerate(kev_entries):
        for purl_pos, target_raw in enumerate(kev.affected_purls):
            try:
                target_purl = parse_purl(target_raw)
            except ValueError:
                continue
            if target_purl.version:
                exact_key = (target_purl.pkg_type, target_purl.canonical_name, target_purl.version)
                purl_exact.setdefault(exact_key, []).append((idx, purl_pos, target_raw))
            else:
                any_key = (target_purl.pkg_type, target_purl.canonical_name)
                purl_any.setdefault(any_key, []).append((idx, purl_pos, target_raw))

        if kev.product:
            prod_norm = _normalize_token(kev.product)
            if prod_norm:
                vendor_norm = _normalize_token(kev.vendor_project)
                versions_set = frozenset(kev.affected_versions) if kev.affected_versions else None
                entry_meta = (idx, prod_norm, vendor_norm, versions_set)
                prod_by_name.setdefault(prod_norm, []).append(entry_meta)
                if len(prod_norm) >= 4:
                    prod_by_cpe_prefix.setdefault(prod_norm[:4], []).append(entry_meta)

    matches: list[KevMatch] = []

    for comp in components:
        # Rank hits by (kev_idx, tier, purl_pos) where tier 0=purl, 1=product.
        # Matches the original nested-loop semantics: earliest entry wins on duplicate CVE IDs,
        # PURL beats product within the same entry, and earliest matching affected_purls wins.
        best_hits: dict[str, tuple[int, int, int, str]] = {}

        if comp.purl:
            try:
                parsed_comp_purl = parse_purl(comp.purl)
            except ValueError:
                parsed_comp_purl = None
            if parsed_comp_purl is not None:
                pkg_key = (parsed_comp_purl.pkg_type, parsed_comp_purl.canonical_name)
                for idx, purl_pos, target_raw in purl_any.get(pkg_key, ()):
                    cve_id = kev_entries[idx].cve_id
                    rank = (idx, 0, purl_pos)
                    prev = best_hits.get(cve_id)
                    if prev is None or rank < prev[:3]:
                        best_hits[cve_id] = (idx, 0, purl_pos, f"purl_match:{target_raw}")
                if parsed_comp_purl.version:
                    exact_key = (pkg_key[0], pkg_key[1], parsed_comp_purl.version)
                    for idx, purl_pos, target_raw in purl_exact.get(exact_key, ()):
                        cve_id = kev_entries[idx].cve_id
                        rank = (idx, 0, purl_pos)
                        prev = best_hits.get(cve_id)
                        if prev is None or rank < prev[:3]:
                            best_hits[cve_id] = (idx, 0, purl_pos, f"purl_match:{target_raw}")

        comp_name_norm = _normalize_token(comp.name)
        comp_cpe_lower = comp.cpe.lower()
        comp_supplier_norm = _normalize_token(comp.supplier) if comp.supplier else ""

        def _check_product_candidates(
            candidates: list[tuple[int, str, str, frozenset[str] | None]],
            check_cpe: bool,
        ) -> None:
            for idx, prod_norm, vendor_norm, versions_set in candidates:
                if check_cpe and prod_norm not in comp_cpe_lower:
                    continue
                if versions_set is not None and (not comp.version or comp.version not in versions_set):
                    continue
                if (
                    vendor_norm
                    and comp.supplier
                    and comp_supplier_norm != vendor_norm
                    and vendor_norm not in comp_cpe_lower
                ):
                    continue
                kev = kev_entries[idx]
                rank = (idx, 1, 0)
                prev = best_hits.get(kev.cve_id)
                if prev is None or rank < prev[:3]:
                    best_hits[kev.cve_id] = (idx, 1, 0, f"product_match:{kev.vendor_project}/{kev.product}")

        exact_name_cands = prod_by_name.get(comp_name_norm)
        if exact_name_cands:
            _check_product_candidates(exact_name_cands, check_cpe=False)

        if len(comp_cpe_lower) >= 4 and prod_by_cpe_prefix:
            for pos in range(len(comp_cpe_lower) - 3):
                prefix_cands = prod_by_cpe_prefix.get(comp_cpe_lower[pos : pos + 4])
                if prefix_cands:
                    _check_product_candidates(prefix_cands, check_cpe=True)

        for cve_id, (idx, _tier, _purl_pos, reason) in best_hits.items():
            kev = kev_entries[idx]
            matches.append(
                KevMatch(
                    cve_id=cve_id,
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


def parse_spdx_components(sbom: dict[str, Any]) -> list[SbomComponent]:
    """Extract normalized components from an SPDX 2.3 JSON document."""
    spdx_version = str(sbom.get("spdxVersion", "")).strip()
    if spdx_version and spdx_version != "SPDX-2.3":
        raise ValueError(f"Unsupported SPDX version: {spdx_version!r} (expected SPDX-2.3)")

    packages = sbom.get("packages", [])
    if not isinstance(packages, list):
        raise ValueError("Invalid SPDX SBOM: 'packages' must be a list")

    components: list[SbomComponent] = []
    seen_refs: set[str] = set()
    for package in packages:
        if not isinstance(package, dict):
            continue
        name = str(package.get("name", "")).strip()
        if not name:
            continue

        version = str(package.get("versionInfo", "")).strip()
        bom_ref = str(package.get("SPDXID", "")).strip() or f"{name}@{version}"
        supplier = str(package.get("supplier", "")).strip()
        purl = ""
        cpe = ""

        external_refs = package.get("externalRefs", [])
        if isinstance(external_refs, list):
            for external_ref in external_refs:
                if not isinstance(external_ref, dict):
                    continue
                category = str(external_ref.get("referenceCategory", "")).strip().upper()
                reference_type = str(external_ref.get("referenceType", "")).strip()
                locator = str(external_ref.get("referenceLocator", "")).strip()
                if not locator:
                    continue
                if category == "PACKAGE-MANAGER" and reference_type.lower() == "purl" and not purl:
                    purl = locator
                elif category == "SECURITY" and reference_type.lower() in {"cpe23type", "cpe22type"} and not cpe:
                    cpe = locator

        if bom_ref not in seen_refs:
            seen_refs.add(bom_ref)
            components.append(
                SbomComponent(
                    bom_ref=bom_ref,
                    name=name,
                    version=version,
                    purl=purl,
                    cpe=cpe,
                    supplier=supplier,
                )
            )
    return components


def parse_sbom_components(sbom: dict[str, Any]) -> list[SbomComponent]:
    """Detect and parse supported CycloneDX or SPDX 2.3 JSON SBOM documents."""
    if "bomFormat" in sbom:
        if str(sbom.get("bomFormat", "")).strip().lower() == "cyclonedx":
            return parse_cyclonedx_components(sbom)
        raise ValueError(f"Unsupported SBOM format: {sbom.get('bomFormat')!r}")
    if "spdxVersion" in sbom:
        return parse_spdx_components(sbom)
    raise ValueError("Unsupported SBOM format: unable to detect CycloneDX or SPDX 2.3")


def match_sbom_against_kev(
    sbom: dict[str, Any],
    kev_entries: list[KevCatalogEntry],
) -> list[KevMatch]:
    """Match CycloneDX or SPDX 2.3 SBOM components against CISA KEV."""
    components = parse_sbom_components(sbom)
    # Reuse the established matcher unchanged so both formats share identical
    # PURL, CPE/product, vendor, version, and deduplication semantics.
    normalized_sbom = {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "bom-ref": component.bom_ref,
                "name": component.name,
                "version": component.version,
                "purl": component.purl,
                "cpe": component.cpe,
                "supplier": {"name": component.supplier} if component.supplier else {},
            }
            for component in components
        ],
    }
    return match_cyclonedx_against_kev(normalized_sbom, kev_entries)
