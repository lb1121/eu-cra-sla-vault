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
    matches: list[KevMatch] = []
    seen_pairs: set[tuple[str, str]] = set()

    for comp in components:
        parsed_comp_purl: ParsedPurl | None = None
        if comp.purl:
            try:
                parsed_comp_purl = parse_purl(comp.purl)
            except ValueError:
                parsed_comp_purl = None

        comp_name_norm = _normalize_token(comp.name)
        comp_cpe_lower = comp.cpe.lower()

        for kev in kev_entries:
            reason = ""
            # 1. Exact or versioned PURL match (highest precision)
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

            # 2. Product + optional version match (fallback for raw CISA KEV entries without PURLs)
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
