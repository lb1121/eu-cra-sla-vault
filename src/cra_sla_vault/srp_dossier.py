"""Pre-filled ENISA Single Reporting Platform (SRP) dossier & Customer Security Advisory exporter."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any

from .sbom_kev_matcher import KevMatch
from .sla_clock import SlaAuditChain, SlaSchedule


class SrpStage(str, Enum):
    EARLY_WARNING_24H = "early_warning"
    NOTIFICATION_72H = "notification"
    FINAL_REPORT = "final_report"


EU_CSIRT_DIRECTORY: dict[str, str] = {
    "AT": "CERT.at (Austria)",
    "BE": "CCB / CERT.be (Belgium)",
    "BG": "CERT Bulgaria",
    "HR": "National CERT Croatia (CARNET)",
    "CY": "CSIRT-CY (Cyprus)",
    "CZ": "NUKIB / GovCERT.CZ (Czechia)",
    "DK": "CFCS / DKCERT (Denmark)",
    "EE": "CERT-EE (RIA) (Estonia)",
    "FI": "NCSC-FI (Finland)",
    "FR": "CERT-FR / ANSSI (France)",
    "DE": "CERT-Bund / BSI (Germany)",
    "GR": "GR-CSIRT / NCSA (Greece)",
    "HU": "NBSZ NKI (Hungary)",
    "IE": "CSIRT-IE / NCSC Ireland",
    "IT": "CSIRT Italia / ACN (Italy)",
    "LV": "CERT.LV (Latvia)",
    "LT": "NKSC / CERT-LT (Lithuania)",
    "LU": "CIRCL / GOVCERT.LU (Luxembourg)",
    "MT": "CSIRTMalta",
    "NL": "NCSC-NL (Netherlands)",
    "PL": "CERT Polska / CSIRT NASK (Poland)",
    "PT": "CNCS / CERT.PT (Portugal)",
    "RO": "DNSC / CERT-RO (Romania)",
    "SK": "SK-CERT (NBU) (Slovakia)",
    "SI": "SI-CERT (Slovenia)",
    "ES": "INCIBE-CERT / CCN-CERT (Spain)",
    "SE": "CERT-SE (Sweden)",
}

# Backwards-compatible alias kept for existing callers and imports.
EU_MEMBER_STATE_CSIRTS: dict[str, str] = EU_CSIRT_DIRECTORY

ENISA_SRP_API_DISCLOSURE = (
    "ENISA Single Reporting Platform (SRP) does not currently expose a public automated submission API. "
    "Use this pre-filled, SHA-256 sealed dossier packet for direct copy-paste or upload in the official ENISA SRP portal."
)


@dataclass(frozen=True)
class SrpDossierPacket:
    schema_version: str
    stage: str
    incident_id: str
    manufacturer_name: str
    manufacturer_contact_email: str
    product_name: str
    product_version: str
    coordinator_csirt_country: str
    coordinator_csirt_name: str
    affected_member_states: tuple[str, ...]
    awareness_utc: str
    statutory_deadline_utc: str
    audit_chain_tip_hash: str
    audit_chain_verified: bool
    matched_cves: tuple[str, ...]
    affected_purls: tuple[str, ...]
    summary: str
    mitigation_or_corrective_action: str
    submission_mode_notice: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_srp_dossier(
    *,
    stage: SrpStage,
    manufacturer_name: str,
    manufacturer_contact_email: str,
    product_name: str,
    product_version: str,
    coordinator_country_code: str,
    affected_member_states: list[str],
    schedule: SlaSchedule,
    audit_chain: SlaAuditChain,
    kev_matches: list[KevMatch],
    summary: str,
    mitigation_or_corrective_action: str,
) -> SrpDossierPacket:
    """Assemble a Regulation (EU) 2024/2847 Article 14 ENISA SRP dossier packet."""
    cc = coordinator_country_code.strip().upper()
    if cc not in EU_CSIRT_DIRECTORY:
        raise ValueError(f"Unsupported EU Member State code: {coordinator_country_code!r}")

    normalized_states = tuple(
        sorted({s.strip().upper() for s in affected_member_states if s.strip().upper() in EU_CSIRT_DIRECTORY})
    )
    if not normalized_states:
        normalized_states = (cc,)

    ok, reason = audit_chain.verify_chain()
    if not ok:
        raise ValueError(f"Refusing to export SRP dossier from tampered audit chain: {reason}")

    deadline_map = {
        SrpStage.EARLY_WARNING_24H: schedule.early_warning_24h.due_utc,
        SrpStage.NOTIFICATION_72H: schedule.notification_72h.due_utc,
        SrpStage.FINAL_REPORT: schedule.final_report.due_utc,
    }

    matched_cves = tuple(sorted({m.cve_id for m in kev_matches}))
    affected_purls = tuple(sorted({m.component_purl for m in kev_matches if m.component_purl}))

    return SrpDossierPacket(
        schema_version="cra_srp_dossier_v1",
        stage=stage.value,
        incident_id=schedule.incident_id,
        manufacturer_name=manufacturer_name.strip(),
        manufacturer_contact_email=manufacturer_contact_email.strip(),
        product_name=product_name.strip(),
        product_version=product_version.strip(),
        coordinator_csirt_country=cc,
        coordinator_csirt_name=EU_CSIRT_DIRECTORY[cc],
        affected_member_states=normalized_states,
        awareness_utc=schedule.awareness_utc,
        statutory_deadline_utc=deadline_map[stage],
        audit_chain_tip_hash=audit_chain.tip_hash,
        audit_chain_verified=ok,
        matched_cves=matched_cves,
        affected_purls=affected_purls,
        summary=summary.strip(),
        mitigation_or_corrective_action=mitigation_or_corrective_action.strip(),
        submission_mode_notice=ENISA_SRP_API_DISCLOSURE,
    )


def render_srp_markdown(packet: SrpDossierPacket) -> str:
    """Render a copy-paste-ready ENISA SRP dossier packet in Markdown."""
    cves = ", ".join(packet.matched_cves) if packet.matched_cves else "None linked"
    purls = "\n".join(f"- `{p}`" for p in packet.affected_purls) if packet.affected_purls else "- None linked"
    states = ", ".join(packet.affected_member_states)
    return "\n".join(
        [
            f"# ENISA SRP Dossier Packet — `{packet.stage}` ({packet.incident_id})",
            "",
            f"> **Portal Notice:** {packet.submission_mode_notice}",
            "",
            "## 1. Manufacturer & Product Identification",
            f"- **Manufacturer:** {packet.manufacturer_name} ({packet.manufacturer_contact_email})",
            f"- **Product with Digital Elements:** {packet.product_name} `{packet.product_version}`",
            f"- **Coordinator CSIRT:** {packet.coordinator_csirt_name} (`{packet.coordinator_csirt_country}`)",
            f"- **Affected EU Member States:** {states}",
            "",
            "## 2. Article 14 Statutory Timeline & Cryptographic Seal",
            f"- **Manufacturer Awareness (UTC):** `{packet.awareness_utc}`",
            f"- **Stage Deadline (UTC):** `{packet.statutory_deadline_utc}`",
            f"- **SHA-256 Audit Chain Tip:** `{packet.audit_chain_tip_hash}` (verified=`{packet.audit_chain_verified}`)",
            "",
            "## 3. Actively Exploited Vulnerabilities & SBOM PURLs",
            f"- **Matched CVEs:** {cves}",
            purls,
            "",
            "## 4. Assessment & Corrective Measures",
            f"- **Summary:** {packet.summary}",
            f"- **Mitigation / Patch:** {packet.mitigation_or_corrective_action}",
            "",
        ]
    )


def render_customer_advisory_markdown(packet: SrpDossierPacket) -> str:
    """Render a B2B Customer Security Advisory bulletin with CRA Art. 14 transparency notices."""
    cves = ", ".join(packet.matched_cves) if packet.matched_cves else "Under active triage"
    purls = "\n".join(f"- `{p}`" for p in packet.affected_purls) if packet.affected_purls else "- Pending component inventory confirmation"
    states = ", ".join(packet.affected_member_states)
    return "\n".join(
        [
            f"# Customer Security Advisory — {packet.product_name} `{packet.product_version}` ({packet.incident_id})",
            "",
            f"> **Published by:** {packet.manufacturer_name} PSIRT (`{packet.manufacturer_contact_email}`)  ",
            f"> **Awareness Timestamp (UTC):** `{packet.awareness_utc}`  ",
            f"> **Evidence Chain Tip (SHA-256):** `{packet.audit_chain_tip_hash}`",
            "",
            "## 1. Executive Summary & CVE Impact",
            f"- **Affected Product:** {packet.product_name} `{packet.product_version}`",
            f"- **Active Exploitation CVEs:** {cves}",
            f"- **Impact Assessment:** {packet.summary}",
            "",
            "## 2. Affected Versions & Package URLs (PURL)",
            purls,
            "",
            "## 3. Recommended Mitigation & Corrective Steps",
            f"{packet.mitigation_or_corrective_action}",
            "",
            "## 4. Regulation (EU) 2024/2847 Article 14 Transparency Notice",
            (
                f"This advisory is issued in accordance with **Regulation (EU) 2024/2847 Article 14** "
                f"(Cyber Resilience Act) notification obligations. Our coordinating national CSIRT is "
                f"**{packet.coordinator_csirt_name}** (`{packet.coordinator_csirt_country}`), covering "
                f"affected EU Member States: {states}. Current statutory stage deadline (`{packet.stage}`): "
                f"`{packet.statutory_deadline_utc}`."
            ),
            "",
            f"> **Portal Notice:** {packet.submission_mode_notice}",
            "",
            "## 5. Support & Verification Contact",
            f"Customers deploying {packet.product_name} should apply the corrective steps above and contact `{packet.manufacturer_contact_email}` for remediation verification hashes.",
            "",
        ]
    )
