"""EU CRA Article 14 24h/72h/14d SLA Clock & ENISA SRP Dossier Vault."""

__version__ = "0.1.0"

from .sbom_kev_matcher import (
    KevCatalogEntry,
    KevMatch,
    SbomComponent,
    match_cyclonedx_against_kev,
    parse_cyclonedx_components,
    parse_purl,
)
from .sla_clock import (
    AuditEvent,
    IncidentType,
    SlaAuditChain,
    SlaDeadline,
    SlaSchedule,
    compute_article_14_deadlines,
)
from .srp_dossier import (
    EU_CSIRT_DIRECTORY,
    EU_MEMBER_STATE_CSIRTS,
    SrpDossierPacket,
    SrpStage,
    build_srp_dossier,
    render_customer_advisory_markdown,
    render_srp_markdown,
)

__all__ = [
    "__version__",
    "AuditEvent",
    "EU_CSIRT_DIRECTORY",
    "EU_MEMBER_STATE_CSIRTS",
    "IncidentType",
    "KevCatalogEntry",
    "KevMatch",
    "SbomComponent",
    "SlaAuditChain",
    "SlaDeadline",
    "SlaSchedule",
    "SrpDossierPacket",
    "SrpStage",
    "build_srp_dossier",
    "compute_article_14_deadlines",
    "match_cyclonedx_against_kev",
    "parse_cyclonedx_components",
    "parse_purl",
    "render_customer_advisory_markdown",
    "render_srp_markdown",
]
