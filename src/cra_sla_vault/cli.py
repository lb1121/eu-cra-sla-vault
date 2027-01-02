"""Command-line interface for `cra-vault` (`scan`, `open-incident`, `export-srp`, `verify-chain`, `verify-license`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .billing_adapter import PlanTier, verify_offline_entitlement_token
from .sbom_kev_matcher import match_cyclonedx_against_kev, parse_cisa_kev_feed
from .sla_clock import IncidentType, SlaAuditChain, compute_article_14_deadlines
from .srp_dossier import (
    SrpStage,
    build_srp_dossier,
    render_customer_advisory_markdown,
    render_srp_markdown,
)
from .x402_gateway import (
    X402Network,
    build_x402_requirement,
    encode_payment_required_header,
)


def _cmd_scan(args: argparse.Namespace) -> int:
    sbom = json.loads(Path(args.sbom).read_text(encoding="utf-8"))
    kev_raw = json.loads(Path(args.kev).read_text(encoding="utf-8"))
    kev_entries = parse_cisa_kev_feed(kev_raw)
    matches = match_cyclonedx_against_kev(sbom, kev_entries)
    result = {
        "cra_article_14_triggered": len(matches) > 0,
        "match_count": len(matches),
        "matches": [m.to_dict() for m in matches],
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 2 if (args.fail_on_kev and matches) else 0


def _cmd_open_incident(args: argparse.Namespace) -> int:
    inc_type = IncidentType(args.incident_type)
    schedule = compute_article_14_deadlines(
        incident_id=args.incident_id,
        awareness_utc=args.awareness,
        incident_type=inc_type,
    )
    chain = SlaAuditChain(args.incident_id)
    chain.append(
        event_type="AWARENESS_LOGGED",
        timestamp_utc=args.awareness,
        actor=args.actor,
        payload={"incident_type": inc_type.value, "note": args.note},
    )
    if args.chain_out:
        Path(args.chain_out).write_text(chain.to_json(), encoding="utf-8")

    print(
        json.dumps(
            {
                "schedule": schedule.to_dict(),
                "audit_chain_tip_hash": chain.tip_hash,
                "chain_file": args.chain_out,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_verify_chain(args: argparse.Namespace) -> int:
    raw = Path(args.chain).read_text(encoding="utf-8")
    chain = SlaAuditChain.from_json(raw)
    ok, message = chain.verify_chain()
    print(json.dumps({"verified": ok, "message": message, "tip_hash": chain.tip_hash}, indent=2))
    return 0 if ok else 1


def _cmd_export_srp(args: argparse.Namespace) -> int:
    schedule = compute_article_14_deadlines(
        incident_id=args.incident_id,
        awareness_utc=args.awareness,
    )
    if args.chain:
        chain = SlaAuditChain.from_json(Path(args.chain).read_text(encoding="utf-8"))
    else:
        chain = SlaAuditChain(args.incident_id)
        chain.append("AWARENESS_LOGGED", args.awareness, args.email, {"auto_initialized": True})

    matches = []
    if args.sbom and args.kev:
        sbom = json.loads(Path(args.sbom).read_text(encoding="utf-8"))
        kev_entries = parse_cisa_kev_feed(json.loads(Path(args.kev).read_text(encoding="utf-8")))
        matches = match_cyclonedx_against_kev(sbom, kev_entries)

    states = [s.strip() for s in args.states.split(",") if s.strip()] if args.states else [args.country]
    packet = build_srp_dossier(
        stage=SrpStage(args.stage),
        manufacturer_name=args.manufacturer,
        manufacturer_contact_email=args.email,
        product_name=args.product,
        product_version=args.version,
        coordinator_country_code=args.country,
        affected_member_states=states,
        schedule=schedule,
        audit_chain=chain,
        kev_matches=matches,
        summary=args.summary,
        mitigation_or_corrective_action=args.mitigation,
    )
    if args.format == "json":
        print(json.dumps(packet.to_dict(), indent=2, ensure_ascii=False))
    elif args.format == "advisory":
        print(render_customer_advisory_markdown(packet))
    else:
        print(render_srp_markdown(packet))
    return 0


def _cmd_verify_license(args: argparse.Namespace) -> int:
    try:
        grant = verify_offline_entitlement_token(args.token, args.secret, now_epoch=args.now_epoch)
    except ValueError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps({"valid": True, "entitlement": grant.to_dict()}, indent=2))
    return 0


def _cmd_x402_quote(args: argparse.Namespace) -> int:
    tier = PlanTier(args.tier) if args.tier else None
    req = build_x402_requirement(
        recipient_wallet=args.wallet,
        resource=args.resource,
        tier=tier,
        network=X402Network(args.network),
    )
    print(
        json.dumps(
            {
                "http_status": 402,
                "headers": {"PAYMENT-REQUIRED": encode_payment_required_header(req)},
                "requirement": req.to_protocol_dict(),
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cra-vault",
        description="EU CRA Article 14 24h/72h/14d SLA Clock & ENISA SRP Dossier Vault CLI",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Match a CycloneDX SBOM against a CISA KEV JSON feed")
    p_scan.add_argument("--sbom", required=True)
    p_scan.add_argument("--kev", required=True)
    p_scan.add_argument("--fail-on-kev", action="store_true")
    p_scan.set_defaults(func=_cmd_scan)

    p_open = sub.add_parser("open-incident", help="Start an Article 14 24h/72h/14d SLA clock and SHA-256 chain")
    p_open.add_argument("--incident-id", required=True)
    p_open.add_argument("--awareness", required=True, help="UTC ISO-8601 awareness timestamp")
    p_open.add_argument("--actor", required=True)
    p_open.add_argument(
        "--incident-type",
        default=IncidentType.ACTIVELY_EXPLOITED_VULNERABILITY.value,
        choices=[e.value for e in IncidentType],
    )
    p_open.add_argument("--note", default="Initial CRA Art.14 awareness logged")
    p_open.add_argument("--chain-out", default="")
    p_open.set_defaults(func=_cmd_open_incident)

    p_ver = sub.add_parser("verify-chain", help="Verify an append-only SHA-256 SLA audit chain file")
    p_ver.add_argument("--chain", required=True)
    p_ver.set_defaults(func=_cmd_verify_chain)

    p_srp = sub.add_parser("export-srp", help="Export a pre-filled ENISA SRP dossier packet")
    p_srp.add_argument("--stage", required=True, choices=[s.value for s in SrpStage])
    p_srp.add_argument("--incident-id", required=True)
    p_srp.add_argument("--awareness", required=True)
    p_srp.add_argument("--manufacturer", required=True)
    p_srp.add_argument("--email", required=True)
    p_srp.add_argument("--product", required=True)
    p_srp.add_argument("--version", required=True)
    p_srp.add_argument("--country", required=True, help="EU Member State ISO-2 code (e.g. DE, FR, NL)")
    p_srp.add_argument("--states", default="", help="Comma-separated affected EU Member State codes")
    p_srp.add_argument("--chain", default="")
    p_srp.add_argument("--sbom", default="")
    p_srp.add_argument("--kev", default="")
    p_srp.add_argument("--summary", default="Actively exploited vulnerability identified in shipped SBOM.")
    p_srp.add_argument("--mitigation", default="Patch build and customer security advisory in progress.")
    p_srp.add_argument("--format", choices=["markdown", "json", "advisory"], default="markdown")
    p_srp.set_defaults(func=_cmd_export_srp)

    p_lic = sub.add_parser("verify-license", help="Offline-verify a Creem/Waffo/x402 entitlement token")
    p_lic.add_argument("--token", required=True)
    p_lic.add_argument("--secret", required=True)
    p_lic.add_argument("--now-epoch", type=int, default=None)
    p_lic.set_defaults(func=_cmd_verify_license)

    p_x402 = sub.add_parser("x402-quote", help="Generate an HTTP 402 x402 USDC payment quote for AI Agents")
    p_x402.add_argument("--wallet", required=True, help="Merchant EVM 0x wallet address")
    p_x402.add_argument("--tier", default="", choices=["", "solo_vendor", "team_compliance"])
    p_x402.add_argument("--network", default=X402Network.BASE.value, choices=[n.value for n in X402Network])
    p_x402.add_argument("--resource", default="/api/v1/cra/scan")
    p_x402.set_defaults(func=_cmd_x402_quote)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
