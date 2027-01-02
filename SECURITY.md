# Security Policy

## Supported Versions

Only the latest release line receives security fixes and vulnerability triage updates.

| Version | Supported |
| --- | --- |
| `0.2.x` (`main`) | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities affecting `cra-sla-vault`, `action.yml`, or `shieldlab.top` Cloudflare Pages Functions.

Preferred reporting channels:

1. **GitHub Private Vulnerability Reporting** (recommended): open a confidential draft advisory at <https://github.com/lb1121/eu-cra-sla-vault/security/advisories/new>.
2. **Encrypted / Coordinated Email**: send a minimal reproduction and impact summary to `security@shieldlab.top` (general support: `support@shieldlab.top`).

Include the following where possible:
- Affected component (`cli`, `sbom_kev_matcher`, `sla_clock`, `srp_dossier`, `action.yml`, `web/`, or `functions/api/*`).
- Steps to reproduce or a minimal CycloneDX/KEV fixture.
- Expected vs. observed behavior and potential security impact.

## Response SLA

- **Initial acknowledgment**: within **48 hours** (2 business days).
- **Triage & severity assessment**: within **5 business days**.
- **Remediation**: coordinated patch release within **7 days** for Critical/High findings, with advisory credit upon request.

## Scope & Architecture Notes

- The open-source Python CLI (`src/cra_sla_vault/`) has **zero runtime dependencies** and runs fully offline when given local SBOM and CISA KEV snapshots.
- `action.yml` downloads the upstream CISA KEV JSON feed only when `kev_path` is omitted, and contacts `vault_endpoint` only when `vault_token` is explicitly configured.
- The hosted browser previewer at `https://shieldlab.top/` computes SHA-256 digests locally via WebCrypto (`crypto.subtle.digest`) without uploading raw SBOM files.
