<p align="center"><a href="README.md"><strong>English</strong></a> &bull; <a href="README.zh-CN.md">简体中文</a> &bull; <a href="https://shieldlab.top/">shieldlab.top</a></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img alt="cra-sla-vault — EU CRA Article 14 SLA clocks, CycloneDX-to-KEV gate, and 27-CSIRT ENISA SRP dossier builder" src="docs/assets/hero-light.svg" width="100%">
</picture>

# Ship EU CRA Article 14 Evidence in Seconds

`cra-sla-vault` matches CycloneDX 1.5/1.6 SBOMs against CISA KEV active-exploitation catalogs, computes statutory **Regulation (EU) 2024/2847 Article 14** (`24h / 72h / 14d`) deadlines on an append-only SHA-256 chain, and exports ENISA SRP dossiers for all 27 EU Member State CSIRTs. It ships as a zero-dependency Apache-2.0 Python CLI and composite GitHub Action with an optional hosted vault at [shieldlab.top](https://shieldlab.top/).

<p align="center">
  <a href="https://github.com/lb1121/eu-cra-sla-vault/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/lb1121/eu-cra-sla-vault/ci.yml?branch=main&style=flat-square&label=CI"></a>
  <img alt="Coverage" src="https://img.shields.io/badge/coverage-98.92%25-34D399?style=flat-square">
  <img alt="Python" src="https://img.shields.io/badge/python-%3E%3D3.10-60A5FA?style=flat-square">
  <img alt="Runtime Deps" src="https://img.shields.io/badge/runtime%20deps-0-34D399?style=flat-square">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square"></a>
</p>

[**Get Started in 15 Seconds →**](#quickstart)

> **ENISA Portal Notice:** The official ENISA Single Reporting Platform (SRP) does not currently expose a public automated submission API. `cra-sla-vault` generates SHA-256 sealed, copy-paste-ready dossiers for direct filing in the official SRP portal.

## Quickstart

Prerequisite: **Python >= 3.10** (zero runtime dependencies; works on Linux, macOS, and Windows).

### 1. Local CLI (`cra-vault`)

```bash
# 1. Install editable CLI and verify version
pip install -e .
cra-vault --version

# 2. Match a CycloneDX 1.5/1.6 SBOM against a local CISA KEV snapshot
cra-vault scan --sbom sbom.cdx.json --kev cisa_kev.json --fail-on-kev

# 3. Open an Article 14 SLA clock and append-only SHA-256 audit chain
cra-vault open-incident --incident-id CRA-2027-01 --awareness 2027-01-01T08:00:00Z --actor psirt@example.com --chain-out chain.json

# 4. Verify integrity and export ENISA SRP dossier or Customer Security Advisory
cra-vault verify-chain --chain chain.json
cra-vault export-srp --stage early_warning --incident-id CRA-2027-01 --awareness 2027-01-01T08:00:00Z \
  --manufacturer "Example GmbH" --email psirt@example.com --product "EdgeBox" --version "2.4.1" \
  --country DE --chain chain.json --sbom sbom.cdx.json --kev cisa_kev.json --format advisory
```

### 2. GitHub Action (`kev_path` Optional)

```yaml
- name: EU CRA Article 14 SBOM-KEV Gate
  uses: lb1121/eu-cra-sla-vault@v0.2.0
  with:
    sbom_path: dist/sbom.cdx.json
    # kev_path is optional; downloads the official CISA KEV JSON feed when omitted
    # vault_token: ${{ secrets.SHIELDLAB_VAULT_TOKEN }}  # optional hosted digest archive
```

## Real CLI & Benchmark Output

<img alt="Desensitized cra-vault CLI output and Python 3.13.2 benchmark capture" src="docs/assets/demo.svg" width="100%">

### Deterministic Exit Codes

| Command | Exit `0` | Exit `1` | Exit `2` |
| --- | --- | --- | --- |
| `cra-vault scan` | Clean (or `--fail-on-kev` omitted) | Invalid input / runtime error | Active KEV match found with `--fail-on-kev` |
| `cra-vault open-incident` | Chain created & schedule printed | Invalid argument / I/O error | CLI usage error (`argparse`) |
| `cra-vault verify-chain` | Hash chain verified | Tampered event / broken link | CLI usage error (`argparse`) |
| `cra-vault export-srp` | Dossier / advisory rendered | Tampered chain / bad country code | CLI usage error (`argparse`) |
| `cra-vault verify-license` | Valid `crav1.*` token | Bad signature / malformed / expired | CLI usage error (`argparse`) |
| `cra-vault x402-quote` | HTTP `402` quote JSON printed | Invalid wallet / argument | CLI usage error (`argparse`) |

## Architecture & Trust Boundaries

<img alt="eu-cra-sla-vault architecture diagram showing offline CLI trust boundary and optional Cloudflare Pages gateway" src="docs/assets/architecture.svg" width="100%">

Reproduce headline numbers locally (Python `3.13.2`, Linux `x86_64`, zero external dependencies):

```bash
python3 scripts/bench_sla_vault.py --json
```

| Workload | Profile | `p50` | `p95` | Throughput |
| --- | --- | --- | --- | --- |
| SHA-256 chain append | `1,000` events × `15` runs | `10.26 ms` | `12.11 ms` | `97,494 ev/s` |
| SHA-256 chain verify | `1,000` events × `15` runs | `5.57 ms` | `6.24 ms` | `179,455 ev/s` |
| CISA KEV feed parse | `1,200` CVEs × `7` runs | `2.08 ms` | `2.23 ms` | — |
| CycloneDX-to-KEV match | `200` comps × `1,200` CVEs × `7` runs | `8.08 ms` | `9.10 ms` | `148×` faster vs `1,197.14 ms` |

The pure-stdlib matcher pre-indexes KEV entries once per call (by PURL, normalized product name, and 4-char CPE prefix) with zero third-party packages, cutting `200 × 1,200` matching from `1,197.14 ms` to `8.08 ms` (`p50`, **148× speedup**); use `scripts/bench_sla_vault.py --quick` for fast CI smoke checks.

## Comparison With Adjacent Tools

| Capability | `cra-sla-vault` | Dependency-Track | Grype / Trivy | Spreadsheets / Wiki |
| --- | --- | --- | --- | --- |
| Primary focus | EU CRA Art. 14 SLA & SRP dossiers | Continuous SBOM vulnerability platform | General CVE / container scanning | Manual compliance tracking |
| Zero runtime deps / single CLI | Yes (Python stdlib) | No (server + DB stack) | Binary / feed database | Manual |
| Statutory `24h / 72h / 14d` UTC clock | Built in | Not native | Not native | Manual formulas |
| Tamper-evident SHA-256 audit chain | Built in (`verify-chain`) | No | No | No |
| 27 EU Member State CSIRT directory | Built in | No | No | Manual lookup |
| Broad multi-distro CVE DB (NVD/OSV) | Focused on CISA KEV active exploits | Yes | Yes | No |

Use Grype, Trivy, or Dependency-Track for broad vulnerability management across every CVE, and pair `cra-sla-vault` at release gates when you need deterministic EU CRA Article 14 SLA clocks and CSIRT-ready evidence packets.

## Open-Core Licensing & Hosted Vault

- **Free & Open Source (`Apache-2.0`, No License Key Required)**: The Python CLI (`cra-vault`), composite GitHub Action (`action.yml`), all 27 EU CSIRT mappings, Customer Security Advisory exporter (`--format advisory`), and browser Zero-Upload WebCrypto previewer on [shieldlab.top](https://shieldlab.top/) are 100% open source under [LICENSE](LICENSE) (see [NOTICE](NOTICE) for legal and SaaS boundaries).
- **Optional Hosted Cloud Vault Plans on `shieldlab.top`**:
  - **Solo Vendor Vault — `$29/mo`**: Multi-release Cloudflare D1 SBOM digest retention (up to 3 products), daily CISA KEV delta watch, and SHA-256 SLA event chains.
  - **Team Compliance — `$69/mo`**: Up to 15 products, 6-hour pre-breach webhook escalation, and offline CI tokens (`crav1.*`).
  - **Autonomous AI Agent `x402` USDC**: Pay per scan (`$0.25` USDC) or 30-day entitlements over Base or Polygon via HTTP `402 PAYMENT-REQUIRED`.
  - **Buyer Protection**: Paid subscriptions are billed through Merchant of Record partners (**Creem.io** primary, **Waffo Pancake** failover) with a **14-day unconditional full refund guarantee** and one-click cancel-anytime self-service billing.

<details>
<summary>Supported 27 EU Member State CSIRTs</summary>

`AT, BE, BG, HR, CY, CZ, DK, EE, FI, FR, DE, GR, HU, IE, IT, LV, LT, LU, MT, NL, PL, PT, RO, SK, SI, ES, SE` — covering every national CSIRT coordinator designation across the European Union.

</details>

<details>
<summary>Optional Cloudflare Pages Functions API (<code>shieldlab.top</code>)</summary>

| Endpoint | Purpose |
| --- | --- |
| `GET /api/kev` | Normalized, edge-cached (`max-age=3600`) CISA KEV JSON proxy |
| `GET\|POST /api/checkout` | Creem / Waffo checkout routing with `onboarding_pending` fallback and `x402` option |
| `GET /api/x402/quote?tier=<tier>` | HTTP `402` + Base64 `PAYMENT-REQUIRED` header quoting USDC on Base and Polygon |
| `POST /api/webhook/:provider` | WebCrypto HMAC-SHA256 / RSA-SHA256 webhook verification, D1 entitlement upsert, and `crav1.*` issuance |
| `GET\|POST /api/vault/sbom` | Authenticated SHA-256 SBOM digest archival and retrieval backed by Cloudflare D1 |

</details>

## Companion & Governance

- **ShieldLab OSS Suite**: [CU Screen Shield](https://shieldlab.top/cu-screen-shield.html) · [GitHub (@lb1121)](https://github.com/lb1121)
- **Security Policy**: [SECURITY.md](SECURITY.md) (`security@shieldlab.top`, 48-hour acknowledgment SLA)
- **Governance & Changelog**: [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md) · [AGENTS.md](AGENTS.md)
- **Support**: `support@shieldlab.top`
