# AGENTS.md — eu-cra-sla-vault

Concise engineering instructions for coding agents working on `eu-cra-sla-vault` (`cra-sla-vault`, `https://shieldlab.top`).

## Overview

- **Core Python CLI (`src/cra_sla_vault/`)**: Zero runtime dependencies, Apache-2.0, Python `>= 3.10`.
  - `sbom_kev_matcher.py`: Pre-indexed CycloneDX 1.5/1.6 SBOM parser + CISA KEV matcher (PURL-first, product/CPE/version fallback).
  - `sla_clock.py`: Statutory `24h / 72h / 14d` (`30d` severe) UTC deadlines + append-only SHA-256 audit chain.
  - `srp_dossier.py`: 27 EU Member State CSIRT directory + ENISA SRP dossier and Customer Security Advisory exporters.
  - `billing_adapter.py`: Dual-MoR adapter (Creem primary, Waffo Pancake failover) + offline `crav1.*` HMAC tokens.
  - `x402_gateway.py`: HTTP `402` USDC quote & proof verification on Base / Polygon.
  - `cli.py`: `cra-vault` entrypoint (`--version`, `scan`, `open-incident`, `verify-chain`, `export-srp`, `verify-license`, `x402-quote`).
- **Composite GitHub Action (`action.yml`)**: Runs cross-platform via `${RUNNER_TEMP:-/tmp}` and `command -v python3 || command -v python`.
- **Hosted Web & Edge (`web/`, `functions/api/`, `wrangler.toml`, `schema.sql`)**: Zero-upload WebCrypto sandbox + Cloudflare Pages Functions (`kev.js`, `checkout.js`, `x402/quote.js`, `webhook/[provider].js`, `vault/sbom.js`).

## Setup & Verification Commands

```bash
python -m pip install -e ".[dev]" pytest-cov
pytest --cov=src/cra_sla_vault --cov-report=term-missing --cov-fail-under=85
python scripts/bench_sla_vault.py --quick
python -m cra_sla_vault.cli --version
pip-audit --strict
```

- Tests require Python `>= 3.10` and Node.js `>= 20` (for `test_seo_geo_and_pages_functions.py`).

## Guardrails & Invariants

1. **Zero-PII & Placeholder Config**: Never commit personal names, personal emails (`@example.com` only in fixtures/docs), local paths, secrets, or live D1 UUIDs. `wrangler.toml` MUST keep `database_id = "REPLACE_ON_CLOUDFLARE_D1_CREATE"`.
2. **Zero Runtime Dependencies**: Keep `src/cra_sla_vault/` stdlib-only (`pyproject.toml` `dependencies = []`).
3. **Cross-Platform I/O**: Pass `encoding="utf-8"` on file reads/writes and subprocess text captures; avoid POSIX-only `/tmp` assumptions.
4. **Preserve Contracts**: Do not break `cra-vault` flags/exit codes (`0`, `1`, `2`), `functions/api/*` routes, ENISA SRP portal notice, `<title>` (30–60 chars), `<meta name="description">` (140–158 chars), single `<h1>`, `27` CSIRTs, `36` embedded KEVs, `llms.txt`, or `sitemap.xml`.
5. **License Separation**: Keep `LICENSE` as verbatim SPDX `Apache-2.0`; keep legal disclaimers and SaaS boundary notes in `NOTICE`.
6. **Documentation & Visual Parity**: Keep `README.md` and `README.zh-CN.md` in 1:1 structural parity (equal heading, code-block, and image counts; `|link_diff| <= 2`) and assets under `docs/assets/`.
7. **Commits**: Use Conventional Commits (`<= 72` char subject); never fabricate benchmark numbers or CVE matches.
