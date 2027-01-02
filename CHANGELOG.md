# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Top-level `--version` / `-V` CLI flag (`cra-vault --version`) backed by `cra_sla_vault.__version__`.
- Reproducible stdlib benchmark script `scripts/bench_sla_vault.py` measuring SHA-256 chain append/verify throughput and CycloneDX-to-KEV matching latency (`p50`/`p95`).
- 3-OS (`ubuntu-latest`, `macos-latest`, `windows-latest`) hardened GitHub Actions CI matrix across Python 3.10 and 3.12 + Node.js 20 (`>= 85%` coverage gate, CLI smoke checks, `--quick` benchmark smoke test, and `pip-audit --strict`) using SHA-pinned actions and `persist-credentials: false`.
- Visual 4-pack under `docs/assets/`: `social-preview-1280x640.png`, adaptive `hero-dark.svg` / `hero-light.svg`, `architecture.svg`, and real-output `demo.svg`, plus `.gitattributes` linguist documentation marking.
- Standard Apache-2.0 `NOTICE` file separating EU Regulation 2024/2847 legal disclaimer and hosted SaaS boundary from verbatim SPDX `LICENSE`.
- Full Simplified Chinese documentation (`README.zh-CN.md`) with 1:1 structural parity, bilingual `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `AGENTS.md`, and GitHub issue/PR templates.
- `ShieldLab OSS Suite` cross-ecosystem links on `web/index.html`, `web/cu-screen-shield.html`, and `web/llms.txt`, plus Waffo Pancake RSA-SHA256 webhook signature verification and direct checkout failover in `functions/api/`.
- Boundary and edge-case unit tests in `tests/test_edge_cases.py` raising coverage to `98.86%`.

### Changed
- Pre-indexed CISA KEV entries once before the component loop in `match_cyclonedx_against_kev` (by versioned/unversioned PURL, normalized product name, and 4-char CPE prefix), preserving identical API, ranking, and edge-case semantics while reducing `200 × 1,200` matching latency from `1,197.14 ms` to `8.08 ms` (`p50`, `p95=9.10 ms`, **148× speedup** on Python 3.13.2).
- Added parity and regression tests in `tests/test_sbom_kev_matcher.py` verifying equivalence with the reference `O(C × K)` matcher across case sensitivity, PURL qualifiers/subpaths/encoding, duplicate CVE precedence, short product names, CPE prefix collisions, and empty inputs (coverage `98.92%`).
- Upgraded `README.md` and `README.zh-CN.md` with adaptive hero banner, copy-paste quickstart, real CLI/benchmark output proof, exit-code contract, objective comparison table, and collapsible reference sections.
- Replaced synthetic non-reserved email fixtures in `tests/` with RFC 2606 `@example.com` addresses.

### Fixed
- Cross-platform `action.yml` runner support (`${RUNNER_TEMP:-/tmp}` and `command -v python3 || command -v python`).
- Verbatim SPDX `Apache-2.0` `LICENSE` text for accurate GitHub license classification.

## [0.2.0] - 2027-01-01

### Added
- `cra-vault` CLI supporting `scan`, `open-incident`, `verify-chain`, `export-srp`, `verify-license`, and `x402-quote`.
- Composite GitHub Action (`action.yml`) with optional `kev_path` auto-downloading the official CISA KEV catalog and optional `vault_token` digest archival.
- Full 27 EU Member State CSIRT directory, ENISA SRP dossier packet exporter, and Customer Security Advisory formatter (`--format advisory`).
- Cloudflare Pages Functions (`functions/api/*`), D1 schema (`schema.sql`), browser Zero-Upload WebCrypto previewer (`web/`), dynamic Creem checkout session wiring, webhook lifecycle entitlement grants, and HTTP `402` `x402` USDC quote support.

### Changed
- Bumped GitHub Action quickstart reference to `lb1121/eu-cra-sla-vault@v0.2.0`.

## [0.1.0] - 2026-12-30

### Added
- Initial Apache-2.0 Python package skeleton (`cra-sla-vault`) with zero runtime dependencies.

[Unreleased]: https://github.com/lb1121/eu-cra-sla-vault/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/lb1121/eu-cra-sla-vault/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/lb1121/eu-cra-sla-vault/releases/tag/v0.1.0
