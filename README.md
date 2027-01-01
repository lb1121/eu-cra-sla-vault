# ShieldLab — EU CRA Article 14 SLA Vault (`cra-sla-vault`)

**English** | [简体中文说明](#简体中文说明)

Deterministic CycloneDX 1.5/1.6 SBOM active-exploitation monitoring, tamper-evident **Regulation (EU) 2024/2847 Article 14** (`24h / 72h / 14d`) SLA clocks, Customer Security Advisory generation, and pre-filled **ENISA Single Reporting Platform (SRP)** dossier packets mapped to **all 27 EU Member State CSIRTs**.

- **Web Sandbox & Docs**: [https://shieldlab.top/](https://shieldlab.top/)
- **Companion Rust Firewall**: [CU Screen Shield](https://shieldlab.top/cu-screen-shield.html)
- **Support**: `support@shieldlab.top`

> **ENISA Portal Notice:** The official ENISA Single Reporting Platform (SRP) does not currently expose a public automated submission API. ShieldLab generates SHA-256 sealed, copy-paste-ready dossiers for direct portal filing.

## Open-Core Licensing (Apache-2.0 CLI & GitHub Action)

- **Free & Open Source (`Apache-2.0`, Zero License Key Required)**: The Python CLI (`cra-vault`), all 27 EU CSIRT mappings, Customer Security Advisory exporter (`--format advisory`), browser Zero-Upload WebCrypto previewer, and GitHub Action (`action.yml`) are 100% free under `LICENSE` (`Copyright 2026-2027 ShieldLab Contributors`).
- **Optional Hosted Cloud Vault Plans on `shieldlab.top`**:
  - **Solo Vendor Vault — `$29/mo`**: Continuous multi-release Cloudflare D1 SBOM digest retention (up to 3 products), daily CISA KEV delta watch, and SHA-256 SLA event chains.
  - **Team Compliance — `$69/mo`**: Up to 15 products, 6-hour pre-breach webhook escalation, and offline CI tokens (`crav1.*`).
  - **Autonomous AI Agent `x402` USDC**: Pay per scan (`$0.25` USDC) or 30-day entitlements (`$29` / `$69` / `$39` USDC) over Base or Polygon via HTTP `402 PAYMENT-REQUIRED`.
  - **Buyer Protection**: Paid subscriptions are billed via authorized Merchant of Record partners (**Creem.io** primary rail, **Waffo Pancake** failover) with a **14-day unconditional full refund guarantee** and **one-click cancel-anytime** self-service billing.

## Quickstart

### 1. Local CLI (`cra-vault`)

```bash
pip install -e .

# Scan a CycloneDX 1.5/1.6 SBOM against a CISA KEV feed
cra-vault scan --sbom sbom.json --kev cisa_kev.json --fail-on-kev

# Start an Article 14 SLA clock and append-only SHA-256 audit chain
cra-vault open-incident --incident-id CRA-2027-01 --awareness 2027-01-01T08:00:00Z --actor psirt@example.eu --chain-out chain.json

# Export ENISA SRP dossier markdown, JSON, or B2B Customer Security Advisory
cra-vault export-srp --stage early_warning --incident-id CRA-2027-01 --awareness 2027-01-01T08:00:00Z \
  --manufacturer "Acme GmbH" --email psirt@example.eu --product "EdgeBox" --version "2.4.1" \
  --country DE --chain chain.json --sbom sbom.json --kev cisa_kev.json --format advisory
```

### 2. Zero-Friction GitHub Action (`kev_path` Optional)

```yaml
- name: EU CRA Article 14 SBOM-KEV Gate
  uses: lb1121/eu-cra-sla-vault@v0.2.0
  with:
    sbom_path: dist/sbom.cdx.json
    # kev_path is optional; omits download from official CISA KEV JSON automatically
    # vault_token: ${{ secrets.SHIELDLAB_VAULT_TOKEN }}  # optional paid cloud digest archival
```

## Supported 27 EU Member State CSIRTs

`AT, BE, BG, HR, CY, CZ, DK, EE, FI, FR, DE, GR, HU, IE, IT, LV, LT, LU, MT, NL, PL, PT, RO, SK, SI, ES, SE` — covering every national CSIRT coordinator designation across the European Union.

## Cloudflare Pages Functions API

- `GET /api/kev` — Normalized, edge-cached (`max-age=3600`) CISA KEV JSON proxy.
- `GET|POST /api/checkout` — Creem / Waffo checkout routing with graceful `onboarding_pending` fallback and `x402` USDC option.
- `GET /api/x402/quote?tier=<tier>` — HTTP `402` + Base64 `PAYMENT-REQUIRED` header quoting USDC on Base and Polygon.
- `POST /api/webhook/:provider` — WebCrypto HMAC-SHA256 webhook verification, D1 entitlement upsert, and `crav1.*` token issuance.
- `GET|POST /api/vault/sbom` — Authenticated SBOM digest archival and retrieval backed by Cloudflare D1.

---

## 简体中文说明

`cra-sla-vault`（ShieldLab）面向出口欧盟的软硬件、IoT 与嵌入式厂商，提供确定性的 **欧盟《网络弹性法案》（Regulation (EU) 2024/2847）第 14 条** 合规工程工具链：

- **开源免费核心（Apache-2.0，无需 License Key）**：Python CLI（`cra-vault`）、GitHub Action（自动拉取官方 CISA KEV JSON，免配置本地快照）、全欧盟 **27 个成员国 CSIRT 映射目录**、B2B 客户安全公告导出（`--format advisory`）以及浏览器端零上传 WebCrypto SHA-256 沙盒完全免费开源。
- **可选托管云版（`shieldlab.top`）**：提供多版本 D1 SBOM 摘要留存、每日 CISA KEV 增量监控与 SLA 6 小时预警（Solo `$29/mo`、Team `$69/mo`），并支持 AI Agent 通过 **HTTP 402 `x402` USDC（Base / Polygon）** 按次或按月自动结算。所有付费计划均通过授权 Merchant of Record（Creem.io / Waffo Pancake）处理税务与发票，享受 **14 天无条件全额退款** 与 **一键随时取消订阅**。
- **诚实合规声明**：欧盟 ENISA 单一报告平台（SRP）目前不开放公共自动提交 API；本工具输出经过 SHA-256 哈希链存证的预填申报包，供团队直接复制粘贴提交至官方 SRP 门户。
