<p align="center"><a href="README.md">English</a> &bull; <a href="README.zh-CN.md"><strong>简体中文</strong></a> &bull; <a href="https://shieldlab.top/">shieldlab.top</a></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg">
  <img alt="cra-sla-vault — 欧盟 CRA 第 14 条 SLA 时钟、CycloneDX-to-KEV 门禁与 27 国 CSIRT ENISA SRP 申报包生成器" src="docs/assets/hero-light.svg" width="100%">
</picture>

# 数秒内生成欧盟 CRA 第 14 条合规证据

`cra-sla-vault` 将 CycloneDX 1.5/1.6 SBOM 与 CISA KEV 在野利用目录实时比对，基于不可篡改的追加式 SHA-256 哈希链计算法定**欧盟《网络弹性法案》（Regulation (EU) 2024/2847）第 14 条**（`24h / 72h / 14d`）申报时限，并导出覆盖全欧盟 27 个成员国 CSIRT 的 ENISA SRP 申报包。核心以零运行时依赖的 Apache-2.0 Python CLI 与复合 GitHub Action 交付，同时在 [shieldlab.top](https://shieldlab.top/) 提供可选托管云版本。

<p align="center">
  <a href="https://github.com/lb1121/eu-cra-sla-vault/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/lb1121/eu-cra-sla-vault/ci.yml?branch=main&style=flat-square&label=CI"></a>
  <img alt="覆盖率" src="https://img.shields.io/badge/coverage-98.92%25-34D399?style=flat-square">
  <img alt="Python" src="https://img.shields.io/badge/python-%3E%3D3.10-60A5FA?style=flat-square">
  <img alt="运行时依赖" src="https://img.shields.io/badge/runtime%20deps-0-34D399?style=flat-square">
  <a href="LICENSE"><img alt="许可证" src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square"></a>
</p>

[**15 秒快速上手 →**](#快速开始)

> **ENISA 门户声明：** 官方 ENISA 单一报告平台（SRP）目前不开放公共自动提交 API。`cra-sla-vault` 生成经过 SHA-256 哈希链存证、可直接复制粘贴提交至官方 SRP 门户的预填申报包。

## 快速开始

环境要求：**Python >= 3.10**（零运行时依赖；支持 Linux、macOS 与 Windows）。

### 1. 本地 CLI（`cra-vault`）

```bash
# 1. 可编辑模式安装 CLI 并验证版本
pip install -e .
cra-vault --version

# 2. 使用本地 CISA KEV 快照扫描 CycloneDX 1.5/1.6 SBOM
cra-vault scan --sbom sbom.cdx.json --kev cisa_kev.json --fail-on-kev

# 3. 启动第 14 条 SLA 时钟与追加式 SHA-256 审计链
cra-vault open-incident --incident-id CRA-2027-01 --awareness 2027-01-01T08:00:00Z --actor psirt@example.com --chain-out chain.json

# 4. 校验哈希链完整性并导出 ENISA SRP 申报包或客户安全公告
cra-vault verify-chain --chain chain.json
cra-vault export-srp --stage early_warning --incident-id CRA-2027-01 --awareness 2027-01-01T08:00:00Z \
  --manufacturer "Example GmbH" --email psirt@example.com --product "EdgeBox" --version "2.4.1" \
  --country DE --chain chain.json --sbom sbom.cdx.json --kev cisa_kev.json --format advisory
```

### 2. GitHub Action（`kev_path` 可选）

```yaml
- name: EU CRA Article 14 SBOM-KEV Gate
  uses: lb1121/eu-cra-sla-vault@v0.2.0
  with:
    sbom_path: dist/sbom.cdx.json
    # kev_path 可选；省略时自动下载官方 CISA KEV JSON 数据源
    # vault_token: ${{ secrets.SHIELDLAB_VAULT_TOKEN }}  # 可选托管摘要归档
```

## 真实 CLI 与基准测试输出

<img alt="脱敏后的 cra-vault CLI 输出与 Python 3.13.2 基准测试结果" src="docs/assets/demo.svg" width="100%">

### 确定性退出码

| 命令 | 退出码 `0` | 退出码 `1` | 退出码 `2` |
| --- | --- | --- | --- |
| `cra-vault scan` | 无命中（或未传 `--fail-on-kev`） | 输入无效 / 运行异常 | 开启 `--fail-on-kev` 且命中 KEV |
| `cra-vault open-incident` | 已创建哈希链并输出时限表 | 参数错误 / I/O 异常 | CLI 用法错误（`argparse`） |
| `cra-vault verify-chain` | 哈希链校验通过 | 事件被篡改 / 断链 | CLI 用法错误（`argparse`） |
| `cra-vault export-srp` | 已导出申报包 / 公告 | 哈希链受损 / 国家代码无效 | CLI 用法错误（`argparse`） |
| `cra-vault verify-license` | 有效的 `crav1.*` 令牌 | 签名错误 / 格式错误 / 已过期 | CLI 用法错误（`argparse`） |
| `cra-vault x402-quote` | 已输出 HTTP `402` 报价 JSON | 钱包地址 / 参数无效 | CLI 用法错误（`argparse`） |

## 架构与信任边界

<img alt="eu-cra-sla-vault 架构图，展示离线 CLI 信任边界与可选 Cloudflare Pages 网关" src="docs/assets/architecture.svg" width="100%">

本地复现核心指标（Python `3.13.2`，Linux `x86_64`，零外部依赖）：

```bash
python3 scripts/bench_sla_vault.py --json
```

| 测试项 | 配置 | `p50` | `p95` | 吞吐量 |
| --- | --- | --- | --- | --- |
| SHA-256 哈希链追加 | `1,000` 事件 × `15` 次 | `10.26 ms` | `12.11 ms` | `97,494 ev/s` |
| SHA-256 哈希链校验 | `1,000` 事件 × `15` 次 | `5.57 ms` | `6.24 ms` | `179,455 ev/s` |
| CISA KEV 目录解析 | `1,200` CVEs × `7` 次 | `2.08 ms` | `2.23 ms` | — |
| CycloneDX-to-KEV 匹配 | `200` 组件 × `1,200` CVEs × `7` 次 | `8.08 ms` | `9.10 ms` | 较 `1,197.14 ms` 提速 `148×` |

纯标准库匹配器在每次调用前对 KEV 目录一次性建立预索引（按 PURL、归一化产品名与 4 字符 CPE 前缀），在零第三方依赖前提下将 `200 × 1,200` 匹配从 `1,197.14 ms` 降至 `8.08 ms`（`p50`，**148× 加速**）；在 CI 快速冒烟检查中可运行 `scripts/bench_sla_vault.py --quick`。

## 同类工具客观对比

| 能力维度 | `cra-sla-vault` | Dependency-Track | Grype / Trivy | 电子表格 / Wiki |
| --- | --- | --- | --- | --- |
| 核心定位 | 欧盟 CRA 第 14 条 SLA 与 SRP 申报包 | 持续性 SBOM 漏洞管理平台 | 通用 CVE / 容器扫描 | 人工合规台账 |
| 零运行时依赖 / 单 CLI | 是（Python 标准库） | 否（服务端 + 数据库） | 二进制 / 漏洞库 | 人工维护 |
| 法定 `24h / 72h / 14d` UTC 时钟 | 内置 | 非原生 | 非原生 | 手动公式 |
| 防篡改 SHA-256 审计链 | 内置（`verify-chain`） | 否 | 否 | 否 |
| 27 个欧盟成员国 CSIRT 目录 | 内置 | 否 | 否 | 手动查询 |
| 全量发行版 CVE 库（NVD/OSV） | 聚焦 CISA KEV 在野利用 | 是 | 是 | 否 |

日常全量 CVE 管理建议使用 Grype、Trivy 或 Dependency-Track；在需要确定性的欧盟 CRA 第 14 条 SLA 时钟与 CSIRT 申报证据包时，可将 `cra-sla-vault` 接入发布门禁。

## 开源核心与可选托管云

- **免费开源核心（`Apache-2.0`，无需 License Key）**：Python CLI（`cra-vault`）、复合 GitHub Action（`action.yml`）、全欧盟 27 国 CSIRT 映射目录、客户安全公告导出器（`--format advisory`）以及 [shieldlab.top](https://shieldlab.top/) 浏览器端零上传 WebCrypto 预览器均按 [LICENSE](LICENSE) 开源免费提供（法律声明与 SaaS 边界详见 [NOTICE](NOTICE)）。
- **`shieldlab.top` 可选托管云计划**：
  - **Solo Vendor Vault — `$29/mo`**：多版本 Cloudflare D1 SBOM 摘要留存（最多 3 个产品）、每日 CISA KEV 增量监控与 SHA-256 SLA 事件链。
  - **Team Compliance — `$69/mo`**：最多 15 个产品、6 小时违约前 Webhook 升级告警以及离线 CI 令牌（`crav1.*`）。
  - **AI Agent `x402` USDC 自动结算**：支持在 Base 或 Polygon 上通过 HTTP `402 PAYMENT-REQUIRED` 按次（`$0.25` USDC）或按 30 天权益结算。
  - **买家保护**：付费订阅由授权 Merchant of Record（主通道 **Creem.io**，备通道 **Waffo Pancake**）处理税务与发票，享受 **14 天无条件全额退款** 与一键随时取消订阅。

<details>
<summary>支持的 27 个欧盟成员国 CSIRT</summary>

`AT, BE, BG, HR, CY, CZ, DK, EE, FI, FR, DE, GR, HU, IE, IT, LV, LT, LU, MT, NL, PL, PT, RO, SK, SI, ES, SE` — 覆盖欧盟全部成员国指定国家 CSIRT 协调机构。

</details>

<details>
<summary>可选 Cloudflare Pages Functions API（<code>shieldlab.top</code>）</summary>

| 端点 | 用途 |
| --- | --- |
| `GET /api/kev` | 规范化且边缘缓存（`max-age=3600`）的 CISA KEV JSON 代理 |
| `GET\|POST /api/checkout` | Creem / Waffo 结账路由（含 `onboarding_pending` 回退与 `x402` 选项） |
| `GET /api/x402/quote?tier=<tier>` | 返回 HTTP `402` 与 Base64 `PAYMENT-REQUIRED` 头（Base / Polygon USDC 报价） |
| `POST /api/webhook/:provider` | WebCrypto HMAC-SHA256 / RSA-SHA256 验签、D1 权益写入与 `crav1.*` 令牌签发 |
| `GET\|POST /api/vault/sbom` | 基于 Cloudflare D1 的鉴权 SHA-256 SBOM 摘要归档与查询 |

</details>

## 配套项目与治理文档

- **ShieldLab 开源套件**：[CU Screen Shield](https://shieldlab.top/cu-screen-shield.html) · [GitHub (@lb1121)](https://github.com/lb1121)
- **安全政策**：[SECURITY.md](SECURITY.md)（`security@shieldlab.top`，48 小时确认 SLA）
- **治理与更新日志**：[CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md) · [AGENTS.md](AGENTS.md)
- **技术支持**：`support@shieldlab.top`
