# Contributing to `eu-cra-sla-vault` (`cra-sla-vault`)

Thank you for helping improve open-source EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 14 engineering tooling!

[English](#english) | [简体中文](#简体中文)

---

## English

### Local Setup (macOS / Linux / Windows)

Requires **Python >= 3.10** and **Node.js 20+** (for `tests/test_seo_geo_and_pages_functions.py` Cloudflare Pages Functions contract tests).

```bash
# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]" pytest-cov
```

```powershell
# Windows (PowerShell)
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e ".[dev]" pytest-cov
```

### Quality Checks

Run these checks before opening a pull request:

```bash
# 1. Unit, CLI, compliance, and Pages Function tests (>= 85% coverage required)
pytest --cov=src/cra_sla_vault --cov-report=term-missing --cov-fail-under=85

# 2. CLI smoke verification
python -m cra_sla_vault.cli --version
cra-vault --help

# 3. Benchmark smoke test (run without --quick for full p50/p95 measurements)
python scripts/bench_sla_vault.py --quick

# 4. Dependency vulnerability audit (runtime dependencies = 0)
pip-audit --strict
```

### Contribution Guidelines

1. **Zero Runtime Dependencies**: Keep `src/cra_sla_vault/` on the Python standard library only.
2. **Cross-Platform I/O**: Always specify `encoding="utf-8"` on `open()`, `Path.read_text()`, `Path.write_text()`, and `subprocess.run(..., text=True)`. Avoid hardcoded `/tmp` paths or POSIX-only system calls without Windows fallbacks.
3. **Preserve Contracts**: Do not break `cra-vault` CLI flags, deterministic exit codes (`0`, `1`, `2`), `action.yml` inputs/outputs, or `web/` SEO/GEO metadata.
4. **Production Guardrail**: Avoid modifying `functions/api/*`, `web/*`, `wrangler.toml`, or `schema.sql` in CLI/docs pull requests unless specifically coordinated.
5. **Bilingual Documentation Parity**: Any change to `README.md` must update `README.zh-CN.md` in the same pull request, keeping heading, code-block, and image counts identical.
6. **Hygiene & Privacy**: Never commit secrets, personal names/emails, local paths, or live D1 UUIDs (`wrangler.toml` must keep `REPLACE_ON_CLOUDFLARE_D1_CREATE`). Use `@example.com` in tests and docs.
7. **Conventional Commits**: Format commit subjects as `feat:`, `fix:`, `docs:`, `test:`, `perf:`, `ci:`, or `chore:` (`<= 72` chars).

### Good First PR Ideas

- **`sarif` Export Formatter**: Add `--format sarif` to `cra-vault scan` emitting SARIF 2.1.0 JSON for GitHub Code Scanning.
- **SPDX 2.3 JSON Adapter**: Normalize SPDX 2.3 packages into `SbomComponent` alongside CycloneDX 1.5/1.6.
- **Embedded SBOM Fixtures**: Add reproducible CycloneDX 1.6 IoT/embedded SBOM examples and regression tests.

---

## 简体中文

### 本地开发环境配置（macOS / Linux / Windows）

需安装 **Python >= 3.10** 与 **Node.js 20+**（用于运行 `functions/api/*` 边缘函数契约测试）。

```bash
# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]" pytest-cov
```

```powershell
# Windows (PowerShell)
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e ".[dev]" pytest-cov
```

### 质量检查

提交 Pull Request 前请运行以下检查：

```bash
# 1. 单元测试、CLI、合规与 Pages Functions 测试（覆盖率须 >= 85%）
pytest --cov=src/cra_sla_vault --cov-report=term-missing --cov-fail-under=85

# 2. CLI 冒烟验证
python -m cra_sla_vault.cli --version
cra-vault --help

# 3. 基准测试冒烟检查（去掉 --quick 可运行完整 p50/p95 基准）
python scripts/bench_sla_vault.py --quick

# 4. 依赖漏洞审计（零运行时依赖）
pip-audit --strict
```

### 贡献规范

1. **零运行时依赖**：`src/cra_sla_vault/` 核心模块仅使用 Python 标准库。
2. **全平台兼容**：文本读写与子进程输出必须显式传入 `encoding="utf-8"`，避免硬编码 `/tmp` 或无保护的 POSIX 专属调用。
3. **契约稳定性**：不得破坏 `cra-vault` 参数、退出码（`0`/`1`/`2`）、`action.yml` 输入输出或 `web/` SEO/GEO 元数据。
4. **生产保护线**：CLI/文档 PR 除非专项协同，勿随意改动 `functions/api/*`、`web/*`、`wrangler.toml` 或 `schema.sql`。
5. **双语文档同步**：修改 `README.md` 时须同步更新 `README.zh-CN.md`，保持标题、代码块与图片数量一致。
6. **零隐私泄露**：严禁提交密钥、真实姓名/个人邮箱、本机路径或真实 D1 UUID（`wrangler.toml` 必须保留 `REPLACE_ON_CLOUDFLARE_D1_CREATE`）。测试与文档仅使用 `@example.com`。
7. **Conventional Commits**：提交标题使用 `feat:`、`fix:`、`docs:`、`test:`、`perf:`、`ci:` 或 `chore:`（`<= 72` 字符）。

By submitting a contribution, you agree that your work will be licensed under the [Apache License 2.0](LICENSE) (see [NOTICE](NOTICE)).
