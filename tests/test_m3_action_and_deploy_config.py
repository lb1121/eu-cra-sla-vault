"""Tests for Apache-2.0 licensing, bilingual README, GitHub Action, and Cloudflare D1 configs."""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_license_and_pyproject_apache_2() -> None:
    license_txt = (ROOT / "LICENSE").read_text(encoding="utf-8")
    pyproject_txt = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert "Apache License" in license_txt
    assert "Version 2.0, January 2004" in license_txt
    assert "(an example is provided in the Appendix below)" in license_txt
    assert (
        "You are solely responsible for determining the\n"
        "      appropriateness of using or redistributing the Work and assume any\n"
        "      risks associated with Your exercise of permissions under this License."
    ) in license_txt
    assert "loss of goodwill,\n      work stoppage, computer failure or malfunction" in license_txt
    assert "END OF TERMS AND CONDITIONS" in license_txt
    assert "Regulation (EU) 2024/2847" not in license_txt
    assert "Copyright 2026-2027 ShieldLab Contributors" in license_txt
    assert 'license = {text = "Apache-2.0"}' in pyproject_txt


def test_readme_is_bilingual_and_clarifies_open_core_pricing() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "Apache-2.0" in readme
    assert "简体中文" in readme
    assert "$29/mo" in readme
    assert "$69/mo" in readme
    assert "x402" in readme
    assert "14-day unconditional full refund" in readme
    assert "shieldlab.top" in readme
    for deleted_doc in (
        "DEEPRESEARCH_FEASIBILITY.md",
        "FEASIBILITY_SCORECARD.json",
        "GOAL_CHARTER.md",
        "METRICS.json",
        "PLAN.md",
        "LAUNCH_AND_SEO_KIT.md",
    ):
        assert deleted_doc not in readme


def test_github_action_zero_friction_kev_and_vault_inputs() -> None:
    action_yml = (ROOT / "action.yml").read_text(encoding="utf-8")

    assert "cra_sla_vault.cli scan" in action_yml
    assert "cra_article_14_triggered" in action_yml
    assert "kev_feed_url:" in action_yml
    assert "vault_token:" in action_yml
    assert "vault_endpoint:" in action_yml
    assert "${RUNNER_TEMP:-/tmp}/cisa_kev_feed.json" in action_yml
    assert "command -v python3 || command -v python" in action_yml
    # Ensure kev_path is optional (required: false)
    kev_block = action_yml.split("kev_path:", 1)[1].split("kev_feed_url:", 1)[0]
    assert "required: false" in kev_block


def test_cloudflare_d1_and_wrangler_configs_are_complete() -> None:
    wrangler_toml = (ROOT / "wrangler.toml").read_text(encoding="utf-8")
    schema_sql = (ROOT / "schema.sql").read_text(encoding="utf-8")

    assert 'pages_build_output_dir = "web"' in wrangler_toml
    assert 'PRIMARY_MOR_PROVIDER = "creem"' in wrangler_toml
    assert 'FAILOVER_MOR_PROVIDER = "waffo_pancake"' in wrangler_toml
    assert "shieldlab.top" in wrangler_toml
    assert "CREATE TABLE IF NOT EXISTS entitlements" in schema_sql
    assert "CREATE TABLE IF NOT EXISTS sbom_releases" in schema_sql
    assert "CREATE TABLE IF NOT EXISTS sla_audit_events" in schema_sql
