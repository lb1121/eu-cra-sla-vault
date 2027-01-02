## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix (`fix:`)
- [ ] New feature (`feat:`)
- [ ] Documentation / bilingual sync (`docs:`)
- [ ] CI / build / cross-platform improvement (`ci:` / `chore:`)

## Checklist

- [ ] `pytest -q` passes locally (including `test_seo_geo_and_pages_functions.py` with Node.js 20+)
- [ ] `python -m cra_sla_vault.cli --version` exits `0`
- [ ] Cross-platform safe: explicit `encoding="utf-8"` on all text I/O; no hardcoded `/tmp` or POSIX-only traps
- [ ] Zero-PII verified: no personal names, emails, local paths, secrets, or live D1 UUIDs (`wrangler.toml` keeps placeholder)
- [ ] Updated `README.md` & `README.zh-CN.md` if user-facing behavior changed
