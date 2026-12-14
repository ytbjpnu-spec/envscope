# DEV_LOG.md

## 2026-12-13 (Initial Launch — v0.1.0 to v0.2.0 Public Release)
- Completed ecosystem research on OpenAI Codex for Open Source criteria and developer tooling gaps; selected `envscope`.
- Built v0.1.0 core engine (multi-language scanner, `.env` parser, `envscope.toml` contract validator, secret redaction, Text/JSON/SARIF formatters, `init`/`codegen`).
- Expanded to v0.2.0 with `diff`, `sync`, `--profile` overrides, inline suppressions, Pydantic `BaseSettings`, JS destructuring, Go `viper`, Kubernetes YAML, and automated zero-network-call security test.
- Published public repository `ytbjpnu-spec/envscope` (`main` branch and `v0.2.0` tag).
- Fixed CI workflow matrix to target Python 3.10–3.13 on `ubuntu-latest` and guarded optional PyPI publish step; verified GitHub Actions CI green.
- Migrated persistent project management docs (`PROJECT_STATE.md`, `ROADMAP.md`, `DEV_LOG.md`, `TEST_REPORT.md`, `OSS_APPLICATION.md`) into `docs/` for automated Git-based tracking.

## 2026-12-13 (Automated Run Verification — Multiline .env Parser)
- Upgraded `src/envscope/dotenv_parser.py` to support multiline quoted `.env` values (e.g., PEM certificates, multiline JSON) and escaped double quotes (`\"`).
- Added unit tests for multiline values, escaped quotes, and multiline private-key secret detection (`15 / 15` tests passing).
- Verified end-to-end headless GitHub push and CI validation using the read-only Drive token workflow with GitHub browser logged out.

## 2026-12-14 (Security Redaction Hardening & Real-World Repo Benchmarking)
- Benchmarked `envscope` against real-world public repositories (`pallets/flask` and `fastapi/full-stack-fastapi-template`) to identify practical false positives and UX gaps.
- Hardened defense-in-depth secret redaction (`should_redact_value` in `src/envscope/security.py`):
  - Added URL-embedded credential detection (`scheme://user:pass@host`) for `SEC001` template auditing (while allowing safe dev placeholders).
  - Applied automatic value redaction to `contract.py` (`CTR003`/`CTR004`) and `diff.py` (`--values` text/JSON) so sensitive variable names, known API key patterns, and URL credentials are never printed even when `secret = true` is omitted in `envscope.toml`.
- Added `--exclude-tests` to `check`, `scan`, `sync`, and `init` (plus `exclude_tests = true` in `envscope.toml` `[settings]`), expanded runtime built-in filters (`PYTHONUNBUFFERED`, `PYTHONSTARTUP`, `UV_*`, `PIP_*`, `DEBIAN_FRONTEND`), and added `--format json` to `envscope scan`.
- Removed non-engineering internal notes from public `docs/` to keep the public repository focused on software development and maintenance.
