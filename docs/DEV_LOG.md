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

## 2026-12-15 — Scanner and audit hardening
- Introduced conservative token readers for literal Ruby/Rails, PHP/Laravel, Elixir, JVM, Spring properties/HOCON and Clap references; added import-aware python-decouple extraction.
- Added CI-workflow filtering, more conventional test paths, Docker runtime ENV vs build ARG distinction, JS literal fallbacks, context-specific Vite runtime constants and common proxy/Next.js built-ins.
- Fixed explicit relative/external dotenv paths and retained explicitly declared built-in names in audits.
- Generated templates and sync output avoid recognized sensitive defaults and multiline value injection.
- Regression fixtures cover comments/strings, dynamic keys, optional/default handling, paths, default redaction and filter boundaries. Unsupported dynamic data flow remains out of scope.

## 2026-12-16 — Multi-language precision, template parsing & Python AST hardening
- Added prefix-style template auto-discovery (`.sample.env`, `.example.env`, `.template.env`) alongside suffix-style templates.
- Enabled commented optional template declarations (`# KEY=value`, `# KEY=`) in template files (`include_commented_templates=True` in `analyzer.py`), preventing false `DRF001` while skipping `DRF002`/`DRF003` on commented optional entries and keeping live `.env` parsing and `SEC001` checks intact.
- Extended Python AST scanning (`src/envscope/code_scanner.py`) to resolve module-level string constants, string-valued dict mappings (`ENV_MAP.get(k)` / `ENV_MAP[k]`), and `env=os.environ` default parameters, and to classify `if os.environ.get(...)` presence guards and `or` fallbacks as `has_default=True`.
- Refined `src/envscope/literal_scanner.py`: PHP 1-arg `env()` and `??`/`?:` fallbacks; Ruby `.presence`/`.present?`/`.blank?` defaults; Ruby & Elixir `#{...}` interpolation scanning (including nested quotes while skipping plain/single-quoted/escaped strings); Elixir `System.get_env(...) || raise` required classification; Kotlin/Java MicroProfile `@ConfigProperty`/`@ConfigMapping` extraction.
- Added `.test.mjs`, `.spec.mjs`, `.test.cjs`, and `.spec.cjs` to `is_test_path()`.
- Added `tests/test_backlog_hardening.py` (9 new test methods; 45/45 local `unittest` passing).

## 2026-12-17 — Security hygiene, CI/test filtering, K8s bound-env & JS/Python precision
- `src/envscope/security.py`: Skipped `*_FILE` secret file paths (e.g., `/run/secrets/...`) and `change-me-*` placeholders in `SEC002` high-entropy checks (`ENV-046`, `ENV-058`).
- `src/envscope/analyzer.py`: Added `.envrc.example` to `DEFAULT_TEMPLATE_CANDIDATES` (`ENV-055`).
- `src/envscope/literal_scanner.py` & `src/envscope/code_scanner.py`: Enabled `.rake` Ruby scanning, excluded `config/environments/test.rb` and `config/test.exs` under `--exclude-tests`, and excluded `.github/scripts/*` under `--exclude-ci` (`ENV-050`, `ENV-054`, `ENV-055`).
- `src/envscope/code_scanner.py`: Classified Python `os.environ["KEY"]` inside `if os.environ.get("KEY"):` / `if "KEY" in os.environ:` guards as `has_default=True` (`ENV-053`); classified Kubernetes `env:` entries with inline `value:` or `valueFrom:` as `has_default=True` (`ENV-056`); added JS/TS `env = process.env` parameter alias scanning (`ENV-059`); expanded `IGNORED_BUILTIN_VARS` with GitHub Actions runner (`GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_EVENT_PATH`), Erlang/Go (`ERL_AFLAGS`, `CGO_ENABLED`, `GOTOOLCHAIN`), Next.js (`NEXT_RUNTIME`), and Ruby/Bundler/Codespaces (`BUNDLE_*`, `RAILS_ENV`, `CODESPACES`, `TEST_ENV_NUMBER`) built-ins (`ENV-050`, `ENV-054`, `ENV-059`).
- Added 4 regression test methods in `tests/test_backlog_hardening.py` (49/49 local `unittest` passing).

