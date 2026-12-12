# ROADMAP.md

## Phase 1: Core Engine & MVP (v0.1.0) — COMPLETED (2026-12-13)
- [x] Research OpenAI Codex for Open Source criteria & ecosystem gaps
- [x] Core data models, strict `.env` parser, multi-language scanner
- [x] Declarative `envscope.toml` contract validator & zero-leak secret auditor
- [x] Text, JSON, and SARIF 2.1.0 formatters
- [x] `init` and `codegen` (Python dataclass, TypeScript `env.d.ts`)

## Phase 2: Feature Depth, Security & Public Launch (v0.2.0) — COMPLETED (2026-12-13)
- [x] `envscope diff` command with automatic secret redaction
- [x] `envscope sync` command (dry-run by default, `--write` to apply)
- [x] Framework-aware extractors (Pydantic `BaseSettings`, JS destructuring, Go `viper`, Kubernetes YAML)
- [x] Inline suppression comments (`# envscope: ignore`) and multi-environment `--profile` overrides
- [x] Automated zero-network-call security test (`socket.socket` blocked)
- [x] Public GitHub repository launch (`ytbjpnu-spec/envscope`) and green CI across Python 3.10–3.13

## Phase 3: Real-World Hardening & Distribution (v0.3.0) — IN PROGRESS
- [ ] Run `envscope` on real popular OSS repos to audit and fix edge cases (multiline `.env`, Helm `values.yaml`, monorepo nested `.env.example`)
- [ ] Expand test suite to 30+ unit & integration tests
- [x] Publish `envscope-cli` to PyPI via Trusted Publishing (OIDC) and create GitHub Release `v0.2.0` with wheel/sdist
- [ ] Publish GitHub Action to GitHub Marketplace
- [ ] Prepare genuine upstream OSS contribution PR candidates for maintainer review

## Phase 4: Community Growth & OpenAI OSS Application Readiness (v0.4.0+)
- [ ] Track real GitHub stars, PyPI downloads, external issues/PRs, and downstream repos
- [ ] Respond to real user feedback and ship regular, high-value releases
- [ ] Draft factual English OpenAI Codex for Open Source application once verifiable adoption metrics are achieved
