# Changelog

All notable changes to `envscope` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-13

### Added
- `envscope diff` command to compare two `.env` files (`text` and `json`, `--values`, `--exit-code`) with automatic secret redaction.
- `envscope sync` command (dry-run by default, `--write` to apply) to append missing code-referenced variables to `.env.example` with safe placeholders.
- Multi-environment profile overrides (`[profiles.<name>.<VAR>]`) in `envscope.toml` via `--profile`.
- Inline suppression comments (`# envscope: ignore` / `// envscope: ignore RULE_ID`).
- Framework-aware extractors: Pydantic `BaseSettings` (with `env_prefix`), `os.environ.setdefault`/`pop`, `django-environ`/`environs` (`env.str`/`int`/`bool`), JavaScript/TypeScript `process.env` destructuring, Go `viper`, and Kubernetes YAML `env:` blocks.
- Automated zero-network-call security test enforcing strict offline operation.
- GitHub Actions release workflow (`.github/workflows/release.yml`) with PyPI Trusted Publishing (OIDC).

## [0.1.0] - 2026-12-13

### Added
- Multi-language environment variable scanner supporting Python (AST), JavaScript/TypeScript, Go, Rust, Shell, Dockerfile, Docker Compose, and GitHub Actions workflows.
- Strict `.env` parser with line tracking and hygiene rules (`ENV001`–`ENV006`).
- Cross-source drift detection (`DRF001`–`DRF003`), `envscope.toml` contract validator (`CTR001`–`CTR006`), and secret-leak detector (`SEC001`–`SEC002`).
- Text, JSON, and SARIF 2.1.0 formatters, `init` and `codegen` (Python `@dataclass`, TypeScript `env.d.ts`), reusable GitHub Action, `.pre-commit-hooks.yaml`, and CI test matrix.
