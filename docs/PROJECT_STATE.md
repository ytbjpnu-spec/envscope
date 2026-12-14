# PROJECT_STATE.md

- **Last Updated**: 2026-12-14 06:22 KST
- **Project Name**: `envscope`
- **Current Version**: `0.2.0`
- **License**: MIT
- **Language / Runtime**: Python 3.9+ (Zero runtime dependencies, stdlib only)
- **GitHub Repository**: https://github.com/ytbjpnu-spec/envscope (Public, live)
- **GitHub Actions CI**: Passing (Python 3.10, 3.11, 3.12, 3.13)
- **PyPI Package**: Live on PyPI (`envscope-cli==0.2.0`, https://pypi.org/project/envscope-cli/)

## Summary
`envscope` is a zero-dependency cross-language environment variable contract, code-to-config drift auditor, safe `.env` differ, and typed stub generator.

## Current Capabilities (v0.2.0)
- `envscope scan`: Multi-language & framework-aware env var discovery (`--format text|json`, `--exclude-tests`, `--include-builtins`) across Python AST (`os.environ`, `os.getenv`, `setdefault`/`pop`, `django-environ`/`environs`, Pydantic `BaseSettings` with `env_prefix`), JS/TS (`process.env` destructuring, `import.meta.env`, Deno, Bun), Go (`os.Getenv`, `viper`), Rust, Shell, Dockerfile, Docker Compose, Kubernetes YAML `env:` blocks, and GitHub Actions.
- `envscope check`: Drift (`DRF001`–`DRF003`), `.env` syntax hygiene (`ENV001`–`ENV006`), contract validation (`CTR001`–`CTR006`) with `--profile` overrides, inline suppression comments (`# envscope: ignore`), and secret redaction (`SEC001`–`SEC002`) in `text`, `json`, and `sarif` formats.
- `envscope diff`: Safe comparison of two `.env` files (`--values`, `--format json`, `--exit-code`) with automatic secret redaction.
- `envscope sync`: Dry-run by default (`--write` to apply) appending missing code-referenced variables to `.env.example` with safe placeholders.
- `envscope init` & `envscope codegen`: Starter `envscope.toml` / `.env.example` and typed Python `@dataclass` / TypeScript `env.d.ts` stubs.

## Next Priorities
1. Continue real-world repository benchmarking (completed initial `pallets/flask` and `fastapi/full-stack-fastapi-template` audits; add Go/Rust/Next.js repos next).
2. Add Helm `values.yaml`, monorepo nested `.env.example`, and `envscope.toml` schema validation improvements (multiline `.env` values completed).
3. Publish `envscope` GitHub Action to GitHub Marketplace and monitor PyPI downloads.
4. Identify genuine upstream open-source bug/test/doc contribution opportunities (staged for maintainer review before any external PR).
