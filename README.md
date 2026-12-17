# envscope

**Zero-dependency cross-language environment variable contract, code-to-config drift auditor, safe `.env` differ, and typed stub generator.**

`envscope` statically scans your codebase and infrastructure files—Python (AST, including `os.environ`, `os.getenv`, `django-environ`/`environs`, and Pydantic `BaseSettings`, python-decouple literals), JavaScript/TypeScript (including `process.env` destructuring, `import.meta.env`, Deno, Bun), Go (`os.Getenv`, `viper`), Rust (including Clap literal attributes), Ruby/Rails ERB, PHP/Laravel, Elixir, Java/Kotlin, Spring properties, HOCON, Shell, Dockerfile, Docker Compose, Kubernetes YAML, and GitHub Actions—and audits every referenced variable against `.env.example`, `.env`, and an optional `envscope.toml` contract.

## Why envscope?

Configuration drift causes silent production outages:
- Code reads `os.environ["STRIPE_WEBHOOK_SECRET"]` or `const { REDIS_URL } = process.env`, but `.env.example` or deployment manifests never declared it.
- `.env.example` accumulates dozens of stale variables long after features are removed.
- Local or production `.env` files fail at runtime because `PORT=abc` or `API_URL=not-a-url`.
- Real API keys or high-entropy secrets accidentally slip into tracked `.env.example` templates.

`envscope` catches all of these deterministically, offline, with **zero runtime dependencies** (Python 3.9+ stdlib only) and native **SARIF 2.1.0** output for GitHub Code Scanning.

## Installation

```bash
pip install envscope-cli
```

Or run directly from source with zero dependencies:

```bash
git clone https://github.com/ytbjpnu-spec/envscope.git
cd envscope
PYTHONPATH=src python3 -m envscope --help
```

## Quick Start

### 1. Discover environment variables across your codebase

```bash
envscope scan .
```

### 2. Generate a starter contract (`envscope.toml`) or `.env.example`

```bash
envscope init . --target contract -o envscope.toml
envscope init . --target dotenv -o .env.example
```

### 3. Audit drift, contract types, profiles, and template secrets

```bash
# Audit code <-> .env.example <-> envscope.toml
envscope check .

# Validate a .env file against a specific profile (e.g., production)
envscope check . --env .env --profile production

# Fail CI on warnings as well as errors, outputting SARIF 2.1.0
envscope check . --strict --format sarif > envscope.sarif
```

### 4. Compare `.env` files safely (auto-redacts secrets)

```bash
envscope diff .env.example .env
envscope diff .env.staging .env.production --values --format json --exit-code
```

### 5. Sync missing variables into `.env.example`

```bash
# Preview additions (dry-run by default)
envscope sync .

# Append missing variables with safe placeholders
envscope sync . --write
```

### 6. Generate typed config stubs

```bash
envscope codegen . --lang python -o src/env_config.py
envscope codegen . --lang typescript -o src/env.d.ts
```

## Declarative Contract (`envscope.toml`) & Profiles

```toml
[settings]
ignore_vars = ["CUSTOM_CI_FLAG"]
ignore_dirs = ["fixtures"]

[vars.DATABASE_URL]
type = "url"
required = true
description = "Primary PostgreSQL connection URI"

[vars.APP_PORT]
type = "port"
required = false
default = "8000"

[vars.LOG_LEVEL]
type = "enum"
choices = ["debug", "info", "warn", "error"]
required = true

[vars.SENTRY_DSN]
type = "url"
required = false
secret = true

[profiles.production.SENTRY_DSN]
required = true
```

Supported types: `str`, `int`, `float`, `bool`, `port`, `url`, `email`, `enum` (plus `pattern`, `min`, and `max`).

## Inline Suppressions

Suppress intentional exceptions on a specific line in source or `.env.example` files:

```python
legacy_flag = os.environ["LEGACY_FLAG"]  # envscope: ignore DRF001
```

```dotenv
EXTERNAL_HOOK_URL=https://hooks.example.com  # envscope: ignore DRF002
```

## Security Guarantees

- **100% offline**: Zero network calls, enforced by automated tests that block `socket.socket`.
- **Zero secret leakage**: Variables marked `secret = true` or matching sensitive naming/token patterns are never printed in terminal, JSON, SARIF, or `diff` output.

## GitHub Actions Integration

```yaml
- name: Run envscope audit
  uses: ytbjpnu-spec/envscope@v0.2.0
  with:
    path: "."
    format: "sarif"
    strict: "false"
```

## License

MIT License. See [LICENSE](LICENSE).

### Scan scope and limitations

Use `--exclude-tests` to omit conventional test paths (including Playwright, test Compose files and shell test scripts), and `--exclude-ci` to omit GitHub Actions workflow files from `scan`, `check`, `sync` or `init`. The latter is also available as `exclude_ci = true` in contract settings for `check`. Dockerfile runtime ENV declarations are scanned; build-only ARG declarations are not part of the runtime contract. Explicitly declared OS/framework variables remain visible in `check`.

New language readers recognize literal keys and common default/optional forms, not arbitrary dynamic expressions or full program data flow. HOCON uppercase substitutions are candidates rather than proof of external environment reads; shell assignment handling is conservative and is not full shell interpretation.
