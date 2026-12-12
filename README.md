# envscope

**Zero-dependency cross-language environment variable contract, code-to-config drift auditor, and typed stub generator.**

`envscope` statically scans your source code (Python AST, JavaScript/TypeScript, Go, Rust, Shell, Dockerfile, Docker Compose, and GitHub Actions workflows) and cross-checks every referenced environment variable against `.env.example`, `.env`, and an optional `envscope.toml` contract.

## Why envscope?

Configuration drift causes silent production failures:
- Code reads `os.environ["STRIPE_WEBHOOK_SECRET"]` or `process.env.REDIS_URL`, but `.env.example` or deployment templates never declared it.
- `.env.example` accumulates dozens of dead variables long after features are removed.
- Local `.env` files fail at runtime because `PORT=abc` or `API_URL=not-a-url`.
- Real API keys or high-entropy secrets accidentally slip into tracked `.env.example` templates.

`envscope` catches all of these deterministically, offline, with **zero runtime dependencies** (Python 3.9+ stdlib only) and native **SARIF 2.1.0** output for GitHub Code Scanning.

## Installation

```bash
pip install envscope
```

Or run from source without external dependencies:

```bash
git clone https://github.com/OWNER/envscope.git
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

### 3. Audit drift, contract types, and template secrets

```bash
# Audit code <-> .env.example <-> envscope.toml
envscope check .

# Also validate a local .env file against the contract
envscope check . --env .env

# Fail CI on warnings as well as errors, outputting SARIF 2.1.0
envscope check . --strict --format sarif > envscope.sarif
```

### 4. Generate typed config stubs

```bash
envscope codegen . --lang python -o src/env_config.py
envscope codegen . --lang typescript -o src/env.d.ts
```

## Declarative Contract (`envscope.toml`)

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

[vars.OPENAI_API_KEY]
type = "str"
required = true
secret = true
```

Supported types: `str`, `int`, `float`, `bool`, `port`, `url`, `email`, `enum` (plus `pattern`, `min`, and `max`).

## Security Invariant

`envscope` is 100% local and offline—it makes zero network calls and **never prints raw secret values** in error messages, JSON, or SARIF reports.

## GitHub Actions Integration

```yaml
- name: Run envscope audit
  uses: OWNER/envscope@v0.1.0
  with:
    path: "."
    format: "sarif"
    strict: "false"
```

## License

MIT License. See [LICENSE](LICENSE).
