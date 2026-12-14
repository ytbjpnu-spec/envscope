# TEST_REPORT.md

## 2026-12-13 — v0.2.0 Verification
- **Local `unittest`**: PASS (13 / 13 tests passed in 0.017s)
  - `.env` parser & syntax hygiene (`ENV001`–`ENV006`)
  - Python AST + Pydantic `BaseSettings` + `django-environ`/`environs` + multi-language JS/TS destructuring, Go `viper`, Rust, Dockerfile, K8s YAML, GitHub Actions
  - Secret redaction (`SEC001`–`SEC002`) & zero-network-call guarantee (`socket.socket` monkeypatch)
  - Multi-environment `--profile`, inline `# envscope: ignore`, numeric `min`/`max`, regex `pattern`, `email`
  - `diff` secret redaction & `--exit-code`, `sync` dry-run/`--write`, `codegen` (`compile()` verified), SARIF 2.1.0 & JSON outputs
- **Packaging**: PASS (`pip install --no-deps --no-build-isolation -e .` built wheel and installed `envscope 0.2.0`)
- **GitHub Actions CI**: PASS across Python 3.10, 3.11, 3.12, and 3.13 (`https://github.com/ytbjpnu-spec/envscope/actions/runs/49037118786`)

## 2026-12-13 — Multiline .env Upgrade Verification
- **Local `unittest`**: PASS (15 / 15 tests passed)
  - Added `test_multiline_quoted_and_escaped_values` and `test_multiline_private_key_caught_by_security_audit`.

## 2026-12-14 — Security Redaction & Real-World Filter Verification
- **Local `unittest`**: PASS (20 / 20 tests passed in 0.017s)
  - Added 5 regression tests covering defense-in-depth secret redaction in `contract.py` and `diff.py`, embedded URL credential detection in `.env.example`, `--exclude-tests` CLI/config filtering, and `scan --format json` + runtime built-in filtering.
- **Real-World Benchmark Smoke Check**:
  - `pallets/flask`: `scan --exclude-tests` reduced detected variables from 11 (7 test/runtime noise) to 4 true runtime variables.
  - `fastapi/full-stack-fastapi-template`: `scan --exclude-tests --format json` reduced detected variables from 31 to 27 genuine application/deployment variables and emitted valid JSON.
