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

## 2026-12-15 — Literal reader and audit regression suite
- Local `PYTHONPATH=src python3 -m unittest discover -s tests -v`: 36/36 passed, including the previous 20 tests and 16 new regression cases.
- CLI smoke: version, strict check with explicit relative template/live files, JSON scan, key-only diff all passed.
- Independently extracted key sets, with built-ins included for comparison: ayjed/SitePulse 144/144 literal PHP config keys; svenstaro/miniserve 50/50 literal Clap attributes; FuzzyGrim/Yamtrack 56/56 literal decouple calls; SUSE/rmt 20/20 direct non-test Ruby/ERB keys in sampled Ruby/YAML paths. Source scans only; no external application runtime tests.
- No network calls are needed by scanner tests. CI has not run on these local changes.

## 2026-12-16 — Multi-language precision & template parsing regression suite
- Local `PYTHONPATH=src python3 -m unittest discover -s tests -v`: 45/45 passed (36 existing + 9 new test methods in `tests/test_backlog_hardening.py`).
- CLI smoke (`--version`, `scan --exclude-tests --format json`, `check --exclude-tests --env .env --strict`, `diff`, `sync`): all passed (exit code 0).
- No network calls are needed by scanner tests. CI has not run on these unreleased local commits.

## 2026-12-17 — Security hygiene, CI/test filtering & multi-language regression suite
- Local `PYTHONPATH=src python3 -m unittest discover -s tests -v`: 49/49 passed (45 existing + 4 new test methods in `tests/test_backlog_hardening.py` covering `ENV-046`, `ENV-050`, `ENV-053`, `ENV-054`, `ENV-055`, `ENV-056`, `ENV-058`, `ENV-059`).
- CLI smoke (`--version`, `scan --exclude-tests --format json`): all passed (exit code 0).
- No network calls are needed by scanner tests. CI has not run on these unreleased local commits.

## 2026-12-18 — Constant indirection, optionality & template discovery regression suite
- Local `PYTHONPATH=src python3 -m unittest discover -s tests -v`: 55/55 passed (49 existing + 6 new test methods in `tests/test_backlog_hardening.py` covering `ENV-047`, `ENV-048`, `ENV-049`, `ENV-051`, `ENV-052`, `ENV-060`, `ENV-061`, `ENV-063`, `ENV-064`, `ENV-065`, `ENV-067`, `ENV-068`).
- CLI smoke (`--version`, `scan --exclude-tests --exclude-ci --format json`, `check --exclude-tests --exclude-ci`): all passed.
- No network calls are needed by scanner tests. CI has not run on this unreleased local commit.

## 2026-12-19 Local Verification (Unreleased)
- Command: `PYTHONPATH=src python3 -m unittest discover -s tests -v`
- Result: 62/62 tests passed (including 7 new regression tests covering Python custom env helpers, Java/Kotlin constant & `fromEnv()` indirection, Logback XML, Rust `EnvFilter` & HashMap/closure/helper indirection, Spring Boot YAML, Compose variant overlays, Elixir `*.sh.eex`, and `SEC002` `*_PATH` exemption).
- CLI smoke test: `envscope --version` (`0.2.0`) and self-scan (`15 files, 0 vars`) passed.

## 2026-12-20 — 14-item multi-language, template & security hardening regression suite
- Local `PYTHONPATH=src python3 -m unittest discover -s tests -v`: 69/69 passed (62 existing + 7 new test methods in `tests/test_backlog_hardening.py` covering `ENV-034`, `ENV-057`, `ENV-066`, `ENV-076`–`ENV-086`).
- CLI smoke (`--version`, `scan . --format json`, `check . --format json`, `diff`, `sync`): all passed (exit code 0).
- No network calls are needed by scanner tests. CI has not run on these unreleased local commits.

## 2026-12-21 — Multi-language wrappers, guards, Dockerfile heredocs & CI/security regression suite
- Local `PYTHONPATH=src python3 -m unittest discover -s tests -v`: 76/76 passed (69 existing + 7 new test methods in `tests/test_backlog_hardening.py` covering 18 backlog items).
- CLI smoke (`--version`, `scan . --exclude-tests`, `check . --exclude-tests`): all passed (exit code 0).
- No network calls are needed by scanner tests. CI has not run on these unreleased local commits.
