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

## 2026-12-18 — Multi-language constant indirection, optionality & template discovery hardening
- `src/envscope/analyzer.py`: Added fallback auto-discovery for named templates (`*.env.example`, `*.env.template`, `*.env.sample`, e.g. `stack.env.example`, `shared.env.example`) (`ENV-065`).
- `src/envscope/literal_scanner.py`:
  - Skipped Ruby `ENV["KEY"] = ...` write assignments, classified Ruby conditional/comparison guards as `has_default=True`, and added Ruby constant indirection (`ENV_VAR = "KEY".freeze` → `ENV[ENV_VAR]` / `ENV.fetch(ENV_VAR)`) (`ENV-049`, `ENV-067`).
  - Added `.yaml_erb` mode to skip YAML `#` comment lines containing Rails ERB `<%= ENV["..."] %>` while preserving line numbers (`ENV-068`).
  - Classified PHP `getenv('KEY')` as `has_default=True` (`ENV-052`).
  - Added Elixir Dotenvy `env!/2`, `env!/3`, `Dotenvy.env!/2,3` extraction (`ENV-063`).
  - Added Kotlin/Java Spring `@Value("\${KEY}")` / `@Value("\${KEY:default}")` extraction (`ENV-051`).
- `src/envscope/code_scanner.py`:
  - Added Rust `option_env!()` and `.ok()`/`.unwrap_or*`/`.map_or*`/`if let Ok|Some` optional classification (`ENV-048`), Cargo/Rust built-ins and `*_test.rs`/`*_tests.rs`/`test_helpers.rs`/`test_utils.rs` test exclusions (`ENV-047`).
  - Added Go same-file and cross-package `const` string indirection for `os.Getenv`/`os.LookupEnv` (`ENV-060`), Go runtime built-ins (`GORACE`, `GODEBUG`, `GOMAXPROCS`, `GOWORK`, etc.) and Go test helper package exclusions (`testchild`, `testutil`, `proxytest`, etc.) (`ENV-061`), plus Erlang/C/C++ built-ins (`ERL_FLAGS`, `CC`, `CXX`, `CPATH`) (`ENV-064`).
  - Added Nginx/envsubst `*.template` scanning (`ENV-051`).
- Added 6 regression test methods in `tests/test_backlog_hardening.py` (55/55 local `unittest` passing).

## 2026-12-19 — Multi-Language Wrappers, Config Overlays & SEC002 Path Hygiene
- Added Python custom env-wrapper AST tracking (same-file and imported repo-level `*env*` helpers such as `env_list`, `env_int`, `get_bool_from_env`).
- Added Java `static final String` and Kotlin `const val` constant resolution for `System.getenv(...)`, Kotlin `String.fromEnv()` extension wrapper detection, and `logback*.xml` `${VAR:-default}` scanning.
- Added Rust `tracing_subscriber::EnvFilter::try_from_env`/`from_env` detection plus same-file `std::env::vars()` HashMap, lookup closure, and helper function indirection.
- Added Spring Boot `application*.yml`/`bootstrap*.yml` placeholder scanning, `docker-compose.yml-<variant>` / `compose.yaml-<variant>` overlay discovery, and Elixir `*.sh.eex` release template scanning.
- Extended `SEC002` file-path exemption to `*_PATH` POSIX paths alongside `*_FILE`.
- Expanded local regression suite to 62 passing unit tests.

## 2026-12-20 — Go envconfig/table loops, Kotlin Spring, Elixir map helpers, Render/Varlock & hygiene hardening
- Resolved 14 real-world backlog items (`ENV-034`, `ENV-057`, `ENV-066`, `ENV-076`–`ENV-086`):
  - **Go (`code_scanner.py`)**: Treated `if v == ""` / `if len(v) == 0` / `if !ok` fallbacks as `has_default=True` (`ENV-034`); added local string variable indirection and anonymous `[]struct{...}` table loop extraction (`ENV-080`); added `github.com/kelseyhightower/envconfig` `Process`/`MustProcess` struct field + prefix + `split_words:"true"` derivation across same-file and cross-file structs (`ENV-084`).
  - **Python & Docker (`code_scanner.py`, `models.py`, `analyzer.py`)**: Classified 1-arg `os.getenv("KEY")` and `os.environ.get("KEY")` as `has_default=True` (`ENV-057`); flagged non-empty static literal Dockerfile `ENV KEY=value` as `is_static_declaration=True` to suppress false `DRF001` while keeping `scan` intact (`ENV-066`); added `uv` toolchain built-ins to `IGNORED_BUILTIN_VARS` (`ENV-078`).
  - **CI, PaaS, Templates & Security (`code_scanner.py`, `analyzer.py`, `dotenv_parser.py`, `security.py`)**: Skipped `#` comments in `.github/workflows/*.yml` (`ENV-076`); added `render.yaml`/`render.yml` `envVars` scanning (`ENV-077`); added `.env.schema` to template auto-discovery (`ENV-079`); exempted RFC 2606 example domains in `SEC001` template URL checks (`ENV-081`); added `*.tmpl.js` `envsubst` scanning and deduplicated/filtered commented `${...}` template lines (`ENV-086`).
  - **Elixir, Shell & Kotlin/Spring (`literal_scanner.py`, `code_scanner.py`)**: Added Elixir `Map.get`/`Map.fetch!`/`env[...]`/helper `env` map lookups (`ENV-082`); added extensionless POSIX shell script shebang detection (`ENV-083`); added Kotlin 2.2 multi-dollar `@Value($$"${...}")` relaxed-binding and `@ConfigurationProperties(prefix=...)` nested class extraction (`ENV-085`).
- Added 7 regression test methods in `tests/test_backlog_hardening.py` (69/69 local `unittest` passing).

## 2026-12-21 — Multi-language guards, wrappers, Dockerfile heredocs & CI/security hygiene
- **Elixir (`src/envscope/literal_scanner.py`, `src/envscope/code_scanner.py`)**: Classified `case System.get_env(...) do nil -> <default/no-op>` as optional while preserving `nil -> raise` as required; added local anonymous wrapper (`fn key -> System.get_env(key) end`) direct and pipe (`|>`) extraction; added `if`/`unless`/`== nil`/`!= nil`/`is_nil` guard detection and OTP launcher built-in ignores (`RELEASE_NAME`, `RELEASE_ROOT`, `RELEASE_VSN`, `RELEASE_TMP`).
- **GitHub Actions (`src/envscope/code_scanner.py`)**: Suppressed workflow/job/step `env:` and `$GITHUB_ENV` locally defined variables referenced via `${{ env.* }}`, and marked `${{ secrets.* }}` as non-blocking warnings while keeping `scan` and `--exclude-ci` behavior intact.
- **JS/TS & Vite (`src/envscope/code_scanner.py`)**: Added multiline `loadEnv()` destructuring (with aliases and defaults), multiline `??`/`||` fallback detection, typed `NodeJS.ProcessEnv` parameter aliases, mapping object `env[ENV_NAMES[...]]` extraction, and single-file local wrapper helper (`process.env[param]`) detection.
- **Dockerfile & Analyzer (`src/envscope/code_scanner.py`, `src/envscope/analyzer.py`)**: Added BuildKit heredoc (`COPY`/`RUN <<'EOF'`) shell scanning, shell-form `CMD`/`ENTRYPOINT` `${VAR:-default}` expansion scanning, and container-level static `ENV KEY=VALUE` default downgrade from `DRF001 error` to `warning`.
- **Python, Go, Shell, Ruby & Security**: Added Python injected `Mapping[str, str]` env tracking with module constants; Go `strings.TrimSpace(os.Getenv(...))` guard detection and single-file local env wrapper helpers; `.githooks/` default directory ignore; shell `${VAR+x}`/`${VAR:+x}` existence guards and `LD_PRELOAD`/`LD_LIBRARY_PATH` built-ins; Ruby postfix `if`/`unless` same-line guards; and RabbitMQ local dev `amqp://guest:guest@...` allowance in `SEC001`.
- Added 7 comprehensive regression test methods in `tests/test_backlog_hardening.py` (`76 / 76` unit tests passing).
