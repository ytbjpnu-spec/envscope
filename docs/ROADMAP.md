# ROADMAP.md

## Phase 1: Core Engine & MVP (v0.1.0) — COMPLETED (2026-12-13)
- [x] Research developer tooling ecosystem gaps and design architecture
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

## Phase 3: Real-World Hardening & Distribution (v0.3.0) — RELEASED (2026-12-23)
- [x] Run `envscope` on real popular OSS repos to audit and fix edge cases (multiline `.env`, multi-language wrappers, guards, security precision; Helm `values.yaml` & monorepo scoping continue in v0.4.0)
- [x] Expand test suite to 30+ unit & integration tests (81 unit tests)
- [x] Publish `envscope-cli` to PyPI via Trusted Publishing (OIDC) and create GitHub Releases (`v0.2.0`, `v0.3.0`) with wheel/sdist
- [ ] Publish GitHub Action to GitHub Marketplace
- [x] Submit genuine upstream OSS contribution PRs/issues across active public repositories (51 submitted, 18 PRs merged)

## Phase 4: Community Growth & Ecosystem Adoption (v0.4.0+)
- [ ] Track real-world adoption signals (issues, PRs, downstream integrations, PyPI usage)
- [ ] Respond to community feedback and ship regular, high-value releases
- [ ] Publish guides and CI/pre-commit recipes for Python, TypeScript, Go, and Docker teams

### Literal-reader hardening
- [x] Add literal readers for Ruby/PHP/Elixir/JVM and config formats, decouple and Clap.
- [x] Improve conventional test and CI exclusion, Docker ARG distinction, explicit path handling.
- [x] Add prefix-style template auto-discovery, commented template declarations, Python constant/dict/param/guard resolution, Ruby/Elixir string interpolation, PHP/Rails/Elixir default classification, MicroProfile JVM annotations, and ESM/CJS test exclusions.
- [x] Add `SEC002` `*_FILE`/`change-me-*` hygiene, Python guarded subscript handling, `.github/scripts` CI exclusion, `.envrc.example` & `.rake` support, K8s `value`/`valueFrom` bound-env classification, JS/TS `env = process.env` parameter aliases, and expanded runtime/CI built-ins.
- [x] Add Rust optional env & Cargo filters, Ruby write/guard/const handling, YAML commented ERB skip, PHP `getenv()` optionality, Elixir Dotenvy `env!/2,3`, Go `const` indirection & runtime/test filters, Nginx `*.template`, Spring `@Value`, and `*.env.example` auto-discovery.
- [x] Add Python custom env wrapper AST tracking, Java/Kotlin constant & extension indirection, Rust EnvFilter & closure/helper indirection, Spring YAML, Compose variant overlays, Logback XML, Elixir `*.sh.eex`, and `SEC002` `*_PATH` hygiene.
- [ ] Extend semantic extraction for Zod/NestJS, Go envconfig/Viper, advanced shell flows and scoped monorepo/Helm contracts.
- [x] Add Go fallback/table-loop/local-var/`envconfig` derivation, Python 1-arg `os.getenv`/`os.environ.get` optionality, Dockerfile static literal `ENV` `DRF001` suppression, `uv` built-ins, GHA comment skip, `render.yaml`, `.env.schema`, RFC 2606 `SEC001` placeholders, Elixir `env` map lookups, extensionless POSIX shell scripts, Kotlin/Spring `@ConfigurationProperties` & multi-dollar `@Value`, and `*.tmpl.js` + commented template interpolation handling.
- [x] Add Elixir `case`/`if`/`nil` guards, anonymous wrappers & OTP launcher filters; GHA `env:`/`$GITHUB_ENV` & `secrets.*` handling; Vite `loadEnv()`, JS/TS multiline `??`, local JS/TS/Go wrappers & Python injected `Mapping` env; Dockerfile BuildKit heredoc, shell-form `CMD`/`ENTRYPOINT` & static `ENV` container defaults; `.githooks/` ignore, shell `${VAR+x}`/`LD_PRELOAD`, Ruby postfix guards, and RabbitMQ `guest:guest` dev defaults.
- [x] Add Python `os.environ` rebinding precision, Ruby lambda/Proc & Kotlin local `env()`/`envInt()` wrappers, Kotlin `System.getenv()` chained safe-call/Elvis/comparison optionality, Elixir `if v = System.get_env(...)` guards, virtualenv-only `env/` ignore, Rust `testing.rs` & `HOSTNAME` built-in, `.env` empty-value inline comment stripping, LLM `*_TOKENS` counter & `*_CREDENTIALS` path exemptions, and `SEC001`/`SEC002` placeholder/PEM ellipsis hardening (`v0.3.0`).
- [x] Add `.env-example`/`.env.default`/`.env.prod.default` template discovery, Vite `define` string-key skip, TS/JS equality/ternary/`as T | undefined` optionality, minified & `public/js` bundle exclusion, shell top-level command-substitution locals & `case` header defaults, OS/XDG/Compose built-ins, Spring `@Value` non-camelCase-split normalization, and PHP CGI `$_SERVER` exclusion (`v0.3.1`, 84 unit tests).
- [x] Add Docker Compose nested `${OUTER:-...${INNER:-x}}` interpolation & synthesized container `environment:` injection tracking, sibling `.env.production.example`/`.env.local.example` template merging, Elixir `config`/keyword `System.get_env/1` optionality, `.agents`/`.claude`/`vendor`/`gradlew`/`mvnw` & `JAVA_HOME`/`ANDROID_HOME` exclusions, and clean CLI `BrokenPipeError` handling (`v0.3.2`, 87 unit tests).
- [x] Add TypeScript/JavaScript Zod `z.object({...}).safeParse(process.env)` / `.parse(process.env)` schema extraction, cross-file Go package env wrapper helpers (`overrideInt(&dst, key)`, `getEnv(key, "")`), Dockerfile `ARG`→`ENV` build-arg passthrough filtering, Tekton `tekton.dev/` `$(params.*)` skipping, and Gunicorn/Uvicorn runtime built-in (`WEB_CONCURRENCY`, `GUNICORN_CMD_ARGS`, `UVICORN_WORKERS`) `DRF002` suppression (`v0.3.3`, 90 unit tests).
- [x] Add block-scoped shell `local`/`declare`/`typeset` & `if`/`for`/`while`/`case` loop variable scoping (`ENV-132`), cross-file imported TS/JS env helper wrapper tracking (`ENV-133`), Java `Map<String, String> environment` file-local helper extraction (`ENV-148`), and Rust `CARGO_CRATE_NAME`/`CARGO_BIN_NAME`/`CARGO_PRIMARY_PACKAGE` built-in filtering (`ENV-149`) (`v0.3.4`, 93 unit tests).
- [x] Add Go `type env func(string) string` method receivers, transitive cross-file method-receiver wrappers & local closures (`ENV-150`), Python `ast.AnnAssign` env mapping aliases (`ENV-151`), Python `os.environ["KEY"] = val` write/`del` filtering (`ENV-152`), Pydantic `BaseSettings` `Field(validation_alias=...)`/`alias` extraction, and `SEC002` public HTTP(S) `*_ENDPOINT`/`*_URL` exemption (`v0.3.5`, 96 unit tests).
- [x] Add shell `read` builtin target variable tracking & Apache `APACHE_LOG_DIR` built-in filtering (`ENV-153`), Docker BuildKit automatic `ARG`s & POSIX/Bash shell built-ins + `testing/` & `*-test.sh` exclusions (`ENV-010`), PHP/Laravel static env helper class detection (`ConfigEnvironment::*(KEY)`) (`ENV-130`), and Elixir custom credential helpers (`fetch_credential!/3`) & piped/chained anonymous env wrappers (`ENV-128`) (`v0.3.6`, 100 unit tests).
