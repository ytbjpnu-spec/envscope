# PROJECT_STATE.md

- **Last Updated**: 2026-12-25
- **Project Name**: `envscope`
- **Current Version**: `0.3.2`
- **License**: MIT
- **Language / Runtime**: Python 3.9+ (Zero runtime dependencies, stdlib only)
- **GitHub Repository**: https://github.com/ytbjpnu-spec/envscope (Public, live)
- **GitHub Actions CI**: Passing (Python 3.10, 3.11, 3.12, 3.13)
- **PyPI Package**: Live on PyPI (`envscope-cli==0.3.2`, https://pypi.org/project/envscope-cli/)

## Summary
`envscope` is a zero-dependency cross-language environment variable contract, code-to-config drift auditor, safe `.env` differ, and typed stub generator.

## Current Capabilities (v0.3.0)
- `envscope scan`: Multi-language & framework-aware env var discovery (`--format text|json`, `--exclude-tests`, `--include-builtins`) across Python AST (`os.environ`, `os.getenv`, `setdefault`/`pop`, `django-environ`/`environs`, Pydantic `BaseSettings` with `env_prefix`, `python-decouple`), JS/TS (`process.env` destructuring, `import.meta.env`, Deno, Bun, Vite `loadEnv`), Go (`os.Getenv`, `viper`, `envconfig`), Rust (`std::env`, `clap`), Ruby/Rails & ERB, PHP/Laravel, Elixir/Dotenvy, Java/Kotlin (Spring `@Value`/`@ConfigurationProperties`, MicroProfile, local wrappers), Shell, Dockerfile, Docker Compose, Kubernetes YAML `env:` blocks, Render `render.yaml`, and GitHub Actions.
- `envscope check`: Drift (`DRF001`–`DRF003`), `.env` syntax hygiene (`ENV001`–`ENV006`), contract validation (`CTR001`–`CTR006`) with `--profile` overrides, inline suppression comments (`# envscope: ignore`), and secret redaction (`SEC001`–`SEC002`) in `text`, `json`, and `sarif` formats.
- `envscope diff`: Safe comparison of two `.env` files (`--values`, `--format json`, `--exit-code`) with automatic secret redaction.
- `envscope sync`: Dry-run by default (`--write` to apply) appending missing code-referenced variables to `.env.example` with safe placeholders.
- `envscope init` & `envscope codegen`: Starter `envscope.toml` / `.env.example` and typed Python `@dataclass` / TypeScript `env.d.ts` stubs.

## Next Priorities
1. Continue real-world repository benchmarking and address remaining semantic extraction items (Zod/NestJS, Go Viper/koanf, Helm `values.yaml`, monorepo nested `.env.example`).
2. Publish `envscope` GitHub Action to GitHub Marketplace and monitor PyPI adoption.
3. Continue genuine upstream open-source bug/config/doc contributions across active public repositories.

## v0.3.0 Highlights (2026-12-23)
- Literal environment reads in Ruby/Rails ERB, PHP/Laravel, Elixir, Java/Kotlin, Spring properties, HOCON, Rust Clap and python-decouple.
- Broader test-path filtering, optional GitHub Actions exclusion, Docker ARG/ENV distinction, common JS/TS fallbacks, framework and proxy built-ins, and conservative shell assignment handling.
- Relative and external explicit template/env paths, declared built-in handling, and defensive redaction of generated defaults.
- Prefix-style template auto-discovery (`.sample.env`, `.example.env`, `.template.env`) and commented optional template declarations (`# KEY=value` in `.env.example`, isolated from live `.env`).
- Python AST resolution for module string constants, string-valued dict mappings, `Mapping = os.environ` default parameters, and optional presence guards / `or` fallbacks.
- Multi-language precision improvements: PHP 1-arg `env()` & `??`/`?:` fallbacks, Rails `.presence`/`.present?`/`.blank?` defaults, Ruby & Elixir `#{...}` string interpolation scanning, Elixir `|| raise` required classification, Kotlin/Java MicroProfile `@ConfigProperty`/`@ConfigMapping` extraction, and `.test.mjs`/`.spec.mjs`/`.test.cjs`/`.spec.cjs` test exclusions.
- Placeholder & secret-file hygiene (`SEC002` skips `*_FILE` secret file paths and `change-me-*` placeholders), Python guarded `os.environ["KEY"]` subscript detection, `.github/scripts` CI exclusion, direnv `.envrc.example` auto-discovery, `.rake` scanning, Rails/Elixir test-config exclusions (`config/environments/test.rb`, `config/test.exs`), Kubernetes `value`/`valueFrom` bound-env handling, JS/TS `env = process.env` parameter alias scanning, and expanded GitHub Actions / Erlang / Go / Next.js / Bundler built-ins.
- Multi-language & template precision (2026-12-18): Rust `option_env!`/`.ok()`/`.unwrap_or*` optionality & Cargo built-ins/test paths, Ruby `ENV[]=` write skip, conditional/comparison guards & constant indirection, YAML `#` comment ERB skip, PHP `getenv()` optionality, Elixir Dotenvy `env!/2,3` & Erlang/C/C++ built-ins, Go same-file/cross-package `const` indirection & runtime built-ins/test helpers, Nginx/envsubst `*.template` & Spring/Kotlin `@Value`, and `*.env.example` template auto-discovery.
- Multi-language & template precision (2026-12-19): Python same-file & imported custom env wrapper AST tracking, Java `static final String` and Kotlin `const val` + `String.fromEnv()` extension indirection, Rust `EnvFilter::try_from_env`/`from_env`, `std::env::vars()` HashMap/closure/helper indirection, Spring Boot `application*.yml`/`bootstrap*.yml` placeholders, `docker-compose.yml-<variant>` overlays, Logback `logback*.xml` placeholders, Elixir `*.sh.eex` release templates, and `SEC002` `*_PATH` POSIX path exemption.
- Go `if v == ""` fallback optionality, local string variable indirection, anonymous struct slice table loops, and `kelseyhightower/envconfig` struct/prefix/`split_words` derivation (`ENV-034`, `ENV-080`, `ENV-084`).
- Python 1-arg `os.getenv`/`os.environ.get` optionality (`ENV-057`), Dockerfile static literal `ENV` suppression from `DRF001` (`ENV-066`), and `uv` toolchain built-in filtering (`ENV-078`).
- GitHub Actions workflow comment filtering (`ENV-076`), Render Blueprint `render.yaml` `envVars` scanning (`ENV-077`), Varlock `.env.schema` template auto-discovery (`ENV-079`), and RFC 2606 example domain URL placeholder exemption in `SEC001` (`ENV-081`).
- Elixir `System.get_env/0` map helper / `Map.get` / `env[...]` lookups (`ENV-082`), extensionless POSIX shell script shebang scanning (`ENV-083`), Kotlin 2.2 multi-dollar `@Value($$"${...}")` & Spring `@ConfigurationProperties` relaxed-binding extraction (`ENV-085`), and `*.tmpl.js` `envsubst` + commented Terraform template interpolation deduplication (`ENV-086`).
- Multi-language wrapper, guard & container hardening (2026-12-21): Elixir `case System.get_env` `nil` default/no-op vs `raise` classification, Elixir anonymous wrapper & pipe detection, Elixir `if`/`unless`/`== nil`/`is_nil` guards & OTP launcher built-ins (`RELEASE_NAME`, `RELEASE_ROOT`), GitHub Actions workflow/job `env:` & `$GITHUB_ENV` suppression plus non-blocking `${{ secrets.* }}` handling, Vite `loadEnv()` multiline destructuring, JS/TS multiline `??`/`||` defaults, typed `ProcessEnv` & local JS/TS/Go wrappers, Dockerfile BuildKit heredoc & shell-form `CMD`/`ENTRYPOINT` scanning, container-level static `ENV` default downgrade, Python injected `Mapping[str, str]` env tracking, Go `strings.TrimSpace(os.Getenv(...))` guards, `.githooks/` ignore, shell `${VAR+x}` existence guards & `LD_PRELOAD` built-in filter, Ruby postfix `if`/`unless` guards, and RabbitMQ `amqp://guest:guest@...` dev default handling in `SEC001`.
- Precision & security hardening (2026-12-23, 81 unit tests): Python `os.environ` rebinding restriction (`ENV-107`), Ruby lambda/Proc env wrappers (`ENV-111`), Kotlin file-local `env()`/`envInt()` wrappers & chained safe-call/Elvis/comparison optionality (`ENV-112`, `ENV-113`), Elixir `if v = System.get_env(...)` guard (`ENV-116`), non-virtualenv `env/` directory scanning (`ENV-127`), Rust `testing.rs` & `HOSTNAME` built-in (`ENV-104`, `ENV-105`), `.env` empty-value inline comment stripping (`ENV-118`), LLM `*_TOKENS` counter exemption (`ENV-119`), `SEC001` explicit placeholder & PEM ellipsis handling (`ENV-120`, `ENV-131`), hyphenated dev placeholders (`ENV-117`), and `*_CREDENTIALS` relative file path exemption (`ENV-124`).
