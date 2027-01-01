"""Regression tests for multi-language scanner precision, template parsing, and test exclusions."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from envscope.analyzer import run_audit
from envscope.code_scanner import scan_python_source, scan_repository
from envscope.dotenv_parser import parse_dotenv_text


class TestBacklogHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def put(self, rel_path: str, content: str) -> Path:
        p = self.root / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_prefix_style_template_autodiscovery(self) -> None:
        """ENV-012: Auto-discover prefix-style .sample.env, .example.env, .template.env."""
        for tmpl_name in (".sample.env", ".example.env", ".template.env"):
            with tempfile.TemporaryDirectory() as td:
                r = Path(td)
                (r / tmpl_name).write_text("APP_MODE=prod\n", encoding="utf-8")
                (r / "app.py").write_text('import os\nmode = os.environ["APP_MODE"]\n', encoding="utf-8")
                report = run_audit(r)
                self.assertEqual([e.name for e in report.declared_entries], ["APP_MODE"], tmpl_name)
                self.assertEqual(report.error_count, 0, tmpl_name)
                self.assertEqual(report.warning_count, 0, tmpl_name)

    def test_commented_template_declarations_and_live_env_isolation(self) -> None:
        """ENV-042: Commented # KEY=value in .env.example count as declared without DRF002/DRF003."""
        self.put(
            ".env.example",
            "# Documentation header\n"
            "# e.g. not a var = value\n"
            "ACTIVE_KEY=1\n"
            "# SYNTH_PORT=8080\n"
            "# SYNTH_SECRET=\n"
            "# UNUSED_OPTIONAL=foo\n",
        )
        self.put(".env", "ACTIVE_KEY=1\n# LIVE_COMMENTED=ignored\n")
        self.put(
            "app.py",
            "import os\n"
            'a = os.environ["ACTIVE_KEY"]\n'
            'p = os.environ.get("SYNTH_PORT")\n'
            's = os.environ.get("SYNTH_SECRET")\n',
        )
        report = run_audit(self.root, env_path=self.root / ".env")
        declared = {e.name for e in report.declared_entries}
        self.assertEqual(declared, {"ACTIVE_KEY", "SYNTH_PORT", "SYNTH_SECRET", "UNUSED_OPTIONAL"})
        # No DRF001 for SYNTH_PORT/SYNTH_SECRET, no DRF002 for UNUSED_OPTIONAL, no DRF003 in live .env
        self.assertEqual(report.findings, [])

        # Live .env parser default does NOT include commented entries
        live_entries, _ = parse_dotenv_text("A=1\n# B=2\n", ".env")
        self.assertEqual([e.name for e in live_entries], ["A"])

        # Real secret inside a commented template line is still caught by SEC001
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / ".env.example").write_text("# AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
            (r / "app.py").write_text('import os\nk = os.environ.get("AWS_ACCESS_KEY_ID")\n', encoding="utf-8")
            sec_report = run_audit(r)
            self.assertTrue(any(f.rule_id == "SEC001" for f in sec_report.findings))

    def test_python_indirect_constants_dicts_and_environ_param(self) -> None:
        """ENV-043: Resolve module string constants, dict mappings, and Mapping=os.environ params."""
        code = (
            "import os\n"
            'CONST_NAME = "CONST_ENV_KEY"\n'
            'ANNOTATED_NAME: str = "ANNOTATED_ENV_KEY"\n'
            'ENV_MAP = {"a": "MAP_ENV_KEY_A", "b": "MAP_ENV_KEY_B"}\n'
            'x = os.environ.get(CONST_NAME, "")\n'
            'y = os.environ[ANNOTATED_NAME]\n'
            'z = os.environ.get(ENV_MAP["a"])\n'
            "def read_secret(key: str):\n"
            "    env_var = ENV_MAP.get(key)\n"
            '    return os.environ.get(env_var, "")\n'
            "def probe(env=os.environ):\n"
            '    return env.get("PARAM_ENV_KEY", ""), env["PARAM_REQ_KEY"]\n'
        )
        refs = {r.name: r for r in scan_python_source(code, "app.py")}
        self.assertEqual(
            set(refs),
            {
                "CONST_ENV_KEY",
                "ANNOTATED_ENV_KEY",
                "MAP_ENV_KEY_A",
                "MAP_ENV_KEY_B",
                "PARAM_ENV_KEY",
                "PARAM_REQ_KEY",
            },
        )
        self.assertTrue(refs["CONST_ENV_KEY"].has_default)
        self.assertFalse(refs["ANNOTATED_ENV_KEY"].has_default)
        self.assertTrue(refs["PARAM_ENV_KEY"].has_default)
        self.assertFalse(refs["PARAM_REQ_KEY"].has_default)

    def test_python_optional_presence_guard_and_or_fallback(self) -> None:
        """ENV-033: Treat if os.environ.get(...) guards and `or` fallbacks as has_default=True."""
        code = (
            "import os\n"
            "flag = False\n"
            'if os.environ.get("GUARD_OPT"):\n'
            "    flag = True\n"
            'if not os.getenv("NEG_GUARD_OPT"):\n'
            "    flag = False\n"
            'if flag and os.environ.get("AND_GUARD_OPT") == "1":\n'
            "    flag = True\n"
            'url = os.environ.get("OR_FALLBACK_OPT") or "https://example.com"\n'
            'bare = os.environ.get("BARE_GET_REQ")\n'
            'req = os.environ["SUBSCRIPT_REQ"]\n'
        )
        refs = {r.name: r for r in scan_python_source(code, "app.py")}
        self.assertTrue(refs["GUARD_OPT"].has_default)
        self.assertTrue(refs["NEG_GUARD_OPT"].has_default)
        self.assertTrue(refs["AND_GUARD_OPT"].has_default)
        self.assertTrue(refs["OR_FALLBACK_OPT"].has_default)
        # ENV-057: 1-arg os.environ.get()/os.getenv() returns None without raising
        self.assertTrue(refs["BARE_GET_REQ"].has_default)
        self.assertFalse(refs["SUBSCRIPT_REQ"].has_default)

    def test_php_one_arg_env_and_coalesce_elvis_fallbacks(self) -> None:
        """ENV-036: Laravel 1-arg env() and ?? / ?: fallbacks on env/getenv are has_default=True."""
        self.put(
            "config/app.php",
            "<?php\n"
            "return [\n"
            "  'a' => env('PHP_ONE_ARG'),\n"
            "  'b' => env('PHP_NULL_COALESCE') ?? 'fallback',\n"
            "  'c' => getenv('PHP_GETENV_ELVIS') ?: 'fallback',\n"
            "  'd' => getenv('PHP_GETENV_COALESCE') ?? 'fallback',\n"
            "  'e' => getenv('PHP_GETENV_REQ'),\n"
            "  'f' => getenv('PHP_GETENV_LOCAL_REQ', true),\n"
            "];\n",
        )
        refs = {r.name: r for r in scan_repository(self.root)[0]}
        self.assertTrue(refs["PHP_ONE_ARG"].has_default)
        self.assertTrue(refs["PHP_NULL_COALESCE"].has_default)
        self.assertTrue(refs["PHP_GETENV_ELVIS"].has_default)
        self.assertTrue(refs["PHP_GETENV_COALESCE"].has_default)
        # ENV-052: PHP getenv() returns false without throwing when unset
        self.assertTrue(refs["PHP_GETENV_REQ"].has_default)
        self.assertTrue(refs["PHP_GETENV_LOCAL_REQ"].has_default)

    def test_ruby_presence_predicates_and_string_interpolation(self) -> None:
        """ENV-037 & ENV-038: Rails .presence/.present? defaults and Ruby #{} string interpolation."""
        self.put(
            "app.rb",
            'a = ENV["DIRECT_OR"] || "fallback"\n'
            'b = ENV["PRESENCE_OR"].presence || "fallback"\n'
            'c = ENV["PRESENT_CHECK"].present?\n'
            'd = ENV["BLANK_CHECK"].blank?\n'
            'e = ENV["REQUIRED_BRACKET"]\n'
            'f = "redis://#{ENV.fetch(\'INTERP_FETCH\', \'mymaster\')}/0"\n'
            'g = "#{ENV[\'INTERP_BRACKET\']}/callback"\n'
            'h = "#{ENV[\'INTERP_OR\'] || \'default\'}"\n'
            'plain = "ENV[\'PLAIN_STRING\']"\n'
            "single = '#{ENV[\"SINGLE_QUOTED\"]}'\n"
            'escaped = "\\#{ENV[\'ESCAPED_INTERP\']}"\n',
        )
        refs = {r.name: r for r in scan_repository(self.root)[0]}
        self.assertEqual(
            set(refs),
            {
                "DIRECT_OR",
                "PRESENCE_OR",
                "PRESENT_CHECK",
                "BLANK_CHECK",
                "REQUIRED_BRACKET",
                "INTERP_FETCH",
                "INTERP_BRACKET",
                "INTERP_OR",
            },
        )
        self.assertTrue(refs["DIRECT_OR"].has_default)
        self.assertTrue(refs["PRESENCE_OR"].has_default)
        self.assertTrue(refs["PRESENT_CHECK"].has_default)
        self.assertTrue(refs["BLANK_CHECK"].has_default)
        self.assertFalse(refs["REQUIRED_BRACKET"].has_default)
        self.assertTrue(refs["INTERP_FETCH"].has_default)
        self.assertFalse(refs["INTERP_BRACKET"].has_default)
        self.assertTrue(refs["INTERP_OR"].has_default)
        self.assertEqual(refs["INTERP_FETCH"].line, 6)
        self.assertEqual(refs["INTERP_BRACKET"].line, 7)

    def test_elixir_interpolation_and_or_raise_required(self) -> None:
        """ENV-029 & ENV-039: Elixir #{} interpolation and System.get_env || raise -> required."""
        self.put(
            "runtime.exs",
            'db_url = System.get_env("REQ_OR_RAISE") || raise "missing"\n'
            'opt_url = System.get_env("OPT_OR_STR") || "http://localhost"\n'
            'name = "prefix_#{System.get_env("INTERP_ELIXIR")}"\n'
            'url = "URL: #{(System.get_env("INTERP_ELIXIR_OPT") || "fallback")}"\n'
            'plain = "System.get_env(\\"PLAIN_ELIXIR\\")"\n'
            'escaped = "\\#{System.get_env(\\"ESCAPED_ELIXIR\\")}"\n',
        )
        refs = {r.name: r for r in scan_repository(self.root)[0]}
        self.assertEqual(set(refs), {"REQ_OR_RAISE", "OPT_OR_STR", "INTERP_ELIXIR", "INTERP_ELIXIR_OPT"})
        self.assertFalse(refs["REQ_OR_RAISE"].has_default)
        self.assertTrue(refs["OPT_OR_STR"].has_default)
        self.assertFalse(refs["INTERP_ELIXIR"].has_default)
        self.assertTrue(refs["INTERP_ELIXIR_OPT"].has_default)
        self.assertEqual(refs["INTERP_ELIXIR"].line, 3)

    def test_jvm_microprofile_config_property_and_mapping(self) -> None:
        """ENV-041: Kotlin/Java @ConfigProperty and @ConfigMapping env key normalization."""
        self.put(
            "Config.kt",
            'import org.eclipse.microprofile.config.inject.ConfigProperty\n'
            'class Svc(\n'
            '    @param:ConfigProperty(name = "encryption.master-key") val masterKey: String,\n'
            '    @ConfigProperty(name = "demo.enabled", defaultValue = "false") val demo: Boolean,\n'
            ')\n'
            '@ConfigMapping(prefix = "worker.health")\n'
            'interface WorkerHealthCfg\n'
            'val direct = System.getenv("DIRECT_KOTLIN_ENV")\n',
        )
        self.put(
            "AppCfg.java",
            'class AppCfg {\n'
            '    @ConfigProperty(name = "reset-admin-password") String resetPw;\n'
            '    @ConfigMapping(prefix = "scheduler") interface Sched {}\n'
            '}\n',
        )
        refs = {r.name: r for r in scan_repository(self.root)[0]}
        self.assertEqual(
            set(refs),
            {
                "ENCRYPTION_MASTER_KEY",
                "DEMO_ENABLED",
                "WORKER_HEALTH",
                "DIRECT_KOTLIN_ENV",
                "RESET_ADMIN_PASSWORD",
                "SCHEDULER",
            },
        )
        self.assertFalse(refs["ENCRYPTION_MASTER_KEY"].has_default)
        self.assertTrue(refs["DEMO_ENABLED"].has_default)
        self.assertFalse(refs["WORKER_HEALTH"].has_default)
        self.assertFalse(refs["RESET_ADMIN_PASSWORD"].has_default)
        self.assertFalse(refs["SCHEDULER"].has_default)

    def test_exclude_tests_esm_and_cjs_suffixes(self) -> None:
        """ENV-044: Exclude *.test.mjs, *.spec.mjs, *.test.cjs, *.spec.cjs when exclude_tests=True."""
        self.put("scripts/app.test.js", "process.env.TEST_JS_VAR\n")
        self.put("scripts/app.test.mjs", "process.env.TEST_MJS_VAR\n")
        self.put("scripts/app.spec.mjs", "process.env.SPEC_MJS_VAR\n")
        self.put("scripts/app.test.cjs", "process.env.TEST_CJS_VAR\n")
        self.put("scripts/app.spec.cjs", "process.env.SPEC_CJS_VAR\n")
        self.put("scripts/runtime.mjs", "process.env.PROD_MJS_VAR\n")
        refs = {r.name for r in scan_repository(self.root, exclude_tests=True)[0]}
        self.assertEqual(refs, {"PROD_MJS_VAR"})


    def test_sec002_placeholder_and_secret_file_path(self) -> None:
        """ENV-046 & ENV-058: Skip *_FILE paths and change-me-* placeholders in SEC002."""
        from envscope.dotenv_parser import parse_dotenv_text
        from envscope.security import audit_template_secrets

        entries, _ = parse_dotenv_text(
            'POSTGRES_PASSWORD="change-me-postgres"\n'
            'DB_PASSWORD_FILE=/run/secrets/db_prod_password_token_v1\n',
            ".env.example",
        )
        findings = audit_template_secrets(entries)
        self.assertEqual([f for f in findings if f.rule_id == "SEC002"], [])

    def test_python_guarded_environ_subscript(self) -> None:
        """ENV-053: Guarded os.environ["KEY"] inside if os.environ.get("KEY") is has_default=True."""
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            (r / "ml.py").write_text(
                'import os\n'
                'if os.environ.get("OPT_THREADS"):\n'
                '    t = os.environ["OPT_THREADS"]\n'
                'if "OPT_MODE" in os.environ:\n'
                '    m = os.environ["OPT_MODE"]\n'
                'req = os.environ["REQ_KEY"]\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(r)
            by_name = {}
            for ref in refs:
                by_name.setdefault(ref.name, []).append(ref)
            self.assertTrue(all(x.has_default for x in by_name["OPT_THREADS"]))
            self.assertTrue(all(x.has_default for x in by_name["OPT_MODE"]))
            self.assertFalse(any(x.has_default for x in by_name["REQ_KEY"]))

    def test_ci_scripts_builtins_and_template_test_paths(self) -> None:
        """ENV-050, ENV-054, ENV-055: .github/scripts CI exclusion, builtins, .envrc.example, .rake, test configs."""
        from envscope.analyzer import run_audit

        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            (r / ".envrc.example").write_text("export APP_SECRET=placeholder\n", encoding="utf-8")
            (r / ".github" / "scripts").mkdir(parents=True)
            (r / ".github" / "scripts" / "release.py").write_text(
                'import os\nx = os.environ["GITHUB_OUTPUT"]\ny = os.environ["CI_ONLY_VAR"]\n',
                encoding="utf-8",
            )
            (r / "config" / "environments").mkdir(parents=True)
            (r / "config" / "environments" / "test.rb").write_text('ENV["RUBY_TEST_ONLY"]\n', encoding="utf-8")
            (r / "config" / "test.exs").write_text('System.get_env("EX_TEST_ONLY")\n', encoding="utf-8")
            (r / "tasks.rake").write_text('x = ENV.fetch("APP_SECRET")\ny = ENV["RAILS_ENV"]\n', encoding="utf-8")
            (r / "go_build.sh").write_text('echo "${CGO_ENABLED}" "${ERL_AFLAGS}" "${GOTOOLCHAIN}"\n', encoding="utf-8")

            res = run_audit(r, exclude_tests=True, exclude_ci=True)
            self.assertIn("APP_SECRET", res.unique_declared_vars())
            self.assertIn("APP_SECRET", res.unique_code_vars())
            for excluded in ("GITHUB_OUTPUT", "CI_ONLY_VAR", "RUBY_TEST_ONLY", "EX_TEST_ONLY", "RAILS_ENV", "CGO_ENABLED", "ERL_AFLAGS", "GOTOOLCHAIN"):
                self.assertNotIn(excluded, res.unique_code_vars())

    def test_k8s_bound_env_and_js_param_alias_next_runtime(self) -> None:
        """ENV-056 & ENV-059: K8s value/valueFrom has_default=True; JS env=process.env alias & NEXT_RUNTIME builtin."""
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            (r / "ds.yaml").write_text(
                "apiVersion: apps/v1\nkind: DaemonSet\nspec:\n  containers:\n"
                "    - name: a\n      env:\n        - name: NODE_NAME\n"
                "          valueFrom:\n            fieldRef:\n              fieldPath: spec.nodeName\n"
                "        - name: STATIC_FLAG\n          value: \"true\"\n",
                encoding="utf-8",
            )
            (r / "delivery.cjs").write_text(
                'function resolve(env = process.env) {\n'
                '  return (env.EMAIL_PROVIDER || "").trim();\n'
                '}\n',
                encoding="utf-8",
            )
            (r / "instrumentation.ts").write_text(
                'if (process.env.NEXT_RUNTIME === "nodejs") { console.log(process.env.APP_URL); }\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(r)
            by_name = {ref.name: ref for ref in refs}
            self.assertTrue(by_name["NODE_NAME"].has_default)
            self.assertTrue(by_name["STATIC_FLAG"].has_default)
            self.assertIn("EMAIL_PROVIDER", by_name)
            self.assertIn("APP_URL", by_name)
            self.assertNotIn("NEXT_RUNTIME", by_name)


    def test_rust_optional_env_and_cargo_builtins_and_test_paths(self) -> None:
        """ENV-047 & ENV-048: Rust option_env!/unwrap_or optionality, Cargo built-ins, and Rust test paths."""
        self.put(
            "src/config.rs",
            'use std::env;\n'
            'pub fn load() {\n'
            '    let req = env::var("RUST_REQ_VAR").expect("missing");\n'
            '    let opt1 = option_env!("RUST_OPT_MACRO");\n'
            '    let opt2 = env::var("RUST_OPT_OK").ok();\n'
            '    let opt3 = env::var("RUST_OPT_OR").unwrap_or_else(|_| "def".into());\n'
            '    let opt4 = env::var("RUST_OPT_DEFAULT").unwrap_or_default();\n'
            '    let cargo_ver = env!("CARGO_PKG_VERSION");\n'
            '    let manifest = env!("CARGO_MANIFEST_DIR");\n'
            '}\n',
        )
        self.put(
            "src/integration_test.rs",
            'fn helper() { let _ = std::env::var("RUST_TEST_ONLY"); }\n',
        )
        self.put(
            "src/test_helpers.rs",
            'pub fn setup() { let _ = std::env::var("RUST_TEST_HELPER_ONLY"); }\n',
        )
        refs_list, _, _ = scan_repository(self.root, exclude_tests=True)
        refs = {r.name: r for r in refs_list}
        self.assertIn("RUST_REQ_VAR", refs)
        self.assertFalse(refs["RUST_REQ_VAR"].has_default)
        for name in ("RUST_OPT_MACRO", "RUST_OPT_OK", "RUST_OPT_OR", "RUST_OPT_DEFAULT"):
            self.assertIn(name, refs)
            self.assertTrue(refs[name].has_default, f"{name} should be optional")
        self.assertNotIn("CARGO_PKG_VERSION", refs)
        self.assertNotIn("CARGO_MANIFEST_DIR", refs)
        self.assertNotIn("RUST_TEST_ONLY", refs)
        self.assertNotIn("RUST_TEST_HELPER_ONLY", refs)

    def test_ruby_write_assignment_guards_and_const_indirection(self) -> None:
        """ENV-049 & ENV-067: Ruby ENV[]= write skip, conditional/comparison guards, and constant indirection."""
        self.put(
            "app/lib/public_signup.rb",
            'module PublicSignup\n'
            '  ENV_VAR = "ALLOW_PUBLIC_SIGNUP".freeze\n'
            '  FETCH_VAR = "SIGNUP_MODE"\n'
            '  def self.enabled?\n'
            '    ENV["WRITTEN_ONLY"] = "1"\n'
            '    return false if ENV["GUARDED_FLAG"]\n'
            '    active = ENV["COMPARED_FLAG"] == "true"\n'
            '    mode = ENV.fetch(FETCH_VAR, "closed")\n'
            '    ENV[ENV_VAR]\n'
            '  end\n'
            'end\n',
        )
        refs = {r.name: r for r in scan_repository(self.root)[0]}
        self.assertNotIn("WRITTEN_ONLY", refs)
        self.assertIn("GUARDED_FLAG", refs)
        self.assertTrue(refs["GUARDED_FLAG"].has_default)
        self.assertIn("COMPARED_FLAG", refs)
        self.assertTrue(refs["COMPARED_FLAG"].has_default)
        self.assertIn("ALLOW_PUBLIC_SIGNUP", refs)
        self.assertFalse(refs["ALLOW_PUBLIC_SIGNUP"].has_default)
        self.assertIn("SIGNUP_MODE", refs)
        self.assertTrue(refs["SIGNUP_MODE"].has_default)

    def test_yaml_commented_erb_skipped_and_active_erb_kept(self) -> None:
        """ENV-068: YAML # comment lines with ERB ENV reads are skipped while active ERB reads are preserved."""
        self.put(
            "config/database.yml",
            'production:\n'
            '#   url: <%= ENV["COMMENTED_ONLY_URL"] %>\n'
            '  password: <%= ENV["ACTIVE_DB_PASSWORD"] %>\n',
        )
        refs = {r.name: r for r in scan_repository(self.root)[0]}
        self.assertNotIn("COMMENTED_ONLY_URL", refs)
        self.assertIn("ACTIVE_DB_PASSWORD", refs)
        self.assertEqual(refs["ACTIVE_DB_PASSWORD"].line, 3)

    def test_elixir_dotenvy_and_erlang_c_builtins(self) -> None:
        """ENV-063 & ENV-064: Elixir Dotenvy env!/2,3 extraction and Erlang/C/C++ built-in filtering."""
        self.put(
            "config/runtime.exs",
            'import Dotenvy\n'
            'secret = env!("SECRET_KEY_BASE", :string!)\n'
            'port = env!("PORT_NUM", :integer, 4000)\n'
            'host = Dotenvy.env!("APP_HOST", :string)\n'
            'mode = Dotenvy.env!("APP_MODE", :string, "prod")\n'
            'erl = System.get_env("ERL_FLAGS")\n',
        )
        self.put("scripts/build.sh", 'echo "${CC}" "${CXX}" "${CPATH}" "${CUSTOM_FLAG}"\n')
        refs = {r.name: r for r in scan_repository(self.root)[0]}
        self.assertIn("SECRET_KEY_BASE", refs)
        self.assertFalse(refs["SECRET_KEY_BASE"].has_default)
        self.assertIn("PORT_NUM", refs)
        self.assertTrue(refs["PORT_NUM"].has_default)
        self.assertIn("APP_HOST", refs)
        self.assertFalse(refs["APP_HOST"].has_default)
        self.assertIn("APP_MODE", refs)
        self.assertTrue(refs["APP_MODE"].has_default)
        self.assertIn("CUSTOM_FLAG", refs)
        for builtin in ("ERL_FLAGS", "CC", "CXX", "CPATH"):
            self.assertNotIn(builtin, refs)

    def test_go_const_indirection_builtins_and_test_helpers(self) -> None:
        """ENV-060 & ENV-061: Go same-file & cross-package const indirection, Go built-ins, and test helpers."""
        self.put(
            "internal/app/http.go",
            'package app\n'
            'const OpsAddrSetting = "OPS_LISTEN_ADDR"\n',
        )
        self.put(
            "cmd/server/main.go",
            'package main\n'
            'import "os"\n'
            'const (\n'
            '    localKey = "LOCAL_GO_KEY"\n'
            ')\n'
            'func main() {\n'
            '    _ = os.Getenv(app.OpsAddrSetting)\n'
            '    _, _ = os.LookupEnv(localKey)\n'
            '    _ = os.Getenv("GORACE")\n'
            '    _ = os.Getenv("GOMAXPROCS")\n'
            '}\n',
        )
        self.put(
            "internal/testchild/helper.go",
            'package testchild\nimport "os"\nfunc f() { _ = os.Getenv("TESTCHILD_ONLY") }\n',
        )
        refs = {r.name: r for r in scan_repository(self.root, exclude_tests=True)[0]}
        self.assertIn("OPS_LISTEN_ADDR", refs)
        self.assertIn("LOCAL_GO_KEY", refs)
        self.assertNotIn("GORACE", refs)
        self.assertNotIn("GOMAXPROCS", refs)
        self.assertNotIn("TESTCHILD_ONLY", refs)

    def test_nginx_template_spring_value_and_named_env_example_discovery(self) -> None:
        """ENV-051 & ENV-065: *.template envsubst, Spring/Kotlin @Value, and *.env.example auto-discovery."""
        self.put(
            "nginx/default.conf.template",
            '# comment ${IGNORED_COMMENT}\n'
            'proxy_pass http://${UPSTREAM_HOST}:${UPSTREAM_PORT:-8080};\n',
        )
        self.put(
            "src/AppConfig.kt",
            'class AppConfig(\n'
            '    @Value("\\${KOTLIN_REQ_KEY}") val req: String,\n'
            '    @param:Value("\\${KOTLIN_DEF_KEY:fallback}") val defVal: String\n'
            ')\n',
        )
        self.put(
            "stack.env.example",
            'UPSTREAM_HOST=localhost\n'
            'UPSTREAM_PORT=8080\n'
            'KOTLIN_REQ_KEY=placeholder\n'
            'KOTLIN_DEF_KEY=fallback\n',
        )
        report = run_audit(self.root)
        declared = {e.name for e in report.declared_entries}
        self.assertEqual(declared, {"UPSTREAM_HOST", "UPSTREAM_PORT", "KOTLIN_REQ_KEY", "KOTLIN_DEF_KEY"})
        refs = {r.name: r for r in report.code_references}
        self.assertNotIn("IGNORED_COMMENT", refs)
        self.assertFalse(refs["UPSTREAM_HOST"].has_default)
        self.assertTrue(refs["UPSTREAM_PORT"].has_default)
        self.assertFalse(refs["KOTLIN_REQ_KEY"].has_default)
        self.assertTrue(refs["KOTLIN_DEF_KEY"].has_default)
        self.assertEqual([f for f in report.findings if f.severity == "error"], [])

    def test_sec002_ignores_path_suffix_posix_paths(self) -> None:
        """ENV-075: SEC002 ignores POSIX file paths on *_PATH sensitive variables."""
        self.put(
            ".env.example",
            "GMAIL_CREDENTIALS_PATH=/app/config/gmail/credentials.json\n"
            "GMAIL_TOKEN_PATH=/app/config/gmail/token.json\n"
            "TLS_KEY_PATH=./certs/server-private-key.pem\n"
            "API_TOKEN=xK9mP2vQ7nR4wL8zB3cF6jH1\n",
        )
        self.put(
            "app.py",
            'import os\n'
            'os.getenv("GMAIL_CREDENTIALS_PATH", "")\n'
            'os.getenv("GMAIL_TOKEN_PATH", "")\n'
            'os.getenv("TLS_KEY_PATH", "")\n'
            'os.getenv("API_TOKEN", "")\n',
        )
        report = run_audit(self.root)
        sec_vars = {f.variable for f in report.findings if f.rule_id == "SEC002"}
        self.assertNotIn("GMAIL_CREDENTIALS_PATH", sec_vars)
        self.assertNotIn("GMAIL_TOKEN_PATH", sec_vars)
        self.assertNotIn("TLS_KEY_PATH", sec_vars)
        self.assertIn("API_TOKEN", sec_vars)

    def test_spring_boot_application_yaml_placeholders(self) -> None:
        """ENV-069: Detect ${UPPER_SNAKE[:default]} in Spring Boot application*.yml."""
        self.put(
            "src/main/resources/application.yml",
            "# ${COMMENTED_OUT_VAR}\n"
            "spring:\n"
            "  datasource:\n"
            "    url: ${SPRING_DB_URL}\n"
            "    pool-size: ${DB_POOL_MAX_SIZE:20}\n",
        )
        self.put(
            "src/main/resources/application-prod.yaml",
            "app:\n"
            "  backend: ${APP_VECTOR_STORE_BACKEND:pgvector}\n",
        )
        refs, _, _ = scan_repository(self.root)
        by_name = {r.name: r for r in refs}
        self.assertNotIn("COMMENTED_OUT_VAR", by_name)
        self.assertIn("SPRING_DB_URL", by_name)
        self.assertFalse(by_name["SPRING_DB_URL"].has_default)
        self.assertTrue(by_name["DB_POOL_MAX_SIZE"].has_default)
        self.assertTrue(by_name["APP_VECTOR_STORE_BACKEND"].has_default)

    def test_docker_compose_variant_overlay_filenames(self) -> None:
        """ENV-070: Scan docker-compose.yml-<variant> and compose.yaml-<variant> overlays."""
        self.put("docker-compose.yml", "services:\n  app:\n    image: ${BASE_IMAGE}\n")
        self.put("docker-compose.yml-nginx", "services:\n  web:\n    mem_limit: ${MEM_LIMIT_NGINX:-256m}\n")
        self.put("compose.yaml-worker", "services:\n  worker:\n    replicas: ${WORKER_REPLICAS}\n")
        refs, count, _ = scan_repository(self.root)
        self.assertEqual(count, 3)
        by_name = {r.name: r for r in refs}
        self.assertFalse(by_name["BASE_IMAGE"].has_default)
        self.assertTrue(by_name["MEM_LIMIT_NGINX"].has_default)
        self.assertFalse(by_name["WORKER_REPLICAS"].has_default)

    def test_elixir_release_shell_eex_templates(self) -> None:
        """ENV-072: Scan Elixir/Phoenix rel/*.sh.eex mix release shell templates."""
        self.put(
            "rel/env.sh.eex",
            "#!/bin/sh\n"
            "# ${IGNORED_EEX_COMMENT}\n"
            "export RELEASE_DISTRIBUTION=${RELEASE_DISTRIBUTION:-name}\n"
            "export PHX_HOST=${PHX_HOST}\n",
        )
        refs, count, _ = scan_repository(self.root)
        self.assertEqual(count, 1)
        by_name = {r.name: r for r in refs}
        self.assertNotIn("IGNORED_EEX_COMMENT", by_name)
        self.assertTrue(by_name["RELEASE_DISTRIBUTION"].has_default)
        self.assertFalse(by_name["PHX_HOST"].has_default)

    def test_java_static_final_kotlin_const_fromenv_and_logback_xml(self) -> None:
        """ENV-031 & ENV-071: Java static final String, Kotlin const val + fromEnv(), and logback*.xml."""
        self.put(
            "src/Config.java",
            'class Config {\n'
            '    private static final String API_KEY_ENV = "JAVA_STATIC_API_KEY";\n'
            '    String key() { return System.getenv(API_KEY_ENV); }\n'
            '}\n',
        )
        self.put(
            "src/StandaloneServer.kt",
            'private const val SERVER_PORT = "SERVER_PORT"\n'
            'private const val JSON_CONFIG: String = "JSON_CONFIG"\n'
            'private fun String.fromEnv(): String? = System.getenv(this)\n'
            'fun main() {\n'
            '    val port = SERVER_PORT.fromEnv() ?: "8080"\n'
            '    val cfg = JSON_CONFIG.fromEnv()\n'
            '}\n',
        )
        self.put(
            "src/main/resources/logback-standalone.xml",
            '<configuration>\n'
            '  <!-- ${XML_COMMENT_VAR} -->\n'
            '  <root level="${LOG_LEVEL:-INFO}"/>\n'
            '  <property name="APP" value="${LOG_APP_NAME}"/>\n'
            '</configuration>\n',
        )
        refs, _, _ = scan_repository(self.root)
        by_name = {r.name: r for r in refs}
        self.assertIn("JAVA_STATIC_API_KEY", by_name)
        self.assertFalse(by_name["JAVA_STATIC_API_KEY"].has_default)
        self.assertIn("SERVER_PORT", by_name)
        self.assertTrue(by_name["SERVER_PORT"].has_default)
        self.assertIn("JSON_CONFIG", by_name)
        self.assertFalse(by_name["JSON_CONFIG"].has_default)
        self.assertNotIn("XML_COMMENT_VAR", by_name)
        self.assertTrue(by_name["LOG_LEVEL"].has_default)
        self.assertFalse(by_name["LOG_APP_NAME"].has_default)

    def test_rust_envfilter_and_hashmap_closure_helper_indirection(self) -> None:
        """ENV-035, ENV-062 & ENV-074: Rust EnvFilter::try_from_env, env::vars() HashMap, closures, and helpers."""
        self.put(
            "src/main.rs",
            'use std::collections::HashMap;\n'
            'use tracing_subscriber::EnvFilter;\n'
            'fn read_setting(key: &str) -> Option<String> {\n'
            '    std::env::var(key).ok()\n'
            '}\n'
            'fn flag(lookup: &impl Fn(&str) -> Option<String>, key: &str, def: bool) -> bool {\n'
            '    lookup(key).map(|v| v == "1").unwrap_or(def)\n'
            '}\n'
            'fn main() {\n'
            '    let _f1 = EnvFilter::try_from_env("CUSTOM_LOG_FILTER").unwrap_or_else(|_| EnvFilter::new("info"));\n'
            '    let _f2 = EnvFilter::from_env("REQUIRED_LOG_FILTER");\n'
            '    let env: HashMap<String, String> = std::env::vars().collect();\n'
            '    let get = |k: &str| env.get(k).cloned();\n'
            '    let _a = get("CLOSURE_ENV_KEY").unwrap_or_default();\n'
            '    let _b = env.get("MAP_DIRECT_KEY");\n'
            '    let _c = read_setting("HELPER_FN_KEY");\n'
            '    let _d = flag(&get, "FLAG_CLOSURE_KEY", false);\n'
            '}\n',
        )
        refs, _, _ = scan_repository(self.root)
        by_name = {r.name: r for r in refs}
        self.assertTrue(by_name["CUSTOM_LOG_FILTER"].has_default)
        self.assertFalse(by_name["REQUIRED_LOG_FILTER"].has_default)
        self.assertTrue(by_name["CLOSURE_ENV_KEY"].has_default)
        self.assertIn("MAP_DIRECT_KEY", by_name)
        self.assertIn("HELPER_FN_KEY", by_name)
        self.assertTrue(by_name["FLAG_CLOSURE_KEY"].has_default)

    def test_python_custom_env_wrapper_helpers_same_and_cross_file(self) -> None:
        """ENV-013 & ENV-073: Python custom env wrapper helpers (same-file and imported cross-file)."""
        self.put(
            "core/config.py",
            'import os\n'
            'def env_int(name: str, default: int = 10) -> int:\n'
            '    return int(os.getenv(name, str(default)))\n'
            'def env_list(name: str) -> list[str]:\n'
            '    raw = os.getenv(name, "")\n'
            '    return [x.strip() for x in raw.split(",") if x.strip()]\n'
            'def get_bool_from_env(name: str, default: bool = False) -> bool:\n'
            '    return os.environ.get(name, str(default)).lower() == "true"\n'
            'ICS_MAX_EVENTS = env_int("ICS_MAX_EVENTS", 500)\n'
            'DEBUG_MODE = get_bool_from_env("PAPERLESS_DEBUG", False)\n',
        )
        self.put(
            "core/destinations.py",
            'from core.config import env_list\n'
            'ALLOWED = env_list("NOTIFICATION_DESTINATION_ALLOWED_HOSTS")\n',
        )
        refs, _, _ = scan_repository(self.root)
        by_name = {r.name: r for r in refs}
        self.assertIn("ICS_MAX_EVENTS", by_name)
        self.assertTrue(by_name["ICS_MAX_EVENTS"].has_default)
        self.assertIn("PAPERLESS_DEBUG", by_name)
        self.assertTrue(by_name["PAPERLESS_DEBUG"].has_default)
        self.assertIn("NOTIFICATION_DESTINATION_ALLOWED_HOSTS", by_name)
        self.assertTrue(by_name["NOTIFICATION_DESTINATION_ALLOWED_HOSTS"].has_default)


    def test_python_one_arg_getenv_and_environ_get_optional(self) -> None:
        """ENV-057: 1-arg os.getenv and os.environ.get are optional (has_default=True), while os.environ[] stays required."""
        code = (
            "import os\n"
            'a = os.getenv("OPT_GETENV")\n'
            'b = os.environ.get("OPT_ENVIRON_GET")\n'
            'c = os.environ["REQ_SUBSCRIPT"]\n'
        )
        refs = {r.name: r for r in scan_python_source(code, "app.py")}
        self.assertTrue(refs["OPT_GETENV"].has_default)
        self.assertTrue(refs["OPT_ENVIRON_GET"].has_default)
        self.assertFalse(refs["REQ_SUBSCRIPT"].has_default)

    def test_dockerfile_static_env_suppressed_from_drf001_and_uv_builtins(self) -> None:
        """ENV-066 & ENV-078: Static Dockerfile ENV literals skip DRF001 and uv built-ins are ignored."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("APP_PORT=8000\n", encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\n"
                "ENV UV_PROJECT_ENVIRONMENT=/app/.venv\n"
                "ENV UV_NO_MANAGED_PYTHON=1\n"
                "ENV UV_NO_CACHE=1\n"
                'ENV MIX_ENV="prod"\n'
                "ENV PGDATA=/data/pg\n"
                "ENV RUNTIME_EMPTY=\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text('import os\nos.environ["APP_PORT"]\n', encoding="utf-8")
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertNotIn("UV_PROJECT_ENVIRONMENT", names)
            self.assertNotIn("UV_NO_MANAGED_PYTHON", names)
            self.assertNotIn("UV_NO_CACHE", names)
            self.assertIn("MIX_ENV", names)
            self.assertIn("PGDATA", names)
            result = run_audit(root)
            drf001_vars = {f.variable for f in result.findings if f.rule_id == "DRF001"}
            self.assertNotIn("MIX_ENV", drf001_vars)
            self.assertNotIn("PGDATA", drf001_vars)
            self.assertIn("RUNTIME_EMPTY", drf001_vars)

    def test_gha_comments_render_yaml_and_env_schema_autodiscovery(self) -> None:
        """ENV-076, ENV-077 & ENV-079: GHA comment skip, render.yaml envVars, and .env.schema discovery."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\njobs:\n  test:\n    env:\n"
                "      # RAILS_MASTER_KEY: ${{ secrets.RAILS_MASTER_KEY }}\n"
                "      ACTIVE_CI_TOKEN: ${{ secrets.ACTIVE_CI_TOKEN }}\n",
                encoding="utf-8",
            )
            (root / "render.yaml").write_text(
                "services:\n"
                "  - type: web\n"
                "    name: app\n"
                "    envVars:\n"
                "      - key: DEMO_MODE\n"
                "        value: true\n"
                "      - key: SECRET_KEY_BASE\n"
                "        generateValue: true\n"
                "      - key: EXTERNAL_API_KEY\n"
                "        sync: false\n",
                encoding="utf-8",
            )
            (root / ".env.schema").write_text(
                "ACTIVE_CI_TOKEN=placeholder\n"
                "DEMO_MODE=true\n"
                "SECRET_KEY_BASE=placeholder\n"
                "EXTERNAL_API_KEY=placeholder\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertNotIn("RAILS_MASTER_KEY", by_name)
            self.assertIn("ACTIVE_CI_TOKEN", by_name)
            self.assertTrue(by_name["DEMO_MODE"].has_default)
            self.assertTrue(by_name["SECRET_KEY_BASE"].has_default)
            self.assertFalse(by_name["EXTERNAL_API_KEY"].has_default)
            result = run_audit(root)
            self.assertEqual(result.error_count, 0)
            self.assertEqual(len(result.declared_entries), 4)

    def test_go_empty_fallback_table_loop_local_var_and_envconfig(self) -> None:
        """ENV-034, ENV-080 & ENV-084: Go fallback, local vars, struct slice tables, and envconfig."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "types.go").write_text(
                "package cfg\n"
                "type AppConfig struct {\n"
                '    Port int `default:"8080"`\n'
                '    ApiBaseUrl string `split_words:"true" required:"true"`\n'
                '    CustomKey string `envconfig:"OVERRIDE_KEY" default:"x"`\n'
                '    IgnoredField string `ignored:"true"`\n'
                "}\n",
                encoding="utf-8",
            )
            (root / "main.go").write_text(
                'package cfg\nimport ("os"; "github.com/kelseyhightower/envconfig")\n'
                "func load() {\n"
                '    port := os.Getenv("FALLBACK_PORT")\n'
                '    if port == "" { port = "8080" }\n'
                '    req := os.Getenv("REQUIRED_GO_KEY")\n'
                '    protoVar := "OTEL_EXPORTER_OTLP_PROTOCOL"\n'
                "    _ = os.Getenv(protoVar)\n"
                "    intVars := []struct{ name string; dst *int }{\n"
                '        {"LOG_RETENTION_DAYS", nil},\n'
                '        {"AUDIT_RETENTION_DAYS", nil},\n'
                "    }\n"
                "    for _, v := range intVars { _ = os.Getenv(v.name) }\n"
                "    var c AppConfig\n"
                '    _ = envconfig.Process("MYAPP", &c)\n'
                "    _ = req\n"
                "}\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertTrue(by_name["FALLBACK_PORT"].has_default)
            self.assertFalse(by_name["REQUIRED_GO_KEY"].has_default)
            self.assertIn("OTEL_EXPORTER_OTLP_PROTOCOL", by_name)
            self.assertIn("LOG_RETENTION_DAYS", by_name)
            self.assertIn("AUDIT_RETENTION_DAYS", by_name)
            self.assertIn("MYAPP_PORT", by_name)
            self.assertTrue(by_name["MYAPP_PORT"].has_default)
            self.assertIn("MYAPP_API_BASE_URL", by_name)
            self.assertFalse(by_name["MYAPP_API_BASE_URL"].has_default)
            self.assertIn("MYAPP_OVERRIDE_KEY", by_name)
            self.assertNotIn("MYAPP_IGNOREDFIELD", by_name)

    def test_sec001_rfc2606_example_domain_placeholder_allowed(self) -> None:
        """ENV-081: RFC 2606 example domain URLs in templates are treated as placeholders."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text(
                "#DATABASE_URL=postgres://ragmux:ragmux@db.example.com:5432/ragmux?sslmode=require\n"
                "REAL_DB_URL=postgres://produser:S3cr3tP4ss!@prod-db.internal:5432/app\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                'import os\nos.getenv("DATABASE_URL")\nos.environ["REAL_DB_URL"]\n',
                encoding="utf-8",
            )
            result = run_audit(root)
            sec001_vars = {f.variable for f in result.findings if f.rule_id == "SEC001"}
            self.assertNotIn("DATABASE_URL", sec001_vars)
            self.assertIn("REAL_DB_URL", sec001_vars)

    def test_elixir_env_map_helpers_and_extensionless_posix_shell(self) -> None:
        """ENV-082 & ENV-083: Elixir env map helper/Map.get and extensionless #!/bin/sh scripts."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            (root / "lib" / "watchdog.ex").write_text(
                "defmodule Watchdog do\n"
                "  def settings(env \\\\ System.get_env()) do\n"
                '    interval = number(env, "PURPLEFLOW_WATCHDOG_INTERVAL", 5)\n'
                '    timeout = Map.get(env, "PURPLEFLOW_WATCHDOG_TIMEOUT", "10")\n'
                '    token = Map.fetch!(env, "PURPLEFLOW_WATCHDOG_TOKEN")\n'
                "    {interval, timeout, token}\n"
                "  end\n"
                "end\n",
                encoding="utf-8",
            )
            (root / "rel" / "bin").mkdir(parents=True)
            (root / "rel" / "bin" / "server").write_text(
                "#!/bin/sh\n"
                'export HEART_COMMAND="${HEART_COMMAND:-/app/bin/server start}"\n'
                'exec /app/bin/server "${PURPLEFLOW_HEART}"\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertTrue(by_name["PURPLEFLOW_WATCHDOG_INTERVAL"].has_default)
            self.assertTrue(by_name["PURPLEFLOW_WATCHDOG_TIMEOUT"].has_default)
            self.assertFalse(by_name["PURPLEFLOW_WATCHDOG_TOKEN"].has_default)
            self.assertTrue(by_name["HEART_COMMAND"].has_default)
            self.assertFalse(by_name["PURPLEFLOW_HEART"].has_default)

    def test_kotlin_spring_config_properties_multi_dollar_value_and_tmpl_js(self) -> None:
        """ENV-085 & ENV-086: Kotlin @ConfigurationProperties, @Value($$"${...}"), commented TF .env, and *.tmpl.js."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AppProperties.kt").write_text(
                '@ConfigurationProperties(prefix = "app")\n'
                "class AppProperties {\n"
                '    var apiBaseUrl: String = "http://localhost"\n'
                "    var tours: Tours = Tours()\n"
                "    class Tours {\n"
                "        lateinit var authToken: String\n"
                "    }\n"
                "}\n"
                "class TourService(\n"
                '    @Value($$"${app.mail.smtp-host:localhost}") val host: String,\n'
                '    @Value($$"${app.mail.api-key}") val apiKey: String\n'
                ")\n",
                encoding="utf-8",
            )
            (root / "window-env.tmpl.js").write_text(
                'window.__env = { version: "${APP_VERSION}", token: "${MAPBOX_ACCESS_TOKEN}" };\n',
                encoding="utf-8",
            )
            (root / ".env.example").write_text(
                "#APPCTL_DB_PASSWORD=${db_password}\n"
                "APP_VERSION=1.0.0\n"
                "MAPBOX_ACCESS_TOKEN=placeholder\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("APP_API_BASE_URL", by_name)
            self.assertTrue(by_name["APP_API_BASE_URL"].has_default)
            self.assertIn("APP_TOURS_AUTH_TOKEN", by_name)
            self.assertFalse(by_name["APP_TOURS_AUTH_TOKEN"].has_default)
            self.assertIn("APP_MAIL_SMTP_HOST", by_name)
            self.assertTrue(by_name["APP_MAIL_SMTP_HOST"].has_default)
            self.assertIn("APP_MAIL_API_KEY", by_name)
            self.assertFalse(by_name["APP_MAIL_API_KEY"].has_default)
            self.assertIn("APP_VERSION", by_name)
            self.assertIn("MAPBOX_ACCESS_TOKEN", by_name)

            from envscope.dotenv_parser import parse_dotenv_file
            entries, findings = parse_dotenv_file(root / ".env.example", include_commented_templates=True)
            entry_names = [e.name for e in entries]
            self.assertNotIn("APPCTL_DB_PASSWORD", entry_names)
            self.assertEqual(len(findings), 0)


    def test_elixir_case_nil_guards_anon_wrappers_and_release_builtins(self) -> None:
        """ENV-030, ENV-040 & ENV-102: Elixir case nil default/raise, anonymous wrappers/pipes, if/nil guards, and OTP release built-ins."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "config" / "runtime.exs").write_text(
                'import Config\n'
                'required_env = fn key, msg ->\n'
                '  System.get_env(key) || raise msg\n'
                'end\n'
                'opt_env = fn key -> System.get_env(key, "fallback") end\n'
                'secret = case System.get_env("OPTIONAL_SECRET") do\n'
                '  nil -> :crypto.strong_rand_bytes(32)\n'
                '  val -> val\n'
                'end\n'
                'strict = case System.get_env("REQUIRED_CASE_KEY") do\n'
                '  nil -> raise "missing"\n'
                '  val -> val\n'
                'end\n'
                'if System.get_env("PHX_SERVER") do\n'
                '  config :app, server: true\n'
                'end\n'
                'if System.get_env("RELEASE_NAME") == nil do\n'
                '  :ok\n'
                'end\n'
                'if System.get_env("FEATURE_FLAG") != nil do\n'
                '  :ok\n'
                'end\n'
                'a = required_env.("ANON_WRAPPER_KEY", "missing")\n'
                'b = "PIPE_WRAPPER_KEY" |> required_env.("missing")\n'
                'c = opt_env.("OPT_WRAPPER_KEY")\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("OPTIONAL_SECRET", by_name)
            self.assertTrue(by_name["OPTIONAL_SECRET"].has_default)
            self.assertIn("REQUIRED_CASE_KEY", by_name)
            self.assertFalse(by_name["REQUIRED_CASE_KEY"].has_default)
            self.assertIn("PHX_SERVER", by_name)
            self.assertTrue(by_name["PHX_SERVER"].has_default)
            self.assertIn("FEATURE_FLAG", by_name)
            self.assertTrue(by_name["FEATURE_FLAG"].has_default)
            self.assertNotIn("RELEASE_NAME", by_name)
            self.assertIn("ANON_WRAPPER_KEY", by_name)
            self.assertFalse(by_name["ANON_WRAPPER_KEY"].has_default)
            self.assertIn("PIPE_WRAPPER_KEY", by_name)
            self.assertFalse(by_name["PIPE_WRAPPER_KEY"].has_default)
            self.assertIn("OPT_WRAPPER_KEY", by_name)
            self.assertTrue(by_name["OPT_WRAPPER_KEY"].has_default)

    def test_gha_local_env_github_env_and_secrets_severity(self) -> None:
        """ENV-087 & ENV-095: Suppress workflow/job env: and $GITHUB_ENV locals; secrets.* is non-blocking warning."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "docker.yml").write_text(
                "name: Docker\n"
                "env:\n"
                "  IMAGE: ghcr.io/org/app\n"
                "  IMAGE_VENDOR: org\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                '      - run: echo "PLATFORM_PAIR=linux/amd64" >> "$GITHUB_ENV"\n'
                "      - run: echo ${{ env.IMAGE }} ${{ env.IMAGE_VENDOR }} ${{ env.PLATFORM_PAIR }}\n"
                "      - run: echo ${{ secrets.DOCKERHUB_TOKEN }} ${{ vars.EXTERNAL_VAR }}\n",
                encoding="utf-8",
            )
            (root / ".env.example").write_text("APP_PORT=8080\n", encoding="utf-8")
            (root / "app.py").write_text('import os\nos.getenv("APP_PORT")\n', encoding="utf-8")
            report = run_audit(root)
            by_var = {f.variable: f for f in report.findings if f.rule_id == "DRF001"}
            self.assertNotIn("IMAGE", by_var)
            self.assertNotIn("IMAGE_VENDOR", by_var)
            self.assertNotIn("PLATFORM_PAIR", by_var)
            self.assertIn("DOCKERHUB_TOKEN", by_var)
            self.assertEqual(by_var["DOCKERHUB_TOKEN"].severity, "warning")
            self.assertIn("EXTERNAL_VAR", by_var)
            self.assertEqual(by_var["EXTERNAL_VAR"].severity, "error")

    def test_js_ts_vite_loadenv_multiline_nullish_and_wrappers(self) -> None:
        """ENV-088, ENV-091 & ENV-093: Vite loadEnv destructuring, multiline ??, typed ProcessEnv, mapping objects & local wrappers."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "vite.config.ts").write_text(
                "const {\n"
                "  HUGEICONS_ICON_STYLE: iconStyle = 'free-stroke-rounded',\n"
                "  VITE_REQUIRED_TOKEN,\n"
                "} = loadEnv(mode, process.cwd(), 'HUGEICONS_ICON_');\n",
                encoding="utf-8",
            )
            (root / "client.ts").write_text(
                "export const API_URL =\n"
                "  import.meta.env.VITE_API_URL\n"
                '  ?? "http://localhost:8000";\n',
                encoding="utf-8",
            )
            (root / "config.ts").write_text(
                "function int(key: string, fallback: number): number {\n"
                "  return Number(process.env[key] ?? fallback);\n"
                "}\n"
                "const bool = (name: string, def = false) => process.env[name] === 'true' || def;\n"
                "export const PORT = int('APP_PORT', 3000);\n"
                "export const DEBUG = bool('APP_DEBUG');\n"
                "const ENV_NAMES = { token: 'ANALYTICS_TOKEN', host: 'ANALYTICS_HOST' } as const;\n"
                "export function readAnalytics(env: NodeJS.ProcessEnv = process.env) {\n"
                "  const direct = env.DIRECT_INJECTED_KEY;\n"
                "  return env[ENV_NAMES['token']];\n"
                "}\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("HUGEICONS_ICON_STYLE", by_name)
            self.assertTrue(by_name["HUGEICONS_ICON_STYLE"].has_default)
            self.assertIn("VITE_REQUIRED_TOKEN", by_name)
            self.assertFalse(by_name["VITE_REQUIRED_TOKEN"].has_default)
            self.assertIn("VITE_API_URL", by_name)
            self.assertTrue(by_name["VITE_API_URL"].has_default)
            self.assertIn("APP_PORT", by_name)
            self.assertTrue(by_name["APP_PORT"].has_default)
            self.assertIn("APP_DEBUG", by_name)
            self.assertTrue(by_name["APP_DEBUG"].has_default)
            self.assertIn("ANALYTICS_TOKEN", by_name)
            self.assertIn("ANALYTICS_HOST", by_name)
            self.assertIn("DIRECT_INJECTED_KEY", by_name)

    def test_dockerfile_heredoc_shell_cmd_and_static_env_default(self) -> None:
        """ENV-089, ENV-092 & ENV-094: Dockerfile BuildKit heredoc, shell-form CMD expansion, and static ENV container default."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(
                "FROM python:3.12\n"
                "ENV GUESTROLL_DEPLOY=docker\n"
                "COPY <<'ENTRYPOINT' /usr/local/bin/entrypoint\n"
                "#!/bin/sh\n"
                'if [ "${RUN_MIGRATIONS:-false}" = "true" ]; then\n'
                '  echo "${APP_KEY}"\n'
                "fi\n"
                "ENTRYPOINT\n"
                "CMD exec uvicorn app:app --port ${PORT:-8000}\n",
                encoding="utf-8",
            )
            (root / "app.ts").write_text("export const mode = process.env.GUESTROLL_DEPLOY;\n", encoding="utf-8")
            (root / ".env.example").write_text("APP_KEY=placeholder\nPORT=8000\n", encoding="utf-8")
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("RUN_MIGRATIONS", by_name)
            self.assertTrue(by_name["RUN_MIGRATIONS"].has_default)
            self.assertIn("APP_KEY", by_name)
            self.assertIn("PORT", by_name)
            self.assertTrue(by_name["PORT"].has_default)

            report = run_audit(root)
            by_var = {f.variable: f for f in report.findings if f.rule_id == "DRF001"}
            self.assertIn("GUESTROLL_DEPLOY", by_var)
            self.assertEqual(by_var["GUESTROLL_DEPLOY"].severity, "warning")

    def test_python_injected_mapping_and_module_constants(self) -> None:
        """ENV-090: Python injected Mapping[str, str] env object with module-level constant keys."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "settings.py").write_text(
                "from collections.abc import Mapping\n"
                'DB_PASS_FILE_ENV = "NEUROMESH_DATABASE_PASSWORD_FILE"\n'
                'ALLOWED_ORIGIN_ENV = "AETHERGRID_PUBLIC_ALLOWED_ORIGIN"\n'
                "def load(env: Mapping[str, str], environment: Mapping[str, str] | None = None):\n"
                "    p = env.get(DB_PASS_FILE_ENV)\n"
                "    o = environment.get(ALLOWED_ORIGIN_ENV, '') if environment else ''\n"
                "    return p, o\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertIn("NEUROMESH_DATABASE_PASSWORD_FILE", names)
            self.assertIn("AETHERGRID_PUBLIC_ALLOWED_ORIGIN", names)

    def test_go_deprecation_guard_local_wrappers_and_githooks_ignore(self) -> None:
        """ENV-096, ENV-097 & ENV-098: Go strings.TrimSpace guard, local env wrappers, and .githooks/ ignore."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".githooks").mkdir()
            (root / ".githooks" / "post-commit").write_text(
                '#!/bin/sh\nif [ -n "${INTERNAL_HOOK_FLAG:-}" ]; then exit 0; fi\n',
                encoding="utf-8",
            )
            (root / "config.go").write_text(
                'package config\n'
                'import ("os"; "strings")\n'
                'func readBool(name string, def bool) bool {\n'
                '    v := strings.TrimSpace(os.Getenv(name))\n'
                '    if v == "" { return def }\n'
                '    return v == "true"\n'
                '}\n'
                'func Load() {\n'
                '    if strings.TrimSpace(os.Getenv("OLD_DEPRECATED_FLAG")) != "" {\n'
                '        println("deprecated")\n'
                '    }\n'
                '    _ = readBool("ENABLE_EMBEDDED_DASHBOARD", false)\n'
                '}\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertNotIn("INTERNAL_HOOK_FLAG", by_name)
            self.assertIn("OLD_DEPRECATED_FLAG", by_name)
            self.assertTrue(by_name["OLD_DEPRECATED_FLAG"].has_default)
            self.assertIn("ENABLE_EMBEDDED_DASHBOARD", by_name)
            self.assertTrue(by_name["ENABLE_EMBEDDED_DASHBOARD"].has_default)

    def test_shell_existence_guard_ld_preload_ruby_postfix_and_rabbitmq_guest(self) -> None:
        """ENV-099, ENV-100 & ENV-101: Shell ${VAR+x} & LD_PRELOAD, Ruby postfix if guard, and RabbitMQ guest:guest."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "bin" / "entrypoint").write_text(
                '#!/bin/sh\n'
                'if [ -z "${LD_PRELOAD+x}" ]; then echo ok; fi\n'
                'if [ -z "${CUSTOM_FLAG+x}" ]; then echo ok; fi\n',
                encoding="utf-8",
            )
            (root / "puma.rb").write_text(
                'pidfile ENV["PIDFILE"] if ENV["PIDFILE"]\n'
                'port ENV["REQUIRED_PORT"]\n',
                encoding="utf-8",
            )
            (root / ".env.example").write_text(
                "RABBITMQ_URL=amqp://guest:guest@rabbitmq:5672\n"
                "PROD_RABBITMQ_URL=amqp://produser:s3cr3tP4ss!@mq.company.com:5672\n"
                "REQUIRED_PORT=3000\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertNotIn("LD_PRELOAD", by_name)
            self.assertIn("CUSTOM_FLAG", by_name)
            self.assertTrue(by_name["CUSTOM_FLAG"].has_default)
            pid_refs = [r for r in refs if r.name == "PIDFILE"]
            self.assertTrue(pid_refs and all(r.has_default for r in pid_refs))
            self.assertFalse(by_name["REQUIRED_PORT"].has_default)

            report = run_audit(root)
            sec_vars = {f.variable for f in report.findings if f.rule_id == "SEC001"}
            self.assertNotIn("RABBITMQ_URL", sec_vars)
            self.assertIn("PROD_RABBITMQ_URL", sec_vars)

    def test_security_template_hygiene_batch(self) -> None:
        """ENV-117, ENV-118, ENV-119, ENV-120, ENV-124, ENV-131: Template placeholder, comment, token count & credential path precision."""
        text = (
            "# N8N_API_KEY= # Production: secrets/n8n_api_key\n"
            "UNCOMMENTED_SECRET= # set in prod vault\n"
            "DB_PASSWORD=mindwendel-user-password\n"
            "AGENT_PROMPT_TARGET_TOKENS=16000\n"
            "MAX_OUTPUT_TOKENS=8192\n"
            "# RUSTCHAT_OPENAI_API_KEY=sk-replace-me-with-your-openai-key\n"
            "GOOGLE_APPLICATION_CREDENTIALS=./secrets/firebase-key.json\n"
            '# PASSPORT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"\n'
            "REAL_OPENAI_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456\n"
        )
        entries, parse_findings = parse_dotenv_text(text, ".env.example", include_commented_templates=True)
        self.assertEqual(parse_findings, [])
        by_name = {e.name: e for e in entries}
        self.assertEqual(by_name["N8N_API_KEY"].value, "")
        self.assertEqual(by_name["UNCOMMENTED_SECRET"].value, "")

        from envscope.security import audit_template_secrets, is_sensitive_var_name

        self.assertFalse(is_sensitive_var_name("AGENT_PROMPT_TARGET_TOKENS"))
        self.assertFalse(is_sensitive_var_name("MAX_OUTPUT_TOKENS"))
        self.assertTrue(is_sensitive_var_name("API_TOKENS"))

        sec_findings = audit_template_secrets(entries)
        flagged_vars = {f.variable for f in sec_findings}
        self.assertEqual(flagged_vars, {"REAL_OPENAI_KEY"})

    def test_python_dict_subscript_not_environ_alias(self) -> None:
        """ENV-107: Function calls passing os.environ do not turn the returned dict into an os.environ alias."""
        src = (
            "import os\n"
            "def sync_pr():\n"
            "    pull = fetch_pr(token=os.environ['GH_API_TOKEN'])\n"
            "    env = os.environ.copy()\n"
            "    return pull['html_url'], env['ACTUAL_ENV_KEY']\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sync.py").write_text(src, encoding="utf-8")
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertIn("GH_API_TOKEN", names)
            self.assertIn("ACTUAL_ENV_KEY", names)
            self.assertNotIn("html_url", names)

    def test_ruby_lambda_wrappers_and_elixir_if_assign_guard(self) -> None:
        """ENV-111 & ENV-116: Ruby lambda/Proc env wrappers and Elixir `if v = System.get_env(...)` guard."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app_config.rb").write_text(
                'env_or = ->(key, fallback = nil) { ENV[key] || fallback }\n'
                'jwt = env_or.call("RAILS_JWT_SECRET_KEY", "dev")\n'
                'host = env_or.("APP_HOST", "localhost")\n',
                encoding="utf-8",
            )
            (root / "runtime.exs").write_text(
                'if cert = System.get_env("DATABASE_CERT_FILE") do\n'
                '  IO.puts(cert)\n'
                'end\n'
                'if System.get_env("OPTIONAL_FLAG") do\n'
                '  :ok\n'
                'end\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("RAILS_JWT_SECRET_KEY", by_name)
            self.assertTrue(by_name["RAILS_JWT_SECRET_KEY"].has_default)
            self.assertIn("APP_HOST", by_name)
            self.assertTrue(by_name["APP_HOST"].has_default)
            self.assertIn("DATABASE_CERT_FILE", by_name)
            self.assertTrue(by_name["DATABASE_CERT_FILE"].has_default)
            self.assertIn("OPTIONAL_FLAG", by_name)
            self.assertTrue(by_name["OPTIONAL_FLAG"].has_default)

    def test_kotlin_local_wrappers_and_elvis_safe_call_optionality(self) -> None:
        """ENV-112 & ENV-113: Kotlin local env()/envInt() wrappers and chained System.getenv() Elvis/orEmpty/comparison."""
        kt = (
            "private fun env(name: String, default: String = \"\"): String =\n"
            "    System.getenv(name)?.trim()?.ifBlank { null } ?: default\n\n"
            "private fun envInt(name: String, default: Int): Int =\n"
            "    env(name, default.toString()).toIntOrNull() ?: default\n\n"
            "fun load() {\n"
            "    val host = env(\"APP_HOST\", \"0.0.0.0\")\n"
            "    val port = envInt(\"APP_PORT\", 8080)\n"
            "    val flag = System.getenv(\"ENABLE_METRICS\")?.lowercase() in setOf(\"1\", \"true\")\n"
            "    val emptyOk = System.getenv(\"EXTRA_ORIGINS\").orEmpty()\n"
            "    val elvis = System.getenv(\"WS_TIMEOUT\")?.toLongOrNull() ?: 30L\n"
            "    val req = System.getenv(\"REQUIRED_SECRET\") ?: error(\"missing\")\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ServerConfig.kt").write_text(kt, encoding="utf-8")
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            for opt_key in ("APP_HOST", "APP_PORT", "ENABLE_METRICS", "EXTRA_ORIGINS", "WS_TIMEOUT"):
                self.assertIn(opt_key, by_name)
                self.assertTrue(by_name[opt_key].has_default, f"{opt_key} should be optional")
            self.assertIn("REQUIRED_SECRET", by_name)
            self.assertFalse(by_name["REQUIRED_SECRET"].has_default)

    def test_env_source_dir_scanned_and_rust_testing_and_hostname_builtin(self) -> None:
        """ENV-104, ENV-105, ENV-127: Scan non-venv `env/` source dir, skip Rust `testing.rs`, ignore `HOSTNAME` builtin."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Non-virtualenv source dir named `env`
            src_env = root / "lib" / "mydia" / "config" / "env"
            src_env.mkdir(parents=True)
            (src_env / "media_env.ex").write_text('System.get_env("MOVIES_PATH")\n', encoding="utf-8")
            # Real virtualenv dir named `env` with pyvenv.cfg must still be skipped
            venv_dir = root / "env"
            venv_dir.mkdir()
            (venv_dir / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            (venv_dir / "site.py").write_text('import os\nos.environ["VENV_SHOULD_SKIP"]\n', encoding="utf-8")
            # Rust testing.rs + HOSTNAME builtin
            rs_dir = root / "src"
            rs_dir.mkdir()
            (rs_dir / "testing.rs").write_text('let _ = std::env::var("TEST_ONLY_RS");\n', encoding="utf-8")
            (rs_dir / "main.rs").write_text('let _ = std::env::var("HOSTNAME");\n', encoding="utf-8")

            refs, _, _ = scan_repository(root, exclude_tests=True)
            names = {r.name for r in refs}
            self.assertIn("MOVIES_PATH", names)
            self.assertNotIn("VENV_SHOULD_SKIP", names)
            self.assertNotIn("TEST_ONLY_RS", names)
            self.assertNotIn("HOSTNAME", names)

    def test_vite_define_and_ts_guards_and_public_bundles(self) -> None:
        """ENV-103, ENV-110, ENV-122: Skip Vite define keys & public/js bundles; classify TS equality/ternary/as-undefined guards optional."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "vite.config.ts").write_text(
                "export default { define: { 'import.meta.env.VITE_BUILD_TIME': JSON.stringify('now') } };\n",
                encoding="utf-8",
            )
            (root / "app.ts").write_text(
                "const enabled = import.meta.env.VITE_FLAG === 'true';\n"
                "const api = import.meta.env.VITE_API_URL as string | undefined;\n"
                "const mode = import.meta.env.VITE_MODE ? 'a' : 'b';\n"
                "const req = import.meta.env.VITE_REQUIRED;\n",
                encoding="utf-8",
            )
            pub_js = root / "public" / "js"
            pub_js.mkdir(parents=True)
            (pub_js / "filament.js").write_text("var x = process.env.BUNDLED_NOISE;\n", encoding="utf-8")
            (root / "vendor.min.js").write_text("var y = process.env.MINIFIED_NOISE;\n", encoding="utf-8")

            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertNotIn("VITE_BUILD_TIME", by_name)
            self.assertNotIn("BUNDLED_NOISE", by_name)
            self.assertNotIn("MINIFIED_NOISE", by_name)
            for opt in ("VITE_FLAG", "VITE_API_URL", "VITE_MODE"):
                self.assertIn(opt, by_name)
                self.assertTrue(by_name[opt].has_default, f"{opt} should be optional")
            self.assertIn("VITE_REQUIRED", by_name)
            self.assertFalse(by_name["VITE_REQUIRED"].has_default)

    def test_shell_local_cmdsub_and_case_defaults(self) -> None:
        """ENV-108 & ENV-109: Suppress top-level local shell vars (SCRIPT_DIR=$(...)) and inherit case-header defaults."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "run.sh").write_text(
                "#!/bin/sh\n"
                "if [ -z \"$1\" ]; then echo ok; fi\n"
                "SCRIPT_DIR=$(cd \"$(dirname \"$0\")\" && pwd)\n"
                "echo \"${SCRIPT_DIR}\"\n"
                "case \"${APP_MODE:-prod}\" in\n"
                "  dev) echo \"${APP_MODE}\" ;;\n"
                "esac\n"
                "echo \"${REQUIRED_EXT}\"\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            self.assertNotIn("SCRIPT_DIR", {r.name for r in refs})
            app_mode_refs = [r for r in refs if r.name == "APP_MODE"]
            self.assertTrue(app_mode_refs and all(r.has_default for r in app_mode_refs))
            req_refs = [r for r in refs if r.name == "REQUIRED_EXT"]
            self.assertTrue(req_refs and not req_refs[0].has_default)

    def test_template_discovery_env_hyphen_and_default_and_builtins_and_jvm_php(self) -> None:
        """ENV-115, ENV-134, ENV-135, ENV-136, ENV-137: .env-example/.env.default discovery, OS/Compose builtins, Spring @Value camelCase, PHP CGI $_SERVER."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env-example").write_text("DIRIGENT_GIT_AUTHTOKEN=\nAPP_CUSTOM=1\n", encoding="utf-8")
            (root / "GitService.java").write_text(
                'class GitService { @Value("${dirigent.git.authToken}") String token; }\n',
                encoding="utf-8",
            )
            (root / "index.php").write_text(
                "<?php\n"
                "$m = $_SERVER['REQUEST_METHOD'];\n"
                "$u = $_SERVER['REQUEST_URI'];\n"
                "$h = $_SERVER['HTTP_HOST'];\n"
                "$c = $_SERVER['APP_CUSTOM'];\n",
                encoding="utf-8",
            )
            (root / "build.sh").write_text(
                "#!/bin/sh\n"
                "echo \"${SOURCE_DATE_EPOCH}\" \"${XDG_CACHE_HOME}\" \"${USERPROFILE}\" \"${COMPOSE_PROFILES}\"\n",
                encoding="utf-8",
            )
            report = run_audit(root)
            self.assertEqual(report.findings, [])

        with tempfile.TemporaryDirectory() as td2:
            root2 = Path(td2)
            (root2 / ".env.default").write_text("MY_SETTING=hello\n", encoding="utf-8")
            (root2 / "app.py").write_text('import os\nx = os.environ["MY_SETTING"]\n', encoding="utf-8")
            report2 = run_audit(root2)
            self.assertEqual(report2.findings, [])

    def test_compose_nested_interpolation_and_injected_env_vars(self) -> None:
        """ENV-115, ENV-139, ENV-141: Compose nested ${OUTER:-...${INNER:-x}} and synthesized container env vars."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "POSTGRES_PASSWORD=secret\n"
                "AWS_S3_BUCKET=bucket\n"
                "ACME_DNS_PROVIDER=cloudflare\n",
                encoding="utf-8",
            )
            (root / "docker-compose.yml").write_text(
                "services:\n"
                "  app:\n"
                "    command:\n"
                "      - --acme.${ACME_CHALLENGE_SETTING_1:-dnschallenge.provider=${ACME_DNS_PROVIDER:-cloudflare}}\n"
                "    environment:\n"
                '      DATABASE_URL: "ecto://postgres:${POSTGRES_PASSWORD}@postgres/app"\n'
                '      S3_BUCKET: "${AWS_S3_BUCKET:-bucket}"\n',
                encoding="utf-8",
            )
            (root / "runtime.exs").write_text(
                'db = System.get_env("DATABASE_URL") || raise "missing"\n'
                'b = System.get_env("S3_BUCKET")\n',
                encoding="utf-8",
            )
            report = run_audit(root)
            drf001_vars = {f.variable for f in report.findings if f.rule_id == "DRF001"}
            drf002_vars = {f.variable for f in report.findings if f.rule_id == "DRF002"}
            self.assertNotIn("DATABASE_URL", drf001_vars)
            self.assertNotIn("S3_BUCKET", drf001_vars)
            self.assertNotIn("ACME_DNS_PROVIDER", drf002_vars)

    def test_elixir_config_get_env_optional_and_sibling_env_templates(self) -> None:
        """ENV-138, ENV-143: Elixir config keyword System.get_env/1 optionality and .env.production.example merge."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text("DEV_ONLY=1\n", encoding="utf-8")
            (root / ".env.production.example").write_text("PROD_HOST=example.com\n", encoding="utf-8")
            (root / "config").mkdir()
            (root / "config" / "runtime.exs").write_text(
                'config :app, :dns_cluster_query, System.get_env("DNS_CLUSTER_QUERY")\n'
                'config :app, :oauth,\n'
                '  client_id: System.get_env("OAUTH_CLIENT_ID"),\n'
                '  host: System.get_env("PROD_HOST") || raise("missing")\n',
                encoding="utf-8",
            )
            report = run_audit(root)
            by_var = {f.variable: f for f in report.findings if f.rule_id == "DRF001"}
            self.assertNotIn("PROD_HOST", by_var)
            self.assertEqual(by_var["DNS_CLUSTER_QUERY"].severity, "warning")
            self.assertEqual(by_var["OAUTH_CLIENT_ID"].severity, "warning")

    def test_ignore_agents_claude_vendor_gradlew_builtins_and_broken_pipe(self) -> None:
        """ENV-114, ENV-140, ENV-142, ENV-144: Skip .agents/.claude/vendor/gradlew, JAVA_HOME/ANDROID_HOME, and handle BrokenPipeError."""
        from unittest.mock import patch
        from envscope import cli

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text("REAL_VAR=1\n", encoding="utf-8")
            (root / "app.py").write_text('import os\nprint(os.environ["REAL_VAR"], os.getenv("JAVA_HOME"), os.getenv("ANDROID_HOME"))\n', encoding="utf-8")
            (root / "gradlew").write_text('#!/bin/sh\necho "$APP_HOME"\n', encoding="utf-8")
            for rel, code in [
                (".agents/skills/tool.mjs", "console.log(process.env.AGENT_NOISE);\n"),
                (".claude/hook.mjs", "console.log(process.env.CLAUDE_NOISE);\n"),
                ("vendor/pkg/lib.php", "<?php getenv('VENDOR_NOISE');\n"),
            ]:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(code, encoding="utf-8")
            report = run_audit(root)
            self.assertEqual(report.findings, [])

            with patch("builtins.print", side_effect=BrokenPipeError()):
                rc = cli.main(["check", str(root)])
            self.assertEqual(rc, 0)

    def test_zod_env_schema_extraction_named_and_inline(self) -> None:
        """ENV-146: Extract Zod z.object({...}).safeParse(process.env) and .parse(process.env) env schemas."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "STORE_APP_DATA_ROOT=/DATA/AppData\n"
                "REQUIRED_TOKEN=placeholder\n"
                "INLINE_PORT=3000\n",
                encoding="utf-8",
            )
            (root / "env.ts").write_text(
                'import { z } from "zod";\n'
                'const envSchema = z.object({\n'
                '  STORE_APP_DATA_ROOT: z.string().default("/DATA/AppData"),\n'
                '  REQUIRED_TOKEN: z.string().min(1),\n'
                '  OPTIONAL_FLAG: z.string().optional(),\n'
                '});\n'
                'export const env = envSchema.safeParse(process.env);\n'
                'const inlineEnv = z.object({\n'
                '  INLINE_PORT: z.coerce.number().default(3000),\n'
                '}).parse(process.env);\n'
                '// Non-env Zod schema should NOT be extracted\n'
                'const userSchema = z.object({ USER_ROLE: z.string() });\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("STORE_APP_DATA_ROOT", by_name)
            self.assertTrue(by_name["STORE_APP_DATA_ROOT"].has_default)
            self.assertIn("REQUIRED_TOKEN", by_name)
            self.assertFalse(by_name["REQUIRED_TOKEN"].has_default)
            self.assertIn("OPTIONAL_FLAG", by_name)
            self.assertTrue(by_name["OPTIONAL_FLAG"].has_default)
            self.assertIn("INLINE_PORT", by_name)
            self.assertTrue(by_name["INLINE_PORT"].has_default)
            self.assertNotIn("USER_ROLE", by_name)

            report = run_audit(root)
            drf002 = [f for f in report.findings if f.rule_id == "DRF002"]
            self.assertEqual(drf002, [])

    def test_go_package_helpers_and_empty_string_default(self) -> None:
        """ENV-125 & ENV-145: Cross-file Go package env helpers (overrideInt(&dst, key)) and getEnv(key, "")."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text("MAX_RETRIES=3\n", encoding="utf-8")
            (root / "helpers.go").write_text(
                'package relay\n'
                'import "os"\n'
                'func overrideInt(dst *int, key string) {\n'
                '    if v := os.Getenv(key); v != "" { _ = v }\n'
                '}\n'
                'func getEnv(key, fallback string) string {\n'
                '    if v := os.Getenv(key); v != "" { return v }\n'
                '    return fallback\n'
                '}\n',
                encoding="utf-8",
            )
            (root / "config.go").write_text(
                'package relay\n'
                'func Load() {\n'
                '    var retries int\n'
                '    overrideInt(&retries, "MAX_RETRIES")\n'
                '    _ = getEnv("REINS_WEBHOOKS", "")\n'
                '}\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("MAX_RETRIES", by_name)
            self.assertTrue(by_name["MAX_RETRIES"].has_default)
            self.assertIn("REINS_WEBHOOKS", by_name)
            self.assertTrue(by_name["REINS_WEBHOOKS"].has_default)

            report = run_audit(root)
            by_var = {f.variable: f for f in report.findings if f.rule_id == "DRF001"}
            self.assertEqual(by_var["REINS_WEBHOOKS"].severity, "warning")
            self.assertEqual([f for f in report.findings if f.rule_id == "DRF002"], [])

    def test_docker_arg_to_env_tekton_params_and_web_concurrency(self) -> None:
        """ENV-106, ENV-126 & ENV-147: Skip Dockerfile ARG->ENV passthrough, Tekton $(params.*), and WEB_CONCURRENCY DRF002."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "WEB_CONCURRENCY=2\n"
                "APP_PORT=8000\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text('import os\nPORT = os.getenv("APP_PORT", "8000")\n', encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\n"
                "ARG BUILD_SHA=dev\n"
                "ENV BUILD_SHA=${BUILD_SHA}\n"
                "ENV RUNTIME_FLAG=1\n",
                encoding="utf-8",
            )
            (root / "tekton-task.yaml").write_text(
                "apiVersion: tekton.dev/v1\n"
                "kind: Task\n"
                "metadata:\n"
                "  name: build\n"
                "spec:\n"
                "  steps:\n"
                "    - name: run\n"
                "      env:\n"
                "        - name: IMAGE_TAG\n"
                "          value: $(params.image-tag)\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertNotIn("BUILD_SHA", names)
            self.assertNotIn("IMAGE_TAG", names)
            self.assertIn("RUNTIME_FLAG", names)

            report = run_audit(root)
            self.assertEqual(report.findings, [])

    def test_shell_block_locals_and_rust_cargo_crate_name(self) -> None:
        """ENV-132 & ENV-149: Suppress block-scoped shell locals (`if ... DNAME=...; echo ${DNAME}; fi`) and CARGO_CRATE_NAME."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text("POSTGRES_DB=app\n", encoding="utf-8")
            (root / "entrypoint.sh").write_text(
                '#!/usr/bin/env bash\n'
                'if [[ -f .env ]]; then\n'
                '  DNAME="${POSTGRES_DB:-app}"\n'
                '  echo "Using ${DNAME}"\n'
                'fi\n'
                'run_fn() {\n'
                '  local INNER_VAL="ok"\n'
                '  echo "${INNER_VAL}"\n'
                '}\n',
                encoding="utf-8",
            )
            (root / "lib.rs").write_text(
                'pub const CRATE: &str = env!("CARGO_CRATE_NAME");\n'
                'pub const BIN: &str = env!("CARGO_BIN_NAME");\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertIn("POSTGRES_DB", names)
            self.assertNotIn("DNAME", names)
            self.assertNotIn("INNER_VAL", names)
            self.assertNotIn("CARGO_CRATE_NAME", names)
            self.assertNotIn("CARGO_BIN_NAME", names)
            report = run_audit(root)
            self.assertEqual(report.findings, [])

    def test_js_cross_file_imported_env_wrapper(self) -> None:
        """ENV-133: Track cross-file imported TS/JS env helper functions (`import { readEnv } from './config/env'`)."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "API_BASE_URL=https://api.example.com\n"
                "WEBHOOK_TIMEOUT_MS=5000\n",
                encoding="utf-8",
            )
            (root / "config").mkdir()
            (root / "config" / "env.ts").write_text(
                'export function readEnv(key: string, fallback?: string): string {\n'
                '  return process.env[key] ?? fallback ?? "";\n'
                '}\n',
                encoding="utf-8",
            )
            (root / "service.ts").write_text(
                'import { readEnv } from "./config/env";\n'
                'export const apiUrl = readEnv("API_BASE_URL");\n'
                'export const timeout = readEnv("WEBHOOK_TIMEOUT_MS", "5000");\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertIn("API_BASE_URL", names)
            self.assertIn("WEBHOOK_TIMEOUT_MS", names)
            report = run_audit(root)
            self.assertEqual(report.findings, [])

    def test_java_map_environment_helper_extraction(self) -> None:
        """ENV-148: Track Java local helper methods taking Map<String, String> environment and String key."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "SHARE_CONCURRENCY=2\n"
                "QBITTORRENT_POLL_INTERVAL_MILLIS=1000\n",
                encoding="utf-8",
            )
            (root / "ShareConfiguration.java").write_text(
                'import java.util.Map;\n'
                'class ShareConfiguration {\n'
                '    static void load(Map<String, String> environment) {\n'
                '        int c = parseInteger(environment, "SHARE_CONCURRENCY", 2);\n'
                '        int p = parseInteger(environment, "QBITTORRENT_POLL_INTERVAL_MILLIS", 1000);\n'
                '    }\n'
                '    private static int parseInteger(Map<String, String> environment, String key, int def) {\n'
                '        String raw = environment.get(key);\n'
                '        return raw == null ? def : Integer.parseInt(raw);\n'
                '    }\n'
                '}\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("SHARE_CONCURRENCY", by_name)
            self.assertTrue(by_name["SHARE_CONCURRENCY"].has_default)
            self.assertIn("QBITTORRENT_POLL_INTERVAL_MILLIS", by_name)
            self.assertTrue(by_name["QBITTORRENT_POLL_INTERVAL_MILLIS"].has_default)
            report = run_audit(root)
            self.assertEqual(report.findings, [])

    def test_python_environ_writes_ignored_and_annassign_aliases_tracked(self) -> None:
        """ENV-151 & ENV-152: Skip os.environ['K']=v writes while tracking ast.AnnAssign env aliases."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "MOD_API_URL=https://api.example.com\n"
                "FUNC_API_KEY=placeholder\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                'import os\n'
                'from typing import Mapping\n\n'
                'MODULE_ENV: Mapping[str, str] = os.environ\n'
                'os.environ["WRITTEN_ONLY_VAR"] = "1"\n'
                'del os.environ["DELETED_ONLY_VAR"]\n\n'
                'def load_cfg() -> tuple[str, str]:\n'
                '    local_env: Mapping[str, str] = os.environ\n'
                '    def inner() -> str:\n'
                '        return local_env["FUNC_API_KEY"]\n'
                '    return MODULE_ENV["MOD_API_URL"], inner()\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertNotIn("WRITTEN_ONLY_VAR", names)
            self.assertNotIn("DELETED_ONLY_VAR", names)
            self.assertIn("MOD_API_URL", names)
            self.assertIn("FUNC_API_KEY", names)
            report = run_audit(root)
            self.assertEqual(report.findings, [])

    def test_pydantic_field_validation_alias_and_sec002_endpoint_urls(self) -> None:
        """Pydantic BaseSettings Field(validation_alias=...) extraction and SEC002 public endpoint URL exemption."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                'TRANSMUTE_FFMPEG_ACCEL=none\n'
                'CUSTOM_API_PORT=8080\n'
                'OIDC_TOKEN_ENDPOINT="https://auth.chevrier.dev/oauth2/token"\n'
                'REAL_API_TOKEN=xK9mP2vQ8wR5tN7zL4jH9aB3\n',
                encoding="utf-8",
            )
            (root / "settings.py").write_text(
                'from pydantic import Field\n'
                'from pydantic_settings import BaseSettings\n\n'
                'class Settings(BaseSettings):\n'
                '    ffmpeg_accel: str = Field(default="none", validation_alias="TRANSMUTE_FFMPEG_ACCEL")\n'
                '    api_port: int = Field(8080, alias="CUSTOM_API_PORT")\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("TRANSMUTE_FFMPEG_ACCEL", by_name)
            self.assertTrue(by_name["TRANSMUTE_FFMPEG_ACCEL"].has_default)
            self.assertNotIn("FFMPEG_ACCEL", by_name)
            self.assertIn("CUSTOM_API_PORT", by_name)

            report = run_audit(root)
            sec_vars = {f.variable for f in report.findings if f.rule_id == "SEC002"}
            self.assertNotIn("OIDC_TOKEN_ENDPOINT", sec_vars)
            self.assertIn("REAL_API_TOKEN", sec_vars)

    def test_go_func_type_receivers_transitive_wrappers_and_closures(self) -> None:
        """ENV-150: Track Go func-type receivers, transitive cross-file method wrappers, and local closures."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "SCRUMBOY_ENCRYPTION_KEY=placeholder\n"
                "MAX_TRELLO_IMPORT_BYTES=33554432\n"
                "FUNC_TYPE_HOST=localhost\n"
                "CLOSURE_TOKEN=placeholder\n",
                encoding="utf-8",
            )
            (root / "reader.go").write_text(
                'package config\n\n'
                'import ("os"; "strconv"; "strings")\n\n'
                'type envFunc func(string) string\n\n'
                'func (e envFunc) String(key, def string) string {\n'
                '    if v := e(key); v != "" { return v }\n'
                '    return def\n'
                '}\n\n'
                'type envReader struct{}\n'
                'func (r *envReader) raw(key string) string { v, _ := os.LookupEnv(key); return v }\n'
                'func (r *envReader) text(key string) string { return strings.TrimSpace(r.raw(key)) }\n'
                'func (r *envReader) getenvInt(key string, def int) int {\n'
                '    v := r.raw(key)\n'
                '    if v == "" { return def }\n'
                '    n, _ := strconv.Atoi(v)\n'
                '    return n\n'
                '}\n',
                encoding="utf-8",
            )
            (root / "config.go").write_text(
                'package config\n\n'
                'import "os"\n\n'
                'func Load() {\n'
                '    r := &envReader{}\n'
                '    _ = r.text("SCRUMBOY_ENCRYPTION_KEY")\n'
                '    _ = r.getenvInt("MAX_TRELLO_IMPORT_BYTES", 32<<20)\n'
                '    e := envFunc(os.Getenv)\n'
                '    _ = e.String("FUNC_TYPE_HOST", "localhost")\n'
                '    get := os.Getenv\n'
                '    _ = get("CLOSURE_TOKEN")\n'
                '}\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertIn("SCRUMBOY_ENCRYPTION_KEY", names)
            self.assertIn("MAX_TRELLO_IMPORT_BYTES", names)
            self.assertIn("FUNC_TYPE_HOST", names)
            self.assertIn("CLOSURE_TOKEN", names)
            report = run_audit(root)
            self.assertEqual(report.findings, [])

    def test_shell_read_builtin_and_apache_log_dir(self) -> None:
        """ENV-153: Suppress shell `read` builtin target variables and Apache `APACHE_LOG_DIR` built-in."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text("REAL_API_URL=http://localhost:8080\n", encoding="utf-8")
            (root / "entrypoint.sh").write_text(
                "#!/bin/sh\n"
                "read -r workers_enabled POLL_INTERVAL DOWNLOADS_POLL_INTERVAL <<EOF\n"
                "true 30 60\n"
                "EOF\n"
                'echo "${POLL_INTERVAL}" "${DOWNLOADS_POLL_INTERVAL}" "${REAL_API_URL}"\n'
                'while IFS=":" read -r LOOP_HOST LOOP_PORT; do\n'
                '  echo "${LOOP_HOST}:${LOOP_PORT}"\n'
                "done\n",
                encoding="utf-8",
            )
            (root / "000-default.conf").write_text(
                "ErrorLog ${APACHE_LOG_DIR}/error.log\n"
                "CustomLog ${APACHE_LOG_DIR}/access.log combined\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertIn("REAL_API_URL", names)
            self.assertNotIn("POLL_INTERVAL", names)
            self.assertNotIn("DOWNLOADS_POLL_INTERVAL", names)
            self.assertNotIn("LOOP_HOST", names)
            self.assertNotIn("LOOP_PORT", names)
            self.assertNotIn("APACHE_LOG_DIR", names)

    def test_buildkit_args_posix_builtins_and_testing_harness_exclusion(self) -> None:
        """ENV-010: Filter Docker BuildKit automatic ARGs, POSIX shell built-ins, and testing/ harness scripts."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text("APP_PORT=8080\n", encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM --platform=$BUILDPLATFORM golang:1.24\n"
                "RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -o /app\n"
                'CMD exec /app --port "${APP_PORT}"\n',
                encoding="utf-8",
            )
            (root / "appctl.sh").write_text(
                "#!/bin/bash\n"
                'if [ "${EUID}" -ne 0 ]; then echo "${OPTARG}"; fi\n'
                'echo "${APP_PORT}"\n',
                encoding="utf-8",
            )
            harness_dir = root / "samples" / "testing" / "harness"
            harness_dir.mkdir(parents=True)
            (harness_dir / "n8n_run.sh").write_text('echo "${HARNESS_ONLY_VAR}"\n', encoding="utf-8")
            (root / "smoke_test.sh").write_text('echo "${SMOKE_ONLY_VAR}"\n', encoding="utf-8")
            (root / "ci-test.sh").write_text('echo "${CI_TEST_ONLY_VAR}"\n', encoding="utf-8")
            refs, _, _ = scan_repository(root, exclude_tests=True)
            names = {r.name for r in refs}
            self.assertEqual(names, {"APP_PORT"})

    def test_php_static_env_helper_classes(self) -> None:
        """ENV-130: Detect PHP/Laravel static env helper class calls such as ConfigEnvironment::*(KEY)."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "ADMIN_EMAILS=admin@example.com\n"
                "FAVICON_API=https://icons.example.com\n"
                "GOOGLE_OAUTH_SCOPES=email,profile\n"
                "REQUIRED_SIGNING_SECRET=placeholder\n",
                encoding="utf-8",
            )
            (root / "app.php").write_text(
                "<?php\n"
                "return [\n"
                "    'admins' => ConfigEnvironment::commaSeparated('ADMIN_EMAILS', []),\n"
                "    'favicon' => ConfigEnvironment::baseUrl('FAVICON_API'),\n"
                "    'scopes' => ConfigEnvironment::oauthScopes('GOOGLE_OAUTH_SCOPES'),\n"
                "    'secret' => AppEnv::requireString('REQUIRED_SIGNING_SECRET'),\n"
                "];\n",
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("ADMIN_EMAILS", by_name)
            self.assertTrue(by_name["ADMIN_EMAILS"].has_default)
            self.assertIn("FAVICON_API", by_name)
            self.assertTrue(by_name["FAVICON_API"].has_default)
            self.assertIn("GOOGLE_OAUTH_SCOPES", by_name)
            self.assertTrue(by_name["GOOGLE_OAUTH_SCOPES"].has_default)
            self.assertIn("REQUIRED_SIGNING_SECRET", by_name)
            self.assertFalse(by_name["REQUIRED_SIGNING_SECRET"].has_default)

    def test_elixir_credential_helpers_and_chained_anon_wrappers(self) -> None:
        """ENV-128: Detect Elixir custom credential helpers and piped/chained anonymous env wrappers."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env.example").write_text(
                "DASHBOARD_USERNAME=admin\n"
                "DASHBOARD_PASSWORD=placeholder\n"
                "CLIENT_CONFIG_RELAYS=wss://relay.example.com\n"
                "BACKUP_MAX_BYTES=1048576\n",
                encoding="utf-8",
            )
            (root / "runtime.exs").write_text(
                "import Config\n"
                "normalize_env = fn key ->\n"
                "  key |> System.get_env() |> to_string() |> String.trim()\n"
                "end\n"
                "positive_env = fn key, default ->\n"
                "  case normalize_env.(key) do\n"
                '    "" -> default\n'
                "    val -> String.to_integer(val)\n"
                "  end\n"
                "end\n"
                'user = MetadataRelay.Config.fetch_credential!("DASHBOARD_USERNAME", :prod, "dev")\n'
                'pass = MetadataRelay.Config.fetch_credential!("DASHBOARD_PASSWORD", :prod, "dev")\n'
                'relays = normalize_env.("CLIENT_CONFIG_RELAYS")\n'
                'max_bytes = positive_env.("BACKUP_MAX_BYTES", 1_048_576)\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            by_name = {r.name: r for r in refs}
            self.assertIn("DASHBOARD_USERNAME", by_name)
            self.assertFalse(by_name["DASHBOARD_USERNAME"].has_default)
            self.assertIn("DASHBOARD_PASSWORD", by_name)
            self.assertFalse(by_name["DASHBOARD_PASSWORD"].has_default)
            self.assertIn("CLIENT_CONFIG_RELAYS", by_name)
            self.assertIn("BACKUP_MAX_BYTES", by_name)
            self.assertTrue(by_name["BACKUP_MAX_BYTES"].has_default)


if __name__ == "__main__":
    unittest.main()
