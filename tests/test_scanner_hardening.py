"""Regression coverage for literal language readers and audit filters."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from envscope.analyzer import run_audit
from envscope.cli import main
from envscope.code_scanner import scan_repository, scan_python_source
from envscope.codegen import generate_env_example


class TestScannerHardening(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def put(self, name, content):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def refs(self, **kwargs):
        return {r.name: r for r in scan_repository(self.root, **kwargs)[0]}

    def test_ruby_and_erb(self):
        self.put("app.rb", """# ENV.fetch('COMMENT')
fake = "ENV['STRING']"
ENV['APP_KEY']
ENV.fetch(
  'APP_PORT', 8080
)
ENV.fetch('MISSING') { 2 }
ENV.fetch('REQUIRED')
ENV.fetch('OTHER' + suffix)
""")
        self.put("config/database.yml", "host: <%= ENV.fetch('DB_HOST') %>\n")
        self.put("view.html.erb", "<%# ENV.fetch('COMMENT2') %>\n<%= ENV['VIEW_HOST'] %>\n")
        refs = self.refs()
        self.assertEqual(set(refs), {"APP_KEY", "APP_PORT", "MISSING", "REQUIRED", "DB_HOST", "VIEW_HOST"})
        self.assertTrue(refs["APP_PORT"].has_default)
        self.assertTrue(refs["MISSING"].has_default)
        self.assertFalse(refs["REQUIRED"].has_default)
        self.assertEqual(refs["APP_KEY"].line, 3)
        self.assertEqual(refs["VIEW_HOST"].line, 2)

    def test_php_literal_calls_and_comments(self):
        self.put("config/app.php", """<?php
// env('COMMENT')
/* env('BLOCK') */
$x = "env('STRING')";
return [
 env('APP_KEY'),
 env(
 'APP_PORT', 3000
 ),
 getenv('RAW_KEY', true),
 $_ENV['DIRECT_KEY'] ?? 'none',
 $object->env('METHOD'),
 env('CANCEL' . $suffix)
];
""")
        refs = self.refs()
        self.assertEqual(set(refs), {"APP_KEY", "APP_PORT", "RAW_KEY", "DIRECT_KEY"})
        self.assertTrue(refs["APP_PORT"].has_default)
        self.assertFalse(refs["RAW_KEY"].has_default)
        self.assertTrue(refs["DIRECT_KEY"].has_default)

    def test_elixir_jvm(self):
        self.put("runtime.exs", """# System.get_env("COMMENT")
value = System.get_env("ELIXIR_KEY")
port = System.get_env("ELIXIR_PORT", "8080")
s = "System.fetch_env!(BAD)"
System.fetch_env!("FETCH_KEY")
""")
        self.put("main.kt", """// System.getenv("COMMENT")
val port = System.getenv("KOTLIN_PORT") ?: "8080"
/* System.getenv("BLOCK") */
val direct = System.getenv("KOTLIN_KEY")
""")
        self.put("App.java", 'class App { String v = System.getenv("JAVA_KEY"); }')
        refs = self.refs()
        self.assertEqual(set(refs), {"ELIXIR_KEY", "ELIXIR_PORT", "FETCH_KEY", "KOTLIN_PORT", "KOTLIN_KEY", "JAVA_KEY"})
        self.assertTrue(refs["ELIXIR_PORT"].has_default)
        self.assertTrue(refs["KOTLIN_PORT"].has_default)
        self.assertFalse(refs["FETCH_KEY"].has_default)

    def test_properties_and_hocon(self):
        self.put("application.properties", "# x=${COMMENT}\n! x=${COMMENT2}\nfoo=${DB_URL}\nport=${DB_PORT:8080}\nescaped=\\${IGNORE}\n")
        self.put("application.conf", 'port = ${?PORT}\nrequired = ${HOST}\n# ${COMMENT}\nfoo = "${STRING}"\nbar = 2 # ${TRAILING}\n')
        refs = self.refs()
        self.assertEqual(set(refs), {"DB_URL", "DB_PORT", "PORT", "HOST"})
        self.assertTrue(refs["PORT"].has_default)
        self.assertTrue(refs["DB_PORT"].has_default)
        self.assertFalse(refs["HOST"].has_default)

    def test_decouple_import_alias_and_defaults(self):
        text = """
from decouple import config as read
import decouple as dc
read('REQUIRED', cast=int)
read('DEFAULTED', default=0, cast=int)
dc.config('MODULE_KEY', 'x')
config('UNRELATED')
"""
        refs = {r.name: r for r in scan_python_source(text, "app.py")}
        self.assertEqual(set(refs), {"REQUIRED", "DEFAULTED", "MODULE_KEY"})
        self.assertFalse(refs["REQUIRED"].has_default)
        self.assertTrue(refs["DEFAULTED"].has_default)
        self.assertFalse(scan_python_source("from decouple import config\nconfig = fake\nconfig('NO')", "app.py"))
        self.assertFalse(scan_python_source("from decouple import config\nfrom other import config\nconfig('NO')", "app.py"))

    def test_exclude_tests_patterns(self):
        for i, path in enumerate(["playwright.config.ts", "playwright.e2e.config.ts",
                                  "docker-compose.test.yml", "scripts/test-api.ts",
                                  "scripts/db_smoke_test.sh", "playwright/e2e.ts",
                                  "tools/live-tests/check.ts"]):
            self.put(path, f"process.env.TEST_{i}" if path.endswith(".ts") else
                     (f"x: ${{TEST_{i}}}" if path.endswith(".yml") else f"echo ${{TEST_{i}}}"))
        self.put("app.ts", "process.env.APP_KEY")
        self.assertEqual(len(self.refs()), 8)
        self.assertEqual(set(self.refs(exclude_tests=True)), {"APP_KEY"})

    def test_ci_flags_and_contract(self):
        self.put(".github/workflows/deploy.yml", "run: echo ${{ secrets.DEPLOY_KEY }}\n")
        self.put("app.py", "import os\nos.getenv('APP_KEY')")
        self.put(".env.example", "APP_KEY=\n")
        self.assertEqual(set(self.refs()), {"DEPLOY_KEY", "APP_KEY"})
        self.assertEqual(set(self.refs(exclude_ci=True)), {"APP_KEY"})
        self.put("envscope.toml", "[settings]\nexclude_ci=true\n")
        self.assertFalse(run_audit(self.root).findings)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["check", str(self.root), "--exclude-ci"]), 0)

    def test_docker_args_env_and_compose_defaults(self):
        self.put("Dockerfile", "ARG BUILD_ONLY=1\nARG TARGETOS\nENV RUNTIME_KEY=1 OTHER_KEY=2\nENV LEGACY_KEY 3\n")
        self.put("docker-compose.yml", "x: ${COMPOSE_REQUIRED}\ny: ${COMPOSE_DEFAULT:-x}\nz: $$${ESCAPED}\n")
        refs = self.refs()
        self.assertEqual(set(refs), {"RUNTIME_KEY", "OTHER_KEY", "LEGACY_KEY", "COMPOSE_REQUIRED", "COMPOSE_DEFAULT"})
        self.assertTrue(refs["RUNTIME_KEY"].has_default)
        self.assertTrue(refs["COMPOSE_DEFAULT"].has_default)
        self.assertFalse(refs["COMPOSE_REQUIRED"].has_default)

    def test_javascript_builtins_fallback_and_proxy(self):
        self.put("web.ts", """const a = process.env.PORT || "3000";
const b = process.env.RETRIES ?? 3;
const c = process.env.NEEDS;
const d = import.meta.env.DEV;
const e = process.env.NEXT_PHASE;
const f = process.env.HTTP_PROXY;
const g = process.env.MODE;
const { PROD, CUSTOM_KEY } = import.meta.env;
""")
        refs = self.refs()
        self.assertEqual(set(refs), {"PORT", "RETRIES", "NEEDS", "MODE", "CUSTOM_KEY"})
        self.assertTrue(refs["PORT"].has_default)
        self.assertTrue(refs["RETRIES"].has_default)
        self.assertFalse(refs["NEEDS"].has_default)
        self.assertTrue({"DEV", "PROD", "NEXT_PHASE", "HTTP_PROXY"} <= set(self.refs(include_builtins=True)))

    def test_declared_builtins_are_not_false_unused(self):
        self.put("app.py", "import os\nos.getenv('GITHUB_TOKEN')\nos.getenv('HTTP_PROXY')\nos.getenv('PATH')")
        self.put(".env.example", "GITHUB_TOKEN=\nHTTP_PROXY=\n")
        self.assertFalse(run_audit(self.root).findings)
        self.assertEqual(set(run_audit(self.root).unique_code_vars()), {"GITHUB_TOKEN", "HTTP_PROXY"})

    def test_explicit_relative_paths_and_external_file(self):
        from os import path
        self.put("app.py", "import os\nos.getenv('APP_KEY')")
        template = self.put("custom.env.example", "APP_KEY=\n")
        live = self.put("custom.env", "APP_KEY=synthetic\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["check", str(self.root), "--template", path.relpath(template), "--env", path.relpath(live), "--strict"]), 0)
        with tempfile.TemporaryDirectory() as other:
            p = Path(other) / "external.env"
            p.write_text("APP_KEY=\n")
            self.assertFalse(run_audit(self.root, template_path=p).findings)

    def test_template_autodiscovery(self):
        self.put("app.py", "import os\nos.getenv('APP_KEY')")
        for name in (".env.template", ".env.sample"):
            p = self.put(name, "APP_KEY=\n")
            self.assertFalse(run_audit(self.root).findings)
            p.unlink()

    def test_shell_local_and_default(self):
        self.put("run.sh", '#!/bin/bash\nLOCAL="synthetic"\necho ${LOCAL}\nSOURCE=${SOURCE:-/tmp}\necho ${SOURCE}\necho ${NEEDED}\n')
        refs = self.refs()
        self.assertEqual(set(refs), {"SOURCE", "NEEDED"})
        self.assertTrue(refs["SOURCE"].has_default)

    def test_rust_clap_attributes(self):
        self.put("args.rs", """// #[arg(env = "COMMENT")]
fn f(x: &str, y: &mut std::fmt::Formatter<'_>) {}
#[derive(Parser)]
struct Args {
 #[arg(short = 'v', env = "REQUIRED")]
 host: String,
 #[arg(
   env = "PORT",
   default_value_t = 8080
 )]
 port: u16,
 #[arg(env = "OPT")]
 optional: Option<String>,
 #[arg(env = "FLAG")]
 flag: bool,
 #[arg(env = "FORCED", required = true)]
 forced: Option<String>,
}
""")
        refs = self.refs()
        self.assertEqual(set(refs), {"REQUIRED", "PORT", "OPT", "FLAG", "FORCED"})
        self.assertTrue(refs["PORT"].has_default)
        self.assertTrue(refs["OPT"].has_default)
        self.assertTrue(refs["FLAG"].has_default)
        self.assertFalse(refs["REQUIRED"].has_default)
        self.assertFalse(refs["FORCED"].has_default)

    def test_heredoc_and_conditional_assignment_controls(self):
        self.put("example.php", "<?php\n$x = <<<TXT\nenv('FAKE')\nTXT;\nenv('ACTUAL');")
        self.put("script.sh", 'TEMPORARY="x" command\nif true; then\nCONDITIONAL=x\nfi\necho ${TEMPORARY} ${CONDITIONAL}\n')
        refs = self.refs()
        self.assertEqual(set(refs), {"ACTUAL", "TEMPORARY", "CONDITIONAL"})

    def test_generated_defaults_do_not_leak_url_credentials(self):
        self.put("app.py", 'import os\nos.getenv("ENDPOINT", "https://user:synthetic-pass@example.test")')
        refs = list(self.refs().values())
        self.assertNotIn("synthetic-pass", generate_env_example(refs))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["sync", str(self.root)]), 0)
        self.assertNotIn("synthetic-pass", out.getvalue())


if __name__ == "__main__":
    unittest.main()
