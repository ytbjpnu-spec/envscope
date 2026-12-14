"""Comprehensive test suite for envscope v0.2.0."""

from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from envscope.analyzer import run_audit
from envscope.cli import main
from envscope.code_scanner import scan_python_source, scan_repository
from envscope.codegen import (
    generate_contract_toml,
    generate_env_example,
    generate_python_stub,
    generate_typescript_dts,
)
from envscope.contract import load_contract, validate_entries_against_contract
from envscope.diff import diff_env_files, format_diff_json, format_diff_text
from envscope.dotenv_parser import parse_dotenv_text
from envscope.formatters import format_json, format_sarif, format_text
from envscope.security import audit_template_secrets


class TestDotenvParser(unittest.TestCase):
    def test_valid_entries_and_comments(self) -> None:
        text = """
        # Comment line
        API_KEY=your_key_here
        export PORT=8080 # inline comment
        QUOTED="hello world"
        SINGLE='abc 123'
        """
        entries, findings = parse_dotenv_text(text, ".env.example")
        self.assertEqual(len(findings), 0)
        self.assertEqual([e.name for e in entries], ["API_KEY", "PORT", "QUOTED", "SINGLE"])
        self.assertEqual(entries[1].value, "8080")
        self.assertTrue(entries[1].has_export_prefix)
        self.assertEqual(entries[2].value, "hello world")
        self.assertTrue(entries[2].is_quoted)

    def test_syntax_hygiene_findings(self) -> None:
        text = """
        BAD LINE WITHOUT EQUALS
        123INVALID=foo
        SPACED_KEY = 1
        DUP_KEY=1
        DUP_KEY=2
        UNQUOTED=hello world
        BROKEN_QUOTE="unterminated
        """
        entries, findings = parse_dotenv_text(text, ".env.example")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("ENV001", rule_ids)
        self.assertIn("ENV002", rule_ids)
        self.assertIn("ENV003", rule_ids)
        self.assertIn("ENV004", rule_ids)
        self.assertIn("ENV005", rule_ids)
        self.assertIn("ENV006", rule_ids)
        self.assertGreaterEqual(len(entries), 4)



    def test_multiline_quoted_and_escaped_values(self) -> None:
        text = (
            'CERT="line1\n'
            'line2\n'
            'line3"\n'
            'ESCAPED="hello \\"world\\""\n'
            "AFTER=ok\n"
        )
        entries, findings = parse_dotenv_text(text, ".env")
        self.assertEqual(len(findings), 0)
        by_name = {e.name: e for e in entries}
        self.assertEqual(by_name["CERT"].value, "line1\nline2\nline3")
        self.assertEqual(by_name["CERT"].line, 1)
        self.assertEqual(by_name["ESCAPED"].value, 'hello "world"')
        self.assertEqual(by_name["AFTER"].value, "ok")

    def test_multiline_private_key_caught_by_security_audit(self) -> None:
        text = (
            'PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n'
            'MIIEowIBAAKCAQEAtest\n'
            '-----END RSA PRIVATE KEY-----"\n'
        )
        entries, findings = parse_dotenv_text(text, ".env.example")
        self.assertEqual(len(findings), 0)
        sec = audit_template_secrets(entries)
        self.assertEqual(len(sec), 1)
        self.assertEqual(sec[0].rule_id, "SEC001")


class TestCodeScanner(unittest.TestCase):
    def test_python_ast_and_framework_extractors(self) -> None:
        src = """
import os
from os import environ
from pydantic_settings import BaseSettings, SettingsConfigDict

class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_")
    database_url: str
    port: int = 8080

db = os.environ["RAW_DB_URL"]
port = os.getenv("FALLBACK_PORT", "8000")
flag = os.environ.get("ENABLE_CACHE", default="false")
popped = os.environ.pop("TEMP_KEY", "x")
secret = environ["JWT_SECRET"]
dj = env.bool("DJANGO_DEBUG", default=False)
"""
        refs = scan_python_source(src, "app.py")
        by_name = {r.name: r for r in refs}
        self.assertEqual(
            set(by_name),
            {
                "APP_DATABASE_URL",
                "APP_PORT",
                "RAW_DB_URL",
                "FALLBACK_PORT",
                "ENABLE_CACHE",
                "TEMP_KEY",
                "JWT_SECRET",
                "DJANGO_DEBUG",
            },
        )
        self.assertFalse(by_name["APP_DATABASE_URL"].has_default)
        self.assertTrue(by_name["APP_PORT"].has_default)
        self.assertEqual(by_name["APP_PORT"].default_value, "8080")
        self.assertTrue(by_name["DJANGO_DEBUG"].has_default)

    def test_multilanguage_js_destructuring_go_viper_k8s(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('import os\nx = os.environ["PY_VAR"]\n', encoding="utf-8")
            (root / "web.ts").write_text(
                'const a = process.env.TS_API_URL;\n'
                'const { NEXT_PUBLIC_HOST, WORKER_PORT = "3000" } = process.env;\n',
                encoding="utf-8",
            )
            (root / "main.go").write_text(
                'package main\nvar x = os.Getenv("GO_SECRET")\nvar y = viper.GetString("GO_REGION")\n',
                encoding="utf-8",
            )
            (root / "lib.rs").write_text('let v = std::env::var("RUST_TOKEN");\n', encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.12\nENV DOCKER_MODE=prod\n", encoding="utf-8")
            (root / "deployment.yaml").write_text(
                "apiVersion: apps/v1\nkind: Deployment\nspec:\n  containers:\n    - name: api\n      env:\n        - name: K8S_QUEUE_URL\n          value: amqp://localhost\n",
                encoding="utf-8",
            )
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text("run: echo ${{ secrets.DEPLOY_KEY }}\n", encoding="utf-8")

            refs, count, _ = scan_repository(root)
            names = {r.name for r in refs}
            self.assertEqual(count, 7)
            self.assertEqual(
                names,
                {
                    "PY_VAR",
                    "TS_API_URL",
                    "NEXT_PUBLIC_HOST",
                    "WORKER_PORT",
                    "GO_SECRET",
                    "GO_REGION",
                    "RUST_TOKEN",
                    "DOCKER_MODE",
                    "K8S_QUEUE_URL",
                    "DEPLOY_KEY",
                },
            )


class TestSecurityAndOfflineGuarantee(unittest.TestCase):
    def test_detects_real_secret_without_leaking_value(self) -> None:
        fake_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        entries, _ = parse_dotenv_text(
            f"OPENAI_API_KEY={fake_key}\nSTRIPE_KEY=your_stripe_key_here\n",
            ".env.example",
        )
        findings = audit_template_secrets(entries)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SEC001")
        self.assertNotIn(fake_key, findings[0].message)

    def test_high_entropy_sensitive_var(self) -> None:
        secret_val = "a9F4k2Lm8Pq3Xz7Vw1Bn6Rt0Yc5Hj2"
        entries, _ = parse_dotenv_text(f"JWT_SECRET={secret_val}\n", ".env.example")
        findings = audit_template_secrets(entries)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SEC002")
        self.assertNotIn(secret_val, findings[0].message)

    def test_zero_network_calls_enforced(self) -> None:
        """Security invariant: envscope must never open network sockets."""
        with mock.patch.object(
            socket, "socket", side_effect=AssertionError("Network access forbidden")
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "app.py").write_text('import os\nos.environ["API_URL"]\n', encoding="utf-8")
                (root / ".env.example").write_text("API_URL=https://example.com\n", encoding="utf-8")
                report = run_audit(root)
                self.assertEqual(report.error_count, 0)


class TestProfilesAndSuppressions(unittest.TestCase):
    def test_profile_overrides_strictness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'import os\nos.environ["DATABASE_URL"]\nos.getenv("SENTRY_DSN")\n',
                encoding="utf-8",
            )
            (root / ".env.example").write_text(
                "DATABASE_URL=https://db.example.com\nSENTRY_DSN=\n",
                encoding="utf-8",
            )
            (root / "envscope.toml").write_text(
                """
[vars.DATABASE_URL]
type = "url"
required = true

[vars.SENTRY_DSN]
type = "url"
required = false
secret = true

[profiles.production.SENTRY_DSN]
required = true
""",
                encoding="utf-8",
            )
            (root / ".env").write_text("DATABASE_URL=https://db.example.com\n", encoding="utf-8")

            dev_report = run_audit(root=root, env_path=root / ".env")
            self.assertEqual(dev_report.error_count, 0)

            prod_report = run_audit(root=root, env_path=root / ".env", profile="production")
            self.assertEqual(prod_report.error_count, 1)
            self.assertEqual(prod_report.findings[0].rule_id, "CTR001")
            self.assertEqual(prod_report.findings[0].variable, "SENTRY_DSN")

    def test_inline_ignore_comments_suppress_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'import os\n'
                'x = os.environ["INTENTIONAL_UNDECLARED"]  # envscope: ignore DRF001\n',
                encoding="utf-8",
            )
            (root / ".env.example").write_text(
                "EXTERNAL_ONLY=1  # envscope: ignore DRF002\n",
                encoding="utf-8",
            )
            report = run_audit(root=root)
            self.assertEqual(len(report.findings), 0)

    def test_numeric_bounds_and_regex_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = root / "envscope.toml"
            contract.write_text(
                """
[vars.WORKERS]
type = "int"
min = 1
max = 16

[vars.PREFIX]
type = "str"
pattern = "^[a-z]+_$"

[vars.ADMIN_EMAIL]
type = "email"
""",
                encoding="utf-8",
            )
            rules, _ = load_contract(contract)
            entries, _ = parse_dotenv_text(
                "WORKERS=64\nPREFIX=INVALID\nADMIN_EMAIL=not-an-email\n", ".env"
            )
            findings = validate_entries_against_contract(entries, rules, ".env")
            rule_ids = {f.rule_id for f in findings}
            self.assertEqual(rule_ids, {"CTR003", "CTR005", "CTR006"})


class TestDiffSyncCodegenAndCLI(unittest.TestCase):
    def test_diff_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            left = root / ".env.staging"
            right = root / ".env.production"
            left.write_text(
                "APP_PORT=8000\nAPI_SECRET=super_secret_staging_val\nONLY_STAGING=1\n",
                encoding="utf-8",
            )
            right.write_text(
                "APP_PORT=9000\nAPI_SECRET=super_secret_prod_val\nONLY_PROD=2\n",
                encoding="utf-8",
            )
            res = diff_env_files(left, right, compare_values=True)
            self.assertTrue(res.has_differences)
            text = format_diff_text(res)
            js = format_diff_json(res)
            self.assertNotIn("super_secret_staging_val", text)
            self.assertNotIn("super_secret_prod_val", text)
            self.assertNotIn("super_secret_prod_val", js)
            self.assertIn("[redacted]", text)

            # CLI exit-code test
            rc = main(["diff", str(left), str(right), "--values", "--exit-code"])
            self.assertEqual(rc, 1)

    def test_sync_dry_run_and_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'import os\nos.environ["EXISTING_VAR"]\nos.environ["NEW_SECRET_TOKEN"]\nos.getenv("NEW_PORT", "8080")\n',
                encoding="utf-8",
            )
            tmpl = root / ".env.example"
            tmpl.write_text("EXISTING_VAR=keep_me\n", encoding="utf-8")

            # Dry-run should not modify file
            self.assertEqual(main(["sync", str(root)]), 0)
            self.assertNotIn("NEW_PORT", tmpl.read_text(encoding="utf-8"))

            # --write should append missing vars with safe placeholders
            self.assertEqual(main(["sync", str(root), "--write"]), 0)
            updated = tmpl.read_text(encoding="utf-8")
            self.assertIn("EXISTING_VAR=keep_me", updated)
            self.assertIn("NEW_PORT=8080", updated)
            self.assertIn("NEW_SECRET_TOKEN=your_new_secret_token_here", updated)

            # Subsequent audit should pass cleanly
            self.assertEqual(main(["check", str(root)]), 0)

    def test_codegen_and_sarif_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'import os\nos.environ["API_URL"]\nos.getenv("APP_PORT", "8080")\nos.environ["API_SECRET"]\n',
                encoding="utf-8",
            )
            refs, _, _ = scan_repository(root)
            dotenv_out = generate_env_example(refs)
            self.assertIn("API_SECRET=your_api_secret_here", dotenv_out)

            toml_path = root / "envscope.toml"
            toml_path.write_text(generate_contract_toml(refs), encoding="utf-8")
            rules, _ = load_contract(toml_path)

            py_stub = generate_python_stub(rules)
            compile(py_stub, "env_config.py", "exec")
            self.assertIn("class EnvConfig:", py_stub)

            ts_dts = generate_typescript_dts(rules)
            self.assertIn("interface ProcessEnv", ts_dts)

            # SARIF validation
            (root / ".env.example").write_text("STALE_KEY=1\n", encoding="utf-8")
            report = run_audit(root)
            sarif = json.loads(format_sarif(report))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("envscope", format_text(report))
            self.assertGreater(json.loads(format_json(report))["summary"]["warnings"], 0)




class TestSecretRedactionHardeningAndRealWorldFilters(unittest.TestCase):
    def test_contract_validation_never_leaks_secret_even_without_secret_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_key = "sk-proj-" + "AbCdEf1234567890" * 2
            fake_db_pass = "UltraSecretDbPass987!"
            (root / "envscope.toml").write_text(
                "[vars.API_TOKEN]\n"
                'type = "int"\n'
                "required = true\n"
                "[vars.CUSTOM_ENDPOINT]\n"
                'type = "enum"\n'
                'choices = ["a", "b"]\n'
                "[vars.DATABASE_URL]\n"
                'type = "enum"\n'
                'choices = ["sqlite:///local.db"]\n',
                encoding="utf-8",
            )
            env_file = root / ".env"
            env_file.write_text(
                f"API_TOKEN=not-an-int-secret-val\n"
                f"CUSTOM_ENDPOINT={fake_key}\n"
                f"DATABASE_URL=postgres://admin:{fake_db_pass}@db.internal:5432/app\n",
                encoding="utf-8",
            )
            report = run_audit(root, env_path=env_file)
            rendered_all = format_text(report) + format_json(report) + format_sarif(report)
            self.assertGreaterEqual(report.error_count, 3)
            self.assertNotIn("not-an-int-secret-val", rendered_all)
            self.assertNotIn(fake_key, rendered_all)
            self.assertNotIn(fake_db_pass, rendered_all)
            self.assertIn("[redacted]", rendered_all)

    def test_diff_redacts_embedded_url_credentials_and_known_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            left = root / ".env.staging"
            right = root / ".env.prod"
            left_pw = "StageDbPass_12345"
            right_pw = "ProdDbPass_98765"
            fake_tok = "github_pat_" + "A1b2C3d4E5f6G7h8I9j0K1"
            left.write_text(
                f"DATABASE_URL=postgres://svc:{left_pw}@stage.db:5432/app\n"
                "FEATURE_FLAG=off\n",
                encoding="utf-8",
            )
            right.write_text(
                f"DATABASE_URL=postgres://svc:{right_pw}@prod.db:5432/app\n"
                f"MISC_CONFIG={fake_tok}\n"
                "FEATURE_FLAG=on\n",
                encoding="utf-8",
            )
            diff_res = diff_env_files(left, right, compare_values=True)
            out_txt = format_diff_text(diff_res)
            out_json = format_diff_json(diff_res)
            self.assertNotIn(left_pw, out_txt + out_json)
            self.assertNotIn(right_pw, out_txt + out_json)
            self.assertNotIn(fake_tok, out_txt + out_json)
            self.assertIn("DATABASE_URL: [redacted] -> [redacted]", out_txt)
            self.assertIn("FEATURE_FLAG: off -> on", out_txt)

    def test_template_audit_flags_real_url_credentials_but_allows_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_pw = "Pr0d_Sup3r_S3cr3t!"
            tmpl = root / ".env.example"
            tmpl.write_text(
                "SAFE_DB_URL=postgres://postgres:changeme@localhost:5432/dev\n"
                "LOCAL_DB_URL=postgres://postgres:postgres@localhost:5432/dev\n"
                f"LEAKED_DB_URL=postgres://admin:{real_pw}@prod.db.internal:5432/app\n",
                encoding="utf-8",
            )
            report = run_audit(root)
            sec_findings = [f for f in report.findings if f.rule_id == "SEC001"]
            self.assertEqual([f.variable for f in sec_findings], ["LEAKED_DB_URL"])
            self.assertNotIn(real_pw, format_text(report) + format_json(report))

    def test_exclude_tests_flag_and_contract_setting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('import os\nos.environ["PROD_VAR"]\n', encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text(
                'import os\nos.environ["TEST_ONLY_VAR"]\n', encoding="utf-8"
            )
            (root / "widget.test.ts").write_text(
                "const x = process.env.JS_TEST_VAR;\n", encoding="utf-8"
            )
            refs_all, _, _ = scan_repository(root, exclude_tests=False)
            refs_prod, _, _ = scan_repository(root, exclude_tests=True)
            self.assertEqual({r.name for r in refs_all}, {"PROD_VAR", "TEST_ONLY_VAR", "JS_TEST_VAR"})
            self.assertEqual({r.name for r in refs_prod}, {"PROD_VAR"})

            # Also verify envscope.toml [settings] exclude_tests = true
            (root / ".env.example").write_text("PROD_VAR=ok\n", encoding="utf-8")
            (root / "envscope.toml").write_text("[settings]\nexclude_tests = true\n", encoding="utf-8")
            report = run_audit(root)
            self.assertEqual(report.error_count, 0)
            self.assertEqual(report.warning_count, 0)

    def test_scan_json_format_and_runtime_builtin_filtering(self) -> None:
        import io
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(
                "FROM python:3.12\nENV PYTHONUNBUFFERED=1\nENV UV_LINK_MODE=copy\nENV APP_MODE=prod\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                'import os\nos.getenv("PYTHONSTARTUP")\nos.environ["APP_MODE"]\n',
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["scan", str(root), "--format", "json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(list(data["variables"].keys()), ["APP_MODE"])
            self.assertEqual(data["variable_count"], 1)


if __name__ == "__main__":
    unittest.main()
