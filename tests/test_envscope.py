"""Comprehensive test suite for envscope."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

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
        DUP_KEY=1
        DUP_KEY=2
        UNQUOTED=hello world
        BROKEN_QUOTE="unterminated
        """
        entries, findings = parse_dotenv_text(text, ".env.example")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("ENV001", rule_ids)
        self.assertIn("ENV003", rule_ids)
        self.assertIn("ENV004", rule_ids)
        self.assertIn("ENV005", rule_ids)
        self.assertIn("ENV006", rule_ids)
        self.assertGreaterEqual(len(entries), 3)


class TestCodeScanner(unittest.TestCase):
    def test_python_ast_extraction(self) -> None:
        src = """
import os
from os import environ

db = os.environ["DATABASE_URL"]
port = os.getenv("APP_PORT", "8000")
flag = os.environ.get("ENABLE_CACHE", default="false")
secret = environ["JWT_SECRET"]
"""
        refs = scan_python_source(src, "app.py")
        by_name = {r.name: r for r in refs}
        self.assertEqual(set(by_name), {"DATABASE_URL", "APP_PORT", "ENABLE_CACHE", "JWT_SECRET"})
        self.assertFalse(by_name["DATABASE_URL"].has_default)
        self.assertTrue(by_name["APP_PORT"].has_default)
        self.assertEqual(by_name["APP_PORT"].default_value, "8000")
        self.assertTrue(by_name["ENABLE_CACHE"].has_default)

    def test_multilanguage_repository_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('import os\nx = os.environ["PY_VAR"]\n', encoding="utf-8")
            (root / "web.ts").write_text("const a = process.env.TS_API_URL;\n", encoding="utf-8")
            (root / "main.go").write_text('package main\nvar x = os.Getenv("GO_SECRET")\n', encoding="utf-8")
            (root / "lib.rs").write_text('let v = std::env::var("RUST_TOKEN");\n', encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.12\nENV DOCKER_MODE=prod\n", encoding="utf-8")
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text("run: echo ${{ secrets.DEPLOY_KEY }}\n", encoding="utf-8")

            refs, count = scan_repository(root)
            names = {r.name for r in refs}
            self.assertEqual(count, 6)
            self.assertEqual(
                names,
                {"PY_VAR", "TS_API_URL", "GO_SECRET", "RUST_TOKEN", "DOCKER_MODE", "DEPLOY_KEY"},
            )


class TestSecurityAudit(unittest.TestCase):
    def test_detects_real_secret_without_leaking_value(self) -> None:
        fake_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        entries, _ = parse_dotenv_text(
            f"OPENAI_API_KEY={fake_key}\nSTRIPE_KEY=your_stripe_key_here\n",
            ".env.example",
        )
        findings = audit_template_secrets(entries)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SEC001")
        # Security invariant: never echo raw secret value in diagnostic output
        self.assertNotIn(fake_key, findings[0].message)

    def test_high_entropy_sensitive_var(self) -> None:
        secret_val = "a9F4k2Lm8Pq3Xz7Vw1Bn6Rt0Yc5Hj2"
        entries, _ = parse_dotenv_text(f"JWT_SECRET={secret_val}\n", ".env.example")
        findings = audit_template_secrets(entries)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SEC002")
        self.assertNotIn(secret_val, findings[0].message)


class TestContractAndAnalyzer(unittest.TestCase):
    def test_contract_validation_and_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'import os\n'
                'os.environ["DATABASE_URL"]\n'
                'os.environ["PORT"]\n'
                'os.environ["UNDECLARED_KEY"]\n',
                encoding="utf-8",
            )
            (root / ".env.example").write_text(
                "DATABASE_URL=https://db.example.com\n"
                "PORT=8080\n"
                "STALE_DEAD_VAR=unused\n",
                encoding="utf-8",
            )
            (root / "envscope.toml").write_text(
                """
[vars.DATABASE_URL]
type = "url"
required = true

[vars.PORT]
type = "port"
required = true

[vars.LOG_LEVEL]
type = "enum"
choices = ["debug", "info", "warn", "error"]
required = true
""",
                encoding="utf-8",
            )
            (root / ".env").write_text(
                "DATABASE_URL=not-a-url\n"
                "PORT=99999\n"
                "LOG_LEVEL=verbose\n",
                encoding="utf-8",
            )

            report = run_audit(root=root, env_path=root / ".env")
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("DRF001", rule_ids)  # UNDECLARED_KEY
            self.assertIn("DRF002", rule_ids)  # STALE_DEAD_VAR
            self.assertIn("CTR003", rule_ids)  # DATABASE_URL & PORT
            self.assertIn("CTR004", rule_ids)  # LOG_LEVEL

            # Verify formatters produce valid outputs
            text_out = format_text(report)
            self.assertIn("DRF001", text_out)
            json_data = json.loads(format_json(report))
            self.assertGreater(json_data["summary"]["errors"], 0)
            sarif_data = json.loads(format_sarif(report))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertGreater(len(sarif_data["runs"][0]["results"]), 0)

    def test_codegen_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                'import os\nos.environ["API_URL"]\nos.getenv("APP_PORT", "8080")\nos.environ["API_SECRET"]\n',
                encoding="utf-8",
            )
            refs, _ = scan_repository(root)
            dotenv_out = generate_env_example(refs)
            self.assertIn("API_SECRET=your_api_secret_here", dotenv_out)
            self.assertIn("APP_PORT=8080", dotenv_out)

            toml_out = generate_contract_toml(refs)
            toml_path = root / "envscope.toml"
            toml_path.write_text(toml_out, encoding="utf-8")
            rules, _ = load_contract(toml_path)
            self.assertEqual(rules["APP_PORT"].var_type, "port")
            self.assertEqual(rules["API_URL"].var_type, "url")
            self.assertTrue(rules["API_SECRET"].secret)

            py_stub = generate_python_stub(rules)
            compile(py_stub, "env_config.py", "exec")  # Must be valid Python syntax
            self.assertIn("class EnvConfig:", py_stub)

            ts_dts = generate_typescript_dts(rules)
            self.assertIn("interface ProcessEnv", ts_dts)
            self.assertIn("API_URL: string;", ts_dts)

    def test_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('import os\nos.environ["APP_URL"]\n', encoding="utf-8")
            (root / ".env.example").write_text("APP_URL=https://example.com\n", encoding="utf-8")

            exit_ok = main(["check", str(root)])
            self.assertEqual(exit_ok, 0)

            (root / "app.py").write_text('import os\nos.environ["MISSING_VAR"]\n', encoding="utf-8")
            exit_fail = main(["check", str(root), "--format", "sarif"])
            self.assertEqual(exit_fail, 1)


if __name__ == "__main__":
    unittest.main()
