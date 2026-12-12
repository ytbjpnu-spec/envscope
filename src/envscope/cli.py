"""Command-line interface for envscope."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from envscope import __version__
from envscope.analyzer import run_audit
from envscope.code_scanner import scan_repository
from envscope.codegen import (
    generate_contract_toml,
    generate_env_example,
    generate_python_stub,
    generate_typescript_dts,
)
from envscope.contract import load_contract
from envscope.formatters import format_json, format_sarif, format_text
from envscope.models import ContractRule
from envscope.security import is_sensitive_var_name


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envscope",
        description="Zero-dependency cross-language environment variable contract & drift auditor.",
    )
    parser.add_argument("--version", action="version", version=f"envscope {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # check command
    p_check = sub.add_parser("check", help="Audit code-to-config drift, .env contract, and secrets.")
    p_check.add_argument("path", nargs="?", default=".", help="Repository root directory (default: .)")
    p_check.add_argument("--template", type=Path, default=None, help="Path to .env.example template")
    p_check.add_argument("--env", dest="env_file", type=Path, default=None, help="Path to .env file to validate")
    p_check.add_argument("--contract", type=Path, default=None, help="Path to envscope.toml contract")
    p_check.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text)",
    )
    p_check.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on warnings as well as errors",
    )
    p_check.add_argument(
        "--include-builtins",
        action="store_true",
        help="Include common OS/CI built-in variables like PATH and CI",
    )

    # scan command
    p_scan = sub.add_parser("scan", help="List all environment variables referenced in source/config files.")
    p_scan.add_argument("path", nargs="?", default=".", help="Repository root directory (default: .)")
    p_scan.add_argument("--include-builtins", action="store_true", help="Include OS/CI built-in variables")

    # init command
    p_init = sub.add_parser("init", help="Generate starter envscope.toml or .env.example from code.")
    p_init.add_argument("path", nargs="?", default=".", help="Repository root directory (default: .)")
    p_init.add_argument(
        "--target",
        choices=("contract", "dotenv"),
        default="contract",
        help="Generate 'contract' (envscope.toml) or 'dotenv' (.env.example)",
    )
    p_init.add_argument("--output", "-o", type=Path, default=None, help="Write output to file instead of stdout")

    # codegen command
    p_gen = sub.add_parser("codegen", help="Generate typed Python or TypeScript config stubs.")
    p_gen.add_argument("path", nargs="?", default=".", help="Repository root directory (default: .)")
    p_gen.add_argument(
        "--lang",
        choices=("python", "typescript"),
        required=True,
        help="Target language for typed config stub",
    )
    p_gen.add_argument("--contract", type=Path, default=None, help="Path to envscope.toml")
    p_gen.add_argument("--output", "-o", type=Path, default=None, help="Write output to file instead of stdout")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    root = Path(args.path).resolve()

    if not root.exists():
        print(f"Error: path does not exist: {root}", file=sys.stderr)
        return 2

    if args.command == "check":
        try:
            report = run_audit(
                root=root,
                template_path=args.template,
                env_path=args.env_file,
                contract_path=args.contract,
                include_builtins=args.include_builtins,
            )
        except ValueError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            print(format_json(report))
        elif args.format == "sarif":
            print(format_sarif(report))
        else:
            print(format_text(report))

        if report.error_count > 0:
            return 1
        if args.strict and report.warning_count > 0:
            return 1
        return 0

    if args.command == "scan":
        refs, scanned = scan_repository(root, include_builtins=args.include_builtins)
        unique_names = sorted({r.name for r in refs})
        print(f"Scanned {scanned} file(s); found {len(unique_names)} unique variable(s):")
        for name in unique_names:
            locs = [f"{r.file_path}:{r.line}" for r in refs if r.name == name]
            print(f"  {name}  ({', '.join(locs[:3])}{' ...' if len(locs) > 3 else ''})")
        return 0

    if args.command == "init":
        refs, _ = scan_repository(root)
        content = (
            generate_contract_toml(refs)
            if args.target == "contract"
            else generate_env_example(refs)
        )
        if args.output:
            args.output.write_text(content, encoding="utf-8")
            print(f"Wrote {args.output}")
        else:
            sys.stdout.write(content)
        return 0

    if args.command == "codegen":
        contract_file = args.contract or (root / "envscope.toml")
        if contract_file.is_file():
            rules, _ = load_contract(contract_file)
        else:
            refs, _ = scan_repository(root)
            rules = {}
            for ref in refs:
                if ref.name not in rules:
                    rules[ref.name] = ContractRule(
                        name=ref.name,
                        required=not ref.has_default,
                        secret=is_sensitive_var_name(ref.name),
                    )
        content = (
            generate_python_stub(rules)
            if args.lang == "python"
            else generate_typescript_dts(rules)
        )
        if args.output:
            args.output.write_text(content, encoding="utf-8")
            print(f"Wrote {args.output}")
        else:
            sys.stdout.write(content)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
