"""Command-line interface for envscope."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from envscope import __version__
from envscope.analyzer import DEFAULT_TEMPLATE_CANDIDATES, run_audit
from envscope.code_scanner import scan_repository
from envscope.codegen import (
    generate_contract_toml,
    generate_env_example,
    generate_python_stub,
    generate_typescript_dts,
)
from envscope.contract import load_contract
from envscope.diff import diff_env_files, format_diff_json, format_diff_text
from envscope.dotenv_parser import parse_dotenv_file
from envscope.formatters import format_json, format_sarif, format_text
from envscope.models import ContractRule
from envscope.security import is_sensitive_var_name, should_redact_value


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
    p_check.add_argument("--profile", default=None, help="Contract profile name (e.g., production, development)")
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
    p_check.add_argument(
        "--exclude-tests",
        action="store_true",
        help="Skip test directories and test files when scanning source code",
    )

    p_check.add_argument("--exclude-ci", action="store_true", help="Skip GitHub Actions workflow files")

    # scan command
    p_scan = sub.add_parser("scan", help="List all environment variables referenced in source/config files.")
    p_scan.add_argument("path", nargs="?", default=".", help="Repository root directory (default: .)")
    p_scan.add_argument("--include-builtins", action="store_true", help="Include OS/CI built-in variables")
    p_scan.add_argument("--exclude-tests", action="store_true", help="Skip test directories and test files")
    p_scan.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text)")

    p_scan.add_argument("--exclude-ci", action="store_true", help="Skip GitHub Actions workflow files")

    # diff command
    p_diff = sub.add_parser("diff", help="Compare two .env files with automatic secret redaction.")
    p_diff.add_argument("left", type=Path, help="Baseline .env file (e.g., .env.example)")
    p_diff.add_argument("right", type=Path, help="Target .env file (e.g., .env)")
    p_diff.add_argument("--values", action="store_true", help="Also compare values for shared keys")
    p_diff.add_argument("--contract", type=Path, default=None, help="Optional envscope.toml for secret metadata")
    p_diff.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_diff.add_argument("--exit-code", action="store_true", help="Exit 1 when differences are found")

    # sync command
    p_sync = sub.add_parser("sync", help="Append missing code-referenced variables to .env.example.")
    p_sync.add_argument("path", nargs="?", default=".", help="Repository root directory (default: .)")
    p_sync.add_argument("--template", type=Path, default=None, help="Target template file (default: .env.example)")
    p_sync.add_argument("--write", action="store_true", help="Write changes to the template file (dry-run by default)")
    p_sync.add_argument("--exclude-tests", action="store_true", help="Skip test directories and test files")

    p_sync.add_argument("--exclude-ci", action="store_true", help="Skip GitHub Actions workflow files")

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
    p_init.add_argument("--exclude-tests", action="store_true", help="Skip test directories and test files")

    p_init.add_argument("--exclude-ci", action="store_true", help="Skip GitHub Actions workflow files")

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
    p_gen.add_argument("--profile", default=None, help="Optional contract profile")
    p_gen.add_argument("--output", "-o", type=Path, default=None, help="Write output to file instead of stdout")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    try:
        return _run(argv)
    except BrokenPipeError:
        try:
            sys.stdout.flush()
        except BrokenPipeError:
            pass
        return 0


def _run(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "diff":
        if not args.left.is_file() or not args.right.is_file():
            print("Error: both left and right .env files must exist.", file=sys.stderr)
            return 2
        rules = None
        if args.contract and args.contract.is_file():
            rules, _ = load_contract(args.contract)
        result = diff_env_files(
            args.left, args.right, rules=rules, compare_values=args.values
        )
        print(format_diff_json(result) if args.format == "json" else format_diff_text(result))
        if args.exit_code and result.has_differences:
            return 1
        return 0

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
                profile=args.profile,
                include_builtins=args.include_builtins,
                exclude_tests=args.exclude_tests,
                exclude_ci=args.exclude_ci,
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
        refs, scanned, _ = scan_repository(
            root,
            include_builtins=args.include_builtins,
            exclude_tests=args.exclude_tests,
            exclude_ci=args.exclude_ci,
        )
        unique_names = sorted({r.name for r in refs})
        if args.format == "json":
            grouped = {}
            for name in unique_names:
                grouped[name] = [
                    {
                        "file": r.file_path,
                        "line": r.line,
                        "source_kind": r.source_kind,
                        "has_default": r.has_default,
                    }
                    for r in refs
                    if r.name == name
                ]
            payload = {
                "root": str(root),
                "scanned_files": scanned,
                "variable_count": len(unique_names),
                "variables": grouped,
            }
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0
        print(f"Scanned {scanned} file(s); found {len(unique_names)} unique variable(s):")
        for name in unique_names:
            locs = [f"{r.file_path}:{r.line}" for r in refs if r.name == name]
            print(f"  {name}  ({', '.join(locs[:3])}{' ...' if len(locs) > 3 else ''})")
        return 0

    if args.command == "sync":
        refs, _, _ = scan_repository(root, exclude_tests=args.exclude_tests, exclude_ci=args.exclude_ci)
        target = args.template
        if target is None:
            for cand in DEFAULT_TEMPLATE_CANDIDATES:
                if (root / cand).is_file():
                    target = root / cand
                    break
            if target is None:
                target = root / ".env.example"

        existing_names = set()
        existing_text = ""
        if target.is_file():
            entries, _ = parse_dotenv_file(target, rel_root=root)
            existing_names = {e.name for e in entries}
            existing_text = target.read_text(encoding="utf-8")

        missing_refs = [r for r in refs if r.name not in existing_names]
        by_name = {}
        for r in missing_refs:
            by_name.setdefault(r.name, r)

        if not by_name:
            print(f"OK: {target.name} is already in sync with source code.")
            return 0

        addition_lines = ["", "# Added by envscope sync"]
        for name in sorted(by_name):
            ref = by_name[name]
            if is_sensitive_var_name(name) or (ref.default_value is not None and should_redact_value(name, ref.default_value)):
                val = f"your_{name.lower()}_here"
            elif ref.default_value is not None and "\n" not in ref.default_value and "\r" not in ref.default_value:
                val = ref.default_value
            else:
                val = ""
            addition_lines.append(f"{name}={val}")

        block = "\n".join(addition_lines) + "\n"
        if args.write:
            new_text = existing_text.rstrip() + "\n" + block if existing_text.strip() else block.lstrip()
            target.write_text(new_text, encoding="utf-8")
            print(f"Updated {target} with {len(by_name)} missing variable(s).")
        else:
            print(f"Dry-run: would append {len(by_name)} variable(s) to {target}:")
            sys.stdout.write(block)
        return 0

    if args.command == "init":
        refs, _, _ = scan_repository(root, exclude_tests=args.exclude_tests, exclude_ci=args.exclude_ci)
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
            rules, _ = load_contract(contract_file, profile=args.profile)
        else:
            refs, _, _ = scan_repository(root)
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
