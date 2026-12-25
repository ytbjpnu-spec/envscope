"""Core cross-source drift and audit engine for envscope."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Set

from envscope.code_scanner import IGNORED_BUILTIN_VARS, extract_inline_ignores, scan_repository
from envscope.contract import load_contract, validate_entries_against_contract
from envscope.dotenv_parser import parse_dotenv_file
from envscope.models import AuditReport, ContractRule, EnvEntry, Finding
from envscope.security import audit_template_secrets

DEFAULT_TEMPLATE_CANDIDATES = (
    ".env.example",
    ".env-example",
    ".env.template",
    ".env.sample",
    ".env.default",
    ".env.prod.default",
    ".env.production.example",
    ".env.prod.example",
    ".env.local.example",
    ".env.development.example",
    ".env.dev.example",
    ".sample.env",
    ".example.env",
    ".template.env",
    ".envrc.example",
    ".env.schema",
)
SIBLING_ENV_TEMPLATES = (
    ".env.production.example",
    ".env.prod.example",
    ".env.local.example",
    ".env.development.example",
    ".env.dev.example",
    ".env.prod.default",
)
DEFAULT_CONTRACT_NAME = "envscope.toml"


def _find_first_existing(root: Path, candidates: tuple[str, ...]) -> Optional[Path]:
    for name in candidates:
        p = root / name
        if p.is_file():
            return p
    # Fallback for named template files such as stack.env.example / shared.env.example (ENV-065, ENV-115)
    for pattern in ("*.env.example", "*.env.template", "*.env.sample", "*.env.default"):
        matches = sorted(p for p in root.glob(pattern) if p.is_file())
        if matches:
            return matches[0]
    return None


def _is_suppressed(
    finding: Finding, ignores_by_file: Dict[str, Dict[int, Set[str]]]
) -> bool:
    file_ignores = ignores_by_file.get(finding.file_path)
    if not file_ignores:
        return False
    line_rules = file_ignores.get(finding.line)
    if line_rules is None:
        return False
    # Empty set means wildcard ignore (`# envscope: ignore`)
    return len(line_rules) == 0 or finding.rule_id.upper() in line_rules


def run_audit(
    root: Path,
    template_path: Optional[Path] = None,
    env_path: Optional[Path] = None,
    contract_path: Optional[Path] = None,
    profile: Optional[str] = None,
    ignore_dirs: Optional[Set[str]] = None,
    ignore_vars: Optional[Set[str]] = None,
    include_builtins: bool = False,
    exclude_tests: bool = False,
    exclude_ci: bool = False,
) -> AuditReport:
    """Run a full cross-source environment variable audit on a repository."""
    root = root.resolve()
    report = AuditReport(root=str(root))

    # 1. Load optional envscope.toml contract (with optional profile)
    effective_contract = contract_path or (
        root / DEFAULT_CONTRACT_NAME if (root / DEFAULT_CONTRACT_NAME).is_file() else None
    )
    if effective_contract:
        effective_contract = effective_contract.resolve()
    rules: Dict[str, ContractRule] = {}
    ignored_vars_set: Set[str] = set(ignore_vars or ())
    extra_ignore_dirs: Set[str] = set(ignore_dirs or ())

    if effective_contract and effective_contract.is_file():
        rules, settings = load_contract(effective_contract, profile=profile)
        cfg_ignore_vars = settings.get("ignore_vars", [])
        if isinstance(cfg_ignore_vars, list):
            ignored_vars_set.update(str(v) for v in cfg_ignore_vars)
        cfg_ignore_dirs = settings.get("ignore_dirs", [])
        if isinstance(cfg_ignore_dirs, list):
            extra_ignore_dirs.update(str(d) for d in cfg_ignore_dirs)
        if settings.get("exclude_tests") is True:
            exclude_tests = True
        if settings.get("exclude_ci") is True:
            exclude_ci = True
    elif profile:
        raise ValueError(
            f"Profile '{profile}' was requested, but no envscope.toml contract was found."
        )

    # Resolve explicit paths relative to the caller, not the repository root.
    effective_template = template_path.resolve() if template_path else _find_first_existing(root, DEFAULT_TEMPLATE_CANDIDATES)
    template_entries: List[EnvEntry] = []
    parse_findings: List[Finding] = []
    if effective_template:
        if not effective_template.is_file():
            raise ValueError("Specified template file does not exist.")
        template_entries, parse_findings = parse_dotenv_file(effective_template, rel_root=root, include_commented_templates=True)
    declared_names: Set[str] = {e.name for e in template_entries} | set(rules.keys())
    # Merge sibling environment-specific example templates (e.g. .env.production.example) into declared_names (ENV-143)
    if template_path is None and effective_template:
        for sibling_name in SIBLING_ENV_TEMPLATES:
            sibling_path = (root / sibling_name).resolve()
            if sibling_path.is_file() and sibling_path != effective_template:
                sib_entries, _ = parse_dotenv_file(sibling_path, rel_root=root, include_commented_templates=True)
                declared_names.update(e.name for e in sib_entries)

    # 2. Scan repository source & infra files
    code_refs, scanned_files, ignores_by_file = scan_repository(
        root,
        ignore_dirs=extra_ignore_dirs,
        include_builtins=include_builtins,
        exclude_tests=exclude_tests,
        exclude_ci=exclude_ci,
        declared_vars=declared_names,
    )
    code_refs = [r for r in code_refs if r.name not in ignored_vars_set]
    report.code_references = code_refs
    report.scanned_files = scanned_files

    raw_findings: List[Finding] = []

    # 3. Parse template file (.env.example / .env.template / .env.sample)
    if effective_template and effective_template.is_file():
        tmpl_rel = (
            str(effective_template.relative_to(root))
            if effective_template.is_relative_to(root)
            else str(effective_template)
        )
        tmpl_text = effective_template.read_text(encoding="utf-8", errors="replace")
        tmpl_ignores = extract_inline_ignores(tmpl_text)
        if tmpl_ignores:
            ignores_by_file[tmpl_rel] = tmpl_ignores

        report.declared_entries = template_entries
        raw_findings.extend(parse_findings)
        raw_findings.extend(audit_template_secrets(template_entries, rules))

    # 4. Cross-source drift checks (Code <-> Template / Contract)
    code_var_map: Dict[str, List] = {}
    for ref in code_refs:
        code_var_map.setdefault(ref.name, []).append(ref)

    if effective_template or rules:
        for var_name, refs in sorted(code_var_map.items()):
            if var_name not in declared_names:
                if all(r.is_static_declaration for r in refs):
                    continue
                if any(r.source_kind == "docker_env_inject" for r in refs):
                    continue
                has_static_decl = any(r.is_static_declaration for r in refs)
                first_ref = next((r for r in refs if not r.is_static_declaration), refs[0])
                all_have_defaults = has_static_decl or all(r.has_default for r in refs)
                severity = "warning" if all_have_defaults else "error"
                raw_findings.append(
                    Finding(
                        rule_id="DRF001",
                        severity=severity,
                        message=(
                            f"Environment variable '{var_name}' is referenced in code "
                            f"({first_ref.file_path}:{first_ref.line}) but not declared in "
                            f"template or contract."
                        ),
                        file_path=first_ref.file_path,
                        line=first_ref.line,
                        variable=var_name,
                        hint=f"Declare '{var_name}' in .env.example or envscope.toml (or add to ignore_vars).",
                    )
                )

        for entry in template_entries:
            if entry.name in ignored_vars_set or entry.name in IGNORED_BUILTIN_VARS or entry.is_commented:
                continue
            if entry.name not in code_var_map:
                raw_findings.append(
                    Finding(
                        rule_id="DRF002",
                        severity="warning",
                        message=(
                            f"Declared variable '{entry.name}' in {entry.file_path} "
                            f"is not referenced in scanned source files."
                        ),
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=entry.name,
                        hint="Remove stale config keys or add intentionally external keys to ignore_vars.",
                    )
                )

    # 5. Validate live .env file if provided
    effective_env = env_path.resolve() if env_path else None
    if effective_env and not effective_env.is_file():
        raise ValueError("Specified environment file does not exist.")
    if effective_env and effective_env.is_file():
        env_rel = (
            str(effective_env.relative_to(root))
            if effective_env.is_relative_to(root)
            else str(effective_env)
        )
        env_text = effective_env.read_text(encoding="utf-8", errors="replace")
        env_ignores = extract_inline_ignores(env_text)
        if env_ignores:
            ignores_by_file[env_rel] = env_ignores

        env_entries, env_parse_findings = parse_dotenv_file(effective_env, rel_root=root)
        raw_findings.extend(env_parse_findings)

        if rules:
            raw_findings.extend(
                validate_entries_against_contract(env_entries, rules, env_rel)
            )
        elif template_entries:
            env_names = {e.name for e in env_entries}
            for tmpl_entry in template_entries:
                if tmpl_entry.is_commented:
                    continue
                if tmpl_entry.name not in env_names:
                    raw_findings.append(
                        Finding(
                            rule_id="DRF003",
                            severity="error",
                            message=(
                                f"Variable '{tmpl_entry.name}' declared in {tmpl_entry.file_path} "
                                f"is missing from {env_rel}."
                            ),
                            file_path=env_rel,
                            line=1,
                            variable=tmpl_entry.name,
                            hint=f"Add '{tmpl_entry.name}' to {env_rel}.",
                        )
                    )

    # 6. Apply inline suppressions (`# envscope: ignore ...`)
    report.findings = [f for f in raw_findings if not _is_suppressed(f, ignores_by_file)]
    return report
