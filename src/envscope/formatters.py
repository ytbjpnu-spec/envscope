"""Output formatters for envscope: text, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from envscope import __version__
from envscope.models import AuditReport

RULE_CATALOG: Dict[str, str] = {
    "ENV001": "Malformed .env assignment line",
    "ENV002": "Whitespace around .env key before '='",
    "ENV003": "Invalid environment variable name",
    "ENV004": "Duplicate environment variable key",
    "ENV005": "Unterminated quote in .env value",
    "ENV006": "Unquoted .env value containing whitespace",
    "DRF001": "Environment variable used in code but undeclared in template/contract",
    "DRF002": "Declared environment variable not referenced in source code",
    "DRF003": "Template variable missing from target .env file",
    "CTR001": "Required contract variable missing from .env file",
    "CTR002": "Required contract variable has empty value",
    "CTR003": "Environment variable value fails contract type check",
    "CTR004": "Environment variable value not in allowed enum choices",
    "CTR005": "Environment variable value fails contract regex pattern",
    "CTR006": "Numeric environment variable out of contract min/max bounds",
    "SEC001": "Known secret token pattern detected in tracked template",
    "SEC002": "High-entropy literal assigned to sensitive variable in tracked template",
}


def format_text(report: AuditReport) -> str:
    """Format an AuditReport as concise human-readable terminal output."""
    lines: List[str] = [
        f"envscope v{__version__} — audited {report.scanned_files} source/config file(s)",
        f"Code vars: {len(report.unique_code_vars())} | "
        f"Declared vars: {len(report.unique_declared_vars())} | "
        f"Errors: {report.error_count} | Warnings: {report.warning_count}",
    ]

    if not report.findings:
        lines.append("OK: No environment variable drift, contract, or security issues found.")
        return "\n".join(lines)

    lines.append("")
    for f in report.findings:
        sev = f.severity.upper()
        lines.append(f"[{sev}] {f.rule_id} {f.file_path}:{f.line} — {f.message}")
        if f.hint:
            lines.append(f"  hint: {f.hint}")

    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    """Format an AuditReport as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_sarif(report: AuditReport) -> str:
    """Format an AuditReport as SARIF 2.1.0 for GitHub Code Scanning."""
    severity_to_level = {
        "error": "error",
        "warning": "warning",
        "note": "note",
    }

    used_rules = sorted({f.rule_id for f in report.findings})
    rules_meta = [
        {
            "id": rid,
            "shortDescription": {"text": RULE_CATALOG.get(rid, rid)},
        }
        for rid in used_rules
    ]

    results: List[Dict[str, Any]] = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": severity_to_level.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif: Dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "envscope",
                        "version": __version__,
                        "informationUri": "https://github.com/ytbjpnu-spec/envscope",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
