"""Declarative envscope.toml contract loader (with profiles) and value validator."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from envscope.models import ContractRule, EnvEntry, Finding
from envscope.security import should_redact_value

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.9/3.10 fallback
    tomllib = None

VALID_TYPES = {"str", "int", "float", "bool", "port", "url", "email", "enum"}
BOOL_VALUES = {"true", "false", "1", "0", "yes", "no", "on", "off"}
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _parse_toml_fallback(text: str) -> Dict[str, Any]:
    """Minimal TOML subset parser for Python 3.9/3.10 when tomllib is unavailable."""
    root: Dict[str, Any] = {}
    current = root
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section_path = [p.strip().strip('"').strip("'") for p in line[1:-1].split(".")]
            target = root
            for part in section_path:
                target = target.setdefault(part, {})
            current = target
            continue
        if "=" not in line:
            continue
        key, val_raw = [p.strip() for p in line.split("=", 1)]
        if val_raw.startswith('"') and val_raw.endswith('"'):
            val: Any = val_raw[1:-1]
        elif val_raw.startswith("'") and val_raw.endswith("'"):
            val = val_raw[1:-1]
        elif val_raw.lower() == "true":
            val = True
        elif val_raw.lower() == "false":
            val = False
        elif val_raw.startswith("[") and val_raw.endswith("]"):
            inner = val_raw[1:-1].strip()
            val = [item.strip().strip('"').strip("'") for item in inner.split(",") if item.strip()]
        else:
            try:
                val = int(val_raw)
            except ValueError:
                try:
                    val = float(val_raw)
                except ValueError:
                    val = val_raw
        current[key] = val
    return root


def _build_rule(var_name: str, spec: Dict[str, Any], path: Path) -> ContractRule:
    var_type = str(spec.get("type", "str")).lower()
    if var_type not in VALID_TYPES:
        raise ValueError(
            f"Invalid type '{var_type}' for variable '{var_name}' in {path}. "
            f"Expected one of: {', '.join(sorted(VALID_TYPES))}."
        )
    choices_raw = spec.get("choices", [])
    choices = tuple(str(c) for c in choices_raw) if isinstance(choices_raw, list) else ()
    return ContractRule(
        name=var_name,
        var_type=var_type,
        required=bool(spec.get("required", True)),
        secret=bool(spec.get("secret", False)),
        default=None if spec.get("default") is None else str(spec.get("default")),
        description=str(spec.get("description", "")),
        choices=choices,
        pattern=None if spec.get("pattern") is None else str(spec.get("pattern")),
        min_value=float(spec["min"]) if "min" in spec else None,
        max_value=float(spec["max"]) if "max" in spec else None,
    )


def load_contract(
    path: Path, profile: Optional[str] = None
) -> Tuple[Dict[str, ContractRule], Dict[str, Any]]:
    """Load envscope.toml and return (rules_by_name, settings), applying optional profile overrides."""
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text) if tomllib is not None else _parse_toml_fallback(text)

    settings = data.get("settings", {}) if isinstance(data.get("settings"), dict) else {}
    raw_vars = data.get("vars", {}) if isinstance(data.get("vars"), dict) else {}

    merged_specs: Dict[str, Dict[str, Any]] = {
        k: dict(v) for k, v in raw_vars.items() if isinstance(v, dict)
    }

    if profile:
        profiles = data.get("profiles", {})
        if not isinstance(profiles, dict) or profile not in profiles:
            raise ValueError(f"Profile '{profile}' not found in {path}.")
        profile_table = profiles[profile]
        if isinstance(profile_table, dict):
            for var_name, override in profile_table.items():
                if not isinstance(override, dict):
                    continue
                base = dict(merged_specs.get(var_name, {}))
                base.update(override)
                merged_specs[var_name] = base

    rules: Dict[str, ContractRule] = {
        var_name: _build_rule(var_name, spec, path)
        for var_name, spec in merged_specs.items()
    }
    return rules, settings


def validate_entries_against_contract(
    entries: List[EnvEntry],
    rules: Dict[str, ContractRule],
    env_file_label: str,
) -> List[Finding]:
    """Validate parsed .env entries against ContractRule definitions."""
    findings: List[Finding] = []
    entry_map = {e.name: e for e in entries}

    for name, rule in sorted(rules.items()):
        entry = entry_map.get(name)
        if entry is None:
            if rule.required and rule.default is None:
                findings.append(
                    Finding(
                        rule_id="CTR001",
                        severity="error",
                        message=f"Required variable '{name}' is missing from {env_file_label}.",
                        file_path=env_file_label,
                        line=1,
                        variable=name,
                        hint=rule.description or f"Add {name}=... to {env_file_label}.",
                    )
                )
            continue

        val = entry.value
        if val == "" and rule.required:
            findings.append(
                Finding(
                    rule_id="CTR002",
                    severity="error",
                    message=f"Required variable '{name}' is empty.",
                    file_path=entry.file_path,
                    line=entry.line,
                    variable=name,
                    hint="Provide a non-empty value or mark required = false in envscope.toml.",
                )
            )
            continue

        if val == "":
            continue

        display_val = "[redacted]" if should_redact_value(name, val, is_secret_rule=rule.secret) else repr(val)

        if rule.var_type == "int":
            try:
                num = int(val)
            except ValueError:
                findings.append(
                    Finding(
                        rule_id="CTR003",
                        severity="error",
                        message=f"Variable '{name}' expects type 'int', got {display_val}.",
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=name,
                    )
                )
                continue
            _check_bounds(num, rule, entry, findings)

        elif rule.var_type == "float":
            try:
                num_f = float(val)
            except ValueError:
                findings.append(
                    Finding(
                        rule_id="CTR003",
                        severity="error",
                        message=f"Variable '{name}' expects type 'float', got {display_val}.",
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=name,
                    )
                )
                continue
            _check_bounds(num_f, rule, entry, findings)

        elif rule.var_type == "port":
            try:
                port_num = int(val)
                if not (1 <= port_num <= 65535):
                    raise ValueError
            except ValueError:
                findings.append(
                    Finding(
                        rule_id="CTR003",
                        severity="error",
                        message=f"Variable '{name}' expects valid TCP/UDP port (1-65535), got {display_val}.",
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=name,
                    )
                )

        elif rule.var_type == "bool":
            if val.lower() not in BOOL_VALUES:
                findings.append(
                    Finding(
                        rule_id="CTR003",
                        severity="error",
                        message=f"Variable '{name}' expects type 'bool' (true/false/1/0), got {display_val}.",
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=name,
                    )
                )

        elif rule.var_type == "url":
            parsed = urlparse(val)
            if not (parsed.scheme and parsed.netloc):
                findings.append(
                    Finding(
                        rule_id="CTR003",
                        severity="error",
                        message=f"Variable '{name}' expects a valid URL with scheme and host, got {display_val}.",
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=name,
                    )
                )

        elif rule.var_type == "email":
            if not EMAIL_PATTERN.match(val):
                findings.append(
                    Finding(
                        rule_id="CTR003",
                        severity="error",
                        message=f"Variable '{name}' expects a valid email address, got {display_val}.",
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=name,
                    )
                )

        elif rule.var_type == "enum":
            if rule.choices and val not in rule.choices:
                findings.append(
                    Finding(
                        rule_id="CTR004",
                        severity="error",
                        message=(
                            f"Variable '{name}' value {display_val} not in allowed choices "
                            f"{list(rule.choices)}."
                        ),
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=name,
                    )
                )

        if rule.pattern and not re.search(rule.pattern, val):
            findings.append(
                Finding(
                    rule_id="CTR005",
                    severity="error",
                    message=f"Variable '{name}' does not match required pattern '{rule.pattern}'.",
                    file_path=entry.file_path,
                    line=entry.line,
                    variable=name,
                )
            )

    return findings


def _check_bounds(
    num: float, rule: ContractRule, entry: EnvEntry, findings: List[Finding]
) -> None:
    if rule.min_value is not None and num < rule.min_value:
        findings.append(
            Finding(
                rule_id="CTR006",
                severity="error",
                message=f"Variable '{rule.name}' is below minimum allowed value ({rule.min_value}).",
                file_path=entry.file_path,
                line=entry.line,
                variable=rule.name,
            )
        )
    if rule.max_value is not None and num > rule.max_value:
        findings.append(
            Finding(
                rule_id="CTR006",
                severity="error",
                message=f"Variable '{rule.name}' exceeds maximum allowed value ({rule.max_value}).",
                file_path=entry.file_path,
                line=entry.line,
                variable=rule.name,
            )
        )
