"""Safe environment file diffing with automatic secret value redaction."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from envscope.dotenv_parser import parse_dotenv_file
from envscope.models import ContractRule
from envscope.security import should_redact_value


@dataclass(frozen=True)
class DiffChange:
    """A single variable difference between two .env files."""

    name: str
    status: str  # missing_in_right, extra_in_right, value_changed
    left_value: Optional[str] = None
    right_value: Optional[str] = None
    redacted: bool = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "status": self.status,
            "left_value": self.left_value,
            "right_value": self.right_value,
            "redacted": self.redacted,
        }


@dataclass
class EnvDiffResult:
    """Structured diff between a baseline (left) and target (right) .env file."""

    left_path: str
    right_path: str
    changes: List[DiffChange] = field(default_factory=list)

    @property
    def has_differences(self) -> bool:
        return len(self.changes) > 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "left": self.left_path,
            "right": self.right_path,
            "has_differences": self.has_differences,
            "summary": {
                "missing_in_right": sum(1 for c in self.changes if c.status == "missing_in_right"),
                "extra_in_right": sum(1 for c in self.changes if c.status == "extra_in_right"),
                "value_changed": sum(1 for c in self.changes if c.status == "value_changed"),
            },
            "changes": [c.to_dict() for c in self.changes],
        }


def _is_secret_rule(name: str, rules: Optional[Dict[str, ContractRule]]) -> bool:
    return bool(rules and name in rules and rules[name].secret)


def diff_env_files(
    left: Path,
    right: Path,
    rules: Optional[Dict[str, ContractRule]] = None,
    compare_values: bool = False,
) -> EnvDiffResult:
    """Compare two .env files, redacting any sensitive values automatically."""
    left_entries, _ = parse_dotenv_file(left)
    right_entries, _ = parse_dotenv_file(right)

    left_map = {e.name: e.value for e in left_entries}
    right_map = {e.name: e.value for e in right_entries}
    all_keys = sorted(set(left_map) | set(right_map))

    result = EnvDiffResult(left_path=str(left), right_path=str(right))
    for key in all_keys:
        in_left = key in left_map
        in_right = key in right_map
        rule_secret = _is_secret_rule(key, rules)

        if in_left and not in_right:
            secret = should_redact_value(key, left_map[key], is_secret_rule=rule_secret)
            result.changes.append(
                DiffChange(
                    name=key,
                    status="missing_in_right",
                    left_value="[redacted]" if secret else left_map[key],
                    right_value=None,
                    redacted=secret,
                )
            )
        elif in_right and not in_left:
            secret = should_redact_value(key, right_map[key], is_secret_rule=rule_secret)
            result.changes.append(
                DiffChange(
                    name=key,
                    status="extra_in_right",
                    left_value=None,
                    right_value="[redacted]" if secret else right_map[key],
                    redacted=secret,
                )
            )
        elif compare_values and left_map[key] != right_map[key]:
            secret = should_redact_value(
                key, left_map[key], is_secret_rule=rule_secret
            ) or should_redact_value(key, right_map[key], is_secret_rule=rule_secret)
            result.changes.append(
                DiffChange(
                    name=key,
                    status="value_changed",
                    left_value="[redacted]" if secret else left_map[key],
                    right_value="[redacted]" if secret else right_map[key],
                    redacted=secret,
                )
            )

    return result


def format_diff_text(result: EnvDiffResult) -> str:
    """Format an EnvDiffResult as human-readable text."""
    lines = [f"envscope diff: {result.left_path} -> {result.right_path}"]
    if not result.changes:
        lines.append("OK: No differences found.")
        return "\n".join(lines)

    for ch in result.changes:
        if ch.status == "missing_in_right":
            lines.append(f"  - {ch.name} (missing in {result.right_path})")
        elif ch.status == "extra_in_right":
            lines.append(f"  + {ch.name} (only in {result.right_path})")
        elif ch.status == "value_changed":
            lines.append(f"  ~ {ch.name}: {ch.left_value} -> {ch.right_value}")
    return "\n".join(lines)


def format_diff_json(result: EnvDiffResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
