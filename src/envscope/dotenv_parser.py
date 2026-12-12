"""Strict, zero-dependency .env file parser with line tracking and hygiene checks."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from envscope.models import EnvEntry, Finding

KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _strip_inline_comment(raw_value: str) -> str:
    """Strip unquoted inline comments preceded by whitespace."""
    for idx, ch in enumerate(raw_value):
        if ch == "#" and idx > 0 and raw_value[idx - 1].isspace():
            return raw_value[:idx].rstrip()
    return raw_value.rstrip()


def parse_dotenv_text(
    text: str, file_path: str
) -> Tuple[List[EnvEntry], List[Finding]]:
    """Parse .env content into EnvEntry items and syntax/hygiene findings."""
    entries: List[EnvEntry] = []
    findings: List[Finding] = []
    seen_keys: dict[str, int] = {}

    lines = text.splitlines()
    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        has_export = False
        work = stripped
        if work.startswith("export ") and "=" in work:
            has_export = True
            work = work[len("export ") :].lstrip()

        if "=" not in work:
            findings.append(
                Finding(
                    rule_id="ENV001",
                    severity="error",
                    message=f"Malformed .env line without '=' assignment.",
                    file_path=file_path,
                    line=line_no,
                    hint="Use KEY=value format or prefix comments with '#'.",
                )
            )
            continue

        key_raw, val_raw = work.split("=", 1)
        key = key_raw.strip()

        if key != key_raw:
            findings.append(
                Finding(
                    rule_id="ENV002",
                    severity="warning",
                    message=f"Whitespace around key '{key}' before '='.",
                    file_path=file_path,
                    line=line_no,
                    variable=key or None,
                    hint="Remove spaces around '=' for POSIX shell compatibility.",
                )
            )

        if not KEY_PATTERN.match(key):
            findings.append(
                Finding(
                    rule_id="ENV003",
                    severity="error",
                    message=f"Invalid environment variable name '{key}'.",
                    file_path=file_path,
                    line=line_no,
                    variable=key or None,
                    hint="Use uppercase letters, digits, and underscores starting with a letter or '_'.",
                )
            )
            continue

        if key in seen_keys:
            findings.append(
                Finding(
                    rule_id="ENV004",
                    severity="warning",
                    message=f"Duplicate key '{key}' (previously defined on line {seen_keys[key]}).",
                    file_path=file_path,
                    line=line_no,
                    variable=key,
                    hint="Remove duplicate key definitions to avoid ambiguous overrides.",
                )
            )
        else:
            seen_keys[key] = line_no

        val_work = val_raw.lstrip()
        is_quoted = False
        if len(val_work) >= 2 and val_work[0] in ("'", '"'):
            quote_char = val_work[0]
            end_idx = val_work.find(quote_char, 1)
            if end_idx != -1:
                value = val_work[1:end_idx]
                is_quoted = True
            else:
                findings.append(
                    Finding(
                        rule_id="ENV005",
                        severity="error",
                        message=f"Unterminated quote for key '{key}'.",
                        file_path=file_path,
                        line=line_no,
                        variable=key,
                        hint=f"Close the {quote_char} quote on line {line_no}.",
                    )
                )
                value = val_work[1:]
        else:
            value = _strip_inline_comment(val_work)
            if " " in value or "\t" in value:
                findings.append(
                    Finding(
                        rule_id="ENV006",
                        severity="warning",
                        message=f"Unquoted value with whitespace for '{key}'.",
                        file_path=file_path,
                        line=line_no,
                        variable=key,
                        hint="Wrap values containing spaces in double or single quotes.",
                    )
                )

        entries.append(
            EnvEntry(
                name=key,
                value=value,
                file_path=file_path,
                line=line_no,
                is_quoted=is_quoted,
                has_export_prefix=has_export,
            )
        )

    return entries, findings


def parse_dotenv_file(path: Path, rel_root: Path | None = None) -> Tuple[List[EnvEntry], List[Finding]]:
    """Read and parse a .env file from disk."""
    display_path = str(path.relative_to(rel_root)) if rel_root else str(path)
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_dotenv_text(text, display_path)
