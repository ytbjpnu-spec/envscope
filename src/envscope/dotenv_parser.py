"""Strict, zero-dependency .env file parser with line tracking, multiline values, and hygiene checks."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from envscope.models import EnvEntry, Finding

KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
COMMENTED_TEMPLATE_PATTERN = re.compile(r"^#\s*(?:(export)\s+)?([A-Z][A-Z0-9_]{1,})=(.*)$")


def _strip_inline_comment(raw_value: str) -> str:
    """Strip unquoted inline comments preceded by whitespace."""
    # Handle empty value followed by inline comment like `KEY= # comment` (ENV-118)
    if raw_value[:1].isspace() and raw_value.lstrip().startswith("#"):
        return ""
    trimmed = raw_value.lstrip()
    for idx, ch in enumerate(trimmed):
        if ch == "#" and idx > 0 and trimmed[idx - 1].isspace():
            return trimmed[:idx].rstrip()
    return trimmed.rstrip()


def _find_closing_quote(text: str, quote_char: str, start: int) -> int:
    """Find the first unescaped closing quote_char starting at `start`."""
    idx = start
    while idx < len(text):
        ch = text[idx]
        if ch == "\\" and quote_char == '"' and idx + 1 < len(text):
            idx += 2
            continue
        if ch == quote_char:
            return idx
        idx += 1
    return -1


def parse_dotenv_text(
    text: str, file_path: str, include_commented_templates: bool = False
) -> Tuple[List[EnvEntry], List[Finding]]:
    """Parse .env content (including multiline quoted values) into EnvEntry items and findings."""
    entries: List[EnvEntry] = []
    findings: List[Finding] = []
    seen_keys: dict[str, int] = {}
    seen_commented_keys: set[str] = set()

    lines = text.splitlines()
    idx = 0
    total = len(lines)

    while idx < total:
        line_no = idx + 1
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped:
            idx += 1
            continue
        if stripped.startswith("#"):
            if include_commented_templates:
                cm = COMMENTED_TEMPLATE_PATTERN.match(stripped)
                if cm:
                    c_export = bool(cm.group(1))
                    c_key = cm.group(2)
                    c_raw = cm.group(3).lstrip()
                    c_quoted = False
                    if len(c_raw) >= 2 and c_raw[0] in ("'", '"'):
                        q = c_raw[0]
                        end_q = _find_closing_quote(c_raw, q, 1)
                        if end_q != -1:
                            c_val = c_raw[1:end_q]
                            if q == '"':
                                c_val = c_val.replace('\\"', '"')
                            c_quoted = True
                        else:
                            c_val = _strip_inline_comment(c_raw)
                    else:
                        c_val = _strip_inline_comment(cm.group(3))
                    if c_key not in seen_keys and c_key not in seen_commented_keys and not re.search(r"\$\{[^}]+\}", c_val):
                        seen_commented_keys.add(c_key)
                        entries.append(
                            EnvEntry(
                                name=c_key,
                                value=c_val,
                                file_path=file_path,
                                line=line_no,
                                is_quoted=c_quoted,
                                has_export_prefix=c_export,
                                is_commented=True,
                            )
                        )
            idx += 1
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
                    message="Malformed .env line without '=' assignment.",
                    file_path=file_path,
                    line=line_no,
                    hint="Use KEY=value format or prefix comments with '#'.",
                )
            )
            idx += 1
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
            idx += 1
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
            if key in seen_commented_keys:
                entries = [e for e in entries if not (e.is_commented and e.name == key)]

        val_work = val_raw.lstrip()
        is_quoted = False
        if len(val_work) >= 1 and val_work[0] in ("'", '"'):
            quote_char = val_work[0]
            end_idx = _find_closing_quote(val_work, quote_char, 1)
            if end_idx != -1:
                value = val_work[1:end_idx]
                if quote_char == '"':
                    value = value.replace('\\"', '"')
                is_quoted = True
                idx += 1
            else:
                # Attempt to read multiline quoted value across subsequent lines
                buf = [val_work[1:]]
                scan_idx = idx + 1
                closed = False
                while scan_idx < total:
                    next_line = lines[scan_idx]
                    close_pos = _find_closing_quote(next_line, quote_char, 0)
                    if close_pos != -1:
                        buf.append(next_line[:close_pos])
                        closed = True
                        scan_idx += 1
                        break
                    buf.append(next_line)
                    scan_idx += 1

                if closed:
                    value = "\n".join(buf)
                    if quote_char == '"':
                        value = value.replace('\\"', '"')
                    is_quoted = True
                    idx = scan_idx
                else:
                    findings.append(
                        Finding(
                            rule_id="ENV005",
                            severity="error",
                            message=f"Unterminated quote for key '{key}'.",
                            file_path=file_path,
                            line=line_no,
                            variable=key,
                            hint=f"Close the {quote_char} quote starting on line {line_no}.",
                        )
                    )
                    value = val_work[1:]
                    idx += 1
        else:
            value = _strip_inline_comment(val_raw)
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
            idx += 1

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


def parse_dotenv_file(
    path: Path, rel_root: Path | None = None, include_commented_templates: bool = False
) -> Tuple[List[EnvEntry], List[Finding]]:
    """Read and parse a .env file from disk."""
    path = path.resolve()
    display_path = str(path.relative_to(rel_root.resolve())) if rel_root and path.is_relative_to(rel_root.resolve()) else str(path)
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_dotenv_text(text, display_path, include_commented_templates=include_commented_templates)
