"""Secret-leak and placeholder hygiene checks for tracked template files (.env.example)."""

from __future__ import annotations

import math
import re
from typing import Dict, List

from envscope.models import ContractRule, EnvEntry, Finding

# Known high-confidence secret token prefixes (never prints matched secret values)
SECRET_VALUE_PATTERNS: List[tuple[str, re.Pattern[str]]] = [
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

# URLs with embedded credentials, e.g. postgres://user:pass@host/db or redis://:pass@host
URL_CREDENTIAL_PATTERN = re.compile(r"([a-z][a-z0-9+.-]*)://([^:/@\s]*):([^@\s]+)@([^:/?\s#]+)?")

RFC2606_SAFE_HOSTS = ("example.com", "example.org", "example.net", "localhost", "127.0.0.1")
RFC2606_SAFE_TLDS = (".example.com", ".example.org", ".example.net", ".example", ".test", ".invalid", ".localhost")

SENSITIVE_NAME_TOKENS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "AUTH_KEY",
    "SIGNING_KEY",
    "CREDENTIALS",
)

SAFE_PLACEHOLDER_MARKERS = (
    "your_",
    "your-",
    "replace_",
    "replace-",
    "changeme",
    "change_me",
    "change-me",
    "example",
    "placeholder",
    "dummy",
    "sample",
    "test_",
    "xxx",
    "<",
    "${",
)

SAFE_URL_PASSWORDS = {
    "pass",
    "password",
    "postgres",
    "mysql",
    "redis",
    "root",
    "admin",
    "dev",
    "local",
    "localhost",
    "secret",
    "test",
    "changeme",
}


def is_sensitive_var_name(name: str) -> bool:
    upper = name.upper()
    return any(tok in upper for tok in SENSITIVE_NAME_TOKENS)


def _looks_like_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if not low:
        return True
    return any(marker in low for marker in SAFE_PLACEHOLDER_MARKERS)


def _is_rfc2606_safe_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    return h in RFC2606_SAFE_HOSTS or h.endswith(RFC2606_SAFE_TLDS)


def has_embedded_url_secret(value: str, *, allow_placeholders: bool = False) -> bool:
    """Return True if value contains URL-embedded credentials (e.g., scheme://user:pass@host)."""
    for match in URL_CREDENTIAL_PATTERN.finditer(value):
        scheme = match.group(1).strip().lower()
        user = match.group(2).strip().lower()
        password = match.group(3).strip()
        host = (match.group(4) or "").strip()
        if not password:
            continue
        if allow_placeholders:
            is_rabbitmq_guest = scheme in ("amqp", "amqps") and user == "guest" and password.lower() == "guest"
            if (
                is_rabbitmq_guest
                or _looks_like_placeholder(password)
                or password.lower() in SAFE_URL_PASSWORDS
                or _is_rfc2606_safe_host(host)
            ):
                continue
        return True
    return False


def contains_secret_value(value: str) -> bool:
    """Return True if value matches any known secret pattern or contains URL credentials."""
    if not value:
        return False
    for _, pat in SECRET_VALUE_PATTERNS:
        if pat.search(value):
            return True
    if has_embedded_url_secret(value, allow_placeholders=False):
        return True
    return False


def should_redact_value(
    name: str,
    value: str,
    *,
    is_secret_rule: bool = False,
) -> bool:
    """Defense-in-depth check deciding whether a value must be redacted in any output."""
    if is_secret_rule or is_sensitive_var_name(name):
        return True
    return contains_secret_value(value)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def audit_template_secrets(
    entries: List[EnvEntry],
    rules: Dict[str, ContractRule] | None = None,
) -> List[Finding]:
    """Check template files like .env.example for accidental real secrets.

    Security invariant: never include the raw secret value in any Finding message.
    """
    findings: List[Finding] = []
    rule_map = rules or {}

    for entry in entries:
        val = entry.value.strip()
        if not val:
            continue

        matched_known = False
        for label, pat in SECRET_VALUE_PATTERNS:
            if pat.search(val):
                findings.append(
                    Finding(
                        rule_id="SEC001",
                        severity="error",
                        message=(
                            f"Possible real {label} detected in template variable "
                            f"'{entry.name}' (value redacted)."
                        ),
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=entry.name,
                        hint="Replace with an empty value or safe placeholder like 'your_api_key_here'.",
                    )
                )
                matched_known = True
                break

        if matched_known:
            continue

        if has_embedded_url_secret(val, allow_placeholders=True):
            findings.append(
                Finding(
                    rule_id="SEC001",
                    severity="error",
                    message=(
                        f"Possible real URL credentials detected in template variable "
                        f"'{entry.name}' (value redacted)."
                    ),
                    file_path=entry.file_path,
                    line=entry.line,
                    variable=entry.name,
                    hint="Replace embedded password with a placeholder like 'changeme' or '${DB_PASSWORD}'.",
                )
            )
            continue

        is_secret_var = (
            (entry.name in rule_map and rule_map[entry.name].secret)
            or is_sensitive_var_name(entry.name)
        )
        is_secret_file_path = entry.name.upper().endswith(("_FILE", "_PATH")) and (
            val.startswith(("/", "./", "../", "~/")) or "/" in val
        )
        if is_secret_var and not is_secret_file_path and not _looks_like_placeholder(val):
            # High-entropy or non-trivial literal value inside a tracked template file
            if len(val) >= 16 and _shannon_entropy(val) >= 3.4:
                findings.append(
                    Finding(
                        rule_id="SEC002",
                        severity="error",
                        message=(
                            f"High-entropy literal assigned to sensitive variable "
                            f"'{entry.name}' in tracked template (value redacted)."
                        ),
                        file_path=entry.file_path,
                        line=entry.line,
                        variable=entry.name,
                        hint="Leave sensitive template values blank or use an obvious placeholder.",
                    )
                )

    return findings
