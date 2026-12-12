"""Multi-language source and infrastructure scanner for environment variable references."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Iterable, List, Set

from envscope.models import EnvReference

DEFAULT_IGNORE_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    "coverage",
    ".tox",
}

# Built-in OS/CI variables commonly read by tooling that should not trigger undeclared drift noise
IGNORED_BUILTIN_VARS: Set[str] = {
    "PATH",
    "HOME",
    "USER",
    "SHELL",
    "PWD",
    "TERM",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "CI",
    "GITHUB_ACTIONS",
    "GITHUB_WORKSPACE",
    "GITHUB_SHA",
    "GITHUB_REF",
    "GITHUB_REPOSITORY",
    "GITHUB_TOKEN",
    "RUNNER_OS",
    "RUNNER_TEMP",
    "NODE_ENV",
    "PYTHONPATH",
    "VIRTUAL_ENV",
    "TZ",
}

# JS/TS patterns: process.env.FOO, process.env["FOO"], import.meta.env.VITE_FOO, Deno.env.get("FOO")
JS_PATTERNS = [
    re.compile(r"\bprocess\.env\.([A-Z][A-Z0-9_]{1,})\b"),
    re.compile(r"""\bprocess\.env\[['"]([A-Z][A-Z0-9_]{1,})['"]\]"""),
    re.compile(r"\bimport\.meta\.env\.([A-Z][A-Z0-9_]{1,})\b"),
    re.compile(r"""\bDeno\.env\.get\(\s*['"]([A-Z][A-Z0-9_]{1,})['"]\s*\)"""),
    re.compile(r"""\bBun\.env\.([A-Z][A-Z0-9_]{1,})\b"""),
]

# Go patterns: os.Getenv("FOO"), os.LookupEnv("FOO")
GO_PATTERNS = [
    re.compile(r"""\bos\.(?:Getenv|LookupEnv)\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)"""),
]

# Rust patterns: std::env::var("FOO"), env::var("FOO"), env::var_os("FOO"), option_env!("FOO")
RUST_PATTERNS = [
    re.compile(r"""\benv::(?:var|var_os)\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)"""),
    re.compile(r"""\b(?:option_env|env)!\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)"""),
]

# Shell / Dockerfile / Compose / GitHub Actions patterns
SHELL_VAR_PATTERN = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?:[:?+-][^}]*)?\}")
GHA_ENV_PATTERN = re.compile(r"\$\{\{\s*(?:env|secrets|vars)\.([A-Z][A-Z0-9_]{1,})\s*\}\}")
DOCKER_ENV_PATTERN = re.compile(r"^\s*(?:ENV|ARG)\s+([A-Z][A-Z0-9_]{1,})(?:=|\s|$)")
COMPOSE_VAR_PATTERN = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?:[:?+-][^}]*)?\}")


def _extract_str_constant(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def scan_python_source(text: str, file_path: str) -> List[EnvReference]:
    """Extract environment variable references from Python source using AST."""
    refs: List[EnvReference] = []
    try:
        tree = ast.parse(text, filename=file_path)
    except SyntaxError:
        return refs

    for node in ast.walk(tree):
        # os.getenv("KEY", default) / os.environ.get("KEY", default) / environ.get("KEY")
        if isinstance(node, ast.Call):
            func = node.func
            is_getenv = (
                isinstance(func, ast.Attribute)
                and func.attr == "getenv"
                and isinstance(func.value, ast.Name)
                and func.value.id == "os"
            )
            is_environ_get = (
                isinstance(func, ast.Attribute)
                and func.attr == "get"
                and (
                    (
                        isinstance(func.value, ast.Attribute)
                        and func.value.attr == "environ"
                        and isinstance(func.value.value, ast.Name)
                        and func.value.value.id == "os"
                    )
                    or (isinstance(func.value, ast.Name) and func.value.id == "environ")
                )
            )
            if (is_getenv or is_environ_get) and node.args:
                key = _extract_str_constant(node.args[0])
                if key:
                    has_default = len(node.args) >= 2 or any(
                        kw.arg == "default" for kw in node.keywords
                    )
                    default_val: str | None = None
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                        default_val = (
                            None if node.args[1].value is None else str(node.args[1].value)
                        )
                    refs.append(
                        EnvReference(
                            name=key,
                            file_path=file_path,
                            line=getattr(node, "lineno", 1),
                            source_kind="python",
                            has_default=has_default,
                            default_value=default_val,
                        )
                    )

        # os.environ["KEY"] or environ["KEY"]
        elif isinstance(node, ast.Subscript):
            val = node.value
            is_environ_sub = (
                isinstance(val, ast.Attribute)
                and val.attr == "environ"
                and isinstance(val.value, ast.Name)
                and val.value.id == "os"
            ) or (isinstance(val, ast.Name) and val.id == "environ")
            if is_environ_sub:
                key = _extract_str_constant(node.slice)
                if key:
                    refs.append(
                        EnvReference(
                            name=key,
                            file_path=file_path,
                            line=getattr(node, "lineno", 1),
                            source_kind="python",
                            has_default=False,
                        )
                    )

    return refs


def _scan_regex_lines(
    text: str, file_path: str, patterns: Iterable[re.Pattern[str]], source_kind: str
) -> List[EnvReference]:
    refs: List[EnvReference] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for pat in patterns:
            for match in pat.finditer(line):
                name = match.group(1)
                refs.append(
                    EnvReference(
                        name=name,
                        file_path=file_path,
                        line=line_no,
                        source_kind=source_kind,
                    )
                )
    return refs


def scan_file(path: Path, rel_root: Path) -> List[EnvReference]:
    """Scan a single source or config file for environment variable references."""
    rel_path = str(path.relative_to(rel_root))
    name_lower = path.name.lower()
    suffix = path.suffix.lower()

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    if suffix == ".py":
        return scan_python_source(text, rel_path)
    if suffix in (".js", ".jsx", ".mjs", ".cjs"):
        return _scan_regex_lines(text, rel_path, JS_PATTERNS, "javascript")
    if suffix in (".ts", ".tsx", ".mts", ".cts"):
        return _scan_regex_lines(text, rel_path, JS_PATTERNS, "typescript")
    if suffix == ".go":
        return _scan_regex_lines(text, rel_path, GO_PATTERNS, "go")
    if suffix == ".rs":
        return _scan_regex_lines(text, rel_path, RUST_PATTERNS, "rust")
    if suffix in (".sh", ".bash", ".zsh"):
        return _scan_regex_lines(text, rel_path, [SHELL_VAR_PATTERN], "shell")
    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        return _scan_regex_lines(text, rel_path, [DOCKER_ENV_PATTERN], "docker")
    if suffix in (".yml", ".yaml"):
        norm = rel_path.replace("\\", "/")
        if norm.startswith(".github/workflows/"):
            return _scan_regex_lines(text, rel_path, [GHA_ENV_PATTERN], "github_actions")
        if "compose" in name_lower:
            return _scan_regex_lines(text, rel_path, [COMPOSE_VAR_PATTERN], "docker")

    return []


def scan_repository(
    root: Path,
    ignore_dirs: Set[str] | None = None,
    include_builtins: bool = False,
) -> tuple[List[EnvReference], int]:
    """Walk a repository and return all discovered EnvReferences and scanned file count."""
    excluded = set(DEFAULT_IGNORE_DIRS)
    if ignore_dirs:
        excluded.update(ignore_dirs)

    all_refs: List[EnvReference] = []
    scanned_count = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            suffix = file_path.suffix.lower()
            name_lower = filename.lower()
            is_supported = (
                suffix in (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".go", ".rs", ".sh", ".bash", ".zsh", ".yml", ".yaml")
                or name_lower == "dockerfile"
                or name_lower.startswith("dockerfile.")
            )
            if not is_supported:
                continue
            refs = scan_file(file_path, root)
            scanned_count += 1
            if not include_builtins:
                refs = [r for r in refs if r.name not in IGNORED_BUILTIN_VARS]
            all_refs.extend(refs)

    return all_refs, scanned_count
