"""Multi-language and framework-aware scanner for environment variable references."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Dict, Iterable, List, Set, Tuple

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
    "PYTHONUNBUFFERED",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONSTARTUP",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
    "UV_COMPILE_BYTECODE",
    "UV_LINK_MODE",
    "PIP_NO_CACHE_DIR",
    "PIP_DISABLE_PIP_VERSION_CHECK",
    "DEBIAN_FRONTEND",
    "VIRTUAL_ENV",
    "TZ",
}

TEST_DIR_NAMES: Set[str] = {"tests", "test", "__tests__", "spec", "specs"}


def is_test_path(rel_path: Path) -> bool:
    """Return True if a repository-relative file path belongs to a test suite."""
    parts_lower = {p.lower() for p in rel_path.parts[:-1]}
    if parts_lower & TEST_DIR_NAMES:
        return True
    name = rel_path.name.lower()
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith(("_test.py", "_test.go", ".test.js", ".test.ts", ".test.jsx", ".test.tsx")):
        return True
    if name.endswith((".spec.js", ".spec.ts", ".spec.jsx", ".spec.tsx")):
        return True
    return False

# Inline suppression comment: `# envscope: ignore` or `// envscope: ignore DRF001, DRF002`
IGNORE_COMMENT_PATTERN = re.compile(
    r"(?:#|//)\s*envscope:\s*ignore(?:\s+([A-Z0-9_,\s]+))?", re.IGNORECASE
)

# JS/TS patterns
JS_PATTERNS = [
    re.compile(r"\bprocess\.env\.([A-Z][A-Z0-9_]{1,})\b"),
    re.compile(r"""\bprocess\.env\[['"]([A-Z][A-Z0-9_]{1,})['"]\]"""),
    re.compile(r"\bimport\.meta\.env\.([A-Z][A-Z0-9_]{1,})\b"),
    re.compile(r"""\bDeno\.env\.get\(\s*['"]([A-Z][A-Z0-9_]{1,})['"]\s*\)"""),
    re.compile(r"\bBun\.env\.([A-Z][A-Z0-9_]{1,})\b"),
]
JS_DESTRUCTURE_PATTERN = re.compile(
    r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:process\.env|import\.meta\.env|Bun\.env)\b"
)
JS_DESTRUCTURE_ITEM_PATTERN = re.compile(
    r"([A-Z][A-Z0-9_]{1,})(?:\s*:\s*[A-Za-z_$][A-Za-z0-9_$]*)?(?:\s*=\s*([^,}]+))?"
)

# Go patterns
GO_PATTERNS = [
    re.compile(r"""\bos\.(?:Getenv|LookupEnv)\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)"""),
    re.compile(r"""\bviper\.(?:BindEnv|GetString|GetInt|GetBool)\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)"""),
]

# Rust patterns
RUST_PATTERNS = [
    re.compile(r"""\benv::(?:var|var_os)\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)"""),
    re.compile(r"""\b(?:option_env|env)!\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)"""),
]

# Shell / Dockerfile / Compose / GitHub Actions / Kubernetes patterns
SHELL_VAR_PATTERN = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?:[:?+-][^}]*)?\}")
GHA_ENV_PATTERN = re.compile(r"\$\{\{\s*(?:env|secrets|vars)\.([A-Z][A-Z0-9_]{1,})\s*\}\}")
DOCKER_ENV_PATTERN = re.compile(r"^\s*(?:ENV|ARG)\s+([A-Z][A-Z0-9_]{1,})(?:=|\s|$)")
COMPOSE_VAR_PATTERN = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?:[:?+-][^}]*)?\}")
K8S_ENV_NAME_PATTERN = re.compile(r"^\s*-\s*name:\s*['\"]?([A-Z][A-Z0-9_]{1,})['\"]?\s*$")

# Django-environ / environs method names
ENV_HELPER_METHODS = {"str", "int", "float", "bool", "list", "dict", "url", "json", "path"}


def extract_inline_ignores(text: str) -> Dict[int, Set[str]]:
    """Map 1-based line numbers to ignored rule IDs (empty set means ignore all rules on that line)."""
    ignores: Dict[int, Set[str]] = {}
    for line_no, line in enumerate(text.splitlines(), start=1):
        match = IGNORE_COMMENT_PATTERN.search(line)
        if not match:
            continue
        raw_rules = match.group(1)
        if raw_rules and raw_rules.strip():
            rule_ids = {
                tok.strip().upper()
                for tok in re.split(r"[,\s]+", raw_rules.strip())
                if tok.strip()
            }
            ignores[line_no] = rule_ids
        else:
            ignores[line_no] = set()  # Wildcard: ignore any rule on this line
    return ignores


def _extract_str_constant(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_pydantic_base_settings(class_node: ast.ClassDef) -> bool:
    for base in class_node.bases:
        if isinstance(base, ast.Name) and base.id == "BaseSettings":
            return True
        if isinstance(base, ast.Attribute) and base.attr == "BaseSettings":
            return True
    return False


def _extract_pydantic_env_prefix(class_node: ast.ClassDef) -> str:
    for stmt in class_node.body:
        # Pydantic v2: model_config = SettingsConfigDict(env_prefix="APP_") or {"env_prefix": "APP_"}
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "model_config":
                    if isinstance(stmt.value, ast.Call):
                        for kw in stmt.value.keywords:
                            if kw.arg == "env_prefix":
                                val = _extract_str_constant(kw.value)
                                if val:
                                    return val
                    elif isinstance(stmt.value, ast.Dict):
                        for k, v in zip(stmt.value.keys, stmt.value.values):
                            if k is not None and _extract_str_constant(k) == "env_prefix":
                                val = _extract_str_constant(v)
                                if val:
                                    return val
        # Pydantic v1: class Config: env_prefix = "APP_"
        if isinstance(stmt, ast.ClassDef) and stmt.name == "Config":
            for inner in stmt.body:
                if isinstance(inner, ast.Assign):
                    for target in inner.targets:
                        if isinstance(target, ast.Name) and target.id == "env_prefix":
                            val = _extract_str_constant(inner.value)
                            if val:
                                return val
    return ""


def scan_python_source(text: str, file_path: str) -> List[EnvReference]:
    """Extract environment variable references from Python source using AST."""
    refs: List[EnvReference] = []
    try:
        tree = ast.parse(text, filename=file_path)
    except SyntaxError:
        return refs

    for node in ast.walk(tree):
        # 1. Pydantic BaseSettings subclasses
        if isinstance(node, ast.ClassDef) and _is_pydantic_base_settings(node):
            prefix = _extract_pydantic_env_prefix(node)
            for stmt in node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    field_name = stmt.target.id
                    if field_name.startswith("_") or field_name == "model_config":
                        continue
                    env_name = f"{prefix}{field_name}".upper()
                    has_default = stmt.value is not None
                    default_val = None
                    if isinstance(stmt.value, ast.Constant) and stmt.value.value is not None:
                        default_val = str(stmt.value.value)
                    refs.append(
                        EnvReference(
                            name=env_name,
                            file_path=file_path,
                            line=getattr(stmt, "lineno", 1),
                            source_kind="python",
                            has_default=has_default,
                            default_value=default_val,
                        )
                    )

        # 2. os.getenv / os.environ.get / os.environ.setdefault / os.environ.pop / env.str(...)
        elif isinstance(node, ast.Call):
            func = node.func
            is_getenv = (
                isinstance(func, ast.Attribute)
                and func.attr == "getenv"
                and isinstance(func.value, ast.Name)
                and func.value.id == "os"
            )
            is_environ_method = (
                isinstance(func, ast.Attribute)
                and func.attr in ("get", "setdefault", "pop")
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
            is_env_helper = (
                isinstance(func, ast.Attribute)
                and func.attr in ENV_HELPER_METHODS
                and isinstance(func.value, ast.Name)
                and func.value.id == "env"
            )
            if (is_getenv or is_environ_method or is_env_helper) and node.args:
                key = _extract_str_constant(node.args[0])
                if key:
                    has_default = len(node.args) >= 2 or any(
                        kw.arg == "default" for kw in node.keywords
                    )
                    default_val = None
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                        default_val = (
                            None if node.args[1].value is None else str(node.args[1].value)
                        )
                    else:
                        for kw in node.keywords:
                            if kw.arg == "default" and isinstance(kw.value, ast.Constant):
                                default_val = (
                                    None if kw.value.value is None else str(kw.value.value)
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

        # 3. os.environ["KEY"] or environ["KEY"]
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


def _scan_js_ts(text: str, file_path: str, source_kind: str) -> List[EnvReference]:
    refs = _scan_regex_lines(text, file_path, JS_PATTERNS, source_kind)
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for match in JS_DESTRUCTURE_PATTERN.finditer(line):
            body = match.group(1)
            for item_match in JS_DESTRUCTURE_ITEM_PATTERN.finditer(body):
                name = item_match.group(1)
                raw_default = item_match.group(2)
                has_default = raw_default is not None
                default_val = raw_default.strip().strip("'\"") if raw_default else None
                refs.append(
                    EnvReference(
                        name=name,
                        file_path=file_path,
                        line=line_no,
                        source_kind=source_kind,
                        has_default=has_default,
                        default_value=default_val,
                    )
                )
    return refs


def _scan_k8s_yaml(text: str, file_path: str) -> List[EnvReference]:
    """Detect env variable names declared under Kubernetes manifest `env:` blocks."""
    refs: List[EnvReference] = []
    if "apiVersion:" not in text or "kind:" not in text:
        return refs

    in_env_block = False
    env_indent = -1
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if stripped == "env:":
            in_env_block = True
            env_indent = indent
            continue
        if in_env_block:
            if indent <= env_indent and not stripped.startswith("-"):
                in_env_block = False
                continue
            m = K8S_ENV_NAME_PATTERN.match(line)
            if m:
                refs.append(
                    EnvReference(
                        name=m.group(1),
                        file_path=file_path,
                        line=line_no,
                        source_kind="kubernetes",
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


def scan_file(path: Path, rel_root: Path) -> Tuple[List[EnvReference], Dict[int, Set[str]]]:
    """Scan a single source or config file and return (references, inline_ignores)."""
    rel_path = str(path.relative_to(rel_root))
    name_lower = path.name.lower()
    suffix = path.suffix.lower()

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], {}

    ignores = extract_inline_ignores(text)

    if suffix == ".py":
        return scan_python_source(text, rel_path), ignores
    if suffix in (".js", ".jsx", ".mjs", ".cjs"):
        return _scan_js_ts(text, rel_path, "javascript"), ignores
    if suffix in (".ts", ".tsx", ".mts", ".cts"):
        return _scan_js_ts(text, rel_path, "typescript"), ignores
    if suffix == ".go":
        return _scan_regex_lines(text, rel_path, GO_PATTERNS, "go"), ignores
    if suffix == ".rs":
        return _scan_regex_lines(text, rel_path, RUST_PATTERNS, "rust"), ignores
    if suffix in (".sh", ".bash", ".zsh"):
        return _scan_regex_lines(text, rel_path, [SHELL_VAR_PATTERN], "shell"), ignores
    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        return _scan_regex_lines(text, rel_path, [DOCKER_ENV_PATTERN], "docker"), ignores
    if suffix in (".yml", ".yaml"):
        norm = rel_path.replace("\\", "/")
        if norm.startswith(".github/workflows/"):
            return _scan_regex_lines(text, rel_path, [GHA_ENV_PATTERN], "github_actions"), ignores
        if "compose" in name_lower:
            return _scan_regex_lines(text, rel_path, [COMPOSE_VAR_PATTERN], "docker"), ignores
        k8s_refs = _scan_k8s_yaml(text, rel_path)
        if k8s_refs:
            return k8s_refs, ignores

    return [], ignores


def scan_repository(
    root: Path,
    ignore_dirs: Set[str] | None = None,
    include_builtins: bool = False,
    exclude_tests: bool = False,
) -> Tuple[List[EnvReference], int, Dict[str, Dict[int, Set[str]]]]:
    """Walk a repository and return (references, scanned_file_count, ignores_by_file)."""
    excluded = set(DEFAULT_IGNORE_DIRS)
    if ignore_dirs:
        excluded.update(ignore_dirs)

    all_refs: List[EnvReference] = []
    ignores_by_file: Dict[str, Dict[int, Set[str]]] = {}
    scanned_count = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            suffix = file_path.suffix.lower()
            name_lower = filename.lower()
            is_supported = (
                suffix
                in (
                    ".py",
                    ".js",
                    ".jsx",
                    ".mjs",
                    ".cjs",
                    ".ts",
                    ".tsx",
                    ".mts",
                    ".cts",
                    ".go",
                    ".rs",
                    ".sh",
                    ".bash",
                    ".zsh",
                    ".yml",
                    ".yaml",
                )
                or name_lower == "dockerfile"
                or name_lower.startswith("dockerfile.")
            )
            if not is_supported:
                continue
            if exclude_tests and is_test_path(file_path.relative_to(root)):
                continue
            refs, file_ignores = scan_file(file_path, root)
            scanned_count += 1
            if file_ignores:
                rel_path = str(file_path.relative_to(root))
                ignores_by_file[rel_path] = file_ignores
            if not include_builtins:
                refs = [r for r in refs if r.name not in IGNORED_BUILTIN_VARS]
            all_refs.extend(refs)

    return all_refs, scanned_count, ignores_by_file
