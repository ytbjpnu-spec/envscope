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
    ".githooks",
    ".hg",
    ".svn",
    ".venv",
    "venv",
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
    ".agents",
    ".claude",
    "vendor",
}

IGNORED_BUILTIN_VARS: Set[str] = {
    "PATH",
    "HOME",
    "HOSTNAME",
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
    # uv build & package manager built-ins (ENV-078)
    "UV_PROJECT_ENVIRONMENT", "UV_NO_MANAGED_PYTHON", "UV_NO_CACHE",
    "UV_CACHE_DIR", "UV_PYTHON", "UV_SYSTEM_PYTHON", "UV_FROZEN",
    "UV_LOCKED", "UV_OFFLINE", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL",
    "UV_PYTHON_DOWNLOADS", "UV_PYTHON_PREFERENCE",
    "PIP_NO_CACHE_DIR",
    "PIP_DISABLE_PIP_VERSION_CHECK",
    "DEBIAN_FRONTEND",
    "VIRTUAL_ENV",
    "TZ",
    "NEXT_PHASE", "NEXT_TELEMETRY_DISABLED", "NODE_OPTIONS",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "all_proxy",
    "COMP_CWORD", "COMP_WORDS", "COMP_LINE", "COMP_POINT",
    "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_EVENT_PATH",
    "ERL_AFLAGS", "CGO_ENABLED", "GOTOOLCHAIN",
    "NEXT_RUNTIME",
    "BUNDLE_GEMFILE", "BUNDLE_PATH", "BUNDLE_WITHOUT", "BUNDLE_DEPLOYMENT",
    "BUNDLE_FORCE_RUBY_PLATFORM", "RAILS_ENV", "CODESPACES", "TEST_ENV_NUMBER",
    # Rust/Cargo compile-time & runtime built-ins (ENV-047, ENV-149)
    "CARGO_MANIFEST_DIR", "CARGO_PKG_VERSION", "CARGO_PKG_NAME", "CARGO_PKG_AUTHORS",
    "CARGO_PKG_DESCRIPTION", "CARGO_PKG_HOMEPAGE", "CARGO_PKG_REPOSITORY",
    "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS", "CARGO_INCREMENTAL",
    "CARGO_PROFILE_RELEASE_DEBUG", "CARGO_CRATE_NAME", "CARGO_BIN_NAME",
    "CARGO_PRIMARY_PACKAGE", "OUT_DIR", "RUST_BACKTRACE", "RUST_LOG", "RUSTFLAGS",
    # Go runtime/toolchain built-ins (ENV-061)
    "GORACE", "GODEBUG", "GOMAXPROCS", "GOWORK", "GOPATH", "GOROOT",
    "GOOS", "GOARCH", "GOPROXY", "GOSUMDB",
    # Erlang & C/C++ toolchain built-ins (ENV-064)
    "ERL_FLAGS", "CC", "CXX", "CPATH",
    # POSIX dynamic linker built-ins (ENV-099)
    "LD_PRELOAD", "LD_LIBRARY_PATH",
    # Elixir/OTP release launcher built-ins (ENV-102)
    "RELEASE_NAME", "RELEASE_ROOT", "RELEASE_VSN", "RELEASE_TMP",
    # Standard OS/XDG/build/Docker Compose built-ins (ENV-135)
    "SOURCE_DATE_EPOCH", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    "USERPROFILE", "COMPOSE_PROFILES", "COMPOSE_PROJECT_NAME",
    # JVM/Android toolchain built-ins (ENV-114)
    "JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT",
    # Gunicorn/Uvicorn/Heroku runtime built-ins (ENV-147)
    "WEB_CONCURRENCY", "GUNICORN_CMD_ARGS", "UVICORN_WORKERS",
    # Docker BuildKit automatic ARGs (ENV-010)
    "TARGETPLATFORM", "TARGETOS", "TARGETARCH", "TARGETVARIANT",
    "BUILDPLATFORM", "BUILDOS", "BUILDARCH", "BUILDVARIANT",
    # POSIX/Bash shell built-ins (ENV-010)
    "EUID", "UID", "PPID", "OPTARG", "OPTIND", "SHLVL", "OLDPWD",
    "RANDOM", "SECONDS", "LINENO", "REPLY", "BASH_SOURCE", "FUNCNAME",
    "PIPESTATUS", "BASH_VERSION", "ZSH_VERSION",
    # Apache HTTP Server runtime built-ins (ENV-153)
    "APACHE_LOG_DIR",
}

TEST_DIR_NAMES: Set[str] = {"tests", "test", "__tests__", "spec", "specs", "playwright", "e2e", "testing", "testchild", "testutil", "testutils", "testhelpers", "proxytest"}


def is_test_path(rel_path: Path) -> bool:
    """Return True if a repository-relative file path belongs to a test suite."""
    parts_lower = {p.lower() for p in rel_path.parts[:-1]}
    if parts_lower & TEST_DIR_NAMES or any(p.endswith("-tests") for p in parts_lower):
        return True
    name = rel_path.name.lower()
    if ((name.startswith("playwright") and ".config." in name)
            or ("compose" in name and re.search(r"[._-]test[s]?\.ya?ml$", name))
            or (name.startswith("test-") and rel_path.parent.name.lower() == "scripts")
            or name.endswith(("_test.sh", "_test.bash", "_test.zsh", "-test.sh", "-test.bash", "-test.zsh", "_spec.rb"))):
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith(("_test.py", "_test.go", "_test.rs", "_tests.rs", ".test.js", ".test.ts", ".test.jsx", ".test.tsx", ".test.mjs", ".test.cjs")):
        return True
    if name in ("test_helpers.rs", "test_utils.rs", "testing.rs"):
        return True
    if name.endswith((".spec.js", ".spec.ts", ".spec.jsx", ".spec.tsx", ".spec.mjs", ".spec.cjs")):
        return True
    lower_parts = tuple(p.lower() for p in rel_path.parts)
    if lower_parts[-2:] == ("config", "test.exs") or lower_parts[-3:] == ("config", "environments", "test.rb"):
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
SHELL_VAR_PATTERN = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?:[:?+=-][^}]*)?\}")
GHA_ENV_PATTERN = re.compile(r"\$\{\{\s*(?:env|secrets|vars)\.([A-Z][A-Z0-9_]{1,})\s*\}\}")
COMPOSE_VAR_PATTERN = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,})(?:[:?+=-][^}]*)?\}")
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


def _is_os_environ_expr(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and node.value.id == "os"
    ) or (isinstance(node, ast.Name) and node.id == "environ")


def _extract_dict_str_values(node: ast.Dict) -> Tuple[Dict[str, str], List[str]]:
    mapping: Dict[str, str] = {}
    values: List[str] = []
    for k, v in zip(node.keys, node.values):
        v_str = _extract_str_constant(v)
        if v_str is None:
            continue
        if v_str not in values:
            values.append(v_str)
        if k is not None:
            k_str = _extract_str_constant(k)
            if k_str is not None:
                mapping[k_str] = v_str
    return mapping, values


def _resolve_key_expr(
    expr: ast.AST,
    const_strings: Dict[str, str],
    const_dicts: Dict[str, Tuple[Dict[str, str], List[str]]],
    local_key_sets: Dict[str, List[str]],
) -> List[str]:
    direct = _extract_str_constant(expr)
    if direct is not None:
        return [direct]
    if isinstance(expr, ast.Name):
        if expr.id in local_key_sets:
            return local_key_sets[expr.id]
        if expr.id in const_strings:
            return [const_strings[expr.id]]
        return []
    # DICT_NAME.get(k[, default])
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "get"
        and isinstance(expr.func.value, ast.Name)
        and expr.func.value.id in const_dicts
        and expr.args
    ):
        mapping, all_vals = const_dicts[expr.func.value.id]
        lit_k = _extract_str_constant(expr.args[0])
        if lit_k is not None:
            return [mapping[lit_k]] if lit_k in mapping else []
        return list(all_vals)
    # DICT_NAME[k]
    if (
        isinstance(expr, ast.Subscript)
        and isinstance(expr.value, ast.Name)
        and expr.value.id in const_dicts
    ):
        mapping, all_vals = const_dicts[expr.value.id]
        lit_k = _extract_str_constant(expr.slice)
        if lit_k is not None:
            return [mapping[lit_k]] if lit_k in mapping else []
        return list(all_vals)
    return []


def _is_optional_python_context(node: ast.AST, parent_map: Dict[ast.AST, ast.AST]) -> bool:
    """Return True when os.getenv / os.environ.get is used in a presence guard or `or` fallback."""
    cur = node
    while cur in parent_map:
        parent = parent_map[cur]
        if isinstance(parent, (ast.If, ast.IfExp)):
            return cur is parent.test
        if isinstance(parent, ast.BoolOp):
            if isinstance(parent.op, ast.Or) and parent.values and cur is not parent.values[-1]:
                return True
            cur = parent
            continue
        if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
            cur = parent
            continue
        if isinstance(parent, ast.Compare):
            cur = parent
            continue
        break
    return False


_PY_GENERIC_HELPER_NAMES = {"get", "open", "read", "load", "parse", "run", "call", "fetch", "lookup", "main"}


def _extract_python_env_helpers(text: str) -> Dict[str, Tuple[int, bool]]:
    """Return {func_name: (key_arg_idx, body_has_default)} for functions delegating a param to os.getenv/os.environ."""
    helpers: Dict[str, Tuple[int, bool]] = {}
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return helpers
    for stmt in tree.body:
        if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        pos_args = [a.arg for a in stmt.args.posonlyargs] + [a.arg for a in stmt.args.args]
        if not pos_args:
            continue
        # Detect if the function defines a default parameter (e.g. default=None / default=...)
        has_default_param = bool(stmt.args.defaults) or any(d is not None for d in stmt.args.kw_defaults)
        for inner in ast.walk(stmt):
            if isinstance(inner, ast.Call) and inner.args:
                fn = inner.func
                is_get = (
                    isinstance(fn, ast.Attribute)
                    and (
                        (fn.attr == "getenv" and isinstance(fn.value, ast.Name) and fn.value.id == "os")
                        or (fn.attr in ("get", "setdefault", "pop") and _is_os_environ_expr(fn.value))
                    )
                )
                if is_get and isinstance(inner.args[0], ast.Name) and inner.args[0].id in pos_args:
                    key_idx = pos_args.index(inner.args[0].id)
                    body_default = (
                        len(inner.args) >= 2
                        or any(kw.arg == "default" for kw in inner.keywords)
                        or has_default_param
                    )
                    helpers[stmt.name] = (key_idx, body_default)
                    break
            elif isinstance(inner, ast.Subscript) and _is_os_environ_expr(inner.value):
                if isinstance(inner.slice, ast.Name) and inner.slice.id in pos_args:
                    key_idx = pos_args.index(inner.slice.id)
                    helpers[stmt.name] = (key_idx, has_default_param)
                    break
    return helpers


def scan_python_source(
    text: str,
    file_path: str,
    repo_py_env_helpers: Dict[str, Tuple[int, bool]] | None = None,
) -> List[EnvReference]:
    """Extract environment variable references from Python source using AST."""
    refs: List[EnvReference] = []
    try:
        tree = ast.parse(text, filename=file_path)
    except SyntaxError:
        return refs

    parent_map: Dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_map[child] = parent

    # Module-level string constants and string-valued dicts (ENV-043)
    const_strings: Dict[str, str] = {}
    const_dicts: Dict[str, Tuple[Dict[str, str], List[str]]] = {}
    for stmt in tree.body:
        target_name: str | None = None
        value_node: ast.AST | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            value_node = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            target_name = stmt.target.id
            value_node = stmt.value
        if target_name and value_node is not None:
            s_val = _extract_str_constant(value_node)
            if s_val is not None:
                const_strings[target_name] = s_val
            elif isinstance(value_node, ast.Dict):
                mapping, all_vals = _extract_dict_str_values(value_node)
                if all_vals:
                    const_dicts[target_name] = (mapping, all_vals)

    def _is_env_rebinding(expr: ast.AST) -> bool:
        if _is_os_environ_expr(expr):
            return True
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
            return any(_is_env_rebinding(v) for v in expr.values)
        if isinstance(expr, ast.IfExp):
            return _is_env_rebinding(expr.body) or _is_env_rebinding(expr.orelse)
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "copy" and _is_os_environ_expr(expr.func.value):
                return True
            if isinstance(expr.func, ast.Name) and expr.func.id == "dict" and len(expr.args) == 1 and _is_os_environ_expr(expr.args[0]):
                return True
        return False

    # Function-scoped & module-scoped os.environ aliases & local dict-lookup bindings (ENV-043, ENV-151)
    func_env_aliases: Dict[ast.AST, Set[str]] = {}
    module_aliases: Set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            if _is_env_rebinding(stmt.value):
                module_aliases.add(stmt.targets[0].id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            if _is_env_rebinding(stmt.value):
                module_aliases.add(stmt.target.id)
    if module_aliases:
        func_env_aliases[tree] = module_aliases

    scope_local_keys: Dict[ast.AST, Dict[str, List[str]]] = {tree: {}}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            aliases: Set[str] = set()
            pos_args = list(fn.args.posonlyargs) + list(fn.args.args)
            defaults = fn.args.defaults
            if defaults:
                for arg_node, default_node in zip(pos_args[-len(defaults):], defaults):
                    if _is_os_environ_expr(default_node):
                        aliases.add(arg_node.arg)
            for arg_node, default_node in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
                if default_node is not None and _is_os_environ_expr(default_node):
                    aliases.add(arg_node.arg)
            # Injected Mapping[str, str] env parameters (ENV-090)
            all_fn_args = pos_args + list(fn.args.kwonlyargs)
            for arg_node in all_fn_args:
                if arg_node.arg in ("env", "environ", "environment") and arg_node.annotation is not None:
                    ann_src = ast.unparse(arg_node.annotation) if hasattr(ast, "unparse") else ""
                    if any(tok in ann_src for tok in ("Mapping", "MutableMapping", "_Environ", "dict[str, str]", "Dict[str, str]")):
                        aliases.add(arg_node.arg)
            # Local rebinding like `source = env or os.environ` or `env: Mapping[str, str] = os.environ` (ENV-090, ENV-107, ENV-151)
            for inner in ast.walk(fn):
                if isinstance(inner, ast.Assign) and len(inner.targets) == 1 and isinstance(inner.targets[0], ast.Name):
                    if _is_env_rebinding(inner.value):
                        aliases.add(inner.targets[0].id)
                elif isinstance(inner, ast.AnnAssign) and isinstance(inner.target, ast.Name) and inner.value is not None:
                    if _is_env_rebinding(inner.value):
                        aliases.add(inner.target.id)
            if aliases:
                func_env_aliases[fn] = aliases
            local_map: Dict[str, List[str]] = {}
            for inner in ast.walk(fn):
                if isinstance(inner, ast.Assign) and len(inner.targets) == 1 and isinstance(inner.targets[0], ast.Name):
                    resolved = _resolve_key_expr(inner.value, const_strings, const_dicts, {})
                    if resolved:
                        local_map[inner.targets[0].id] = resolved
                elif isinstance(inner, ast.AnnAssign) and isinstance(inner.target, ast.Name) and inner.value is not None:
                    resolved = _resolve_key_expr(inner.value, const_strings, const_dicts, {})
                    if resolved:
                        local_map[inner.target.id] = resolved
            if local_map:
                scope_local_keys[fn] = local_map

    def _enclosing_aliases(node: ast.AST) -> Set[str]:
        aliases: Set[str] = set()
        cur = node
        while cur in parent_map:
            cur = parent_map[cur]
            if cur in func_env_aliases:
                aliases.update(func_env_aliases[cur])
        return aliases

    def _enclosing_locals(node: ast.AST) -> Dict[str, List[str]]:
        merged: Dict[str, List[str]] = {}
        chain: List[ast.AST] = []
        cur = node
        while cur in parent_map:
            cur = parent_map[cur]
            if cur in scope_local_keys:
                chain.append(cur)
        for scope in reversed(chain):
            merged.update(scope_local_keys[scope])
        return merged

    decouple_modules: Set[str] = set()
    decouple_functions: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "decouple":
                    decouple_modules.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "decouple":
            for alias in node.names:
                if alias.name == "config":
                    decouple_functions.add(alias.asname or alias.name)
    # A rebinding anywhere makes the name ambiguous; prefer missing a reference
    # to attributing an unrelated function to python-decouple.
    shadowed = {
        node.id for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
    }
    shadowed.update(node.arg for node in ast.walk(tree) if isinstance(node, ast.arg))
    shadowed.update(node.name for node in ast.walk(tree)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            shadowed.update(a.asname or a.name.split(".")[0] for a in node.names if a.name != "decouple")
        elif isinstance(node, ast.ImportFrom) and (node.level or node.module != "decouple"):
            shadowed.update(a.asname or a.name for a in node.names)
    decouple_modules -= shadowed
    decouple_functions -= shadowed

    # Same-file & imported repo-level Python env wrapper helpers (ENV-013, ENV-073)
    local_env_helpers = _extract_python_env_helpers(text)
    imported_env_helpers: Dict[str, Tuple[int, bool]] = {}
    if repo_py_env_helpers:
        for imp_node in ast.walk(tree):
            if isinstance(imp_node, ast.ImportFrom):
                for alias in imp_node.names:
                    if alias.name in repo_py_env_helpers:
                        imported_env_helpers[alias.asname or alias.name] = repo_py_env_helpers[alias.name]
    active_py_helpers: Dict[str, Tuple[int, bool]] = dict(imported_env_helpers)
    active_py_helpers.update(local_env_helpers)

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
                    elif isinstance(stmt.value, ast.Call):
                        call_func = stmt.value.func
                        is_field_call = (
                            (isinstance(call_func, ast.Name) and call_func.id == "Field")
                            or (isinstance(call_func, ast.Attribute) and call_func.attr == "Field")
                        )
                        if is_field_call:
                            for kw in stmt.value.keywords:
                                if kw.arg in ("validation_alias", "alias"):
                                    alias_str = _extract_str_constant(kw.value)
                                    if alias_str:
                                        env_name = alias_str.upper()
                                        break
                            if stmt.value.args and isinstance(stmt.value.args[0], ast.Constant) and stmt.value.args[0].value is Ellipsis:
                                has_default = any(kw.arg in ("default", "default_factory") for kw in stmt.value.keywords)
                            elif not stmt.value.args:
                                has_default = any(kw.arg in ("default", "default_factory") for kw in stmt.value.keywords)
                            for kw in stmt.value.keywords:
                                if kw.arg == "default" and isinstance(kw.value, ast.Constant) and kw.value.value is not None:
                                    default_val = str(kw.value.value)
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
            env_aliases = _enclosing_aliases(node)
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
                    _is_os_environ_expr(func.value)
                    or (isinstance(func.value, ast.Name) and func.value.id in env_aliases)
                )
            )
            is_env_helper = (
                isinstance(func, ast.Attribute)
                and func.attr in ENV_HELPER_METHODS
                and isinstance(func.value, ast.Name)
                and func.value.id == "env"
            )
            is_decouple = (
                isinstance(func, ast.Name) and func.id in decouple_functions
                or isinstance(func, ast.Attribute) and func.attr == "config"
                and isinstance(func.value, ast.Name) and func.value.id in decouple_modules
            )
            if (is_getenv or is_environ_method or is_env_helper or is_decouple) and node.args:
                keys = _resolve_key_expr(
                    node.args[0], const_strings, const_dicts, _enclosing_locals(node)
                )
                if keys:
                    has_default = len(node.args) >= 2 or any(
                        kw.arg == "default" for kw in node.keywords
                    )
                    # 1-arg os.getenv("KEY") and os.environ.get("KEY") return None without raising (ENV-057)
                    if not has_default and (
                        is_getenv
                        or (is_environ_method and isinstance(func, ast.Attribute) and func.attr == "get")
                    ):
                        has_default = True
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
                    for key in keys:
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
            elif active_py_helpers or repo_py_env_helpers:
                helper_spec: Tuple[int, bool] | None = None
                if isinstance(func, ast.Name) and func.id in active_py_helpers:
                    helper_spec = active_py_helpers[func.id]
                elif isinstance(func, ast.Attribute) and repo_py_env_helpers and func.attr in repo_py_env_helpers:
                    helper_spec = repo_py_env_helpers[func.attr]
                if helper_spec is not None:
                    key_idx, helper_has_default = helper_spec
                    if key_idx < len(node.args):
                        keys = _resolve_key_expr(
                            node.args[key_idx], const_strings, const_dicts, _enclosing_locals(node)
                        )
                        if keys:
                            call_has_default = (
                                helper_has_default
                                or len(node.args) > key_idx + 1
                                or any(kw.arg == "default" for kw in node.keywords)
                            )
                            for key in keys:
                                if re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", key):
                                    refs.append(
                                        EnvReference(
                                            name=key,
                                            file_path=file_path,
                                            line=getattr(node, "lineno", 1),
                                            source_kind="python",
                                            has_default=call_has_default,
                                        )
                                    )

        # 3. os.environ["KEY"] or environ["KEY"] or env_alias["KEY"]
        elif isinstance(node, ast.Subscript):
            # Writes (`os.environ["KEY"] = val`) and deletes (`del os.environ["KEY"]`) are not reads (ENV-152)
            if not isinstance(node.ctx, ast.Load):
                continue
            val = node.value
            env_aliases = _enclosing_aliases(node)
            is_environ_sub = _is_os_environ_expr(val) or (
                isinstance(val, ast.Name) and val.id in env_aliases
            )
            if is_environ_sub:
                keys = _resolve_key_expr(
                    node.slice, const_strings, const_dicts, _enclosing_locals(node)
                )
                guarded_keys: Set[str] = set()
                cur_node: ast.AST = node
                while cur_node in parent_map:
                    par = parent_map[cur_node]
                    if isinstance(par, ast.If) and cur_node in par.body:
                        for test_node in ast.walk(par.test):
                            if isinstance(test_node, ast.Call) and test_node.args:
                                tf = test_node.func
                                if isinstance(tf, ast.Attribute) and (
                                    (tf.attr == "getenv" and isinstance(tf.value, ast.Name) and tf.value.id == "os")
                                    or (tf.attr == "get" and (_is_os_environ_expr(tf.value) or (isinstance(tf.value, ast.Name) and tf.value.id in env_aliases)))
                                ):
                                    guarded_keys.update(_resolve_key_expr(test_node.args[0], const_strings, const_dicts, _enclosing_locals(test_node)))
                            elif isinstance(test_node, ast.Compare) and len(test_node.ops) == 1 and isinstance(test_node.ops[0], ast.In) and len(test_node.comparators) == 1:
                                comp = test_node.comparators[0]
                                if _is_os_environ_expr(comp) or (isinstance(comp, ast.Name) and comp.id in env_aliases):
                                    guarded_keys.update(_resolve_key_expr(test_node.left, const_strings, const_dicts, _enclosing_locals(test_node)))
                    cur_node = par
                for key in keys:
                    refs.append(
                        EnvReference(
                            name=key,
                            file_path=file_path,
                            line=getattr(node, "lineno", 1),
                            source_kind="python",
                            has_default=(key in guarded_keys),
                        )
                    )

    return refs

def _extract_js_env_helpers(text: str) -> Dict[str, Tuple[int, bool]]:
    """Extract JS/TS functions/arrow functions delegating a param to process.env[param] (ENV-093, ENV-133)."""
    param_aliases = set(
        re.findall(r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s*:\s*[^=,)\n]+)?\s*=\s*process\.env\b", text)
    )
    param_aliases.update(
        re.findall(r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*:\s*(?:NodeJS\.)?ProcessEnv\b", text)
    )
    env_sources_re = "|".join([r"process\.env"] + [re.escape(a) for a in sorted(param_aliases)])
    js_helpers: Dict[str, Tuple[int, bool]] = {}
    fn_decl_re = re.compile(
        r"(?:function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s*<[^>]*>)?\s*\(([^)]*)\)|"
        r"(?:const|let)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:<[^>]*>\s*)?\(([^)]*)\)(?:\s*:[^=\n]+)?\s*=>)"
    )
    for fm in fn_decl_re.finditer(text):
        fn_name = fm.group(1) or fm.group(3)
        raw_params = fm.group(2) if fm.group(1) else fm.group(4)
        if not fn_name or not raw_params:
            continue
        param_items = _split_top_level_commas(raw_params)
        param_names: List[str] = []
        has_opt_param = False
        for pi in param_items:
            p_clean = pi.strip()
            if "=" in p_clean or "?" in p_clean.split(":")[0]:
                has_opt_param = True
            pm = re.match(r"([a-zA-Z_$][a-zA-Z0-9_$]*)", p_clean)
            param_names.append(pm.group(1) if pm else "")
        body_start = fm.end()
        brace_pos = text.find("{", body_start, min(len(text), body_start + 80))
        if brace_pos != -1:
            depth = 1
            pos = brace_pos + 1
            while pos < len(text) and depth > 0 and pos - brace_pos < 4000:
                ch = text[pos]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                pos += 1
            body = text[brace_pos:pos]
        else:
            nl = text.find("\n", body_start)
            body = text[body_start:nl if nl != -1 else len(text)]
        for p_idx, pname in enumerate(param_names):
            if not pname:
                continue
            if re.search(rf"(?:{env_sources_re})\[\s*{re.escape(pname)}\s*\]", body):
                body_has_def = has_opt_param or len(param_names) >= 2 or "??" in body or "||" in body
                js_helpers[fn_name] = (p_idx, body_has_def)
                break
    return js_helpers


def _scan_js_ts(
    text: str,
    file_path: str,
    source_kind: str,
    include_builtins: bool = False,
    repo_js_env_helpers: Dict[str, Tuple[int, bool]] | None = None,
) -> List[EnvReference]:
    refs: List[EnvReference] = []
    vite_builtins = {"DEV", "PROD", "MODE", "BASE_URL", "SSR"}
    fallback = re.compile(
        r"""^\s*(?:as\s+[A-Za-z0-9_$<>\[\]|&\s]+)?(?:\?\?|\|\||===|!==|==|!=|\?(?![?.]))"""
    )
    vite_define_key_tail = re.compile(r"""^['"]\s*:""")
    lines = text.splitlines()

    def _has_fallback_after(idx: int, col_end: int) -> bool:
        tail = lines[idx][col_end:]
        if fallback.match(tail):
            return True
        # TS type assertion to nullable/undefined union, e.g. `import.meta.env.VITE_FOO as string | undefined` (ENV-122)
        if re.match(r"""^\s*as\s+[^;,\n]*\b(?:undefined|null)\b""", tail):
            return True
        # Multiline nullish/OR default on next non-empty line (ENV-091)
        if tail.strip() == "" or tail.strip().startswith("//"):
            for nxt in lines[idx + 1:idx + 4]:
                ns = nxt.strip()
                if not ns or ns.startswith("//"):
                    continue
                return bool(fallback.match(ns))
        return False

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for pat in JS_PATTERNS:
            for m in pat.finditer(line):
                name = m.group(1)
                # Skip Vite `define: { 'import.meta.env.VITE_FOO': ... }` compile-time string key literals (ENV-103)
                if (
                    m.group(0).startswith("import.meta.env.")
                    and m.start() > 0
                    and line[m.start() - 1] in ("'", '"')
                    and vite_define_key_tail.match(line[m.end():])
                ):
                    continue
                if not include_builtins and m.group(0).startswith("import.meta.env.") and name in vite_builtins:
                    continue
                refs.append(EnvReference(name, file_path, line_no, source_kind,
                                         has_default=_has_fallback_after(idx, m.end())))

    # Single-line and multiline destructuring from process.env / import.meta.env / Bun.env / Vite loadEnv() (ENV-088)
    destructure_re = re.compile(
        r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:process\.env|import\.meta\.env|Bun\.env|loadEnv\s*\([^)]*\))",
        re.S,
    )
    for match in destructure_re.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        if text[line_start:match.start()].lstrip().startswith(("//", "/*", "*")):
            continue
        body_start_line = text.count("\n", 0, match.start(1)) + 1
        body = match.group(1)
        # Strip comment lines inside destructure body without shifting line numbers
        cleaned_body = "\n".join(
            "" if bl.lstrip().startswith(("//", "/*", "*")) else bl
            for bl in body.splitlines()
        )
        for item_match in JS_DESTRUCTURE_ITEM_PATTERN.finditer(cleaned_body):
            name = item_match.group(1)
            if not include_builtins and "import.meta.env" in match.group(0) and name in vite_builtins:
                continue
            raw_default = item_match.group(2)
            has_default = raw_default is not None
            default_val = raw_default.strip().strip("'\"") if raw_default else None
            item_line = body_start_line + cleaned_body.count("\n", 0, item_match.start())
            refs.append(
                EnvReference(
                    name=name,
                    file_path=file_path,
                    line=item_line,
                    source_kind=source_kind,
                    has_default=has_default,
                    default_value=default_val,
                )
            )

    # Detect injected `env = process.env`, `env: NodeJS.ProcessEnv = process.env`, or `env: NodeJS.ProcessEnv` (ENV-059, ENV-093)
    param_aliases = set(
        re.findall(r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s*:\s*[^=,)\n]+)?\s*=\s*process\.env\b", text)
    )
    param_aliases.update(
        re.findall(r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*:\s*(?:NodeJS\.)?ProcessEnv\b", text)
    )
    seen_all = {(r.name, r.line) for r in refs}
    if param_aliases:
        alias_alt = "|".join(re.escape(a) for a in sorted(param_aliases))
        alias_pats = [
            re.compile(rf"\b(?:{alias_alt})\.([A-Z][A-Z0-9_]{{1,}})\b"),
            re.compile(rf"""\b(?:{alias_alt})\[['"]([A-Z][A-Z0-9_]{{1,}})['"]\]"""),
        ]
        for idx, line in enumerate(lines):
            line_no = idx + 1
            if line.lstrip().startswith(("//", "/*", "*")):
                continue
            for pat in alias_pats:
                for m in pat.finditer(line):
                    name = m.group(1)
                    if (name, line_no) not in seen_all:
                        seen_all.add((name, line_no))
                        refs.append(EnvReference(name, file_path, line_no, source_kind,
                                                 has_default=_has_fallback_after(idx, m.end())))

    # Detect mapping object lookup `env[ENV_NAMES[field]]` / `process.env[ENV_NAMES[...]]` (ENV-093)
    env_sources_re = "|".join([r"process\.env"] + [re.escape(a) for a in sorted(param_aliases)])
    mapped_objs = set(re.findall(rf"(?:{env_sources_re})\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\[", text))
    for obj_name in sorted(mapped_objs):
        obj_m = re.search(rf"\b(?:const|let|var)\s+{re.escape(obj_name)}(?:\s*:[^=]+)?\s*=\s*\{{([^}}]+)\}}", text, re.S)
        if not obj_m:
            continue
        obj_body = obj_m.group(1)
        obj_base_line = text.count("\n", 0, obj_m.start(1)) + 1
        for vm in re.finditer(r"""['"]([A-Z][A-Z0-9_]{2,})['"]""", obj_body):
            key = vm.group(1)
            lno = obj_base_line + obj_body.count("\n", 0, vm.start())
            if (key, lno) not in seen_all:
                seen_all.add((key, lno))
                refs.append(EnvReference(key, file_path, lno, source_kind, has_default=True))

    # Detect single-file and cross-file imported JS/TS wrapper helpers delegating a param to process.env[param] (ENV-093, ENV-133)
    js_helpers = _extract_js_env_helpers(text)
    if repo_js_env_helpers:
        for hname, hspec in repo_js_env_helpers.items():
            if hname not in js_helpers and re.search(rf"\b(?:import|require)\b[^\n;]*\b{re.escape(hname)}\b", text):
                js_helpers[hname] = hspec

    if js_helpers:
        helper_alt = "|".join(re.escape(h) for h in sorted(js_helpers, key=len, reverse=True))
        call_re = re.compile(rf"(?<![.\w$])({helper_alt})\s*(?:<[^>]*>)?\s*\(([^)\n]+)\)")
        for idx, line in enumerate(lines):
            line_no = idx + 1
            ls = line.lstrip()
            if ls.startswith(("//", "/*", "*", "function ", "export function ")):
                continue
            for cm in call_re.finditer(line):
                hname = cm.group(1)
                prefix_before = line[:cm.start()].rstrip()
                if prefix_before.endswith(("function", "const", "let", "var")):
                    continue
                k_idx, h_has_def = js_helpers[hname]
                args = _split_top_level_commas(cm.group(2))
                if k_idx < len(args):
                    am = re.fullmatch(r"""\s*['"]([A-Z][A-Z0-9_]{2,})['"]\s*""", args[k_idx])
                    if am:
                        key = am.group(1)
                        if (key, line_no) not in seen_all:
                            seen_all.add((key, line_no))
                            call_has_def = h_has_def or len(args) > k_idx + 1
                            refs.append(EnvReference(key, file_path, line_no, source_kind, has_default=call_has_def))

    # Detect Zod environment schemas parsed from process.env (ENV-146):
    #   const envSchema = z.object({ KEY: z.string().default(...) }); envSchema.safeParse(process.env)
    #   z.object({ KEY: z.string() }).parse(process.env)
    if re.search(r"\.(?:safeParse|parse)\(\s*process\.env\b", text):
        zod_bodies: List[Tuple[str, int]] = []
        # 1) Inline z.object({ ... }).safeParse(process.env) / .parse(process.env)
        for zm in re.finditer(r"\bz\.object\s*\(\s*\{", text):
            open_b = zm.end() - 1
            depth = 1
            pos = open_b + 1
            while pos < len(text) and depth > 0 and pos - open_b < 20000:
                if text[pos] == "{":
                    depth += 1
                elif text[pos] == "}":
                    depth -= 1
                pos += 1
            if depth != 0:
                continue
            tail_after = text[pos:pos + 120]
            if re.match(r"^\s*\)\s*(?:\.[A-Za-z0-9_]+\([^)]*\)\s*)*\.(?:safeParse|parse)\(\s*process\.env\b", tail_after):
                zod_bodies.append((text[open_b + 1:pos - 1], text.count("\n", 0, open_b + 1) + 1))
            else:
                # 2) Named schema: const <name> = z.object({ ... }) ... <name>.safeParse(process.env)
                line_start = text.rfind("\n", 0, zm.start()) + 1
                lhs = text[line_start:zm.start()]
                nm = re.search(r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*$", lhs)
                if nm and re.search(rf"\b{re.escape(nm.group(1))}\s*\.(?:safeParse|parse)\(\s*process\.env\b", text):
                    zod_bodies.append((text[open_b + 1:pos - 1], text.count("\n", 0, open_b + 1) + 1))

        for zbody, zbase_line in zod_bodies:
            # Extract top-level UPPER_SNAKE keys inside z.object({ ... })
            b_depth = 0
            p_depth = 0
            cur_key: str | None = None
            cur_line = zbase_line
            cur_expr: List[str] = []

            def _flush_zod_key() -> None:
                nonlocal cur_key, cur_expr
                if not cur_key:
                    return
                expr_str = " ".join(cur_expr)
                has_def = bool(re.search(r"\.(?:default|optional|nullish|catch)\s*\(", expr_str))
                if (cur_key, cur_line) not in seen_all:
                    seen_all.add((cur_key, cur_line))
                    refs.append(EnvReference(cur_key, file_path, cur_line, source_kind, has_default=has_def))
                cur_key = None
                cur_expr = []

            for rel_idx, zline in enumerate(zbody.splitlines()):
                zstrip = zline.strip()
                if not zstrip or zstrip.startswith(("//", "/*", "*")):
                    continue
                if b_depth == 0 and p_depth == 0:
                    km = re.match(r"^['\"]?([A-Z][A-Z0-9_]{1,})['\"]?\s*:\s*(.*)$", zstrip)
                    if km:
                        _flush_zod_key()
                        cur_key = km.group(1)
                        cur_line = zbase_line + rel_idx
                        cur_expr = [km.group(2)]
                    elif cur_key:
                        cur_expr.append(zstrip)
                elif cur_key:
                    cur_expr.append(zstrip)
                for ch in zstrip:
                    if ch == "{":
                        b_depth += 1
                    elif ch == "}":
                        b_depth = max(0, b_depth - 1)
                    elif ch == "(":
                        p_depth += 1
                    elif ch == ")":
                        p_depth = max(0, p_depth - 1)
            _flush_zod_key()

    return refs


def _scan_k8s_yaml(text: str, file_path: str) -> List[EnvReference]:
    """Detect env variable names declared under Kubernetes manifest `env:` blocks."""
    refs: List[EnvReference] = []
    if "apiVersion:" not in text or "kind:" not in text:
        return refs
    # Skip Tekton pipeline/task/stepAction manifests whose env blocks bind $(params.*) (ENV-126)
    if re.search(r"^\s*apiVersion:\s*['\"]?tekton\.dev/", text, re.M):
        return refs

    in_env_block = False
    env_indent = -1
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        line_no = idx + 1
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
                has_bound_value = False
                is_tekton_param = False
                for nxt in lines[idx + 1:]:
                    ns = nxt.strip()
                    if not ns or ns.startswith("#"):
                        continue
                    ni = len(nxt) - len(nxt.lstrip())
                    if ni <= indent:
                        break
                    if ns.startswith(("value:", "valueFrom:")):
                        has_bound_value = True
                        if "$(params." in ns or "$(workspaces." in ns or "$(results." in ns:
                            is_tekton_param = True
                        break
                if is_tekton_param:
                    continue
                refs.append(
                    EnvReference(
                        name=m.group(1),
                        file_path=file_path,
                        line=line_no,
                        source_kind="kubernetes",
                        has_default=has_bound_value,
                    )
                )
    return refs


_GO_PKG_RE = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)
_GO_CONST_SINGLE_RE = re.compile(r'^\s*const\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:string\s*)?=\s*"([A-Z][A-Z0-9_]{1,})"', re.M)
_GO_CONST_BLOCK_RE = re.compile(r"^\s*const\s*\(([^)]*)\)", re.M | re.S)
_GO_CONST_LINE_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:string\s*)?=\s*"([A-Z][A-Z0-9_]{1,})"', re.M)
_GO_CONST_REF_RE = re.compile(r"\bos\.(?:Getenv|LookupEnv)\(\s*(?:([A-Za-z_][A-Za-z0-9_]*)\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_GO_LOCAL_STR_VAR_RE = re.compile(r'\b(?:var\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:string\s*)?:?=\s*"([A-Z][A-Z0-9_]{1,})"')
_GO_ASSIGN_GETENV_RE = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)(?:\s*,\s*([a-zA-Z_][a-zA-Z0-9_]*))?\s*:?=\s*os\.(?:Getenv|LookupEnv)\(')
_GO_STRUCT_START_RE = re.compile(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\s*\{", re.M)
_GO_ENVCONFIG_PROC_RE = re.compile(
    r'\benvconfig\.(?:Must)?Process\(\s*("(?:[^"]*)"|[A-Za-z_][A-Za-z0-9_.]*)\s*,\s*&?([A-Za-z_][A-Za-z0-9_]*)\s*\)'
)


def _camel_to_upper_snake(name: str) -> str:
    s1 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    s2 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s1)
    return s2.upper()


def _extract_go_file_constants(text: str) -> Tuple[str, Dict[str, str]]:
    pkg_m = _GO_PKG_RE.search(text)
    pkg = pkg_m.group(1) if pkg_m else ""
    consts: Dict[str, str] = {}
    for m in _GO_CONST_SINGLE_RE.finditer(text):
        consts[m.group(1)] = m.group(2)
    for bm in _GO_CONST_BLOCK_RE.finditer(text):
        for lm in _GO_CONST_LINE_RE.finditer(bm.group(1)):
            consts[lm.group(1)] = lm.group(2)
    return pkg, consts


def _extract_go_structs(text: str) -> Tuple[str, Dict[str, List[Tuple[str, bool, int]]]]:
    """Extract Go struct fields with envconfig naming/default metadata (ENV-084).

    Returns (package_name, {StructName: [(derived_key_without_prefix, has_default, line_no), ...]}).
    """
    pkg_m = _GO_PKG_RE.search(text)
    pkg = pkg_m.group(1) if pkg_m else ""
    structs: Dict[str, List[Tuple[str, bool, int]]] = {}
    lines = text.splitlines()
    for m in _GO_STRUCT_START_RE.finditer(text):
        struct_name = m.group(1)
        start_line_idx = text.count("\n", 0, m.start())
        fields: List[Tuple[str, bool, int]] = []
        depth = 0
        for idx in range(start_line_idx, len(lines)):
            raw_line = lines[idx]
            stripped = raw_line.strip()
            if idx == start_line_idx:
                depth += raw_line.count("{") - raw_line.count("}")
                if depth <= 0:
                    break
                continue
            if stripped.startswith("//") or stripped.startswith("/*"):
                continue
            depth += raw_line.count("{") - raw_line.count("}")
            if depth <= 0:
                break
            if depth != 1 or not stripped:
                continue
            fm = re.match(r"^([A-Z][A-Za-z0-9_]*)\s+[^`]+(?:`([^`]*)`)?", stripped)
            if not fm:
                continue
            fname, tag_str = fm.group(1), fm.group(2) or ""
            if 'ignored:"true"' in tag_str or 'envconfig:"-"' in tag_str:
                continue
            ec_m = re.search(r'envconfig:"([^"]+)"', tag_str)
            split_words = 'split_words:"true"' in tag_str
            required_tag = 'required:"true"' in tag_str
            has_default_tag = bool(re.search(r'default:"[^"]*"', tag_str))
            if ec_m and ec_m.group(1):
                key = ec_m.group(1).upper()
            elif split_words:
                key = _camel_to_upper_snake(fname)
            else:
                key = fname.upper()
            has_default = has_default_tag and not required_tag
            fields.append((key, has_default, idx + 1))
        if fields:
            structs[struct_name] = fields
    return pkg, structs


def _go_has_empty_fallback(lines: List[str], idx: int) -> bool:
    """Detect `if v == ""`, `if len(v) == 0`, `if !ok`, or inline empty checks after os.Getenv (ENV-034)."""
    line = lines[idx]
    if (
        re.search(r'os\.Getenv\([^)]+\)\s*(?:==|!=)\s*""', line)
        or re.search(r'\bif\b.*os\.Getenv\([^)]+\).*(?:(?:==|!=)\s*""|(?:==|>)\s*0)', line)
    ):
        return True
    am = _GO_ASSIGN_GETENV_RE.search(line)
    if not am:
        return False
    var_name = am.group(1)
    ok_name = am.group(2)
    lookahead = 0
    for nxt in lines[idx + 1:]:
        ns = nxt.strip()
        if not ns or ns.startswith("//"):
            continue
        lookahead += 1
        if lookahead > 4:
            break
        if re.search(rf'\bif\s+(?:{re.escape(var_name)}\s*(?:==|!=)\s*""|len\(\s*{re.escape(var_name)}\s*\)\s*(?:==|>)\s*0)', ns):
            return True
        if ok_name and re.search(rf'\bif\s+!?{re.escape(ok_name)}\b', ns):
            return True
    return False


def _extract_go_env_helpers(text: str) -> Tuple[str, Dict[str, Tuple[int, bool]]]:
    """Extract Go functions/methods delegating a string param to os.Getenv/os.LookupEnv (ENV-098, ENV-125, ENV-145, ENV-150)."""
    pkg_m = _GO_PKG_RE.search(text)
    pkg = pkg_m.group(1) if pkg_m else ""
    helpers: Dict[str, Tuple[int, bool]] = {}
    env_func_types = set(
        re.findall(r"\btype\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+func\s*\(\s*(?:[a-zA-Z_][a-zA-Z0-9_]*\s+)?string\s*\)\s*string\b", text)
    )
    parsed_fns: List[Tuple[str, str | None, str | None, List[str], str]] = []
    for fm in re.finditer(
        r"\bfunc\s+(?:\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+\*?([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)[^{]*\{",
        text,
    ):
        recv_var = fm.group(1)
        recv_type = fm.group(2)
        fn_name = fm.group(3)
        raw_params = fm.group(4).strip()
        if not raw_params:
            continue
        param_names: List[str] = []
        for pitem in _split_top_level_commas(raw_params):
            pm = re.match(r"\s*([a-zA-Z_][a-zA-Z0-9_]*)\b", pitem)
            if pm:
                param_names.append(pm.group(1))
        if not param_names:
            continue
        depth = 1
        pos = fm.end()
        while pos < len(text) and depth > 0 and pos - fm.end() < 4000:
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        body = text[fm.end():pos]
        parsed_fns.append((fn_name, recv_var, recv_type, param_names, body))

    # Pass 1: direct os.Getenv / os.LookupEnv or func-type receiver calls (`e(key)`)
    for fn_name, recv_var, recv_type, param_names, body in parsed_fns:
        for p_idx, pname in enumerate(param_names):
            direct_os = re.search(rf"\bos\.(?:Getenv|LookupEnv)\(\s*{re.escape(pname)}\s*\)", body)
            direct_recv_fn = (
                recv_var is not None
                and recv_type in env_func_types
                and re.search(rf"\b{re.escape(recv_var)}\(\s*{re.escape(pname)}\s*\)", body)
            )
            if direct_os or direct_recv_fn:
                body_has_def = len(param_names) >= 2 or '== ""' in body or "!ok" in body or '!= ""' in body
                helpers[fn_name] = (p_idx, body_has_def)
                break

    # Pass 2-3: transitive same-file wrappers (e.g. `r.raw(key)` -> `r.text(key)` -> `r.getenvInt(key, def)`)
    for _ in range(3):
        added = False
        for fn_name, recv_var, _recv_type, param_names, body in parsed_fns:
            if fn_name in helpers:
                continue
            for p_idx, pname in enumerate(param_names):
                for existing_fn in list(helpers.keys()):
                    call_pat = (
                        rf"(?:\b{re.escape(recv_var)}\.)?\b{re.escape(existing_fn)}\(\s*{re.escape(pname)}\s*(?:,|\))"
                        if recv_var
                        else rf"\b{re.escape(existing_fn)}\(\s*{re.escape(pname)}\s*(?:,|\))"
                    )
                    if re.search(call_pat, body):
                        body_has_def = len(param_names) >= 2 or '== ""' in body or "!ok" in body or '!= ""' in body or helpers[existing_fn][1]
                        helpers[fn_name] = (p_idx, body_has_def)
                        added = True
                        break
                if fn_name in helpers:
                    break
        if not added:
            break

    return pkg, helpers


def _scan_go(
    text: str,
    file_path: str,
    repo_go_consts: Dict[Tuple[str, str], str] | None = None,
    repo_go_structs: Dict[Tuple[str, str], List[Tuple[str, bool, int]]] | None = None,
    repo_go_helpers: Dict[Tuple[str, str], Tuple[int, bool]] | None = None,
) -> List[EnvReference]:
    lines = text.splitlines()
    refs: List[EnvReference] = []
    seen: Set[Tuple[str, int]] = set()

    # 1. Direct os.Getenv / os.LookupEnv / viper.* literals + ENV-034 fallback check
    for idx, line in enumerate(lines):
        line_no = idx + 1
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for pat in GO_PATTERNS:
            for m in pat.finditer(line):
                name = m.group(1)
                has_def = _go_has_empty_fallback(lines, idx)
                seen.add((name, line_no))
                refs.append(EnvReference(name=name, file_path=file_path, line=line_no, source_kind="go", has_default=has_def))

    # 2. Constants and local string variable indirection (ENV-080)
    pkg, local_consts = _extract_go_file_constants(text)
    local_vars: Dict[str, str] = {}
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for lm in _GO_LOCAL_STR_VAR_RE.finditer(line):
            local_vars[lm.group(1)] = lm.group(2)

    for idx, line in enumerate(lines):
        line_no = idx + 1
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for m in _GO_CONST_REF_RE.finditer(line):
            qual_pkg, ident = m.group(1), m.group(2)
            resolved: str | None = None
            if qual_pkg is None:
                resolved = local_consts.get(ident) or local_vars.get(ident)
                if resolved is None and repo_go_consts and pkg:
                    resolved = repo_go_consts.get((pkg, ident))
            elif repo_go_consts:
                resolved = repo_go_consts.get((qual_pkg, ident))
            if resolved and (resolved, line_no) not in seen:
                seen.add((resolved, line_no))
                has_def = _go_has_empty_fallback(lines, idx)
                refs.append(EnvReference(name=resolved, file_path=file_path, line=line_no, source_kind="go", has_default=has_def))

    # 3. Anonymous struct slice tables iterated with os.Getenv(item.field) (ENV-080)
    field_accesses = set(re.findall(r"\bos\.(?:Getenv|LookupEnv)\(\s*[a-zA-Z_][a-zA-Z0-9_]*\.([a-zA-Z_][a-zA-Z0-9_]*)\s*\)", text))
    if field_accesses:
        for tm in re.finditer(r"\[\]struct\s*\{([^}]+)\}\s*\{", text):
            struct_def = tm.group(1)
            # Determine string field names & positions in the anonymous struct
            field_names: List[str] = []
            for fseg in re.split(r"[\n;]", struct_def):
                fseg = fseg.strip()
                if not fseg:
                    continue
                fm = re.match(r"([a-zA-Z_][a-zA-Z0-9_]*)\s+([a-zA-Z0-9_*\[\]]+)", fseg)
                if fm:
                    field_names.append(fm.group(1))
            matching_fields = [f for f in field_names if f in field_accesses]
            if not matching_fields:
                continue
            # Scan balanced braces of the slice literal
            body_start = tm.end()
            depth = 1
            pos = body_start
            while pos < len(text) and depth > 0:
                if text[pos] == "{":
                    depth += 1
                elif text[pos] == "}":
                    depth -= 1
                pos += 1
            slice_body = text[body_start:pos - 1]
            base_line = text.count("\n", 0, body_start) + 1
            for lm in re.finditer(r'"([A-Z][A-Z0-9_]{2,})"', slice_body):
                key = lm.group(1)
                lno = base_line + slice_body.count("\n", 0, lm.start())
                if (key, lno) not in seen:
                    seen.add((key, lno))
                    refs.append(EnvReference(name=key, file_path=file_path, line=lno, source_kind="go", has_default=True))

    # 4. github.com/kelseyhightower/envconfig Process/MustProcess (ENV-084)
    if "envconfig" in text:
        _, local_structs = _extract_go_structs(text)
        # Map local variable names to their (pkg_qualifier, StructTypeName)
        var_types: Dict[str, Tuple[str | None, str]] = {}
        for vm in re.finditer(r"\bvar\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?([A-Z][A-Za-z0-9_]*)\b", text):
            var_types[vm.group(1)] = (vm.group(2), vm.group(3))
        for vm in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:=\s*&?(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?([A-Z][A-Za-z0-9_]*)\s*\{", text):
            var_types[vm.group(1)] = (vm.group(2), vm.group(3))
        for vm in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s+\*?(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?([A-Z][A-Za-z0-9_]*)\b", text):
            var_types.setdefault(vm.group(1), (vm.group(2), vm.group(3)))

        for pm in _GO_ENVCONFIG_PROC_RE.finditer(text):
            raw_prefix, cfg_var = pm.group(1), pm.group(2)
            proc_line = text.count("\n", 0, pm.start()) + 1
            prefix = ""
            if raw_prefix.startswith('"') and raw_prefix.endswith('"'):
                prefix = raw_prefix[1:-1]
            else:
                if "." in raw_prefix:
                    qp, qi = raw_prefix.split(".", 1)
                    prefix = (repo_go_consts or {}).get((qp, qi), "")
                else:
                    prefix = local_consts.get(raw_prefix) or local_vars.get(raw_prefix) or (repo_go_consts or {}).get((pkg, raw_prefix), "")
            if cfg_var not in var_types:
                continue
            qpkg, stype = var_types[cfg_var]
            fields: List[Tuple[str, bool, int]] | None = None
            if qpkg is None:
                fields = local_structs.get(stype)
                if fields is None and repo_go_structs and pkg:
                    fields = repo_go_structs.get((pkg, stype))
            elif repo_go_structs:
                fields = repo_go_structs.get((qpkg, stype))
            if not fields:
                continue
            norm_prefix = f"{prefix.upper()}_" if prefix else ""
            for fkey, fdef, _ in fields:
                full_key = f"{norm_prefix}{fkey}" if norm_prefix and not fkey.startswith(norm_prefix) else fkey
                if (full_key, proc_line) not in seen:
                    seen.add((full_key, proc_line))
                    refs.append(EnvReference(name=full_key, file_path=file_path, line=proc_line, source_kind="go", has_default=fdef))

    # 5. Same-file and same-package Go env wrapper helpers & local closures (ENV-098, ENV-125, ENV-145, ENV-150)
    _, go_helpers = _extract_go_env_helpers(text)
    if repo_go_helpers and pkg:
        for (hpkg, hname), hspec in repo_go_helpers.items():
            if hpkg == pkg and hname not in go_helpers:
                go_helpers[hname] = hspec
    # Local closure aliases like `get := os.Getenv` or `get := func(key string) string { ... os.Getenv(key) ... }`
    for cm in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:=\s*os\.(?:Getenv|LookupEnv)\b", text):
        go_helpers.setdefault(cm.group(1), (0, False))
    for cm in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:=\s*func\s*\(([^)]*)\)[^{]*\{", text):
        cname = cm.group(1)
        if cname in go_helpers:
            continue
        pnames = [
            pm.group(1)
            for pitem in _split_top_level_commas(cm.group(2).strip())
            if (pm := re.match(r"\s*([a-zA-Z_][a-zA-Z0-9_]*)\b", pitem))
        ]
        if not pnames:
            continue
        depth = 1
        pos = cm.end()
        while pos < len(text) and depth > 0 and pos - cm.end() < 2000:
            if text[pos] == "{":
                depth += 1
            elif text[pos] == "}":
                depth -= 1
            pos += 1
        cbody = text[cm.end():pos]
        for p_idx, pname in enumerate(pnames):
            if re.search(rf"\bos\.(?:Getenv|LookupEnv)\(\s*{re.escape(pname)}\s*\)", cbody):
                c_has_def = len(pnames) >= 2 or '== ""' in cbody or "!ok" in cbody or '!= ""' in cbody
                go_helpers[cname] = (p_idx, c_has_def)
                break

    if go_helpers:
        h_alt = "|".join(re.escape(h) for h in sorted(go_helpers, key=len, reverse=True))
        go_call_re = re.compile(rf"(?:(?<![\w.])|(?:[a-zA-Z_][a-zA-Z0-9_]*\.))({h_alt})\s*\(([^)\n]+)\)")
        for idx, line in enumerate(lines):
            line_no = idx + 1
            ls = line.lstrip()
            if ls.startswith(("//", "/*", "func ")):
                continue
            for cm in go_call_re.finditer(line):
                hname = cm.group(1)
                k_idx, h_has_def = go_helpers[hname]
                args = _split_top_level_commas(cm.group(2))
                if k_idx < len(args):
                    arg_s = args[k_idx].strip()
                    resolved_k: str | None = None
                    lm = re.fullmatch(r'"([A-Z][A-Z0-9_]{1,})"', arg_s)
                    if lm:
                        resolved_k = lm.group(1)
                    elif arg_s in local_consts:
                        resolved_k = local_consts[arg_s]
                    elif arg_s in local_vars:
                        resolved_k = local_vars[arg_s]
                    if resolved_k and (resolved_k, line_no) not in seen:
                        seen.add((resolved_k, line_no))
                        call_has_def = h_has_def or len(args) > k_idx + 1 or _go_has_empty_fallback(lines, idx)
                        refs.append(EnvReference(name=resolved_k, file_path=file_path, line=line_no, source_kind="go", has_default=call_has_def))

    return refs


_RUST_OPTIONAL_CHAIN_RE = re.compile(
    r"^\s*(?:\.ok\s*\(|\.unwrap_or(?:_else|_default)?\s*\(|\.map_or(?:_else)?\s*\(|\.is_(?:ok|err|some|none)\s*\()"
)
_RUST_OPTION_ENV_RE = re.compile(r'\boption_env!\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)')
_RUST_ENV_MACRO_RE = re.compile(r'(?<!option_)\benv!\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)')
_RUST_ENV_VAR_RE = re.compile(r'\benv::(?:var|var_os)\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)')
_RUST_ENV_FILTER_RE = re.compile(r'\bEnvFilter::(?:try_)?from_env\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)')
_RUST_CLOSURE_ENV_RE = re.compile(
    r"\blet\s+([a-z_][a-z0-9_]*)\s*=\s*\|\s*([a-z_][a-z0-9_]*)(?:\s*:[^|]*)?\|\s*([^;\n]+)"
)
_RUST_FN_START_RE = re.compile(
    r"\bfn\s+([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)


def _split_top_level_commas(s: str) -> List[str]:
    parts: List[str] = []
    depth = 0
    cur: List[str] = []
    for ch in s:
        if ch in "([<":
            depth += 1
        elif ch in ")]>":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _find_rust_env_maps_and_wrappers(text: str) -> Tuple[Set[str], Set[str], Dict[str, int]]:
    """Find Rust env::vars()-derived map names, env-lookup closures, and same-file fn wrappers (ENV-035, ENV-062)."""
    env_maps: Set[str] = set()
    env_closures: Set[str] = set()
    env_fns: Dict[str, int] = {}

    # Detect HashMap/BTreeMap populated from env::vars() or vars.into_iter() in a file mentioning env::vars()
    has_env_vars = "env::vars(" in text or "env::vars_os(" in text
    if has_env_vars:
        for m in re.finditer(r"\blet\s+(?:mut\s+)?([a-z_][a-z0-9_]*)\s*(?::[^=]+)?=\s*([^;]+);", text, re.S):
            var_name, rhs = m.group(1), m.group(2)
            if "env::vars" in rhs or ("vars" in rhs and ".into_iter(" in rhs and ".collect(" in rhs):
                env_maps.add(var_name)

    # Detect local env lookup closures: let get = |k: &str| env.get(k)... or let lookup = |k| env::var(k)...
    for m in _RUST_CLOSURE_ENV_RE.finditer(text):
        cname, param, body = m.group(1), m.group(2), m.group(3)
        if re.search(rf"\benv::(?:var|var_os)\(\s*{re.escape(param)}\b", body):
            env_closures.add(cname)
        elif any(re.search(rf"\b{re.escape(mp)}\.get\(\s*{re.escape(param)}\b", body) for mp in env_maps):
            env_closures.add(cname)

    # Detect same-file helper functions delegating a &str param to env::var(param) or a closure param
    for m in _RUST_FN_START_RE.finditer(text):
        fname = m.group(1)
        open_p = m.end() - 1
        depth = 0
        close_p = -1
        for pos in range(open_p, min(len(text), open_p + 500)):
            if text[pos] == "(":
                depth += 1
            elif text[pos] == ")":
                depth -= 1
                if depth == 0:
                    close_p = pos
                    break
        if close_p == -1:
            continue
        params_raw = text[open_p + 1:close_p]
        param_names: List[str] = []
        for p in _split_top_level_commas(params_raw):
            if not p or p in ("self", "&self", "&mut self"):
                continue
            pname = p.split(":")[0].strip().lstrip("mut ").strip()
            if pname:
                param_names.append(pname)
        if not param_names:
            continue
        brace_pos = text.find("{", close_p)
        if brace_pos == -1 or brace_pos - close_p > 200:
            continue
        # Scan a bounded window of the function body
        body_win = text[brace_pos:brace_pos + 1500]
        for idx, pname in enumerate(param_names):
            if re.search(rf"\benv::(?:var|var_os)\(\s*{re.escape(pname)}\b", body_win):
                env_fns[fname] = idx
                break
            if any(re.search(rf"\b{re.escape(cn)}\(\s*{re.escape(pname)}\b", body_win) for cn in env_closures):
                env_fns[fname] = idx
                break
        # Also detect helper taking a lookup closure parameter: fn flag(lookup: &impl Fn(&str)..., key: &str, ...)
        if fname not in env_fns and len(param_names) >= 2 and ("Fn(" in params_raw or "FnMut(" in params_raw):
            for idx, pname in enumerate(param_names):
                if idx > 0 and re.search(rf"\b{re.escape(param_names[0])}\(\s*{re.escape(pname)}\b", body_win):
                    env_fns[fname] = idx
                    break

    return env_maps, env_closures, env_fns


def _scan_rust(text: str, file_path: str) -> List[EnvReference]:
    refs: List[EnvReference] = []
    lines = text.splitlines()
    env_maps, env_closures, env_fns = _find_rust_env_maps_and_wrappers(text)
    map_pats = [re.compile(rf'\b{re.escape(mp)}\.get\(\s*"([A-Z][A-Z0-9_]{{1,}})"\s*\)') for mp in sorted(env_maps)]
    closure_pats = [re.compile(rf'\b{re.escape(cn)}\(\s*"([A-Z][A-Z0-9_]{{1,}})"\s*\)') for cn in sorted(env_closures)]
    fn_pats = [
        (re.compile(rf'\b{re.escape(fn)}\(([^)]+)\)'), key_idx)
        for fn, key_idx in sorted(env_fns.items())
    ]

    seen: Set[Tuple[str, int]] = set()
    for idx, line in enumerate(lines):
        line_no = idx + 1
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        next_line = lines[idx + 1] if idx + 1 < len(lines) else ""
        for m in _RUST_OPTION_ENV_RE.finditer(line):
            seen.add((m.group(1), line_no))
            refs.append(EnvReference(name=m.group(1), file_path=file_path, line=line_no, source_kind="rust", has_default=True))
        for m in _RUST_ENV_MACRO_RE.finditer(line):
            seen.add((m.group(1), line_no))
            refs.append(EnvReference(name=m.group(1), file_path=file_path, line=line_no, source_kind="rust", has_default=False))
        for pat in (_RUST_ENV_VAR_RE, _RUST_ENV_FILTER_RE):
            for m in pat.finditer(line):
                tail = line[m.end():]
                before = line[:m.start()]
                has_default = (
                    bool(_RUST_OPTIONAL_CHAIN_RE.match(tail))
                    or (not tail.strip() and bool(_RUST_OPTIONAL_CHAIN_RE.match(next_line)))
                    or bool(re.search(r"\bif\s+let\s+(?:Ok|Some)\s*\(", before))
                )
                seen.add((m.group(1), line_no))
                refs.append(EnvReference(name=m.group(1), file_path=file_path, line=line_no, source_kind="rust", has_default=has_default))
        for pat in map_pats + closure_pats:
            for m in pat.finditer(line):
                key = m.group(1)
                if (key, line_no) in seen:
                    continue
                tail = line[m.end():]
                has_default = bool(_RUST_OPTIONAL_CHAIN_RE.match(tail)) or (not tail.strip() and bool(_RUST_OPTIONAL_CHAIN_RE.match(next_line)))
                seen.add((key, line_no))
                refs.append(EnvReference(name=key, file_path=file_path, line=line_no, source_kind="rust", has_default=has_default))
        for fpat, key_idx in fn_pats:
            if stripped.startswith("fn ") or stripped.startswith("pub fn "):
                continue
            for m in fpat.finditer(line):
                args = [a.strip() for a in m.group(1).split(",")]
                if key_idx < len(args):
                    lit_m = re.fullmatch(r'"([A-Z][A-Z0-9_]{1,})"', args[key_idx])
                    if lit_m and (lit_m.group(1), line_no) not in seen:
                        has_default = len(args) > key_idx + 1
                        seen.add((lit_m.group(1), line_no))
                        refs.append(EnvReference(name=lit_m.group(1), file_path=file_path, line=line_no, source_kind="rust", has_default=has_default))
    return refs


def _scan_template(text: str, file_path: str) -> List[EnvReference]:
    refs: List[EnvReference] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        for m in SHELL_VAR_PATTERN.finditer(line):
            name = m.group(1)
            has_default = m.group(0)[2 + len(name):].startswith((":-", "-", ":=", "=", ":+", "+"))
            refs.append(EnvReference(name=name, file_path=file_path, line=line_no, source_kind="template", has_default=has_default))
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


def _scan_shell(text: str, file_path: str) -> List[EnvReference]:
    """Recognize brace expansions; suppress previously assigned local names (top-level or block-scoped) and track case defaults."""
    refs: List[EnvReference] = []
    locals_seen: Set[str] = set()
    block_locals_stack: List[Set[str]] = []
    case_defaulted_stack: List[Set[str]] = []
    control_depth = 0
    assignment = re.compile(r"^\s*(?:(?:local|readonly|declare|typeset)\s+(?:-[A-Za-z]+\s+)*)?([A-Z][A-Z0-9_]{1,})=(?![=])(.*)")
    case_header = re.compile(r"^\s*case\b(.+?)\bin\b")
    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^\s*(?:fi|done|esac)\b", line):
            control_depth = max(0, control_depth - 1)
            if block_locals_stack:
                block_locals_stack.pop()
            if re.match(r"^\s*esac\b", line) and case_defaulted_stack:
                case_defaulted_stack.pop()
            continue
        cm = case_header.match(line)
        if cm:
            hdr_defaults: Set[str] = set()
            for hm in SHELL_VAR_PATTERN.finditer(cm.group(1)):
                hname = hm.group(1)
                if hm.group(0)[2 + len(hname):].startswith((":-", "-", ":=", "=", ":+", "+")):
                    hdr_defaults.add(hname)
            case_defaulted_stack.append(hdr_defaults)

        active_case_defaults = {v for s in case_defaulted_stack for v in s}
        active_block_locals = {v for s in block_locals_stack for v in s}
        # Evaluate RHS before recording a simple assignment (self-reference is
        # an external input, e.g. SOURCE=${SOURCE:-/tmp}).
        for m in SHELL_VAR_PATTERN.finditer(line):
            name = m.group(1)
            if name in locals_seen or name in active_block_locals:
                continue
            has_default = (
                m.group(0)[2 + len(name):].startswith((":-", "-", ":=", "=", ":+", "+"))
                or name in active_case_defaults
            )
            refs.append(EnvReference(name, file_path, line_no, "shell", has_default=has_default))

        if re.match(r"^\s*unset\b", line):
            locals_seen.clear()
            for bs in block_locals_stack:
                bs.clear()
            continue

        opens_block = bool(re.match(r"^\s*(?:if|for|while|until|case)\b", line))
        closes_inline = bool(re.search(r"(?:^|[;\s])(?:fi|done|esac)\b", line))
        if opens_block and not closes_inline:
            control_depth += 1
            block_locals_stack.append(set())
            # Track `while [IFS=...] read [flags] VAR1 VAR2 ...; do` loop-scoped locals (ENV-153)
            for rv in _extract_shell_read_vars(line):
                block_locals_stack[-1].add(rv)
            continue
        if re.match(r"^\s*(?:function\b|\w+\s*\(\s*\))", line) and "{" in line and "}" not in line:
            control_depth += 1
            block_locals_stack.append(set())
            continue
        if stripped == "}":
            control_depth = max(0, control_depth - 1)
            if block_locals_stack:
                block_locals_stack.pop()
            continue

        # Record `read [flags] VAR1 VAR2 ...` local variable assignments (ENV-153)
        read_vars = _extract_shell_read_vars(line)
        if read_vars:
            target_scope = locals_seen if control_depth == 0 else (block_locals_stack[-1] if block_locals_stack else locals_seen)
            target_scope.update(read_vars)
            continue

        # Record top-level or block-scoped local assignments (ENV-108, ENV-132)
        m = assignment.match(line)
        if m and not line.rstrip().endswith("\\"):
            lhs = m.group(1)
            rhs = m.group(2)
            is_env_prefix_cmd = bool(
                re.match(r"""^(?:[^\s"'`$]+|'[^']*'|"[^"]*")\s+[A-Za-z_./]""", rhs)
                and not rhs.lstrip().startswith("$(")
            )
            if not is_env_prefix_cmd:
                if control_depth == 0:
                    locals_seen.add(lhs)
                elif block_locals_stack:
                    block_locals_stack[-1].add(lhs)
    return refs


_SHELL_READ_CMD_RE = re.compile(
    r"""(?:^|[;&|]\s*|\b(?:while|if|elif|until|then|do)\s+)(?:[A-Za-z_][A-Za-z0-9_]*=(?:[^\s"'`]*|'[^']*'|"[^"]*")\s+)*read\b(?P<rest>.*)"""
)
_SHELL_READ_OPT_WITH_ARG = {"-p", "-d", "-n", "-N", "-t", "-u", "-i"}


def _extract_shell_read_vars(line: str) -> List[str]:
    """Extract uppercase variable names assigned by a POSIX/Bash `read` builtin (ENV-153)."""
    m = _SHELL_READ_CMD_RE.search(line)
    if not m:
        return []
    rest = m.group("rest")
    # Truncate at redirections, pipes, command separators, or inline comments
    rest = re.split(r"(?:<<-?|<<<|[<>|;&]|#)", rest, maxsplit=1)[0].strip()
    if not rest:
        return []
    try:
        import shlex
        tokens = shlex.split(rest)
    except ValueError:
        tokens = rest.split()
    out: List[str] = []
    skip_next = False
    end_of_opts = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if not end_of_opts:
            if tok == "--":
                end_of_opts = True
                continue
            if tok == "-a":
                # Next token is the array target variable name
                end_of_opts = True
                continue
            if tok in _SHELL_READ_OPT_WITH_ARG:
                skip_next = True
                continue
            if tok.startswith("-") and len(tok) > 1:
                # Combined short flags e.g. `-rs`, `-rp`
                if tok[-1] in ("p", "d", "n", "N", "t", "u", "i"):
                    skip_next = True
                continue
            end_of_opts = True
        if re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", tok):
            out.append(tok)
    return out


def _scan_docker(text: str, file_path: str) -> List[EnvReference]:
    """Scan runtime ENV, shell-form CMD/ENTRYPOINT (ENV-092), and BuildKit heredocs (ENV-089); ignore build-only ARG."""
    import shlex
    refs: List[EnvReference] = []
    declared_args: Set[str] = set()
    logical = ""
    start = 1
    heredoc_delim: str | None = None
    heredoc_lines: List[str] = []
    heredoc_start = 1
    heredoc_re = re.compile(r"""^\s*(?:COPY|RUN)\b.*<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?""")

    for line_no, line in enumerate(text.splitlines(), 1):
        if heredoc_delim is not None:
            if line.strip() == heredoc_delim:
                body_text = "\n".join(heredoc_lines)
                for h_ref in _scan_shell(body_text, file_path):
                    refs.append(
                        EnvReference(
                            name=h_ref.name,
                            file_path=file_path,
                            line=heredoc_start + h_ref.line - 1,
                            source_kind="docker",
                            has_default=h_ref.has_default,
                        )
                    )
                heredoc_delim = None
                heredoc_lines = []
            else:
                heredoc_lines.append(line)
            continue

        if line.lstrip().startswith("#"):
            continue
        if not logical:
            hm = heredoc_re.match(line)
            if hm:
                heredoc_delim = hm.group(1)
                heredoc_lines = []
                heredoc_start = line_no + 1
                continue
            start = line_no
        logical += line.rstrip().removesuffix("\\") + " "
        if line.rstrip().endswith("\\"):
            continue

        if re.match(r"^\s*FROM\s+", logical, re.I):
            declared_args.clear()
            logical = ""
            continue

        arg_m = re.match(r"^\s*ARG\s+(.+)", logical, re.I)
        if arg_m:
            for token in arg_m.group(1).split():
                ak = token.partition("=")[0].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ak):
                    declared_args.add(ak)
            logical = ""
            continue

        cmd_m = re.match(r"^\s*(?:CMD|ENTRYPOINT)\s+(.+)", logical, re.I)
        if cmd_m:
            cmd_body = cmd_m.group(1).strip()
            logical = ""
            # Only shell form (not JSON exec form `[...]`) expands shell variables (ENV-092)
            if not cmd_body.startswith("["):
                for sm in SHELL_VAR_PATTERN.finditer(cmd_body):
                    sname = sm.group(1)
                    has_def = sm.group(0)[2 + len(sname):].startswith((":-", "-", ":=", "=", ":+", "+"))
                    refs.append(EnvReference(sname, file_path, start, "docker", has_default=has_def))
            continue

        m = re.match(r"^\s*ENV\s+(.+)", logical, re.I)
        logical = ""
        if not m:
            continue
        try:
            parts = shlex.split(m.group(1))
        except ValueError:
            continue
        if parts and "=" not in parts[0]:
            # Legacy ENV key value form.
            parts = [f"{parts[0]}={' '.join(parts[1:])}"] if len(parts) > 1 else []
        for part in parts:
            key, sep, val = part.partition("=")
            if sep and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                # Skip ARG -> ENV build-arg passthrough (ENV FOO=${FOO} / ENV FOO=$FOO) (ENV-106)
                if key in declared_args and val in (f"${key}", f"${{{key}}}"):
                    continue
                is_static = bool(val) and "$" not in val
                refs.append(EnvReference(key, file_path, start, "docker", has_default=True, is_static_declaration=is_static))
    return refs


def _is_compose_filename(name_lower: str) -> bool:
    return "compose" in name_lower and (
        name_lower.endswith((".yml", ".yaml"))
        or ".yml-" in name_lower
        or ".yaml-" in name_lower
    )


def _extract_compose_interpolations(line: str) -> List[Tuple[str, bool]]:
    """Extract all ${VAR...} references from a Compose YAML line, including nested ${OUTER:-...${INNER:-x}} (ENV-141)."""
    results: List[Tuple[str, bool]] = []
    n = len(line)
    i = 0
    while i < n - 2:
        if line[i] == "$" and line[i + 1] == "{":
            if i > 0 and line[i - 1] == "$":
                i += 1
                continue
            m = re.match(r"([A-Z][A-Z0-9_]+)(:-|-(?!\})|:\?|\?|:?\+|\})", line[i + 2:])
            if m:
                key = m.group(1)
                op = m.group(2)
                has_default = op in (":-", "-")
                results.append((key, has_default))
                # Advance past `${KEY` so nested `${INNER:-...}` inside the default value is also scanned
                i += 2 + len(key)
                continue
        i += 1
    return results


def _scan_compose_yaml(text: str, rel_path: str) -> List[EnvReference]:
    refs: List[EnvReference] = []
    in_env_block = False
    env_indent = -1

    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(line) - len(line.lstrip())
        if in_env_block and indent <= env_indent:
            in_env_block = False

        if re.match(r"^environment\s*:\s*(?:#.*)?$", stripped):
            in_env_block = True
            env_indent = indent
            continue

        interpolations = _extract_compose_interpolations(line)
        rhs_vars = {k for k, _ in interpolations}
        for key, default in interpolations:
            refs.append(EnvReference(key, rel_path, line_no, "docker", has_default=default))

        # Track container-injected Compose environment keys synthesized/remapped from literals or other host vars (ENV-115, ENV-139)
        if in_env_block:
            lhs_key: str | None = None
            m_map = re.match(r"^([A-Z][A-Z0-9_]{1,})\s*:\s*(.+)$", stripped)
            if m_map:
                lhs_key = m_map.group(1)
            else:
                m_list = re.match(r"^-\s+['\"]?([A-Z][A-Z0-9_]{1,})=(.+)$", stripped)
                if m_list:
                    lhs_key = m_list.group(1)
            if lhs_key and rhs_vars and lhs_key not in rhs_vars:
                refs.append(
                    EnvReference(
                        lhs_key,
                        rel_path,
                        line_no,
                        "docker_env_inject",
                        has_default=True,
                        is_static_declaration=True,
                    )
                )

    return refs


def _scan_spring_yaml(text: str, rel_path: str) -> List[EnvReference]:
    """Scan Spring Boot application*.yml / bootstrap*.yml for ${UPPER_SNAKE[:default]} (ENV-069)."""
    refs: List[EnvReference] = []
    pat = re.compile(r"(?<!\\)\$\{([A-Z][A-Z0-9_]+)(:|\})")
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for m in pat.finditer(line):
            refs.append(EnvReference(m.group(1), rel_path, line_no, "spring_yaml", has_default=(m.group(2) == ":")))
    return refs


def _scan_logback_xml(text: str, rel_path: str) -> List[EnvReference]:
    """Scan Logback XML files for ${UPPER_SNAKE[:-default]} placeholders (ENV-071)."""
    refs: List[EnvReference] = []
    cleaned = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    pat = re.compile(r"\$\{([A-Z][A-Z0-9_]+)(?:(:-)[^}]*)?\}")
    for line_no, line in enumerate(cleaned.splitlines(), 1):
        for m in pat.finditer(line):
            refs.append(EnvReference(m.group(1), rel_path, line_no, "logback_xml", has_default=bool(m.group(2))))
    return refs


def _scan_gha_yaml(text: str, rel_path: str) -> List[EnvReference]:
    """Scan GitHub Actions workflow YAML while skipping workflow-local env:/GITHUB_ENV (ENV-087) and marking secrets.* non-blocking (ENV-095)."""
    lines = text.splitlines()
    local_env_keys: Set[str] = set()
    in_env_block = False
    env_indent = -1
    gh_env_write_re = re.compile(r"""(?:echo|printf)\s+['"]?([A-Z][A-Z0-9_]{1,})=.*>>\s*['"]?\$\{?GITHUB_ENV\}?['"]?""")
    gh_env_heredoc_re = re.compile(r"""<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s*>>\s*['"]?\$\{?GITHUB_ENV\}?['"]?""")
    gh_heredoc_delim: str | None = None

    for line in lines:
        stripped = line.strip()
        if gh_heredoc_delim is not None:
            if stripped == gh_heredoc_delim:
                gh_heredoc_delim = None
            else:
                km = re.match(r"^([A-Z][A-Z0-9_]{1,})=", stripped)
                if km:
                    local_env_keys.add(km.group(1))
            continue
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if in_env_block:
            if indent <= env_indent:
                in_env_block = False
            else:
                km = re.match(r"^([A-Z][A-Z0-9_]{1,})\s*:", stripped)
                if km:
                    local_env_keys.add(km.group(1))
                continue
        if re.match(r"^(?:-\s+)?env\s*:\s*$", stripped):
            in_env_block = True
            env_indent = indent
            continue
        wm = gh_env_write_re.search(line)
        if wm:
            local_env_keys.add(wm.group(1))
        hm = gh_env_heredoc_re.search(line)
        if hm:
            gh_heredoc_delim = hm.group(1)

    gha_ns_pattern = re.compile(r"\$\{\{\s*(env|secrets|vars)\.([A-Z][A-Z0-9_]{1,})\s*\}\}")
    refs: List[EnvReference] = []
    for line_no, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        for match in gha_ns_pattern.finditer(line):
            ns, key = match.group(1), match.group(2)
            if ns == "env" and key in local_env_keys:
                continue
            has_default = (ns == "secrets")
            refs.append(
                EnvReference(
                    name=key,
                    file_path=rel_path,
                    line=line_no,
                    source_kind="github_actions",
                    has_default=has_default,
                )
            )
    return refs


_RENDER_ENV_KEY_RE = re.compile(r"^\s*-\s*key:\s*['\"]?([A-Z][A-Z0-9_]{1,})['\"]?\s*$")


def _scan_render_yaml(text: str, rel_path: str) -> List[EnvReference]:
    """Scan Render Blueprint (render.yaml) services[].envVars[].key declarations (ENV-077)."""
    refs: List[EnvReference] = []
    lines = text.splitlines()
    in_env_vars = False
    env_indent = -1
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if stripped == "envVars:":
            in_env_vars = True
            env_indent = indent
            continue
        if in_env_vars:
            if indent <= env_indent and not stripped.startswith("-"):
                in_env_vars = False
                continue
            m = _RENDER_ENV_KEY_RE.match(line)
            if m:
                has_bound_value = False
                for nxt in lines[idx + 1:]:
                    ns = nxt.strip()
                    if not ns or ns.startswith("#"):
                        continue
                    ni = len(nxt) - len(nxt.lstrip())
                    if ni <= indent:
                        break
                    if ns.startswith(("value:", "generateValue:", "fromDatabase:", "fromService:", "fromGroup:")):
                        has_bound_value = True
                        break
                refs.append(
                    EnvReference(
                        name=m.group(1),
                        file_path=rel_path,
                        line=idx + 1,
                        source_kind="render_blueprint",
                        has_default=has_bound_value,
                    )
                )
    return refs


_POSIX_SHEBANG_RE = re.compile(r"^#!\s*/(?:usr/)?bin/(?:env\s+(?:-S\s+)?)?(?:sh|bash|zsh)\b")


def _is_extensionless_posix_shell(file_path: Path) -> bool:
    """Return True if an extensionless file begins with a POSIX shell shebang (ENV-083)."""
    if file_path.suffix != "" or not file_path.is_file():
        return False
    try:
        with file_path.open("rb") as fh:
            head = fh.read(128).decode("utf-8", errors="ignore")
    except OSError:
        return False
    first_line = head.splitlines()[0] if head else ""
    return bool(_POSIX_SHEBANG_RE.match(first_line))


def scan_file(
    path: Path,
    rel_root: Path,
    include_builtins: bool = False,
    repo_go_consts: Dict[Tuple[str, str], str] | None = None,
    repo_py_env_helpers: Dict[str, Tuple[int, bool]] | None = None,
    repo_go_structs: Dict[Tuple[str, str], List[Tuple[str, bool, int]]] | None = None,
    repo_go_helpers: Dict[Tuple[str, str], Tuple[int, bool]] | None = None,
    repo_js_env_helpers: Dict[str, Tuple[int, bool]] | None = None,
) -> Tuple[List[EnvReference], Dict[int, Set[str]]]:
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
        return scan_python_source(text, rel_path, repo_py_env_helpers=repo_py_env_helpers), ignores
    if suffix in (".js", ".jsx", ".mjs", ".cjs"):
        js_refs = _scan_js_ts(text, rel_path, "javascript", include_builtins, repo_js_env_helpers=repo_js_env_helpers)
        if name_lower.endswith(".tmpl.js"):
            js_refs.extend(_scan_template(text, rel_path))
        return js_refs, ignores
    if suffix in (".ts", ".tsx", ".mts", ".cts"):
        return _scan_js_ts(text, rel_path, "typescript", include_builtins, repo_js_env_helpers=repo_js_env_helpers), ignores
    if suffix in (".rb", ".rake", ".php", ".ex", ".exs", ".kt", ".kts", ".java", ".erb", ".properties", ".conf"):
        from envscope.literal_scanner import scan_literal_source
        return scan_literal_source(text, rel_path, suffix), ignores
    if suffix == ".go":
        return _scan_go(
            text,
            rel_path,
            repo_go_consts=repo_go_consts,
            repo_go_structs=repo_go_structs,
            repo_go_helpers=repo_go_helpers,
        ), ignores
    if suffix == ".rs":
        from envscope.literal_scanner import scan_clap_attributes
        return _scan_rust(text, rel_path) + scan_clap_attributes(text, rel_path), ignores
    if suffix == ".template":
        return _scan_template(text, rel_path), ignores
    if suffix in (".sh", ".bash", ".zsh") or name_lower.endswith(".sh.eex"):
        return _scan_shell(text, rel_path), ignores
    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        return _scan_docker(text, rel_path), ignores
    if name_lower.startswith("logback") and suffix == ".xml":
        return _scan_logback_xml(text, rel_path), ignores
    if _is_compose_filename(name_lower):
        return _scan_compose_yaml(text, rel_path), ignores
    if suffix in (".yml", ".yaml"):
        norm = rel_path.replace("\\", "/")
        if norm.startswith(".github/workflows/"):
            return _scan_gha_yaml(text, rel_path), ignores
        if name_lower in ("render.yaml", "render.yml"):
            return _scan_render_yaml(text, rel_path), ignores
        k8s_refs = _scan_k8s_yaml(text, rel_path)
        spring_refs = _scan_spring_yaml(text, rel_path) if name_lower.startswith(("application", "bootstrap")) else []
        from envscope.literal_scanner import scan_literal_source
        return k8s_refs + spring_refs + scan_literal_source(text, rel_path, ".yaml_erb"), ignores

    if suffix == "" and _POSIX_SHEBANG_RE.match(text.splitlines()[0] if text else ""):
        return _scan_shell(text, rel_path), ignores

    return [], ignores


def scan_repository(
    root: Path,
    ignore_dirs: Set[str] | None = None,
    include_builtins: bool = False,
    exclude_tests: bool = False,
    exclude_ci: bool = False,
    declared_vars: Set[str] | None = None,
) -> Tuple[List[EnvReference], int, Dict[str, Dict[int, Set[str]]]]:
    """Walk a repository and return (references, scanned_file_count, ignores_by_file)."""
    excluded = set(DEFAULT_IGNORE_DIRS)
    if ignore_dirs:
        excluded.update(ignore_dirs)

    all_refs: List[EnvReference] = []
    ignores_by_file: Dict[str, Dict[int, Set[str]]] = {}
    scanned_count = 0
    repo_go_consts: Dict[Tuple[str, str], str] = {}
    repo_go_structs: Dict[Tuple[str, str], List[Tuple[str, bool, int]]] = {}
    repo_go_helpers: Dict[Tuple[str, str], Tuple[int, bool]] = {}
    repo_py_env_helpers: Dict[str, Tuple[int, bool]] = {}
    repo_js_env_helpers: Dict[str, Tuple[int, bool]] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        for filename in sorted(filenames):
            fl = filename.lower()
            is_js_ts = fl.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")) and not fl.endswith((".min.js", ".min.mjs", ".min.cjs"))
            if not (fl.endswith(".go") or fl.endswith(".py") or is_js_ts):
                continue
            fp = Path(dirpath) / filename
            if fp.is_symlink():
                continue
            try:
                src_text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if fl.endswith(".go"):
                pkg_name, file_consts = _extract_go_file_constants(src_text)
                if pkg_name:
                    for cname, cval in file_consts.items():
                        repo_go_consts.setdefault((pkg_name, cname), cval)
                spkg, file_structs = _extract_go_structs(src_text)
                if spkg:
                    for sname, sfields in file_structs.items():
                        repo_go_structs.setdefault((spkg, sname), sfields)
                hpkg, file_helpers = _extract_go_env_helpers(src_text)
                if hpkg:
                    for hname, hspec in file_helpers.items():
                        repo_go_helpers.setdefault((hpkg, hname), hspec)
            elif fl.endswith(".py"):
                for hname, hspec in _extract_python_env_helpers(src_text).items():
                    if "env" in hname.lower() and hname.lower() not in _PY_GENERIC_HELPER_NAMES:
                        repo_py_env_helpers.setdefault(hname, hspec)
            elif is_js_ts and "process.env" in src_text:
                for hname, hspec in _extract_js_env_helpers(src_text).items():
                    if "env" in hname.lower():
                        repo_js_env_helpers.setdefault(hname, hspec)

    for dirpath, dirnames, filenames in os.walk(root):
        def _is_virtualenv_env_dir(dirname: str) -> bool:
            if dirname != "env":
                return False
            cand = Path(dirpath) / dirname
            return (
                (cand / "pyvenv.cfg").is_file()
                or (cand / "bin" / "activate").is_file()
                or (cand / "Scripts" / "activate").is_file()
            )

        dirnames[:] = sorted(d for d in dirnames if d not in excluded and not _is_virtualenv_env_dir(d))
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            suffix = file_path.suffix.lower()
            name_lower = filename.lower()
            relative = file_path.relative_to(root)
            if exclude_ci and relative.parts[:2] in ((".github", "workflows"), (".github", "scripts")):
                continue
            # Skip minified JS, compiled public asset bundles (ENV-110), and auto-generated build wrappers (ENV-114)
            if name_lower in ("gradlew", "mvnw") or name_lower.endswith((".min.js", ".min.mjs", ".min.cjs")):
                continue
            if (
                suffix in (".js", ".mjs", ".cjs")
                and len(relative.parts) >= 2
                and relative.parts[0].lower() == "public"
                and relative.parts[1].lower() in ("js", "build", "vendor")
            ):
                continue
            # Do not follow a source symlink outside the repository.
            if file_path.is_symlink():
                continue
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
                    ".rb", ".rake", ".php", ".ex", ".exs", ".kt", ".kts", ".java", ".erb", ".properties", ".conf", ".template",
                )
                or name_lower == "dockerfile"
                or name_lower.startswith("dockerfile.")
                or _is_compose_filename(name_lower)
                or name_lower.endswith(".sh.eex")
                or (name_lower.startswith("logback") and suffix == ".xml")
                or _is_extensionless_posix_shell(file_path)
            )
            if not is_supported:
                continue
            if exclude_tests and is_test_path(file_path.relative_to(root)):
                continue
            refs, file_ignores = scan_file(
                file_path,
                root,
                include_builtins=include_builtins,
                repo_go_consts=repo_go_consts,
                repo_py_env_helpers=repo_py_env_helpers,
                repo_go_structs=repo_go_structs,
                repo_go_helpers=repo_go_helpers,
                repo_js_env_helpers=repo_js_env_helpers,
            )
            scanned_count += 1
            if file_ignores:
                rel_path = str(file_path.relative_to(root))
                ignores_by_file[rel_path] = file_ignores
            if not include_builtins:
                refs = [r for r in refs if r.name not in IGNORED_BUILTIN_VARS or r.name in (declared_vars or ())]
            all_refs.extend(refs)

    return all_refs, scanned_count, ignores_by_file
