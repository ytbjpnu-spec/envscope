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
    "NEXT_PHASE", "NEXT_TELEMETRY_DISABLED", "NODE_OPTIONS",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "all_proxy",
    "COMP_CWORD", "COMP_WORDS", "COMP_LINE", "COMP_POINT",
    "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_EVENT_PATH",
    "ERL_AFLAGS", "CGO_ENABLED", "GOTOOLCHAIN",
    "NEXT_RUNTIME",
    "BUNDLE_GEMFILE", "BUNDLE_PATH", "BUNDLE_WITHOUT", "BUNDLE_DEPLOYMENT",
    "BUNDLE_FORCE_RUBY_PLATFORM", "RAILS_ENV", "CODESPACES", "TEST_ENV_NUMBER",
    # Rust/Cargo compile-time & runtime built-ins (ENV-047)
    "CARGO_MANIFEST_DIR", "CARGO_PKG_VERSION", "CARGO_PKG_NAME", "CARGO_PKG_AUTHORS",
    "CARGO_PKG_DESCRIPTION", "CARGO_PKG_HOMEPAGE", "CARGO_PKG_REPOSITORY",
    "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS", "CARGO_INCREMENTAL",
    "CARGO_PROFILE_RELEASE_DEBUG", "OUT_DIR", "RUST_BACKTRACE", "RUST_LOG", "RUSTFLAGS",
    # Go runtime/toolchain built-ins (ENV-061)
    "GORACE", "GODEBUG", "GOMAXPROCS", "GOWORK", "GOPATH", "GOROOT",
    "GOOS", "GOARCH", "GOPROXY", "GOSUMDB",
    # Erlang & C/C++ toolchain built-ins (ENV-064)
    "ERL_FLAGS", "CC", "CXX", "CPATH",
}

TEST_DIR_NAMES: Set[str] = {"tests", "test", "__tests__", "spec", "specs", "playwright", "e2e", "testchild", "testutil", "testutils", "testhelpers", "proxytest"}


def is_test_path(rel_path: Path) -> bool:
    """Return True if a repository-relative file path belongs to a test suite."""
    parts_lower = {p.lower() for p in rel_path.parts[:-1]}
    if parts_lower & TEST_DIR_NAMES or any(p.endswith("-tests") for p in parts_lower):
        return True
    name = rel_path.name.lower()
    if ((name.startswith("playwright") and ".config." in name)
            or ("compose" in name and re.search(r"[._-]test[s]?\.ya?ml$", name))
            or (name.startswith("test-") and rel_path.parent.name.lower() == "scripts")
            or name.endswith(("_test.sh", "_test.bash", "_test.zsh", "_spec.rb"))):
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith(("_test.py", "_test.go", "_test.rs", "_tests.rs", ".test.js", ".test.ts", ".test.jsx", ".test.tsx", ".test.mjs", ".test.cjs")):
        return True
    if name in ("test_helpers.rs", "test_utils.rs"):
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


def scan_python_source(text: str, file_path: str) -> List[EnvReference]:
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

    # Function-scoped os.environ default parameter aliases & local dict-lookup bindings (ENV-043)
    func_env_aliases: Dict[ast.AST, Set[str]] = {}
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
                    if not has_default and (
                        is_getenv
                        or (is_environ_method and isinstance(func, ast.Attribute) and func.attr == "get")
                    ):
                        has_default = _is_optional_python_context(node, parent_map)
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

        # 3. os.environ["KEY"] or environ["KEY"] or env_alias["KEY"]
        elif isinstance(node, ast.Subscript):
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

def _scan_js_ts(text: str, file_path: str, source_kind: str, include_builtins: bool = False) -> List[EnvReference]:
    refs: List[EnvReference] = []
    vite_builtins = {"DEV", "PROD", "MODE", "BASE_URL", "SSR"}
    fallback = re.compile(r"""^\s*(?:\?\?|\|\|)\s*(?:["'][^"'\n]*["']|(?:true|false)\b|[-+]?\d+(?:\.\d+)?\b)""")
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for pat in JS_PATTERNS:
            for m in pat.finditer(line):
                name = m.group(1)
                if not include_builtins and m.group(0).startswith("import.meta.env.") and name in vite_builtins:
                    continue
                refs.append(EnvReference(name, file_path, line_no, source_kind,
                                         has_default=bool(fallback.match(line[m.end():]))))
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for match in JS_DESTRUCTURE_PATTERN.finditer(line):
            body = match.group(1)
            for item_match in JS_DESTRUCTURE_ITEM_PATTERN.finditer(body):
                name = item_match.group(1)
                if not include_builtins and "import.meta.env" in match.group(0) and name in vite_builtins:
                    continue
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
    # Detect injected `env = process.env` parameter aliases (ENV-059)
    param_aliases = set(re.findall(r"\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*process\.env\b", text))
    if param_aliases:
        alias_alt = "|".join(re.escape(a) for a in sorted(param_aliases))
        alias_pats = [
            re.compile(rf"\b(?:{alias_alt})\.([A-Z][A-Z0-9_]{{1,}})\b"),
            re.compile(rf"""\b(?:{alias_alt})\[['"]([A-Z][A-Z0-9_]{{1,}})['"]\]"""),
        ]
        seen_alias = {(r.name, r.line) for r in refs}
        for line_no, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith(("//", "/*", "*")):
                continue
            for pat in alias_pats:
                for m in pat.finditer(line):
                    name = m.group(1)
                    if (name, line_no) not in seen_alias:
                        seen_alias.add((name, line_no))
                        refs.append(EnvReference(name, file_path, line_no, source_kind,
                                                 has_default=bool(fallback.match(line[m.end():]))))
    return refs


def _scan_k8s_yaml(text: str, file_path: str) -> List[EnvReference]:
    """Detect env variable names declared under Kubernetes manifest `env:` blocks."""
    refs: List[EnvReference] = []
    if "apiVersion:" not in text or "kind:" not in text:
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
                for nxt in lines[idx + 1:]:
                    ns = nxt.strip()
                    if not ns or ns.startswith("#"):
                        continue
                    ni = len(nxt) - len(nxt.lstrip())
                    if ni <= indent:
                        break
                    if ns.startswith(("value:", "valueFrom:")):
                        has_bound_value = True
                        break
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


def _scan_go(
    text: str,
    file_path: str,
    repo_go_consts: Dict[Tuple[str, str], str] | None = None,
) -> List[EnvReference]:
    refs = _scan_regex_lines(text, file_path, GO_PATTERNS, "go")
    pkg, local_consts = _extract_go_file_constants(text)
    seen = {(r.name, r.line) for r in refs}
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for m in _GO_CONST_REF_RE.finditer(line):
            qual_pkg, ident = m.group(1), m.group(2)
            resolved: str | None = None
            if qual_pkg is None:
                resolved = local_consts.get(ident)
                if resolved is None and repo_go_consts and pkg:
                    resolved = repo_go_consts.get((pkg, ident))
            elif repo_go_consts:
                resolved = repo_go_consts.get((qual_pkg, ident))
            if resolved and (resolved, line_no) not in seen:
                seen.add((resolved, line_no))
                refs.append(EnvReference(name=resolved, file_path=file_path, line=line_no, source_kind="go"))
    return refs


_RUST_OPTIONAL_CHAIN_RE = re.compile(
    r"^\s*(?:\.ok\s*\(|\.unwrap_or(?:_else|_default)?\s*\(|\.map_or(?:_else)?\s*\(|\.is_(?:ok|err|some|none)\s*\()"
)
_RUST_OPTION_ENV_RE = re.compile(r'\boption_env!\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)')
_RUST_ENV_MACRO_RE = re.compile(r'(?<!option_)\benv!\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)')
_RUST_ENV_VAR_RE = re.compile(r'\benv::(?:var|var_os)\(\s*"([A-Z][A-Z0-9_]{1,})"\s*\)')


def _scan_rust(text: str, file_path: str) -> List[EnvReference]:
    refs: List[EnvReference] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        line_no = idx + 1
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        next_line = lines[idx + 1] if idx + 1 < len(lines) else ""
        for m in _RUST_OPTION_ENV_RE.finditer(line):
            refs.append(EnvReference(name=m.group(1), file_path=file_path, line=line_no, source_kind="rust", has_default=True))
        for m in _RUST_ENV_MACRO_RE.finditer(line):
            refs.append(EnvReference(name=m.group(1), file_path=file_path, line=line_no, source_kind="rust", has_default=False))
        for m in _RUST_ENV_VAR_RE.finditer(line):
            tail = line[m.end():]
            before = line[:m.start()]
            has_default = (
                bool(_RUST_OPTIONAL_CHAIN_RE.match(tail))
                or (not tail.strip() and bool(_RUST_OPTIONAL_CHAIN_RE.match(next_line)))
                or bool(re.search(r"\bif\s+let\s+(?:Ok|Some)\s*\(", before))
            )
            refs.append(EnvReference(name=m.group(1), file_path=file_path, line=line_no, source_kind="rust", has_default=has_default))
    return refs


def _scan_template(text: str, file_path: str) -> List[EnvReference]:
    refs: List[EnvReference] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        for m in SHELL_VAR_PATTERN.finditer(line):
            name = m.group(1)
            has_default = m.group(0)[2 + len(name):].startswith((":-", "-", ":=", "="))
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
    """Recognize brace expansions; suppress only previously assigned local names."""
    refs: List[EnvReference] = []
    locals_seen: Set[str] = set()
    assignment = re.compile(r"^([A-Z][A-Z0-9_]{1,})=(?![=])")
    # Only suppress an unambiguously assigned top-level prefix. Once control
    # flow appears, be conservative rather than treating conditional writes
    # as definitely executed.
    prefix = True
    import shlex
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        # Evaluate RHS before recording a simple assignment (self-reference is
        # an external input, e.g. SOURCE=${SOURCE:-/tmp}).
        for m in SHELL_VAR_PATTERN.finditer(line):
            name = m.group(1)
            if name in locals_seen:
                continue
            has_default = m.group(0)[2 + len(name):].startswith((":-", "-", ":=", "="))
            refs.append(EnvReference(name, file_path, line_no, "shell", has_default=has_default))
        if re.match(r"^\s*(?:if|for|while|until|case|function|unset)\b|^\s*\w+\s*\(\s*\)", line):
            prefix = False
            if re.match(r"^\s*unset\b", line):
                locals_seen.clear()
        m = assignment.match(line)
        if m and prefix and not line.rstrip().endswith("\\"):
            try:
                parts = shlex.split(line, comments=True)
                if len(parts) == 1:
                    locals_seen.add(m.group(1))
            except ValueError:
                pass
    return refs


def _scan_docker(text: str, file_path: str) -> List[EnvReference]:
    """Only runtime ENV is part of the contract, never build-only ARG."""
    import shlex
    refs: List[EnvReference] = []
    logical = ""
    start = 1
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        if not logical:
            start = line_no
        logical += line.rstrip().removesuffix("\\") + " "
        if line.rstrip().endswith("\\"):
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
            parts = [parts[0] + "="] if len(parts) > 1 else []
        for part in parts:
            key, sep, _ = part.partition("=")
            if sep and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                refs.append(EnvReference(key, file_path, start, "docker", has_default=True))
    return refs


def scan_file(path: Path, rel_root: Path, include_builtins: bool = False, repo_go_consts: Dict[Tuple[str, str], str] | None = None) -> Tuple[List[EnvReference], Dict[int, Set[str]]]:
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
        return _scan_js_ts(text, rel_path, "javascript", include_builtins), ignores
    if suffix in (".ts", ".tsx", ".mts", ".cts"):
        return _scan_js_ts(text, rel_path, "typescript", include_builtins), ignores
    if suffix in (".rb", ".rake", ".php", ".ex", ".exs", ".kt", ".kts", ".java", ".erb", ".properties", ".conf"):
        from envscope.literal_scanner import scan_literal_source
        return scan_literal_source(text, rel_path, suffix), ignores
    if suffix == ".go":
        return _scan_go(text, rel_path, repo_go_consts=repo_go_consts), ignores
    if suffix == ".rs":
        from envscope.literal_scanner import scan_clap_attributes
        return _scan_rust(text, rel_path) + scan_clap_attributes(text, rel_path), ignores
    if suffix == ".template":
        return _scan_template(text, rel_path), ignores
    if suffix in (".sh", ".bash", ".zsh"):
        return _scan_shell(text, rel_path), ignores
    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        return _scan_docker(text, rel_path), ignores
    if suffix in (".yml", ".yaml"):
        norm = rel_path.replace("\\", "/")
        if norm.startswith(".github/workflows/"):
            return _scan_regex_lines(text, rel_path, [GHA_ENV_PATTERN], "github_actions"), ignores
        if "compose" in name_lower:
            refs = []
            for line_no, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                for match in COMPOSE_VAR_PATTERN.finditer(line):
                    if match.start() and line[match.start()-1] == "$":
                        continue
                    key = match.group(1)
                    default = match.group(0)[2+len(key):].startswith((":-", "-"))
                    refs.append(EnvReference(key, rel_path, line_no, "docker", has_default=default))
            return refs, ignores
        k8s_refs = _scan_k8s_yaml(text, rel_path)
        from envscope.literal_scanner import scan_literal_source
        return k8s_refs + scan_literal_source(text, rel_path, ".yaml_erb"), ignores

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

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        for filename in sorted(filenames):
            if not filename.lower().endswith(".go"):
                continue
            fp = Path(dirpath) / filename
            if fp.is_symlink():
                continue
            try:
                go_text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            pkg_name, file_consts = _extract_go_file_constants(go_text)
            if pkg_name:
                for cname, cval in file_consts.items():
                    repo_go_consts.setdefault((pkg_name, cname), cval)

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            suffix = file_path.suffix.lower()
            name_lower = filename.lower()
            relative = file_path.relative_to(root)
            if exclude_ci and relative.parts[:2] in ((".github", "workflows"), (".github", "scripts")):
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
            )
            if not is_supported:
                continue
            if exclude_tests and is_test_path(file_path.relative_to(root)):
                continue
            refs, file_ignores = scan_file(file_path, root, include_builtins=include_builtins, repo_go_consts=repo_go_consts)
            scanned_count += 1
            if file_ignores:
                rel_path = str(file_path.relative_to(root))
                ignores_by_file[rel_path] = file_ignores
            if not include_builtins:
                refs = [r for r in refs if r.name not in IGNORED_BUILTIN_VARS or r.name in (declared_vars or ())]
            all_refs.extend(refs)

    return all_refs, scanned_count, ignores_by_file
