"""Conservative, dependency-free literal readers for additional languages.

These token patterns aren't full parsers; dynamic keys and uncertain expressions
are intentionally left out. String contents are used only for literal keys.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from typing import List, Tuple

from envscope.models import EnvReference

_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_PROP_NORM = re.compile(r"[^A-Za-z0-9_]+")
# Multiline strings and comments must win over individual punctuation tokens.
_INTERP_DQ = r'''"(?:\\.|#\{(?:[^"{}'\\]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\\.)*\}|[^"\\])*(?:"|\Z)'''
_PLAIN_DQ = r'''"(?:\\.|[^"\\])*(?:"|\Z)'''
_COMMON_TAIL = r'''|'(?:\\.|[^'\\])*(?:'|\Z))|(?P<word>[A-Za-z_][A-Za-z0-9_]*[!?]?)|(?P<punct>\?[:?]|->|::|\|\||\S)'''
_COMMENTS = {
    "ruby": r"(?P<comment>^=begin\b[\s\S]*?(?:^=end\b[^\n]*|\Z)|\#[^\n]*)|",
    "elixir": r"(?P<comment>\#[^\n]*)|",
    "php": r"(?P<comment>/\*[\s\S]*?(?:\*/|\Z)|//[^\n]*|\#[^\n]*)|",
    "jvm": r"(?P<comment>/\*[\s\S]*?(?:\*/|\Z)|//[^\n]*)|",
}
_TOKENIZERS = {
    lang: re.compile(
        comment + r'(?P<string>"""[\s\S]*?(?:"""|\Z)|' + (_INTERP_DQ if lang in ("ruby", "elixir") else _PLAIN_DQ) + _COMMON_TAIL,
        re.M,
    )
    for lang, comment in _COMMENTS.items()
}


def _extract_interpolations(raw_string: str) -> List[Tuple[int, str]]:
    """Extract unescaped #{...} interpolation expressions from double-quoted Ruby/Elixir strings."""
    if not raw_string.startswith('"'):
        return []
    if raw_string.startswith('"""') and len(raw_string) >= 6:
        start, end = 3, len(raw_string) - 3
    elif len(raw_string) >= 2:
        start, end = 1, len(raw_string) - 1
    else:
        return []

    results: List[Tuple[int, str]] = []
    i = start
    while i < end:
        ch = raw_string[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "#" and i + 1 < end and raw_string[i + 1] == "{":
            expr_start = i + 2
            j = expr_start
            depth = 1
            in_q: str | None = None
            while j < end and depth > 0:
                c = raw_string[j]
                if in_q is not None:
                    if c == "\\":
                        j += 2
                        continue
                    if c == in_q:
                        in_q = None
                else:
                    if c in ("'", '"'):
                        in_q = c
                    elif c == "{":
                        depth += 1
                    elif c == "}":
                        depth -= 1
                        if depth == 0:
                            results.append((expr_start, raw_string[expr_start:j]))
                            j += 1
                            break
                j += 1
            i = j
            continue
        i += 1
    return results


def _normalize_microprofile_key(raw: str) -> str:
    # Split camelCase segments before normalizing separators (e.g. apiBaseUrl -> API_BASE_URL)
    s1 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw.strip())
    s2 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s1)
    norm = _PROP_NORM.sub("_", s2).strip("_").upper()
    return norm if norm and _KEY.fullmatch(norm) else ""


def _extract_spring_config_properties(
    tokens: list,
    values: list[str],
    line_starts: list[int],
    start_idx: int,
    prefix: str,
    path: str,
    line_offset: int,
) -> List[EnvReference]:
    """Extract relaxed-binding env vars from a Kotlin/Java @ConfigurationProperties class (ENV-085)."""
    n = len(values)
    # Advance to the class declaration following the annotation
    i = start_idx
    while i < n and values[i] not in ("class", "{"):
        if values[i] == "fun":
            return []
        i += 1
    if i >= n or values[i] != "class":
        return []

    def _scan_class_body(class_idx: int, cur_prefix: str) -> Tuple[List[EnvReference], int]:
        out: List[EnvReference] = []
        j = class_idx + 2  # skip 'class' and ClassName
        # Skip optional Kotlin primary constructor (...)
        if j < n and values[j] == "(":
            pdepth = 1
            j += 1
            while j < n and pdepth > 0:
                if values[j] == "(":
                    pdepth += 1
                elif values[j] == ")":
                    pdepth -= 1
                elif pdepth == 1 and values[j] in ("val", "var") and j + 1 < n and tokens[j + 1].lastgroup == "word":
                    pname = values[j + 1]
                    # Check if initialized with '=' at pdepth 1 before next ',' or ')'
                    has_def = False
                    k = j + 2
                    inner_d = 0
                    while k < n:
                        if values[k] in ("(", "[", "{"):
                            inner_d += 1
                        elif values[k] in (")", "]", "}"):
                            if inner_d == 0:
                                break
                            inner_d -= 1
                        elif inner_d == 0 and values[k] == ",":
                            break
                        elif inner_d == 0 and values[k] == "=":
                            has_def = True
                        k += 1
                    norm = _normalize_microprofile_key(f"{cur_prefix}_{pname}" if cur_prefix else pname)
                    if norm:
                        out.append(EnvReference(
                            norm, path,
                            bisect_right(line_starts, tokens[j + 1].start() - 1) + line_offset,
                            "jvm", has_default=has_def,
                        ))
                j += 1
        # Advance to class body '{'
        while j < n and values[j] not in ("{", ";"):
            j += 1
        if j >= n or values[j] != "{":
            return out, j
        bdepth = 1
        j += 1
        # Track nested classes: NestedClassName -> (prop_refs, end_idx)
        nested_classes: dict[str, List[Tuple[str, bool, int]]] = {}
        direct_props: List[Tuple[str, str, bool, int]] = []  # (prop_name, type_name, has_def, tok_idx)
        while j < n and bdepth > 0:
            v = values[j]
            if v == "{":
                bdepth += 1
            elif v == "}":
                bdepth -= 1
                if bdepth == 0:
                    break
            elif bdepth == 1:
                if v == "class" and j + 1 < n and tokens[j + 1].lastgroup == "word":
                    nested_name = values[j + 1]
                    nested_refs, end_j = _scan_class_body(j, "")
                    nested_classes[nested_name] = [(r.name, r.has_default, r.line) for r in nested_refs]
                    j = end_j + 1
                    continue
                if v in ("val", "var") and j + 1 < n and tokens[j + 1].lastgroup == "word":
                    pname = values[j + 1]
                    ptype = ""
                    has_def = False
                    k = j + 2
                    if k < n and values[k] == ":" and k + 1 < n:
                        ptype = values[k + 1]
                        k += 2
                    # Scan until newline or '=' on the same line
                    line_no_p = bisect_right(line_starts, tokens[j + 1].start() - 1)
                    while k < n and bisect_right(line_starts, tokens[k].start() - 1) == line_no_p:
                        if values[k] == "=":
                            has_def = True
                            if not ptype and k + 1 < n and tokens[k + 1].lastgroup == "word" and values[k + 1][0].isupper():
                                ptype = values[k + 1]
                            break
                        k += 1
                    direct_props.append((pname, ptype, has_def, j + 1))
            j += 1

        for pname, ptype, has_def, tok_idx in direct_props:
            prop_prefix = f"{cur_prefix}_{pname}" if cur_prefix else pname
            if ptype in nested_classes:
                for nkey, ndef, nline in nested_classes[ptype]:
                    norm = _normalize_microprofile_key(f"{prop_prefix}_{nkey}")
                    if norm:
                        out.append(EnvReference(norm, path, nline, "jvm", has_default=ndef))
            else:
                norm = _normalize_microprofile_key(prop_prefix)
                if norm:
                    out.append(EnvReference(
                        norm, path,
                        bisect_right(line_starts, tokens[tok_idx].start() - 1) + line_offset,
                        "jvm", has_default=has_def,
                    ))
        return out, j

    refs, _ = _scan_class_body(i, prefix)
    return refs


def _scan_tokens(text: str, path: str, lang: str, line_offset: int = 0) -> List[EnvReference]:
    # Mask common heredocs without changing line offsets.
    if lang in ("php", "ruby"):
        op = r"<<<" if lang == "php" else r"<<[-~]?"
        heredoc = re.compile(op + r"""\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?[^\n]*\n[\s\S]*?^\s*\1;?\s*$""", re.M)
        text = heredoc.sub(lambda m: "".join("\n" if c == "\n" else " " for c in m.group()), text)
    tokens = [m for m in _TOKENIZERS[lang].finditer(text) if m.lastgroup != "comment"]
    values = [m.group(0) for m in tokens]
    line_starts = [-1] + [m.start() for m in re.finditer("\n", text)]
    refs: List[EnvReference] = []
    n = len(tokens)

    def is_literal(i: int) -> bool:
        return (i < n and tokens[i].lastgroup == "string"
                and len(values[i]) >= 2 and bool(_KEY.fullmatch(values[i][1:-1])))

    def at(i: int) -> str:
        return values[i] if i < n else ""

    ruby_consts: dict[str, str] = {}
    ruby_lambda_wrappers: dict[str, tuple[int, bool]] = {}
    if lang == "ruby":
        for idx in range(n - 2):
            if (tokens[idx].lastgroup == "word"
                    and re.fullmatch(r"[A-Z][A-Z0-9_]*", values[idx])
                    and values[idx + 1] == "="
                    and is_literal(idx + 2)):
                ruby_consts[values[idx]] = values[idx + 2][1:-1]
            # Ruby local lambda/Proc env wrapper: `env_or = ->(key, fallback = nil) { ENV[key] ... }` (ENV-111)
            elif (tokens[idx].lastgroup == "word"
                    and values[idx + 1] == "="
                    and (values[idx + 2] == "->"
                         or values[idx + 2] == "lambda"
                         or (values[idx + 2] == "Proc" and at(idx + 3) == "." and at(idx + 4) == "new"))):
                wname = values[idx]
                params: List[str] = []
                body_start = -1
                if values[idx + 2] == "->":
                    cur_p = idx + 3
                    if at(cur_p) == "(":
                        p_end = -1
                        pdepth = 1
                        cur_p += 1
                        while cur_p < n and pdepth > 0:
                            if values[cur_p] == "(":
                                pdepth += 1
                            elif values[cur_p] == ")":
                                pdepth -= 1
                                if pdepth == 0:
                                    p_end = cur_p
                                    break
                            elif pdepth == 1 and tokens[cur_p].lastgroup == "word":
                                if cur_p == idx + 4 or values[cur_p - 1] == ",":
                                    params.append(values[cur_p])
                            cur_p += 1
                        if p_end != -1 and at(p_end + 1) in ("{", "do"):
                            body_start = p_end + 2
                else:
                    # lambda { |key, fallback = nil| ... } or Proc.new { |key, ...| ... }
                    brace_i = idx + 3 if values[idx + 2] == "lambda" else idx + 5
                    if at(brace_i) in ("{", "do") and at(brace_i + 1) == "|":
                        bar_end = -1
                        cur_p = brace_i + 2
                        while cur_p < min(n, brace_i + 30):
                            if values[cur_p] == "|":
                                bar_end = cur_p
                                break
                            if tokens[cur_p].lastgroup == "word" and (cur_p == brace_i + 2 or values[cur_p - 1] == ","):
                                params.append(values[cur_p])
                            cur_p += 1
                        if bar_end != -1:
                            body_start = bar_end + 1
                if body_start != -1 and params:
                    open_tok = values[body_start - 1] if values[body_start - 1] in ("{", "do") else values[body_start - 2]
                    is_brace = (open_tok == "{") or (values[idx + 2] != "->" and at(idx + 3 if values[idx + 2] == "lambda" else idx + 5) == "{")
                    depth = 1
                    b_end = body_start
                    while b_end < n and depth > 0:
                        tv = values[b_end]
                        if is_brace:
                            if tv == "{":
                                depth += 1
                            elif tv == "}":
                                depth -= 1
                        else:
                            if tv in ("do", "if", "unless", "case", "begin", "def"):
                                depth += 1
                            elif tv == "end":
                                depth -= 1
                        b_end += 1
                    body_slice = values[body_start:min(n, b_end)]
                    for b_i in range(len(body_slice) - 3):
                        if body_slice[b_i] == "ENV":
                            p_name = None
                            if body_slice[b_i + 1] == "[" and body_slice[b_i + 2] in params:
                                p_name = body_slice[b_i + 2]
                            elif body_slice[b_i + 1] == "." and body_slice[b_i + 2] == "fetch":
                                fk = b_i + 4 if (b_i + 3 < len(body_slice) and body_slice[b_i + 3] == "(") else b_i + 3
                                if fk < len(body_slice) and body_slice[fk] in params:
                                    p_name = body_slice[fk]
                            if p_name is not None:
                                raises = any(t in ("raise", "fail") for t in body_slice)
                                body_has_def = (not raises) and (len(params) >= 2 or "||" in body_slice)
                                ruby_lambda_wrappers[wname] = (params.index(p_name), body_has_def)
                                break

    def resolve_ruby_key(i: int) -> str | None:
        if is_literal(i):
            return values[i][1:-1]
        if i < n and values[i] in ruby_consts:
            return ruby_consts[values[i]]
        return None

    jvm_consts: dict[str, str] = {}
    jvm_string_env_exts: set[str] = set()
    jvm_env_wrappers: dict[str, tuple[int, bool]] = {}
    if lang == "jvm":
        jvm_fun_candidates: List[Tuple[str, List[str], List[str], bool]] = []
        for idx in range(n - 3):
            # Kotlin: const val NAME [: String] = "KEY" (ENV-071)
            if values[idx] == "const" and at(idx + 1) == "val" and tokens[idx + 2].lastgroup == "word":
                cname = values[idx + 2]
                eq_idx = idx + 3
                if at(eq_idx) == ":" and at(eq_idx + 1) == "String":
                    eq_idx += 2
                if at(eq_idx) == "=" and is_literal(eq_idx + 1):
                    jvm_consts[cname] = values[eq_idx + 1][1:-1]
            # Java: [static final | final static] String NAME = "KEY" (ENV-031)
            elif ((values[idx] == "static" and at(idx + 1) == "final")
                    or (values[idx] == "final" and at(idx + 1) == "static")):
                if at(idx + 2) == "String" and idx + 5 < n and tokens[idx + 3].lastgroup == "word" and at(idx + 4) == "=" and is_literal(idx + 5):
                    jvm_consts[values[idx + 3]] = values[idx + 5][1:-1]
            # Kotlin extension helper: fun String.<name>() ... System.getenv(this) (ENV-071)
            elif values[idx] == "fun" and at(idx + 1) == "String" and at(idx + 2) == "." and idx + 4 < n and tokens[idx + 3].lastgroup == "word" and at(idx + 4) == "(":
                ext_name = values[idx + 3]
                window = values[idx + 4:min(n, idx + 30)]
                for w_i in range(len(window) - 5):
                    if window[w_i:w_i + 6] == ["System", ".", "getenv", "(", "this", ")"]:
                        jvm_string_env_exts.add(ext_name)
                        break
            # Kotlin file-local env wrapper function: `[private|internal] fun env(name: String, default: ...) ...` (ENV-112)
            elif values[idx] == "fun" and tokens[idx + 1].lastgroup == "word" and at(idx + 2) == "(":
                fname = values[idx + 1]
                # Parse top-level parameter names and detect default parameter values
                p_idx = idx + 3
                pdepth = 1
                params_kt: List[str] = []
                param_has_default = False
                at_param_start = True
                while p_idx < n and pdepth > 0:
                    tv = values[p_idx]
                    if tv in ("(", "[", "<"):
                        pdepth += 1
                    elif tv in (")", "]", ">"):
                        pdepth -= 1
                        if pdepth == 0:
                            break
                    elif pdepth == 1:
                        if tv == ",":
                            at_param_start = True
                        elif tv == "=":
                            param_has_default = True
                        elif at_param_start and tokens[p_idx].lastgroup == "word" and tv not in ("vararg", "noinline", "crossinline"):
                            params_kt.append(tv)
                            at_param_start = False
                    p_idx += 1
                if params_kt and p_idx < n:
                    # Locate body start (`{` or `=`)
                    b_start = p_idx + 1
                    while b_start < min(n, p_idx + 12) and values[b_start] not in ("{", "="):
                        b_start += 1
                    if b_start < min(n, p_idx + 12):
                        if values[b_start] == "{":
                            bdepth = 1
                            b_end = b_start + 1
                            while b_end < n and bdepth > 0:
                                if values[b_end] == "{":
                                    bdepth += 1
                                elif values[b_end] == "}":
                                    bdepth -= 1
                                b_end += 1
                            body_slice = values[b_start + 1:b_end]
                        else:
                            # Expression body `= ...`: scan until next declaration or 50 tokens
                            b_end = b_start + 1
                            while b_end < min(n, b_start + 50):
                                if values[b_end] in ("fun", "class", "object", "interface") or (values[b_end] in ("private", "internal", "public") and at(b_end + 1) in ("fun", "val", "var", "class")):
                                    break
                                b_end += 1
                            body_slice = values[b_start + 1:b_end]
                        jvm_fun_candidates.append((fname, params_kt, body_slice, param_has_default))

        # Two passes so wrapper-of-wrapper (e.g. envInt -> env -> System.getenv) is also resolved (ENV-112)
        for _ in range(2):
            for fname, params_kt, body_slice, param_has_default in jvm_fun_candidates:
                if fname in jvm_env_wrappers:
                    continue
                raises = any(t == "throw" or (t == "error" and idx_b + 1 < len(body_slice) and body_slice[idx_b + 1] == "(") for idx_b, t in enumerate(body_slice))
                body_has_fallback = (not raises) and (param_has_default or len(params_kt) >= 2 or "?:" in body_slice or "orEmpty" in body_slice)
                matched_param: int | None = None
                for b_i in range(len(body_slice) - 4):
                    if (
                        body_slice[b_i] == "System"
                        and body_slice[b_i + 1] == "."
                        and body_slice[b_i + 2] == "getenv"
                        and body_slice[b_i + 3] == "("
                        and body_slice[b_i + 4] in params_kt
                    ):
                        matched_param = params_kt.index(body_slice[b_i + 4])
                        break
                    if (
                        body_slice[b_i] in jvm_env_wrappers
                        and body_slice[b_i + 1] == "("
                        and body_slice[b_i + 2] in params_kt
                    ):
                        _, inner_def = jvm_env_wrappers[body_slice[b_i]]
                        matched_param = params_kt.index(body_slice[b_i + 2])
                        body_has_fallback = body_has_fallback or inner_def
                        break
                if matched_param is not None:
                    jvm_env_wrappers[fname] = (matched_param, body_has_fallback)

        # Java file-local env wrapper methods taking Map<String, String> env + String key (ENV-148)
        # e.g. `private static int parseInteger(Map<String, String> environment, String key, int def) { ... environment.get(key) ... }`
        for java_m in re.finditer(
            r"\b(?:(?:private|protected|public|static|final)\s+)+[A-Za-z0-9_<>\[\]?,\s]+\s+"
            r"([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)\)\s*\{",
            text,
        ):
            jname = java_m.group(1)
            if jname in jvm_env_wrappers or jname in ("if", "for", "while", "switch", "catch"):
                continue
            raw_jparams = java_m.group(2).strip()
            if not raw_jparams:
                continue
            # Split top-level commas (respecting generics `<...>`)
            jparams: List[str] = []
            jdepth = 0
            jcur: List[str] = []
            for ch in raw_jparams:
                if ch in "<([":
                    jdepth += 1
                elif ch in ">)]":
                    jdepth = max(0, jdepth - 1)
                if ch == "," and jdepth == 0:
                    jparams.append("".join(jcur).strip())
                    jcur = []
                else:
                    jcur.append(ch)
            if jcur:
                jparams.append("".join(jcur).strip())
            env_map_params: Set[str] = set()
            str_params: List[Tuple[int, str]] = []
            for jp_idx, jp in enumerate(jparams):
                parts_jp = jp.split()
                if len(parts_jp) < 2:
                    continue
                pname = parts_jp[-1]
                ptype = " ".join(parts_jp[:-1])
                if "Map<" in ptype and "String" in ptype:
                    env_map_params.add(pname)
                elif ptype.endswith("String") or "String" in parts_jp[-2]:
                    str_params.append((jp_idx, pname))
            if not str_params:
                continue
            # Extract bounded method body
            jb_start = java_m.end()
            jb_depth = 1
            jb_pos = jb_start
            while jb_pos < len(text) and jb_depth > 0 and jb_pos - jb_start < 4000:
                if text[jb_pos] == "{":
                    jb_depth += 1
                elif text[jb_pos] == "}":
                    jb_depth -= 1
                jb_pos += 1
            jbody = text[jb_start:jb_pos]
            for sp_idx, sp_name in str_params:
                uses_sys = bool(re.search(rf"\bSystem\.getenv\(\s*{re.escape(sp_name)}\s*\)", jbody))
                uses_map = any(
                    re.search(rf"\b{re.escape(mp)}\.(?:get|getOrDefault)\(\s*{re.escape(sp_name)}\b", jbody)
                    for mp in env_map_params
                )
                if uses_sys or uses_map:
                    j_has_def = len(jparams) > sp_idx + 1 or "getOrDefault" in jbody
                    jvm_env_wrappers[jname] = (sp_idx, j_has_def)
                    break

    def resolve_jvm_key(i: int) -> str | None:
        if is_literal(i):
            return values[i][1:-1]
        if i < n and values[i] in jvm_consts:
            return jvm_consts[values[i]]
        return None

    # Elixir local anonymous wrappers: `required_env = fn key, ... -> System.get_env(key) ... end` (ENV-040, ENV-128)
    # Maps wrapper name -> (param_index, body_has_default, is_strict_or_raising)
    elixir_anon_wrappers: dict[str, tuple[int, bool, bool]] = {}
    if lang == "elixir":
        anon_defs: List[Tuple[str, List[str], int, int]] = []
        idx = 0
        while idx < n - 4:
            if (
                tokens[idx].lastgroup == "word"
                and values[idx + 1] == "="
                and values[idx + 2] == "fn"
            ):
                fn_name = values[idx]
                arrow_idx = -1
                for j in range(idx + 3, min(n, idx + 40)):
                    if values[j] == "->":
                        arrow_idx = j
                        break
                    if values[j] in ("end", "do"):
                        break
                if arrow_idx != -1:
                    params: List[str] = []
                    cur_p = idx + 3
                    while cur_p < arrow_idx:
                        if tokens[cur_p].lastgroup == "word" and values[cur_p] != "when":
                            params.append(values[cur_p])
                        elif values[cur_p] == "when":
                            break
                        cur_p += 1
                    # Find matching `end` for this `fn`
                    depth = 1
                    end_idx = arrow_idx + 1
                    while end_idx < n and depth > 0:
                        if values[end_idx] in ("fn", "do"):
                            depth += 1
                        elif values[end_idx] == "end":
                            depth -= 1
                        end_idx += 1
                    body_end = end_idx - 1 if depth == 0 else min(n, arrow_idx + 40)
                    anon_defs.append((fn_name, params, arrow_idx + 1, body_end))
            idx += 1

        # Fixed-point pass (up to 3 iterations) so chained helpers like
        # `positive_env = fn key, default -> case normalize_env.(key) do ... end` are detected (ENV-128)
        for _ in range(3):
            changed = False
            for fn_name, params, body_start, body_end in anon_defs:
                if fn_name in elixir_anon_wrappers:
                    continue
                body_slice = values[body_start:body_end]
                raises_in_body = any(tok in ("raise", "throw", "exit") for tok in body_slice)
                found: Tuple[int, bool, bool] | None = None
                for b_i in range(body_start, body_end):
                    # Direct call: `System.get_env(param)` / `System.fetch_env!(param)`
                    if (
                        b_i + 4 < body_end
                        and values[b_i] == "System"
                        and values[b_i + 1] == "."
                        and values[b_i + 2] in ("get_env", "fetch_env!")
                        and values[b_i + 3] == "("
                        and values[b_i + 4] in params
                    ):
                        p_idx = params.index(values[b_i + 4])
                        is_fetch_bang = values[b_i + 2] == "fetch_env!"
                        has_get_default = b_i + 5 < body_end and values[b_i + 5] == ","
                        is_strict = is_fetch_bang or raises_in_body
                        body_has_def = (not is_strict) and (has_get_default or "||" in body_slice or len(params) >= 2)
                        found = (p_idx, body_has_def, is_strict)
                        break
                    # Piped call: `param |> System.get_env()` / `param |> System.fetch_env!()`
                    if (
                        b_i + 5 < body_end
                        and values[b_i] in params
                        and values[b_i + 1] == "|"
                        and values[b_i + 2] == ">"
                        and values[b_i + 3] == "System"
                        and values[b_i + 4] == "."
                        and values[b_i + 5] in ("get_env", "fetch_env!")
                    ):
                        p_idx = params.index(values[b_i])
                        is_fetch_bang = values[b_i + 5] == "fetch_env!"
                        is_strict = is_fetch_bang or raises_in_body
                        body_has_def = (not is_strict) and ("||" in body_slice or len(params) >= 2)
                        found = (p_idx, body_has_def, is_strict)
                        break
                    # Chained call to an already-known anonymous wrapper: `other.(param)`
                    if (
                        b_i + 3 < body_end
                        and values[b_i] in elixir_anon_wrappers
                        and values[b_i + 1] == "."
                        and values[b_i + 2] == "("
                        and values[b_i + 3] in params
                    ):
                        _, other_has_def, other_strict = elixir_anon_wrappers[values[b_i]]
                        p_idx = params.index(values[b_i + 3])
                        is_strict = other_strict or raises_in_body
                        body_has_def = (not is_strict) and (other_has_def or "||" in body_slice or len(params) >= 2)
                        found = (p_idx, body_has_def, is_strict)
                        break
                    # Chained pipe: `param |> other.()`
                    if (
                        b_i + 4 < body_end
                        and values[b_i] in params
                        and values[b_i + 1] == "|"
                        and values[b_i + 2] == ">"
                        and values[b_i + 3] in elixir_anon_wrappers
                        and values[b_i + 4] == "."
                    ):
                        _, other_has_def, other_strict = elixir_anon_wrappers[values[b_i + 3]]
                        p_idx = params.index(values[b_i])
                        is_strict = other_strict or raises_in_body
                        body_has_def = (not is_strict) and (other_has_def or "||" in body_slice or len(params) >= 2)
                        found = (p_idx, body_has_def, is_strict)
                        break
                if found is not None:
                    elixir_anon_wrappers[fn_name] = found
                    changed = True
            if not changed:
                break

    def find_closing_paren(open_idx: int) -> int:
        depth = 0
        for idx in range(open_idx, n):
            if values[idx] == "(":
                depth += 1
            elif values[idx] == ")":
                depth -= 1
                if depth == 0:
                    return idx
        return -1

    for i, token in enumerate(values):
        # Scan Ruby/Elixir double-quoted string interpolations #{...} (ENV-029, ENV-038)
        if lang in ("ruby", "elixir") and tokens[i].lastgroup == "string" and "#{" in token:
            for rel_off, expr in _extract_interpolations(token):
                sub_line_offset = line_offset + text.count("\n", 0, tokens[i].start() + rel_off)
                refs.extend(_scan_tokens(expr, path, lang, sub_line_offset))
            continue

        k = -1
        has_default = False
        if lang == "ruby" and token == "ENV" and (i == 0 or values[i-1] not in (".", "::")):
            if at(i+1) == "[" and resolve_ruby_key(i+2) is not None and at(i+3) == "]":
                # Skip write assignments: ENV["KEY"] = ... (ENV-049)
                if at(i+4) == "=" and at(i+5) not in ("=", "~"):
                    continue
                resolved_key = resolve_ruby_key(i+2)
                is_guard_before = i > 0 and values[i-1] in ("if", "unless", "elsif", "!", "&&", "and")
                is_cmp_after = (
                    (at(i+4) == "=" and at(i+5) in ("=", "~"))
                    or (at(i+4) == "!" and at(i+5) in ("=", "~"))
                    or at(i+4) == "?"
                )
                # Postfix conditional guard on same line: `expr(ENV["VAR"]) if ENV["VAR"]` (ENV-100)
                cur_line_no = bisect_right(line_starts, tokens[i].start()-1)
                is_postfix_guard = False
                scan_j = i + 4
                while scan_j < n and bisect_right(line_starts, tokens[scan_j].start()-1) == cur_line_no:
                    if values[scan_j] in ("if", "unless"):
                        for g_j in range(scan_j + 1, n):
                            if bisect_right(line_starts, tokens[g_j].start()-1) != cur_line_no:
                                break
                            if (
                                values[g_j] == "ENV"
                                and at(g_j + 1) == "["
                                and resolve_ruby_key(g_j + 2) == resolved_key
                                and at(g_j + 3) == "]"
                            ):
                                is_postfix_guard = True
                                break
                        if is_postfix_guard:
                            break
                    scan_j += 1
                has_default = (
                    is_guard_before
                    or is_cmp_after
                    or is_postfix_guard
                    or at(i+4) == "||"
                    or (at(i+4) == "." and at(i+5) in ("present?", "blank?", "nil?", "empty?", "presence"))
                )
                assert resolved_key is not None
                refs.append(EnvReference(
                    resolved_key, path,
                    bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                    lang, has_default=has_default,
                ))
                continue
            elif at(i+1) == "." and at(i+2) == "fetch":
                # Parenthesized literal/constant calls and simple no-parens Ruby calls (ENV-067).
                k = i+4 if at(i+3) == "(" else i+3
                resolved_key = resolve_ruby_key(k)
                if resolved_key is None:
                    continue
                after = at(k+1)
                if at(i+3) == "(" and after not in (",", ")"):
                    continue
                if at(i+3) != "(" and after not in (",", ")", ";", "", "do", "{", "||"):
                    if k+1 < n and "\n" not in text[tokens[k].end():tokens[k+1].start()]:
                        continue
                has_default = after == "," or (after == ")" and at(k+2) in ("{", "do", "||"))
                refs.append(EnvReference(
                    resolved_key, path,
                    bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                    lang, has_default=has_default,
                ))
                continue
        elif lang == "ruby" and ruby_lambda_wrappers and token in ruby_lambda_wrappers and (i == 0 or values[i - 1] not in (".", "::", "def")):
            # Ruby local lambda/Proc wrapper call: `env_or.call("VAR", default)`, `env_or.("VAR", default)`, `env_or["VAR"]` (ENV-111)
            open_idx = -1
            close_ch = ")"
            if at(i + 1) == "." and at(i + 2) == "call" and at(i + 3) == "(":
                open_idx = i + 3
            elif at(i + 1) == "." and at(i + 2) == "(":
                open_idx = i + 2
            elif at(i + 1) == "[":
                open_idx = i + 1
                close_ch = "]"
            if open_idx != -1:
                p_idx, w_has_def = ruby_lambda_wrappers[token]
                if close_ch == ")":
                    close_idx = find_closing_paren(open_idx)
                else:
                    depth = 0
                    close_idx = -1
                    for j in range(open_idx, n):
                        if values[j] == "[":
                            depth += 1
                        elif values[j] == "]":
                            depth -= 1
                            if depth == 0:
                                close_idx = j
                                break
                if close_idx != -1:
                    arg_starts: List[int] = [open_idx + 1] if open_idx + 1 < close_idx else []
                    depth = 0
                    for j in range(open_idx + 1, close_idx):
                        v = values[j]
                        if v in ("(", "[", "{"):
                            depth += 1
                        elif v in (")", "]", "}"):
                            depth -= 1
                        elif depth == 0 and v == ",":
                            arg_starts.append(j + 1)
                    if p_idx < len(arg_starts):
                        rkey = resolve_ruby_key(arg_starts[p_idx])
                        if rkey is not None:
                            refs.append(EnvReference(
                                rkey, path,
                                bisect_right(line_starts, tokens[i].start() - 1) + line_offset,
                                "ruby", has_default=(w_has_def or len(arg_starts) > p_idx + 1),
                            ))
                            continue
        elif lang == "php" and token in ("env", "getenv") and (i == 0 or values[i-1] not in ("->", "::", "function", "$", ".")):
            if at(i+1) == "(" and is_literal(i+2) and at(i+3) in (",", ")"):
                k = i+2
                # Laravel env() and PHP getenv() return null/false when unset without throwing (ENV-036, ENV-052).
                close_idx = i+3 if at(i+3) == ")" else find_closing_paren(i+1)
                has_fallback_op = close_idx != -1 and at(close_idx + 1) in ("??", "?:")
                has_default = token in ("env", "getenv") or has_fallback_op
        elif (
            lang == "php"
            and tokens[i].lastgroup == "word"
            and at(i+1) == "::"
            and i + 2 < n
            and tokens[i+2].lastgroup == "word"
            and at(i+3) == "("
            and is_literal(i+4)
            and re.search(r"(?:^|Config|App|Runtime)Env(?:ironment)?(?:Helper|Config|Reader|Loader)?$", token, re.I)
            and re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", values[i+4][1:-1])
        ):
            # PHP/Laravel static env helper class calls e.g. ConfigEnvironment::baseUrl('APP_URL') (ENV-130)
            k = i+4
            method_name = values[i+2]
            close_idx = find_closing_paren(i+3)
            has_fallback_op = close_idx != -1 and at(close_idx + 1) in ("??", "?:")
            is_strict_method = bool(re.search(r"(?:require|must|assert|orFail)", method_name, re.I))
            has_default = at(i+5) == "," or has_fallback_op or not is_strict_method
        elif lang == "elixir" and elixir_anon_wrappers and token in elixir_anon_wrappers and at(i+1) == "." and at(i+2) == "(":
            # Direct anonymous wrapper call: `required_env.("KEY", "msg")` / `normalize_env.("KEY")` (ENV-040, ENV-128)
            p_idx, w_has_def, w_is_strict = elixir_anon_wrappers[token]
            close_idx = find_closing_paren(i + 2)
            if close_idx != -1:
                # Split top-level args inside `(...)`
                arg_starts: List[int] = [i + 3] if i + 3 < close_idx else []
                depth = 0
                for j in range(i + 3, close_idx):
                    v = values[j]
                    if v in ("(", "[", "{"):
                        depth += 1
                    elif v in (")", "]", "}"):
                        depth -= 1
                    elif depth == 0 and v == ",":
                        arg_starts.append(j + 1)
                if p_idx < len(arg_starts) and is_literal(arg_starts[p_idx]):
                    eff_default = w_has_def or (not w_is_strict and len(arg_starts) > p_idx + 1)
                    refs.append(EnvReference(
                        values[arg_starts[p_idx]][1:-1], path,
                        bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                        "elixir", has_default=eff_default,
                    ))
                    continue
        elif lang == "elixir" and elixir_anon_wrappers and is_literal(i) and at(i+1) == "|" and at(i+2) == ">" and at(i+3) in elixir_anon_wrappers and at(i+4) == "." and at(i+5) == "(":
            # Pipe into anonymous wrapper: `"KEY" |> required_env.("msg")` (ENV-040, ENV-128)
            p_idx, w_has_def, _ = elixir_anon_wrappers[values[i + 3]]
            if p_idx == 0:
                refs.append(EnvReference(
                    values[i][1:-1], path,
                    bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                    "elixir", has_default=w_has_def,
                ))
                continue
        elif (
            lang == "elixir"
            and tokens[i].lastgroup == "word"
            and re.fullmatch(r"(?:fetch|get|require|read)_(?:env|credential|secret)(?:_var)?!?", token)
            and (i == 0 or values[i-1] not in ("def", "defp"))
            and not (i >= 2 and values[i-1] == "." and values[i-2] == "System")
            and at(i+1) == "("
            and is_literal(i+2)
            and re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", values[i+2][1:-1])
        ):
            # Elixir custom module env/credential helpers e.g. MetadataRelay.Config.fetch_credential!("DASHBOARD_USERNAME", ...) (ENV-128)
            k = i+2
            close_idx = find_closing_paren(i+1)
            has_second_arg = at(i+3) == ","
            has_fallback_op = close_idx != -1 and at(close_idx + 1) == "||" and at(close_idx + 2) not in ("raise", "throw", "exit")
            has_default = (not token.endswith("!")) and (has_second_arg or has_fallback_op)
        elif lang == "elixir" and token == "Map" and at(i+1) == "." and at(i+2) in ("get", "fetch", "fetch!") and at(i+3) == "(":
            # Elixir System.get_env/0 map lookup: Map.get(env, "KEY", default) / Map.fetch!(env, "KEY") (ENV-082)
            if at(i+4) == "env" and at(i+5) == "," and is_literal(i+6) and re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", values[i+6][1:-1]):
                k = i+6
                close_idx = find_closing_paren(i+3)
                if at(i+2) == "fetch!":
                    has_default = False
                elif at(i+7) == ",":
                    has_default = True
                else:
                    has_default = not (close_idx != -1 and at(close_idx + 1) == "||" and at(close_idx + 2) in ("raise", "throw", "exit"))
        elif lang == "elixir" and token == "env" and at(i+1) == "[" and is_literal(i+2) and at(i+3) == "]" and re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", values[i+2][1:-1]):
            # Elixir env map bracket lookup: env["KEY"] (ENV-082)
            k = i+2
            has_default = at(i+4) == "||" and at(i+5) not in ("raise", "throw", "exit")
        elif lang == "elixir" and tokens[i].lastgroup == "word" and token not in ("def", "defp", "defmodule", "Map", "Keyword", "System") and at(i+1) == "(" and at(i+2) == "env" and at(i+3) == "," and is_literal(i+4) and re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", values[i+4][1:-1]):
            # Elixir env map helper call: number(env, "PURPLEFLOW_WATCHDOG_INTERVAL", 5) (ENV-082)
            k = i+4
            has_default = at(i+5) == ","
        elif lang == "elixir" and token == "env!" and (
            i == 0
            or values[i-1] not in (".", "def", "defp")
            or (i >= 2 and values[i-1] == "." and values[i-2] == "Dotenvy")
        ):
            # Elixir Dotenvy env!/2, env!/3 and Dotenvy.env!/2,3 (ENV-063)
            if at(i+1) == "(" and is_literal(i+2):
                close_idx = find_closing_paren(i+1)
                if close_idx != -1:
                    comma_count = 0
                    depth = 0
                    for j in range(i+2, close_idx):
                        v = values[j]
                        if v in ("(", "[", "{"):
                            depth += 1
                        elif v in (")", "]", "}"):
                            depth -= 1
                        elif depth == 0 and v == ",":
                            comma_count += 1
                    k = i+2
                    has_default = comma_count >= 2
        elif lang == "php" and token in ("_ENV", "_SERVER") and i and values[i-1] == "$":
            if at(i+1) == "[" and is_literal(i+2) and at(i+3) == "]":
                php_key = values[i+2][1:-1]
                # Skip standard PHP CGI/SAPI $_SERVER request/server metadata keys (ENV-137)
                if token == "_SERVER" and (
                    php_key.startswith("HTTP_")
                    or php_key in {
                        "REQUEST_METHOD", "REQUEST_URI", "REQUEST_SCHEME", "REQUEST_TIME", "REQUEST_TIME_FLOAT",
                        "SCRIPT_FILENAME", "SCRIPT_NAME", "PHP_SELF", "DOCUMENT_ROOT", "QUERY_STRING",
                        "SERVER_NAME", "SERVER_PORT", "SERVER_ADDR", "SERVER_PROTOCOL", "SERVER_SOFTWARE",
                        "REMOTE_ADDR", "REMOTE_PORT", "REMOTE_HOST", "HTTPS", "CONTENT_TYPE", "CONTENT_LENGTH",
                        "GATEWAY_INTERFACE", "PATH_INFO", "PATH_TRANSLATED", "ORIG_PATH_INFO", "REDIRECT_STATUS",
                        "ARGV", "ARGC",
                    }
                ):
                    continue
                k = i+2
                has_default = at(i+4) in ("??", "?:")
        elif lang == "jvm" and jvm_env_wrappers and token in jvm_env_wrappers and at(i+1) == "(" and (i == 0 or values[i-1] not in ("fun", ".", "::")):
            # Kotlin file-local env wrapper call: `env("KEY", "default")`, `envInt("PORT", 8080)` (ENV-112)
            p_idx, w_has_def = jvm_env_wrappers[token]
            close_idx = find_closing_paren(i + 1)
            if close_idx != -1:
                arg_starts: List[int] = [i + 2] if i + 2 < close_idx else []
                depth = 0
                for j in range(i + 2, close_idx):
                    v = values[j]
                    if v in ("(", "[", "{"):
                        depth += 1
                    elif v in (")", "]", "}"):
                        depth -= 1
                    elif depth == 0 and v == ",":
                        arg_starts.append(j + 1)
                if p_idx < len(arg_starts):
                    rkey = resolve_jvm_key(arg_starts[p_idx])
                    if rkey is not None:
                        refs.append(EnvReference(
                            rkey, path,
                            bisect_right(line_starts, tokens[i].start() - 1) + line_offset,
                            "jvm", has_default=(w_has_def or len(arg_starts) > p_idx + 1),
                        ))
                        continue
        elif lang == "jvm" and jvm_string_env_exts and at(i+1) == "." and at(i+2) in jvm_string_env_exts and at(i+3) == "(":
            resolved_jvm = resolve_jvm_key(i)
            if resolved_jvm is not None:
                close_idx = find_closing_paren(i+3)
                has_default = close_idx != -1 and at(close_idx + 1) in ("||", "?:")
                refs.append(EnvReference(
                    resolved_jvm, path,
                    bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                    "jvm", has_default=has_default,
                ))
                continue
        elif lang in ("elixir", "jvm") and token == "System" and at(i+1) == ".":
            methods = ("get_env", "fetch_env!") if lang == "elixir" else ("getenv",)
            if at(i+2) in methods and at(i+3) == "(":
                resolved_key = resolve_jvm_key(i+4) if lang == "jvm" else (values[i+4][1:-1] if is_literal(i+4) else None)
                if resolved_key is None or at(i+5) not in (",", ")"):
                    continue
                if lang == "elixir":
                    method_name = at(i+2)
                    if at(i+5) == ",":
                        has_default = True
                    elif method_name == "get_env":
                        close_p = i + 5 if at(i+5) == ")" else find_closing_paren(i+3)
                        if close_p != -1 and at(close_p + 1) == "||":
                            # System.get_env("KEY") || raise ... is required, not defaulted (ENV-039).
                            has_default = at(close_p + 2) not in ("raise", "throw", "exit")
                        # Conditional / nil guard or config keyword value (`key: System.get_env("VAR")`, `config :app, :k, System.get_env("VAR")`) (ENV-102, ENV-116, ENV-138)
                        is_or_raise = (
                            close_p != -1
                            and at(close_p + 1) == "||"
                            and at(close_p + 2) in ("raise", "throw", "exit")
                        )
                        if not has_default and not is_or_raise:
                            if i > 0 and values[i - 1] in ("if", "unless", "!", "not", ":", ","):
                                has_default = True
                            elif i >= 3 and values[i - 1] == "=" and values[i - 3] in ("if", "unless"):
                                has_default = True
                            elif i >= 2 and values[i - 1] == "(" and values[i - 2] in ("is_nil", "if", "unless"):
                                has_default = True
                            elif close_p != -1 and (
                                (at(close_p + 1) == "=" and at(close_p + 2) == "=")
                                or (at(close_p + 1) == "!" and at(close_p + 2) == "=")
                                or (at(close_p + 1) == "&" and at(close_p + 2) == "&")
                                or at(close_p + 1) in ("in", "and")
                            ):
                                has_default = True
                        # `case System.get_env("VAR") do nil -> default/no-op ... end` (ENV-030)
                        if not has_default and close_p != -1 and at(close_p + 1) == "do":
                            is_case = any(
                                values[back] == "case"
                                for back in range(max(0, i - 3), i)
                            )
                            if is_case:
                                depth = 1
                                c_j = close_p + 2
                                while c_j < n and depth > 0:
                                    tok_j = values[c_j]
                                    if tok_j in ("do", "fn"):
                                        depth += 1
                                    elif tok_j == "end":
                                        depth -= 1
                                    elif depth == 1 and tok_j == "nil" and at(c_j + 1) == "->":
                                        # Scan nil branch body until next clause (`->`) or `end`
                                        b_j = c_j + 2
                                        b_depth = 0
                                        branch_tokens: List[str] = []
                                        while b_j < n:
                                            bt = values[b_j]
                                            if bt in ("do", "fn"):
                                                b_depth += 1
                                            elif bt == "end":
                                                if b_depth == 0:
                                                    break
                                                b_depth -= 1
                                            elif b_depth == 0 and at(b_j + 1) == "->":
                                                break
                                            branch_tokens.append(bt)
                                            b_j += 1
                                        if not any(bt in ("raise", "throw", "exit") for bt in branch_tokens):
                                            has_default = True
                                        break
                                    c_j += 1
                else:
                    # Kotlin/Java System.getenv("KEY") chained safe-call + Elvis (`?: default`), `.orEmpty()`, `?.let`, `== true`, `!= null`, `in setOf(...)` (ENV-113)
                    has_default = False
                    if at(i + 5) == ")":
                        scan_j = i + 6
                        depth = 0
                        cur_line = bisect_right(line_starts, tokens[i + 5].start() - 1)
                        while scan_j < min(n, i + 40):
                            tv = values[scan_j]
                            tok_line = bisect_right(line_starts, tokens[scan_j].start() - 1)
                            if depth == 0 and tok_line > cur_line:
                                # Allow multiline method/Elvis chains starting with `.`, `?`, `?:`, `||`, `==`, `!=`, `in`
                                if tv not in (".", "?", "?:", "||", "==", "!=", "in"):
                                    break
                                cur_line = tok_line
                            if tv in ("(", "[", "{"):
                                depth += 1
                            elif tv in (")", "]", "}"):
                                if depth == 0:
                                    break
                                depth -= 1
                            elif depth == 0:
                                if tv in (";", ","):
                                    break
                                if tv == "?:":
                                    if at(scan_j + 1) not in ("throw", "error"):
                                        has_default = True
                                    break
                                if tv == "||":
                                    has_default = True
                                    break
                                if tv == "." and at(scan_j + 1) in ("orEmpty", "isNullOrBlank", "isNullOrEmpty"):
                                    has_default = True
                                    break
                                if tv == "?" and at(scan_j + 1) == "." and at(scan_j + 2) in ("let", "takeIf", "isNotBlank", "isNotEmpty"):
                                    has_default = True
                                    break
                                if (tv == "=" and at(scan_j + 1) == "=") or (tv == "!" and at(scan_j + 1) == "=") or tv == "in":
                                    has_default = True
                                    break
                            scan_j += 1
                refs.append(EnvReference(
                    resolved_key, path,
                    bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                    lang, has_default=has_default,
                ))
                continue
        elif lang == "jvm" and token == "@":
            # MicroProfile / Quarkus @ConfigProperty / @ConfigMapping (ENV-041)
            ann_idx = i + 1
            if at(ann_idx + 1) == ":":
                ann_idx += 2  # Kotlin use-site target, e.g., @param:ConfigProperty
            ann_name = at(ann_idx)
            if ann_name in ("ConfigProperty", "ConfigMapping") and at(ann_idx + 1) == "(":
                close_idx = find_closing_paren(ann_idx + 1)
                if close_idx != -1:
                    target_arg = "name" if ann_name == "ConfigProperty" else "prefix"
                    found_raw: str | None = None
                    found_default = False
                    depth = 0
                    j = ann_idx + 2
                    while j < close_idx:
                        v = values[j]
                        if v == "(":
                            depth += 1
                        elif v == ")":
                            depth -= 1
                        elif depth == 0:
                            if v == target_arg and at(j + 1) == "=" and j + 2 < close_idx and tokens[j + 2].lastgroup == "string":
                                raw_lit = values[j + 2]
                                if len(raw_lit) >= 2:
                                    found_raw = raw_lit[1:-1]
                            elif ann_name == "ConfigProperty" and v == "defaultValue" and at(j + 1) == "=":
                                if at(j + 2) != "ConfigProperty" and at(j + 4) != "UNCONFIGURED_VALUE":
                                    found_default = True
                        j += 1
                    if found_raw:
                        norm = _normalize_microprofile_key(found_raw)
                        if norm:
                            refs.append(EnvReference(
                                norm, path,
                                bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                                "jvm", has_default=found_default,
                            ))
            elif ann_name == "Value" and at(ann_idx + 1) == "(":
                # Spring / Kotlin @Value("${KEY}"), @Value("\${KEY:default}"), or Kotlin 2.2 @Value($$"${app.prop-name}") (ENV-051, ENV-085)
                close_idx = find_closing_paren(ann_idx + 1)
                if close_idx != -1:
                    for j in range(ann_idx + 2, close_idx):
                        if tokens[j].lastgroup == "string" and len(values[j]) >= 2:
                            raw_val = values[j][1:-1]
                            for m in re.finditer(r"(?:\\)?\$\{([A-Za-z][A-Za-z0-9_.-]*)(:|\})", raw_val):
                                raw_key = m.group(1)
                                if re.fullmatch(r"[A-Z][A-Z0-9_]*", raw_key):
                                    norm_key = raw_key
                                elif "." in raw_key or "-" in raw_key:
                                    # Spring @Value resolves via SystemEnvironmentPropertySource (dots/hyphens -> '_', no camelCase split) (ENV-136)
                                    norm_key = _PROP_NORM.sub("_", raw_key.strip()).strip("_").upper()
                                    if not (norm_key and _KEY.fullmatch(norm_key)):
                                        norm_key = ""
                                else:
                                    continue
                                if norm_key:
                                    refs.append(EnvReference(
                                        norm_key, path,
                                        bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                                        "jvm", has_default=(m.group(2) == ":"),
                                    ))
            elif ann_name == "ConfigurationProperties" and at(ann_idx + 1) == "(":
                # Spring Boot @ConfigurationProperties(prefix = "app") (ENV-085)
                close_idx = find_closing_paren(ann_idx + 1)
                if close_idx != -1:
                    cfg_prefix = ""
                    j = ann_idx + 2
                    while j < close_idx:
                        if values[j] in ("prefix", "value") and at(j + 1) == "=" and j + 2 < close_idx and tokens[j + 2].lastgroup == "string":
                            cfg_prefix = values[j + 2][1:-1]
                            break
                        if j == ann_idx + 2 and tokens[j].lastgroup == "string":
                            cfg_prefix = values[j][1:-1]
                            break
                        j += 1
                    refs.extend(_extract_spring_config_properties(
                        tokens, values, line_starts, close_idx + 1, cfg_prefix, path, line_offset
                    ))
            continue

        if k >= 0 and is_literal(k):
            refs.append(EnvReference(values[k][1:-1], path,
                        bisect_right(line_starts, tokens[i].start()-1) + line_offset,
                        lang, has_default=has_default))
    return refs


def scan_literal_source(text: str, path: str, suffix: str) -> List[EnvReference]:
    if suffix in (".erb", ".yaml_erb"):
        scan_text = (
            "\n".join("" if line.lstrip().startswith("#") else line for line in text.splitlines())
            if suffix == ".yaml_erb"
            else text
        )
        refs = []
        for m in re.finditer(r"<%(?![#%])(?:[-=])?([\s\S]*?)%>", scan_text):
            refs.extend(_scan_tokens(m.group(1), path, "ruby", scan_text.count("\n", 0, m.start(1))))
        return refs
    if suffix == ".php":
        refs = []
        for m in re.finditer(r"<\?(?:php\b|=)([\s\S]*?)(?:\?>|\Z)", text, re.I):
            refs.extend(_scan_tokens(m.group(1), path, "php", text.count("\n", 0, m.start(1))))
        return refs
    if suffix in (".rb", ".rake"):
        return _scan_tokens(text, path, "ruby")
    if suffix in (".ex", ".exs"):
        return _scan_tokens(text, path, "elixir")
    if suffix in (".kt", ".kts", ".java"):
        return _scan_tokens(text, path, "jvm")
    refs = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("#", "!", "//")):
            continue
        if suffix == ".properties":
            pattern = r"(?<!\\)\$\{([A-Z][A-Z0-9_]*)(:|\})"
            for m in re.finditer(pattern, line):
                refs.append(EnvReference(m[1], path, number, "spring_properties", has_default=m[2] == ":"))
        elif suffix == ".conf":
            # HOCON substitutions may also refer to config paths; only simple
            # uppercase names are plausible environment variable candidates.
            # Ignore quoted text and trailing line comments rather than treating
            # example strings as substitutions.
            for m in re.finditer(r'(?P<sub>\$\{\s*(?P<optional>\??)(?P<key>[A-Z][A-Z0-9_]*)\s*\})|"(?:(?:\\.)|[^"\\])*"|\#[^\n]*|//[^\n]*', line):
                if m.group("sub"):
                    refs.append(EnvReference(m.group("key"), path, number, "hocon",
                                             has_default=bool(m.group("optional"))))
    return refs

# Rust lifetimes ('a, '_) are not quoted strings. A Rust char token is a
# single character or an escape, unlike a Ruby/PHP single-quoted string.
_RUST_TOKENIZER = re.compile(
    r"""(?P<comment>/\*[\s\S]*?(?:\*/|\Z)|//[^\n]*)|(?P<string>r(?P<hashes>\#*)"[\s\S]*?"(?P=hashes)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\n])')|(?P<word>[A-Za-z_][A-Za-z0-9_]*)|(?P<punct>->|::|\S)""",
    re.M,
)


def scan_clap_attributes(text: str, path: str) -> List[EnvReference]:
    """Detect clap derive literal env attributes; preserve multiline locations.

    Inspect only direct arg/clap attributes, not arbitrary env = expressions.
    Option fields and normal bool flags do not require an environment value.
    """
    tokens = [m for m in _RUST_TOKENIZER.finditer(text) if m.lastgroup != "comment"]
    values = [m.group(0) for m in tokens]
    lines = [-1] + [m.start() for m in re.finditer("\n", text)]
    refs = []
    n = len(values)
    for i in range(n - 4):
        if values[i:i+2] != ["#", "["] or values[i+2] not in ("arg", "clap") or values[i+3] != "(":
            continue
        depth, j = 1, i+4
        pairs = []
        flags = set()
        while j < n and depth:
            v = values[j]
            if v == "(":
                depth += 1
            elif v == ")":
                depth -= 1
            elif depth == 1:
                if v in ("default_value", "default_value_t", "default_values", "default_values_t"):
                    flags.add("default")
                if v in ("required", "action"):
                    flags.add(v)
                if v == "env" and j+2 < n and values[j+1] == "=":
                    candidate = values[j+2]
                    if tokens[j+2].lastgroup == "string" and _KEY.fullmatch(candidate[1:-1]):
                        pairs.append((candidate[1:-1], j))
            j += 1
        if depth or j >= n or values[j] != "]":
            continue
        # Further attributes may separate the field from its arg attribute.
        field = j+1
        while field+1 < n and values[field:field+2] == ["#", "["]:
            k, nesting = field+2, 1
            while k < n and nesting:
                nesting += (values[k] == "[") - (values[k] == "]")
                k += 1
            field = k
        # Optional visibility modifier, then field: Type.
        if field < n and values[field] == "pub":
            field += 1
            if field < n and values[field] == "(":
                while field < n and values[field] != ")":
                    field += 1
                field += 1
        type_name = values[field+2] if field+2 < n and values[field+1] == ":" else ""
        optional = type_name in ("Option", "bool", "Vec") and not (flags & {"required", "action"})
        for key, pos in pairs:
            refs.append(EnvReference(key, path, bisect_right(lines, tokens[pos].start()-1),
                                     "rust", has_default="default" in flags or optional))
    return refs
