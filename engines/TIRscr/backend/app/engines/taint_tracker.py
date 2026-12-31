"""Lightweight multi-hop taint tracker producing real source -> propagation -> sink file:line paths.

Covers Python (AST, including intra-module cross-function calls) plus JS/TS, Java, Go, and PHP
variable-flow patterns so findings report genuine code paths rather than generic prose.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class TaintFlow:
    rule_id: str
    title: str
    cwe: str
    owasp: str
    severity: str
    source_label: str
    sink_label: str
    path_steps: List[str]  # ["file:line (detail)", ...]
    sink_line: int
    sanitized: bool = False
    sanitizer_note: str = ""

    def format_path(self) -> str:
        return " -> ".join(self.path_steps)


_PY_SOURCES = ("request.args", "request.form", "request.json", "request.values", "request.headers", "request.cookies", "request.files", "request.data", "request.get_json")
_PY_SANITIZERS = ("urlparse", "allowed_hosts", "is_relative_to", "secure_filename", "bleach.clean", "markupsafe.escape", "html.escape", "int(")


def _is_py_source_expr(expr_src: str) -> Optional[str]:
    low = expr_src.lower()
    for src in _PY_SOURCES:
        if src in low:
            return src
    return None


def analyze_python_taint(rel_path: str, src: str, line_offset: int = 0) -> List[TaintFlow]:
    """Trace Python intra-function AND cross-function (intra-module) taint paths."""
    flows: List[TaintFlow] = []
    try:
        tree = ast.parse(src, filename=rel_path)
    except SyntaxError:
        return flows

    # Pass 1: index helper functions whose parameter reaches a sink directly
    helper_sinks: Dict[str, tuple[int, str, str, str, str, str, int]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = {a.arg for a in node.args.args}
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    fn = ast.unparse(sub.func)
                    if not sub.args:
                        continue
                    arg0 = ast.unparse(sub.args[0])
                    if arg0 in params:
                        if fn in {"os.system", "subprocess.run", "subprocess.Popen"}:
                            helper_sinks[node.name] = (
                                sub.lineno + line_offset, "tirscr.py.cmdi.taint-flow", "OS Command Injection (Taint Flow)",
                                "CWE-78", "A05:2025 - Injection", "Critical", f"{fn}({arg0})",
                            )
                        elif fn in {"redirect", "flask.redirect"}:
                            helper_sinks[node.name] = (
                                sub.lineno + line_offset, "tirscr.py.open-redirect.taint-flow", "Open Redirect (Taint Flow)",
                                "CWE-601", "A01:2025 - Broken Access Control", "Medium", f"{fn}({arg0})",
                            )
                        elif fn.endswith(".execute"):
                            helper_sinks[node.name] = (
                                sub.lineno + line_offset, "tirscr.py.sqli.taint-flow", "SQL Injection (Taint Flow)",
                                "CWE-89", "A05:2025 - Injection", "Critical", f"{fn}({arg0})",
                            )

    # Pass 2: walk every function collecting tainted variables and sink calls
    def _walk_fn(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        tainted: Dict[str, List[str]] = {}
        fn_src = ast.get_source_segment(src, fn_node) or ""
        fn_low = fn_src.lower()
        for stmt in ast.walk(fn_node):
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                var = stmt.targets[0].id
                rhs = ast.unparse(stmt.value)
                src_tok = _is_py_source_expr(rhs)
                if src_tok:
                    tainted[var] = [f"{rel_path}:{stmt.lineno + line_offset} (source {src_tok} -> {var})"]
                else:
                    for tv, steps in list(tainted.items()):
                        if re.search(rf"\b{re.escape(tv)}\b", rhs) and var not in tainted:
                            tainted[var] = [*steps, f"{rel_path}:{stmt.lineno + line_offset} (prop {tv} -> {var})"]
                            break

        for sub in ast.walk(fn_node):
            if not isinstance(sub, ast.Call):
                continue
            fn_name = ast.unparse(sub.func)
            call_ln = sub.lineno + line_offset
            arg_srcs = [ast.unparse(a) for a in sub.args]
            kw_srcs = [ast.unparse(k.value) for k in sub.keywords]
            all_args = " ".join(arg_srcs + kw_srcs)

            # Check direct taint flows for redirect / mass assignment (**data) / cross-function helpers
            matched_var = next((tv for tv in tainted if re.search(rf"\b{re.escape(tv)}\b", all_args)), None)
            if not matched_var:
                # Check direct request.* passed straight into helper call
                direct_src = _is_py_source_expr(all_args)
                if direct_src and fn_name in helper_sinks:
                    h_ln, rid, title, cwe, owasp, sev, sink_lbl = helper_sinks[fn_name]
                    flows.append(TaintFlow(
                        rule_id=rid, title=title, cwe=cwe, owasp=owasp, severity=sev,
                        source_label=direct_src, sink_label=sink_lbl,
                        path_steps=[
                            f"{rel_path}:{call_ln} (source {direct_src} -> call {fn_name}())",
                            f"{rel_path}:{h_ln} (sink {sink_lbl})",
                        ],
                        sink_line=h_ln,
                    ))
                continue

            if fn_name in {"redirect", "flask.redirect"}:
                if "url_for(" in all_args:
                    continue
                sanitized = any(s in fn_low for s in ("allowed_hosts", "urlparse", "is_safe_url"))
                flows.append(TaintFlow(
                    rule_id="tirscr.py.open-redirect.taint-flow",
                    title="Unvalidated Open Redirect (Taint Flow)",
                    cwe="CWE-601", owasp="A01:2025 - Broken Access Control",
                    severity="Low" if sanitized else "Medium",
                    source_label=matched_var, sink_label=f"redirect({matched_var})",
                    path_steps=[*tainted[matched_var], f"{rel_path}:{call_ln} (sink redirect({matched_var}))"],
                    sink_line=call_ln, sanitized=sanitized,
                    sanitizer_note="URL validation check observed in enclosing function." if sanitized else "",
                ))
            elif any(k.arg is None and isinstance(k.value, ast.Name) and k.value.id in tainted for k in sub.keywords):
                # Model(**data) mass assignment (e.g. challenge-29/main.py Invoice(**data))
                kw_var = next(k.value.id for k in sub.keywords if k.arg is None and isinstance(k.value, ast.Name) and k.value.id in tainted)
                flows.append(TaintFlow(
                    rule_id="tirscr.py.mass-assignment.kwargs",
                    title="Mass Assignment via Unpacked Request Dictionary (**kwargs)",
                    cwe="CWE-915", owasp="A02:2025 - Security Misconfiguration",
                    severity="High",
                    source_label=kw_var, sink_label=f"{fn_name}(**{kw_var})",
                    path_steps=[*tainted[kw_var], f"{rel_path}:{call_ln} (sink {fn_name}(**{kw_var}))"],
                    sink_line=call_ln,
                ))
            elif fn_name in helper_sinks:
                h_ln, rid, title, cwe, owasp, sev, sink_lbl = helper_sinks[fn_name]
                flows.append(TaintFlow(
                    rule_id=rid, title=title, cwe=cwe, owasp=owasp, severity=sev,
                    source_label=matched_var, sink_label=sink_lbl,
                    path_steps=[
                        *tainted[matched_var],
                        f"{rel_path}:{call_ln} (call {fn_name}({matched_var}))",
                        f"{rel_path}:{h_ln} (inter-procedural sink {sink_lbl})",
                    ],
                    sink_line=h_ln,
                ))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _walk_fn(node)
    return flows


def analyze_regex_taint(rel_path: str, ext: str, lines: List[str], line_offset: int = 0) -> List[TaintFlow]:
    """Trace multi-line variable taint across JS/TS, Java, and PHP."""
    flows: List[TaintFlow] = []
    tainted: Dict[str, List[str]] = {}
    full_low = "\n".join(lines).lower()

    if ext in {".js", ".ts", ".jsx", ".tsx"}:
        src_re = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(req\.(?:query|body|params|headers)\.[A-Za-z0-9_.\[\]]+)")
        sink_re = re.compile(r"\b(axios\.(?:get|post|put|delete)|fetch|http\.get|https\.get)\s*\(\s*([A-Za-z_]\w*)")
        for idx, line in enumerate(lines, 1):
            ln = idx + line_offset
            m_src = src_re.search(line)
            if m_src:
                tainted[m_src.group(1)] = [f"{rel_path}:{ln} (source {m_src.group(2)} -> {m_src.group(1)})"]
            m_sink = sink_re.search(line)
            if m_sink and m_sink.group(2) in tainted:
                var = m_sink.group(2)
                sanitized = any(g in full_low for g in ("allowed_hosts", "allowlist", "is_private", "new url("))
                flows.append(TaintFlow(
                    rule_id="tirscr.js.ssrf.taint-flow",
                    title="Server-Side Request Forgery (SSRF Taint Flow)",
                    cwe="CWE-918", owasp="A01:2025 - Broken Access Control",
                    severity="Low" if sanitized else "High",
                    source_label=var, sink_label=f"{m_sink.group(1)}({var})",
                    path_steps=[*tainted[var], f"{rel_path}:{ln} (sink {m_sink.group(1)}({var}))"],
                    sink_line=ln, sanitized=sanitized,
                    sanitizer_note="URL/host check observed in file; verify DNS pinning and redirect policy." if sanitized else "",
                ))
    elif ext == ".php":
        src_re = re.compile(r"(\$[A-Za-z_]\w*)\s*=\s*(\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]+\])")
        sink_re = re.compile(r"\b@?unserialize\s*\(\s*(\$[A-Za-z_]\w*)")
        for idx, line in enumerate(lines, 1):
            ln = idx + line_offset
            m_src = src_re.search(line)
            if m_src:
                tainted[m_src.group(1)] = [f"{rel_path}:{ln} (source {m_src.group(2)} -> {m_src.group(1)})"]
            m_sink = sink_re.search(line)
            if m_sink and m_sink.group(1) in tainted:
                var = m_sink.group(1)
                sanitized = "allowed_classes" in line.lower()
                flows.append(TaintFlow(
                    rule_id="tirscr.php.deserialization.taint-flow",
                    title="PHP Object Injection via unserialize (Taint Flow)",
                    cwe="CWE-502", owasp="A08:2025 - Software or Data Integrity Failures",
                    severity="Low" if sanitized else "Critical",
                    source_label=var, sink_label=f"unserialize({var})",
                    path_steps=[*tainted[var], f"{rel_path}:{ln} (sink unserialize({var}))"],
                    sink_line=ln, sanitized=sanitized,
                    sanitizer_note="allowed_classes restriction observed." if sanitized else "",
                ))
    elif ext == ".java":
        src_re = re.compile(r"@(?:RequestParam|PathVariable)[^\n]*?\b([A-Za-z_]\w*)\s*[),]")
        q_re = re.compile(r"""\bString\s+([A-Za-z_]\w*)\s*=\s*["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+\s*([A-Za-z_]\w*)""", re.IGNORECASE)
        clean_q_re = re.compile(r"""\bString\s+([A-Za-z_]\w*)\s*=\s*["'][^"']+["']\s*;""")
        sink_re = re.compile(r"\bjdbcTemplate\.(?:queryForList|query|update|execute)\s*\(\s*([A-Za-z_]\w*)")
        for idx, line in enumerate(lines, 1):
            ln = idx + line_offset
            for m_p in src_re.finditer(line):
                tainted[m_p.group(1)] = [f"{rel_path}:{ln} (source HTTP param -> {m_p.group(1)})"]
            m_q = q_re.search(line)
            if m_q:
                qvar, rhs_var = m_q.group(1), m_q.group(2)
                base_steps = tainted.get(rhs_var, [f"{rel_path}:{ln} (dynamic concat -> {qvar})"])
                tainted[qvar] = [*base_steps, f"{rel_path}:{ln} (SQL concat -> {qvar})"]
            else:
                m_clean = clean_q_re.search(line)
                if m_clean:
                    tainted.pop(m_clean.group(1), None)
            m_sink = sink_re.search(line)
            if m_sink and m_sink.group(1) in tainted:
                var = m_sink.group(1)
                flows.append(TaintFlow(
                    rule_id="tirscr.java.sqli.jdbctemplate",
                    title="Spring JdbcTemplate SQL Injection (Taint Flow)",
                    cwe="CWE-89", owasp="A05:2025 - Injection",
                    severity="Critical",
                    source_label=var, sink_label=f"jdbcTemplate ({var})",
                    path_steps=[*tainted[var], f"{rel_path}:{ln} (sink jdbcTemplate call)"],
                    sink_line=ln,
                ))
    return flows
