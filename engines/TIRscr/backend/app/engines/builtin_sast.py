from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import List, Tuple

from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS
from app.schemas.finding import Confidence, Finding, Severity


def _snippet(lines: List[str], line_no: int, radius: int = 2) -> str:
    start = max(1, line_no - radius)
    end = min(len(lines), line_no + radius)
    return "\n".join(f"{i:>4} | {lines[i - 1]}" for i in range(start, end + 1))


def _is_comment_line(line: str) -> bool:
    s = line.strip()
    return s.startswith(("//", "/*", "*", "#", "--"))


def _is_password_context(lines: List[str], line_no: int) -> bool:
    start = max(0, line_no - 5)
    end = min(len(lines), line_no + 2)
    window = "\n".join(lines[start:end]).lower()
    return any(tok in window for tok in ("password", "passwd", "pwd", "hashpassword", "credential"))


class _PythonAstVisitor(ast.NodeVisitor):
    """Structural AST analyzer for Python source files (avoids comment/string false positives)."""

    def __init__(self, rel_path: str, lines: List[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.issues: List[dict] = []

    def _add(
        self,
        node: ast.AST,
        *,
        rule_id: str,
        title: str,
        severity: Severity,
        cwe: str,
        owasp: str,
        desc: str,
        impact: str,
        scenario: str,
        remediation: str,
        confidence: Confidence = Confidence.HIGH,
    ) -> None:
        ln = getattr(node, "lineno", 1)
        end_ln = getattr(node, "end_lineno", ln) or ln
        self.issues.append(
            {
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "cwe": cwe,
                "owasp": owasp,
                "file": self.rel_path,
                "line_start": ln,
                "line_end": end_ln,
                "snippet": _snippet(self.lines, ln),
                "desc": desc,
                "impact": impact,
                "scenario": scenario,
                "remediation": remediation,
                "confidence": confidence,
            }
        )

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        func_name = ""
        attr_name = ""
        if isinstance(func, ast.Name):
            func_name = func.id
        elif isinstance(func, ast.Attribute):
            attr_name = func.attr
            if isinstance(func.value, ast.Name):
                func_name = f"{func.value.id}.{func.attr}"
            elif isinstance(func.value, ast.Attribute) and isinstance(func.value.value, ast.Name):
                func_name = f"{func.value.value.id}.{func.value.attr}.{func.attr}"

        # 1. SQL Injection via dynamic query construction in .execute(...)
        if attr_name == "execute" and node.args:
            first_arg = node.args[0]
            if isinstance(first_arg, (ast.JoinedStr, ast.BinOp)):
                self._add(
                    node,
                    rule_id="tirscr.py.sqli.dynamic-execute",
                    title="SQL Injection (Dynamic Query in execute)",
                    severity=Severity.CRITICAL,
                    cwe="CWE-89",
                    owasp="A05:2025 - Injection",
                    desc="A dynamically formatted or concatenated string is passed directly into database execute().",
                    impact="Attackers may read, modify, or delete arbitrary database records.",
                    scenario="Untrusted HTTP parameters are interpolated into the SQL query string.",
                    remediation="Use parameterized queries with placeholders (?, %s) and bind tuples.",
                )

        # 2. OS Command Injection: subprocess.*(..., shell=True) or os.system(...)
        if func_name in {"os.system", "os.popen"}:
            self._add(
                node,
                rule_id="tirscr.py.cmdi.os-system",
                title="OS Command Injection (os.system)",
                severity=Severity.HIGH,
                cwe="CWE-78",
                owasp="A05:2025 - Injection",
                desc="Shell command execution via os.system/os.popen exposes the application to command injection.",
                impact="Arbitrary operating system command execution under the application service account.",
                scenario="Shell metacharacters in user input break out of the intended command.",
                remediation="Use subprocess.run with an argument list and shell=False.",
            )
        if func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        node,
                        rule_id="tirscr.py.cmdi.subprocess-shell-true",
                        title="OS Command Injection (subprocess shell=True)",
                        severity=Severity.HIGH,
                        cwe="CWE-78",
                        owasp="A05:2025 - Injection",
                        desc="Subprocess invocation with shell=True passes command strings through the system shell.",
                        impact="Remote code execution if untrusted input influences command arguments.",
                        scenario="An attacker supplies shell separators (;, &&, |) in an input parameter.",
                        remediation="Pass command and arguments as a list and set shell=False.",
                    )

        # 3. Dynamic Code Execution: eval / exec
        if func_name in {"eval", "exec"}:
            self._add(
                node,
                rule_id="tirscr.py.code-injection.eval-exec",
                title=f"Dynamic Code Execution ({func_name})",
                severity=Severity.CRITICAL,
                cwe="CWE-95",
                owasp="A05:2025 - Injection",
                desc=f"Use of {func_name}() executes arbitrary Python expressions at runtime.",
                impact="Full server compromise if untrusted data reaches the evaluated string.",
                scenario="Attacker injects Python payload into expression input.",
                remediation="Replace with ast.literal_eval() for data literals or safe dispatch tables.",
            )

        # 4. Insecure Deserialization: pickle.load/loads or yaml.load without SafeLoader
        if func_name in {"pickle.loads", "pickle.load"}:
            self._add(
                node,
                rule_id="tirscr.py.deserialization.pickle",
                title="Insecure Deserialization (pickle)",
                severity=Severity.CRITICAL,
                cwe="CWE-502",
                owasp="A08:2025 - Software or Data Integrity Failures",
                desc="pickle deserialization executes arbitrary object constructors during loading.",
                impact="Remote code execution when processing untrusted serialized payloads.",
                scenario="Attacker submits crafted pickle payload containing __reduce__ gadget.",
                remediation="Use JSON or MessagePack with strict schema validation.",
            )
        if func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader"
                and (
                    (isinstance(kw.value, ast.Attribute) and kw.value.attr == "SafeLoader")
                    or (isinstance(kw.value, ast.Name) and kw.value.id == "SafeLoader")
                )
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._add(
                    node,
                    rule_id="tirscr.py.deserialization.yaml-load",
                    title="Unsafe YAML Deserialization (yaml.load)",
                    severity=Severity.HIGH,
                    cwe="CWE-502",
                    owasp="A08:2025 - Software or Data Integrity Failures",
                    desc="yaml.load() without SafeLoader permits arbitrary Python object instantiation.",
                    impact="Remote code execution via malicious YAML tags.",
                    scenario="Attacker supplies a crafted YAML document with !!python/object tags.",
                    remediation="Use yaml.safe_load() instead of yaml.load().",
                )

        # 5. Weak Cryptography: MD5 / SHA-1 (elevated to High when hashing passwords)
        if func_name in {"hashlib.md5", "hashlib.sha1"}:
            pwd_ctx = _is_password_context(self.lines, getattr(node, "lineno", 1))
            self._add(
                node,
                rule_id="tirscr.py.crypto.weak-hash",
                title=f"Weak Cryptographic Hash ({func_name})" + (" in Password Context" if pwd_ctx else ""),
                severity=Severity.HIGH if pwd_ctx else Severity.MEDIUM,
                cwe="CWE-916" if pwd_ctx else "CWE-328",
                owasp="A07:2025 - Authentication Failures" if pwd_ctx else "A04:2025 - Cryptographic Failures",
                desc="MD5 and SHA-1 are cryptographically broken and vulnerable to collision/brute-force attacks.",
                impact="Offline credential cracking or forged integrity digests.",
                scenario="Attacker exploits fast unsalted weak hashes to crack passwords or forge digests.",
                remediation="Use Argon2id/bcrypt/PBKDF2-HMAC-SHA256 for passwords and SHA-256/SHA-3 for integrity digests.",
            )

        # 6. Flask / Server Debug Mode Enabled
        if attr_name == "run":
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        node,
                        rule_id="tirscr.py.config.debug-mode",
                        title="Debug Mode Enabled in Web Application",
                        severity=Severity.MEDIUM,
                        cwe="CWE-489",
                        owasp="A02:2025 - Security Misconfiguration",
                        desc="Running a web framework with debug=True exposes stack traces and interactive debuggers.",
                        impact="Information disclosure or remote code execution via Werkzeug debugger.",
                        scenario="Attacker triggers an unhandled exception to inspect source code and secrets.",
                        remediation="Disable debug mode in production and bind debug toggles to secure deployment configs.",
                    )

        # 7. Disabled TLS Certificate Validation
        if func_name in {"requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post"}:
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add(
                        node,
                        rule_id="tirscr.py.crypto.tls-verify-disabled",
                        title="TLS Certificate Verification Disabled",
                        severity=Severity.HIGH,
                        cwe="CWE-295",
                        owasp="A04:2025 - Cryptographic Failures",
                        desc="Outbound HTTPS request explicitly disables TLS certificate validation (verify=False).",
                        impact="Man-in-the-middle attackers can intercept or tamper with API traffic.",
                        scenario="Network attacker spoofs upstream API endpoint using a self-signed certificate.",
                        remediation="Remove verify=False and trust valid CA bundles.",
                    )

        # 8. SSRF: outbound HTTP fetch with non-constant URL argument
        if func_name in {
            "requests.get", "requests.post", "requests.put", "requests.request",
            "httpx.get", "httpx.post", "urllib.request.urlopen",
        } and node.args and not isinstance(node.args[0], ast.Constant):
            self._add(
                node,
                rule_id="tirscr.py.ssrf.dynamic-url",
                title="Potential Server-Side Request Forgery (SSRF)",
                severity=Severity.HIGH,
                cwe="CWE-918",
                owasp="A01:2025 - Broken Access Control",
                desc=f"{func_name}() receives a non-constant URL expression; verify scheme, DNS resolution, and private-IP blocking.",
                impact="Attackers may probe internal services, cloud metadata endpoints (169.254.169.254), or bypass DNS allowlists via DNS rebinding.",
                scenario="User-controlled URL passes initial hostname check or resolves to a loopback/RFC1918 IP at fetch time.",
                remediation="Enforce strict HTTPS host allowlists, resolve DNS once, reject private/loopback/link-local IPs, and disable redirects.",
                confidence=Confidence.MEDIUM,
            )

        # 9. SSTI: Flask render_template_string with dynamic template
        if func_name in {"render_template_string", "flask.render_template_string"} and node.args:
            if not isinstance(node.args[0], ast.Constant):
                self._add(
                    node,
                    rule_id="tirscr.py.ssti.render-template-string",
                    title="Server-Side Template Injection (render_template_string)",
                    severity=Severity.CRITICAL,
                    cwe="CWE-1336",
                    owasp="A05:2025 - Injection",
                    desc="Dynamic string passed to Jinja2 render_template_string() allows template expression injection.",
                    impact="Remote code execution and secret disclosure via Jinja2 globals/MRO traversal.",
                    scenario="Untrusted input containing {{ ... }} is compiled as a Jinja2 template.",
                    remediation="Use static template files with render_template() and pass user input strictly as context variables.",
                )

        # 10. Unsafe XML / XSLT parsing (XXE / file read)
        if func_name in {"etree.XSLT", "lxml.etree.XSLT", "xml.etree.ElementTree.parse", "ET.parse", "minidom.parseString", "lxml.etree.fromstring"}:
            self._add(
                node,
                rule_id="tirscr.py.xxe.unsafe-xml-xslt",
                title=f"Unsafe XML / XSLT Processing ({func_name})",
                severity=Severity.HIGH,
                cwe="CWE-611",
                owasp="A02:2025 - Security Misconfiguration",
                desc=f"{func_name}() parses XML/XSLT without explicit entity/external-access disabling.",
                impact="Arbitrary local file read, SSRF, or XML bomb denial of service.",
                scenario="Attacker uploads crafted XML or XSLT document containing external entity or document() calls.",
                remediation="Use defusedxml for XML parsing and block untrusted XSLT stylesheets or disable etree.XSLTAccessControl.DENY_ALL.",
                confidence=Confidence.MEDIUM,
            )

        # 11. Path Traversal via send_file / send_from_directory / open with dynamic request expression
        if attr_name in {"send_file", "open"} or func_name in {"send_file", "flask.send_file"}:
            arg_src = ast.unparse(node.args[0]) if node.args else ""
            if node.args and not isinstance(node.args[0], ast.Constant) and any(
                tok in arg_src for tok in ("request.", "filename", "path", "file")
            ):
                self._add(
                    node,
                    rule_id="tirscr.py.path-traversal.dynamic-file",
                    title="Potential Path Traversal / Arbitrary File Read",
                    severity=Severity.HIGH,
                    cwe="CWE-22",
                    owasp="A01:2025 - Broken Access Control",
                    desc="Dynamic file path expression passed to file read/send call without canonical directory boundary check.",
                    impact="Exposure of arbitrary host files such as /etc/passwd, .env, or application secrets.",
                    scenario="Attacker supplies ../ sequences or absolute path components in request parameters.",
                    remediation="Use pathlib.Path.resolve() and verify target.is_relative_to(BASE_DIR) or use werkzeug.utils.safe_join().",
                    confidence=Confidence.MEDIUM,
                )

        # 12. JWT decode with verify_signature=False
        if func_name in {"jwt.decode"}:
            for kw in node.keywords:
                if kw.arg == "options" and "verify_signature" in ast.unparse(kw.value) and "False" in ast.unparse(kw.value):
                    self._add(
                        node,
                        rule_id="tirscr.py.jwt.verify-disabled",
                        title="JWT Signature Verification Disabled",
                        severity=Severity.CRITICAL,
                        cwe="CWE-347",
                        owasp="A07:2025 - Authentication Failures",
                        desc="jwt.decode() explicitly disables cryptographic signature verification.",
                        impact="Attackers can forge arbitrary claims (e.g., admin roles or user IDs).",
                        scenario="Client alters JWT payload fields without possessing the signing key.",
                        remediation="Remove verify_signature=False and enforce explicit algorithms=[...] verification.",
                    )

        # 13. Mass Assignment (setattr / .update(request.json))
        if func_name == "setattr" and any("request." in ast.unparse(a) for a in node.args):
            self._add(
                node,
                rule_id="tirscr.py.mass-assignment.setattr",
                title="Mass Assignment via Dynamic setattr()",
                severity=Severity.HIGH,
                cwe="CWE-915",
                owasp="A02:2025 - Security Misconfiguration",
                desc="Dynamic setattr() driven by request-derived keys can overwrite privileged model attributes.",
                impact="Privilege escalation, balance tampering, or bypassing workflow states.",
                scenario="Attacker includes protected fields (e.g. is_admin, role, balance) in JSON body.",
                remediation="Use explicit allowlisted Pydantic/Marshmallow schemas and assign permitted attributes only.",
                confidence=Confidence.MEDIUM,
            )
        if attr_name == "update" and node.args and "request." in ast.unparse(node.args[0]):
            self._add(
                node,
                rule_id="tirscr.py.mass-assignment.update",
                title="Potential Mass Assignment (.update(request.*))",
                severity=Severity.HIGH,
                cwe="CWE-915",
                owasp="A02:2025 - Security Misconfiguration",
                desc="Updating an object/model dictionary directly from raw request data exposes unintended fields.",
                impact="Attackers may overwrite ownership, role, pricing, or internal flags.",
                scenario="Attacker submits extra keys in POST/PATCH JSON payload.",
                remediation="Validate and allowlist fields explicitly before updating objects or database models.",
                confidence=Confidence.MEDIUM,
            )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # HTTP Response Splitting / CRLF via direct header assignment from request.*
        for target in node.targets:
            if isinstance(target, ast.Subscript) and "headers" in ast.unparse(target.value).lower():
                val_src = ast.unparse(node.value)
                if "request." in val_src:
                    self._add(
                        node,
                        rule_id="tirscr.py.crlf.header-injection",
                        title="Potential HTTP Response Splitting / Header Injection",
                        severity=Severity.HIGH,
                        cwe="CWE-113",
                        owasp="A05:2025 - Injection",
                        desc="HTTP response header value is populated directly from request data.",
                        impact="Header injection, cache poisoning, or reflected XSS via CR/LF characters.",
                        scenario="Attacker supplies encoded CR/LF (%0d%0a) inside request parameter reflected into header.",
                        remediation="Strip CR/LF characters and validate header values against a strict allowlist.",
                        confidence=Confidence.MEDIUM,
                    )
        self.generic_visit(node)


CONTEXT_RULES: dict[str, List[Tuple[str, str, Severity, str, str, re.Pattern, str]]] = {
    ".java": [
        (
            "tirscr.java.sqli.concat",
            "Java SQL Injection (String Concatenation)",
            Severity.CRITICAL,
            "CWE-89",
            "A05:2025 - Injection",
            re.compile(r"\bexecute(?:Query|Update)\s*\([^)]*\+"),
            "Use PreparedStatement with '?' parameter binding; allowlist dynamic ORDER BY / table identifiers.",
        ),
        (
            "tirscr.java.cmdi.runtime-exec",
            "Java OS Command Injection (Runtime.exec)",
            Severity.HIGH,
            "CWE-78",
            "A05:2025 - Injection",
            re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
            "Replace Runtime.exec with ProcessBuilder using an allowlisted command array.",
        ),
        (
            "tirscr.java.deserialization.ois",
            "Insecure Java Deserialization (ObjectInputStream)",
            Severity.CRITICAL,
            "CWE-502",
            "A08:2025 - Software or Data Integrity Failures",
            re.compile(r"new\s+ObjectInputStream\s*\("),
            "Avoid Java native deserialization on untrusted streams; use JSON or ObjectInputFilter.",
        ),
        (
            "tirscr.java.crypto.weak-hash",
            "Weak Hash Algorithm (MD5/SHA-1)",
            Severity.MEDIUM,
            "CWE-328",
            "A04:2025 - Cryptographic Failures",
            re.compile(r'MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)'),
            "Migrate to Argon2id/bcrypt/PBKDF2-HMAC-SHA256 for passwords or SHA-256/SHA-3 for integrity digests.",
        ),
        (
            "tirscr.java.crypto.weak-cipher",
            "Weak Symmetric Cipher (DES/RC4/AES-ECB)",
            Severity.HIGH,
            "CWE-327",
            "A04:2025 - Cryptographic Failures",
            re.compile(r'Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|AES/ECB)[^"]*"\s*\)'),
            "Use AES/GCM/NoPadding with a unique random 96-bit IV per encryption.",
        ),
        (
            "tirscr.java.path-traversal.file",
            "Potential Java Path Traversal / LFI",
            Severity.HIGH,
            "CWE-22",
            "A01:2025 - Broken Access Control",
            re.compile(r"new\s+(?:File|FileInputStream)\s*\([^)]*(?:\+|getParameter|@RequestParam|@PathVariable)"),
            "Canonicalize paths with Path.toRealPath()/normalize() and enforce startsWith(baseDir).",
        ),
        (
            "tirscr.java.reflection.forname",
            "Unsafe Dynamic Reflection (Class.forName)",
            Severity.HIGH,
            "CWE-470",
            "A08:2025 - Software or Data Integrity Failures",
            re.compile(r'Class\.forName\s*\(\s*(?!")'),
            "Restrict dynamic class loading using an explicit static allowlist Map<String, Class<?>>.",
        ),
        (
            "tirscr.java.ssrf.url-open",
            "Potential Java SSRF (Dynamic URL Connection)",
            Severity.HIGH,
            "CWE-918",
            "A01:2025 - Broken Access Control",
            re.compile(r"new\s+URL\s*\([^)]*(?:\+|request\.|getParameter|@RequestParam)"),
            "Validate URL scheme/host against an allowlist and block private/link-local IP ranges.",
        ),
    ],
    ".js": [
        (
            "tirscr.js.xss.dom",
            "Cross-Site Scripting (DOM innerHTML / dangerouslySetInnerHTML)",
            Severity.HIGH,
            "CWE-79",
            "A05:2025 - Injection",
            re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML)"),
            "Use textContent or sanitize HTML via DOMPurify before rendering.",
        ),
        (
            "tirscr.js.code-injection.eval",
            "Dynamic Code Injection (eval / Function)",
            Severity.CRITICAL,
            "CWE-95",
            "A05:2025 - Injection",
            re.compile(r"(?:\beval\s*\(|new\s+Function\s*\()"),
            "Remove eval()/new Function() and use safe JSON parsing or static handlers.",
        ),
        (
            "tirscr.js.cmdi.child-process",
            "Node.js OS Command Injection (exec/execSync)",
            Severity.HIGH,
            "CWE-78",
            "A05:2025 - Injection",
            re.compile(r"\b(?:exec|execSync)\s*\([^)]*(?:req\.|user|\$\{|\+)"),
            "Use execFile/spawn with shell: false and strict input allowlisting.",
        ),
        (
            "tirscr.js.config.wildcard-cors",
            "Insecure CORS Wildcard Configuration",
            Severity.MEDIUM,
            "CWE-942",
            "A02:2025 - Security Misconfiguration",
            re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:=,]\s*['\"]\*['\"]"),
            "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
        ),
        (
            "tirscr.js.cors.reflect-origin",
            "CORS Origin Reflection / Permissive Credentials",
            Severity.HIGH,
            "CWE-942",
            "A02:2025 - Security Misconfiguration",
            re.compile(r"(?:Access-Control-Allow-Origin.*req\.headers\.origin|origin\s*:\s*true)"),
            "Match req.headers.origin against an exact trusted origin allowlist before reflecting it.",
        ),
        (
            "tirscr.js.jwt.decode-unverified",
            "JWT Decoded Without Signature Verification",
            Severity.CRITICAL,
            "CWE-347",
            "A07:2025 - Authentication Failures",
            re.compile(r"\bjwt\.decode\s*\("),
            "Use jwt.verify(token, key, { algorithms: ['RS256'] }) instead of jwt.decode().",
        ),
        (
            "tirscr.js.prototype-pollution",
            "Potential Prototype Pollution (Dynamic Object Merge / Bracket Assign)",
            Severity.HIGH,
            "CWE-1321",
            "A05:2025 - Injection",
            re.compile(r"(?:\bObject\.assign\s*\([^)]*req\.body|\bmerge\s*\([^)]*req\.body|\[\s*(?:key|prop|k)\s*\]\s*=\s*(?:val|value|source\[|obj\[))"),
            "Block '__proto__', 'constructor', and 'prototype' keys or use Object.create(null) / strict schema validation.",
        ),
        (
            "tirscr.js.sqli.dynamic",
            "Node.js SQL Injection (Dynamic Query String)",
            Severity.CRITICAL,
            "CWE-89",
            "A05:2025 - Injection",
            re.compile(r"\.(?:query|execute)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"),
            "Use parameterized queries ($1, ?) instead of string concatenation or template literals.",
        ),
        (
            "tirscr.js.path-traversal",
            "Node.js Path Traversal / Arbitrary File Read",
            Severity.HIGH,
            "CWE-22",
            "A01:2025 - Broken Access Control",
            re.compile(r"(?:res\.sendFile|fs\.readFile(?:Sync)?)\s*\([^)]*(?:req\.|\+|\$\{)"),
            "Resolve paths with path.resolve() and verify resolvedPath.startsWith(BASE_DIR + path.sep).",
        ),
        (
            "tirscr.js.xss.reflected",
            "Node.js Reflected XSS (res.send/write with req.*)",
            Severity.HIGH,
            "CWE-79",
            "A05:2025 - Injection",
            re.compile(r"res\.(?:send|write)\s*\([^)]*(?:req\.query|req\.params|req\.body)"),
            "HTML-encode user data or return structured application/json responses.",
        ),
        (
            "tirscr.js.ssrf.dynamic",
            "Node.js Potential SSRF (Dynamic Outbound URL)",
            Severity.HIGH,
            "CWE-918",
            "A01:2025 - Broken Access Control",
            re.compile(r"\b(?:axios(?:\.get|\.post)?|fetch|http\.get|https\.get)\s*\([^)]*req\."),
            "Validate destination host/protocol against an allowlist and block private/metadata IP addresses.",
        ),
    ],
    ".go": [
        (
            "tirscr.go.cmdi.exec-command",
            "Go OS Command Injection (exec.Command)",
            Severity.HIGH,
            "CWE-78",
            "A05:2025 - Injection",
            re.compile(r'exec\.Command\s*\(\s*(?:"(?:sh|bash|cmd)"|[^"\s,)]+)'),
            "Avoid invoking shells with exec.Command('sh', '-c', ...); pass explicit allowlisted binary arguments.",
        ),
        (
            "tirscr.go.xss.reflected",
            "Go Reflected XSS / Unescaped HTML Output",
            Severity.HIGH,
            "CWE-79",
            "A05:2025 - Injection",
            re.compile(r"(?:fmt\.Fprintf\s*\(\s*w\b|template\.HTML\s*\()"),
            "Use html/template with automatic contextual escaping instead of fmt.Fprintf(w, ...) or template.HTML().",
        ),
        (
            "tirscr.go.ssti.template",
            "Go Template Injection (Dynamic Template Parse / text/template)",
            Severity.HIGH,
            "CWE-1336",
            "A05:2025 - Injection",
            re.compile(r"(?:text/template|\.Parse\s*\([^)\"]*(?:fmt\.Sprintf|r\.|req\.|\+))"),
            "Use html/template with static precompiled templates; never parse untrusted user input as a template.",
        ),
        (
            "tirscr.go.sqli.dynamic",
            "Go SQL Injection (Dynamic Query String)",
            Severity.CRITICAL,
            "CWE-89",
            "A05:2025 - Injection",
            re.compile(r"\.(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf|[^)]*\+)"),
            "Use parameterized queries ($1, ?) with bound arguments.",
        ),
        (
            "tirscr.go.nosqli.bson",
            "Potential Go NoSQL Injection (Unvalidated BSON Filter)",
            Severity.HIGH,
            "CWE-943",
            "A05:2025 - Injection",
            re.compile(r"bson\.M\s*\{[^}]*r\.(?:URL|Form|PostForm)|Find(?:One)?\s*\([^)]*map\[string\]interface\{\}"),
            "Bind request inputs into strongly typed Go structs and forbid operator keys ($where, $ne, $regex).",
        ),
        (
            "tirscr.go.path-traversal",
            "Go Path Traversal (Dynamic File Serving)",
            Severity.HIGH,
            "CWE-22",
            "A01:2025 - Broken Access Control",
            re.compile(r"(?:os\.Open|os\.ReadFile|ioutil\.ReadFile|http\.ServeFile)\s*\([^)]*(?:r\.|filepath\.Join)"),
            "Use filepath.Clean(), verify absolute prefix inside baseDir, and reject '..' segments.",
        ),
        (
            "tirscr.go.crypto.tls-skip-verify",
            "Go TLS Verification Disabled (InsecureSkipVerify)",
            Severity.HIGH,
            "CWE-295",
            "A04:2025 - Cryptographic Failures",
            re.compile(r"InsecureSkipVerify\s*:\s*true"),
            "Set InsecureSkipVerify: false and configure a valid trusted RootCAs pool.",
        ),
        (
            "tirscr.go.crypto.weak-hash",
            "Go Weak Hash Algorithm (MD5/SHA-1)",
            Severity.MEDIUM,
            "CWE-328",
            "A04:2025 - Cryptographic Failures",
            re.compile(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\("),
            "Use crypto/sha256 for digests or golang.org/x/crypto/bcrypt / argon2 for passwords.",
        ),
    ],
    ".php": [
        (
            "tirscr.php.cmdi.exec",
            "PHP OS Command Injection",
            Severity.CRITICAL,
            "CWE-78",
            "A05:2025 - Injection",
            re.compile(r"\b(?:system|shell_exec|exec|passthru)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)"),
            "Eliminate shell execution or enforce strict allowlists with escapeshellarg().",
        ),
        (
            "tirscr.php.sqli.query",
            "PHP SQL Injection (Unsanitized Request Input)",
            Severity.CRITICAL,
            "CWE-89",
            "A05:2025 - Injection",
            re.compile(r"(?:mysqli_query|->query)\s*\([^)]*\$_(?:GET|POST|REQUEST)"),
            "Use PDO prepared statements with bound parameters.",
        ),
        (
            "tirscr.php.xss.echo",
            "PHP Reflected Cross-Site Scripting (XSS)",
            Severity.HIGH,
            "CWE-79",
            "A05:2025 - Injection",
            re.compile(r"\becho\s+\$_(?:GET|POST|REQUEST)"),
            "Encode output with htmlspecialchars($val, ENT_QUOTES, 'UTF-8').",
        ),
        (
            "tirscr.php.deserialization.unserialize",
            "PHP Object Injection (unserialize)",
            Severity.CRITICAL,
            "CWE-502",
            "A08:2025 - Software or Data Integrity Failures",
            re.compile(r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
            "Use json_decode() instead of unserialize() on untrusted input.",
        ),
    ],
    ".c": [
        (
            "tirscr.c.buffer.unsafe-func",
            "Unsafe C Buffer Function (strcpy/strcat/sprintf/gets)",
            Severity.HIGH,
            "CWE-120",
            "A06:2025 - Insecure Design",
            re.compile(r"\b(?:strcpy|strcat|sprintf|gets)\s*\("),
            "Replace with bounds-checked equivalents (strncpy/strlcpy, snprintf, fgets).",
        ),
        (
            "tirscr.c.format-string",
            "Potential C Format String Vulnerability",
            Severity.HIGH,
            "CWE-134",
            "A05:2025 - Injection",
            re.compile(r"\b(?:printf|fprintf)\s*\(\s*(?:[^\",)]+)\s*\)"),
            "Always pass a constant format string literal such as printf(\"%s\", buf).",
        ),
        (
            "tirscr.c.int-overflow.alloc",
            "Potential Integer Overflow in Memory Allocation",
            Severity.HIGH,
            "CWE-190",
            "A06:2025 - Insecure Design",
            re.compile(r"\bmalloc\s*\([^)]*(?:\*|atoi|strtol)"),
            "Check multiplication bounds for overflow before calling malloc(), or use calloc(count, size).",
        ),
    ],
    ".sh": [
        (
            "tirscr.sh.unquoted-var-test",
            "Shell Unquoted Variable in Conditional / Injection Risk",
            Severity.MEDIUM,
            "CWE-78",
            "A05:2025 - Injection",
            re.compile(r"\[\s+\$[A-Za-z_][A-Za-z0-9_]*\s*(?:=|==|!=)"),
            'Double-quote variables inside tests (e.g., [ "$var" = "$expected" ]) to prevent word splitting and injection.',
        ),
        (
            "tirscr.sh.eval-var",
            "Shell Dynamic eval Execution",
            Severity.HIGH,
            "CWE-78",
            "A05:2025 - Injection",
            re.compile(r"\beval\s+.*\$"),
            "Remove eval on variable input; invoke commands directly with quoted argument arrays.",
        ),
    ],
}
CONTEXT_RULES[".jsx"] = CONTEXT_RULES[".js"]
CONTEXT_RULES[".ts"] = CONTEXT_RULES[".js"]
CONTEXT_RULES[".tsx"] = CONTEXT_RULES[".js"]
CONTEXT_RULES[".cpp"] = CONTEXT_RULES[".c"]
CONTEXT_RULES[".h"] = CONTEXT_RULES[".c"]
CONTEXT_RULES[".jsp"] = [CONTEXT_RULES[".java"][1], CONTEXT_RULES[".java"][2]]
CONTEXT_RULES[".jspx"] = CONTEXT_RULES[".jsp"]


class BuiltinSastAnalyzer:
    """Offline SAST + lightweight IaC/Nginx/Docker engine (Python AST + Java/JS/TS/Go/PHP/C/Shell + Configs)."""

    def _scan_config_file(self, path: Path, rel: str, lines: List[str], counter: int) -> Tuple[List[Finding], int]:
        findings: List[Finding] = []
        name_l = path.name.lower()
        text = "\n".join(lines)

        def emit(rule_id: str, title: str, sev: Severity, cwe: str, owasp: str, ln: int, desc: str, rem: str) -> None:
            nonlocal counter
            counter += 1
            findings.append(
                Finding(
                    finding_id=f"TIR-IAC-{counter:04d}",
                    vulnerability_name=title,
                    severity=sev,
                    cwe=cwe,
                    owasp_mapping=owasp,
                    affected_file=rel,
                    line_start=ln,
                    line_end=ln,
                    code_snippet=_snippet(lines, ln),
                    description=desc,
                    impact="Container/reverse-proxy misconfiguration increases blast radius or enables traversal/header attacks.",
                    attack_scenario="Misconfiguration is exploited during container breakout, path traversal, or cache poisoning.",
                    recommendation=rem,
                    confidence=Confidence.MEDIUM,
                    source_engine="TIRscr-IaC",
                    rule_id=rule_id,
                )
            )

        if name_l == "dockerfile" or name_l.startswith("dockerfile."):
            if not re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", text, re.MULTILINE | re.IGNORECASE):
                emit(
                    "tirscr.docker.root-user",
                    "Dockerfile Missing Non-Root USER Instruction",
                    Severity.MEDIUM,
                    "CWE-250",
                    "A02:2025 - Security Misconfiguration",
                    1,
                    "Container image does not switch to a non-root USER.",
                    "Add a dedicated unprivileged user (e.g., USER 10001) before CMD/ENTRYPOINT.",
                )
            for idx, ln_txt in enumerate(lines, 1):
                if _is_comment_line(ln_txt):
                    continue
                if re.search(r"^\s*FROM\s+[^\s:@]+:latest\b", ln_txt, re.IGNORECASE):
                    emit(
                        "tirscr.docker.latest-tag",
                        "Dockerfile Uses Unpinned :latest Base Image",
                        Severity.LOW,
                        "CWE-1104",
                        "A03:2025 - Software Supply Chain Failures",
                        idx,
                        "Using ':latest' makes builds non-reproducible and risks unexpected upstream regressions.",
                        "Pin base images to a specific version tag and immutable SHA-256 digest.",
                    )
                if re.search(r"\bchmod\s+(?:-R\s+)?777\b", ln_txt):
                    emit(
                        "tirscr.docker.chmod-777",
                        "Dockerfile Grants World-Writable Permissions (chmod 777)",
                        Severity.MEDIUM,
                        "CWE-732",
                        "A02:2025 - Security Misconfiguration",
                        idx,
                        "chmod 777 grants read/write/execute permissions to all users inside the container.",
                        "Apply least-privilege permissions (e.g., 755 for directories, 644 for files).",
                    )
        elif name_l.startswith("docker-compose") and name_l.endswith((".yml", ".yaml")):
            for idx, ln_txt in enumerate(lines, 1):
                if _is_comment_line(ln_txt):
                    continue
                if re.search(r"privileged\s*:\s*true", ln_txt, re.IGNORECASE):
                    emit(
                        "tirscr.compose.privileged",
                        "Docker Compose Container Runs in Privileged Mode",
                        Severity.HIGH,
                        "CWE-250",
                        "A02:2025 - Security Misconfiguration",
                        idx,
                        "privileged: true disables container isolation and exposes host devices.",
                        "Remove privileged: true and grant only required Linux capabilities via cap_add.",
                    )
                if "/var/run/docker.sock" in ln_txt:
                    emit(
                        "tirscr.compose.docker-sock",
                        "Docker Socket Mounted Inside Container",
                        Severity.HIGH,
                        "CWE-250",
                        "A01:2025 - Broken Access Control",
                        idx,
                        "Mounting docker.sock grants container root-equivalent control over the Docker host.",
                        "Avoid mounting docker.sock or proxy read-only calls through a restricted socket proxy.",
                    )
        elif "nginx" in name_l and name_l.endswith(".conf"):
            cur_loc_line = 0
            cur_loc_path = ""
            for idx, ln_txt in enumerate(lines, 1):
                if _is_comment_line(ln_txt):
                    continue
                m_loc = re.search(r"\blocation\s+(?:[=^~*]+\s+)?(/[^\s{]*)", ln_txt)
                if m_loc:
                    cur_loc_line = idx
                    cur_loc_path = m_loc.group(1)
                m_alias = re.search(r"\balias\s+(/[^;\s]+)\s*;", ln_txt)
                if m_alias and cur_loc_path and not cur_loc_path.endswith("/") and m_alias.group(1).endswith("/"):
                    emit(
                        "tirscr.nginx.alias-traversal",
                        "Nginx Alias Path Traversal Misconfiguration",
                        Severity.HIGH,
                        "CWE-22",
                        "A01:2025 - Broken Access Control",
                        idx,
                        f"location '{cur_loc_path}' (no trailing '/') paired with alias '{m_alias.group(1)}' (trailing '/') allows ../ traversal.",
                        "Ensure both location and alias either end with '/' or neither ends with '/'.",
                    )
                if re.search(r"\bautoindex\s+on\s*;", ln_txt, re.IGNORECASE):
                    emit(
                        "tirscr.nginx.autoindex",
                        "Nginx Directory Listing Enabled (autoindex on)",
                        Severity.MEDIUM,
                        "CWE-548",
                        "A02:2025 - Security Misconfiguration",
                        idx,
                        "Directory indexing exposes internal files and backups.",
                        "Set autoindex off; in Nginx server/location blocks.",
                    )
                if re.search(r"\b(?:add_header|return)\b.*(?:\$uri|\$request_uri|\$arg_)", ln_txt):
                    emit(
                        "tirscr.nginx.crlf-var",
                        "Nginx Potential Header Injection / Response Splitting",
                        Severity.MEDIUM,
                        "CWE-113",
                        "A05:2025 - Injection",
                        idx,
                        "Dynamic request variables inside add_header/return risk response splitting or open redirects.",
                        "Avoid interpolating raw decoded $uri/$arg_* values into headers or redirect targets.",
                    )
                if cur_loc_path and re.search(r"\.(?:css|js|png|jpg|gif|ico)", cur_loc_path, re.IGNORECASE) and "proxy_pass" in ln_txt:
                    emit(
                        "tirscr.nginx.cache-deception",
                        "Potential Web Cache Deception Rule in Nginx",
                        Severity.MEDIUM,
                        "CWE-525",
                        "A02:2025 - Security Misconfiguration",
                        cur_loc_line or idx,
                        "Extension-based location block proxies dynamic paths to upstream, risking caching of authenticated responses.",
                        "Restrict static-asset caching strictly to verified static prefixes and send Cache-Control: private/no-store on dynamic routes.",
                    )
        return findings, counter

    def scan(self, target_dir: Path) -> List[Finding]:
        findings: List[Finding] = []
        counter = 0

        for path in sorted(target_dir.rglob("*")):
            if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts) or not path.is_file():
                continue

            ext = path.suffix.lower()
            name_l = path.name.lower()
            rel = str(path.relative_to(target_dir)).replace("\\", "/")

            if name_l == "dockerfile" or name_l.startswith(("dockerfile.", "docker-compose")) or ("nginx" in name_l and ext == ".conf"):
                try:
                    cfg_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                cfg_findings, counter = self._scan_config_file(path, rel, cfg_lines, counter)
                findings.extend(cfg_findings)
                continue

            if ext == ".py":
                try:
                    src = path.read_text(encoding="utf-8", errors="ignore")
                    tree = ast.parse(src, filename=rel)
                except (OSError, SyntaxError):
                    continue
                visitor = _PythonAstVisitor(rel, src.splitlines())
                visitor.visit(tree)
                for issue in visitor.issues:
                    counter += 1
                    findings.append(
                        Finding(
                            finding_id=f"TIR-AST-{counter:04d}",
                            vulnerability_name=issue["title"],
                            severity=issue["severity"],
                            cwe=issue["cwe"],
                            owasp_mapping=issue["owasp"],
                            affected_file=issue["file"],
                            line_start=issue["line_start"],
                            line_end=issue["line_end"],
                            code_snippet=issue["snippet"],
                            description=issue["desc"],
                            impact=issue["impact"],
                            attack_scenario=issue["scenario"],
                            recommendation=issue["remediation"],
                            confidence=issue["confidence"],
                            source_engine="TIRscr-AST",
                            rule_id=issue["rule_id"],
                        )
                    )

            elif ext in CONTEXT_RULES:
                try:
                    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                full_text = "\n".join(lines)

                if ext == ".java":
                    if "DocumentBuilderFactory.newInstance()" in full_text and "disallow-doctype-decl" not in full_text:
                        ln = next((i for i, l in enumerate(lines, 1) if "DocumentBuilderFactory.newInstance()" in l and not _is_comment_line(l)), 0)
                        if ln:
                            counter += 1
                            findings.append(
                                Finding(
                                    finding_id=f"TIR-SAST-{counter:04d}",
                                    vulnerability_name="XML External Entity (XXE) Misconfiguration",
                                    severity=Severity.HIGH,
                                    cwe="CWE-611",
                                    owasp_mapping="A02:2025 - Security Misconfiguration",
                                    affected_file=rel,
                                    line_start=ln,
                                    line_end=ln,
                                    code_snippet=_snippet(lines, ln),
                                    description="DocumentBuilderFactory instantiated without disabling DOCTYPE declarations.",
                                    impact="Local file disclosure, SSRF, or denial of service via XML entity expansion.",
                                    attack_scenario="Attacker submits crafted XML containing external ENTITY declarations.",
                                    recommendation='Set feature "http://apache.org/xml/features/disallow-doctype-decl" to true (and disable external-general/parameter entities).',
                                    confidence=Confidence.HIGH,
                                    source_engine="TIRscr-SAST",
                                    rule_id="tirscr.java.xxe.dbf-unhardened",
                                )
                            )
                    if ("SAXParserFactory.newInstance()" in full_text or "XMLInputFactory.newInstance()" in full_text) and "disallow-doctype-decl" not in full_text and "IS_SUPPORTING_EXTERNAL_ENTITIES" not in full_text:
                        ln = next((i for i, l in enumerate(lines, 1) if ("SAXParserFactory.newInstance()" in l or "XMLInputFactory.newInstance()" in l) and not _is_comment_line(l)), 0)
                        if ln:
                            counter += 1
                            findings.append(
                                Finding(
                                    finding_id=f"TIR-SAST-{counter:04d}",
                                    vulnerability_name="XML External Entity (XXE) Misconfiguration (SAX/StAX)",
                                    severity=Severity.HIGH,
                                    cwe="CWE-611",
                                    owasp_mapping="A02:2025 - Security Misconfiguration",
                                    affected_file=rel,
                                    line_start=ln,
                                    line_end=ln,
                                    code_snippet=_snippet(lines, ln),
                                    description="SAX/StAX XML parser created without disabling DTDs/external entities.",
                                    impact="Local file disclosure, SSRF, or entity expansion DoS.",
                                    attack_scenario="Untrusted XML payload triggers external entity resolution.",
                                    recommendation="Disable disallow-doctype-decl / SUPPORT_DTD and IS_SUPPORTING_EXTERNAL_ENTITIES.",
                                    confidence=Confidence.HIGH,
                                    source_engine="TIRscr-SAST",
                                    rule_id="tirscr.java.xxe.sax-stax-unhardened",
                                )
                            )

                for line_no, line in enumerate(lines, start=1):
                    if _is_comment_line(line):
                        continue
                    for rule_id, title, sev, cwe, owasp, pat, remediation in CONTEXT_RULES[ext]:
                        if pat.search(line):
                            eff_sev = sev
                            eff_cwe = cwe
                            eff_owasp = owasp
                            eff_title = title
                            if rule_id in {"tirscr.java.crypto.weak-hash", "tirscr.go.crypto.weak-hash"} and _is_password_context(lines, line_no):
                                eff_sev = Severity.HIGH
                                eff_cwe = "CWE-916"
                                eff_owasp = "A07:2025 - Authentication Failures"
                                eff_title = f"{title} in Password Context"
                            counter += 1
                            findings.append(
                                Finding(
                                    finding_id=f"TIR-SAST-{counter:04d}",
                                    vulnerability_name=eff_title,
                                    severity=eff_sev,
                                    cwe=eff_cwe,
                                    owasp_mapping=eff_owasp,
                                    affected_file=rel,
                                    line_start=line_no,
                                    line_end=line_no,
                                    code_snippet=_snippet(lines, line_no),
                                    description=f"Contextual SAST rule '{rule_id}' detected {eff_title}.",
                                    impact="Potential application compromise depending on input reachability.",
                                    attack_scenario="Untrusted user-controlled data reaches the flagged security-sensitive sink.",
                                    recommendation=remediation,
                                    confidence=Confidence.HIGH,
                                    source_engine="TIRscr-SAST",
                                    rule_id=rule_id,
                                )
                            )
        return findings
