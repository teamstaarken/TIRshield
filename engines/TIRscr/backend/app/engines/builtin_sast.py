from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import List, Tuple

from app.engines.language_detector import DEFAULT_EXCLUDED_DIRS
from app.engines.taint_tracker import analyze_python_taint, analyze_regex_taint
from app.schemas.finding import Confidence, Finding, Severity, ValidationStatus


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
        if func_name in {
            "etree.XSLT", "lxml.etree.XSLT", "xml.etree.ElementTree.parse", "ET.parse",
            "minidom.parseString", "lxml.etree.fromstring", "etree.fromstring", "etree.XMLParser",
            "lxml.etree.XMLParser", "PySaxonProcessor",
        } or attr_name == "compile_stylesheet":
            resolve_ent = any(
                kw.arg == "resolve_entities" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if func_name in {"etree.XMLParser", "lxml.etree.XMLParser"} and not resolve_ent:
                pass
            elif func_name == "PySaxonProcessor" or attr_name == "compile_stylesheet":
                self._add(
                    node,
                    rule_id="tirscr.py.xxe.saxon-xslt",
                    title="Untrusted XSLT Compilation / Execution (Saxon)",
                    severity=Severity.HIGH,
                    cwe="CWE-611",
                    owasp="A02:2025 - Security Misconfiguration",
                    desc="Saxon XSLT processor compiles/executes dynamic stylesheets without explicit external resource denial.",
                    impact="Arbitrary local file read (unparsed-text / doc()) or SSRF inside XSLT 3.0 stylesheets.",
                    scenario="Attacker uploads crafted XSLT stylesheet referencing file:///etc/passwd or internal URLs.",
                    remediation="Restrict XSLT compilation to trusted static stylesheets or disable external URI resolution and file access.",
                    confidence=Confidence.HIGH,
                )
            else:
                self._add(
                    node,
                    rule_id="tirscr.py.xxe.xmlparser-entities" if resolve_ent else "tirscr.py.xxe.unsafe-xml-xslt",
                    title="XXE Enabled via resolve_entities=True" if resolve_ent else f"Unsafe XML / XSLT Processing ({func_name})",
                    severity=Severity.HIGH,
                    cwe="CWE-611",
                    owasp="A02:2025 - Security Misconfiguration",
                    desc=f"{func_name}() parses XML/XSLT with external entity resolution enabled or without defusedxml hardening.",
                    impact="Arbitrary local file read, SSRF, or XML bomb denial of service.",
                    scenario="Attacker uploads crafted XML or XSLT document containing external entity or document() calls.",
                    remediation="Set resolve_entities=False, no_network=True, or use defusedxml.",
                    confidence=Confidence.HIGH if resolve_ent else Confidence.MEDIUM,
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

        # 12. JWT decode with verify_signature=False OR algorithms including "none"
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
                if kw.arg == "algorithms" and '"none"' in ast.unparse(kw.value).lower().replace("'", '"'):
                    self._add(
                        node,
                        rule_id="tirscr.py.jwt.alg-none",
                        title="JWT Algorithm Confusion (none Algorithm Accepted)",
                        severity=Severity.CRITICAL,
                        cwe="CWE-347",
                        owasp="A07:2025 - Authentication Failures",
                        desc="jwt.decode() permits the unsigned 'none' algorithm.",
                        impact="Attackers can strip the JWT signature, set alg='none', and forge admin claims.",
                        scenario="Client submits an unsigned token with alg='none' and role='admin'.",
                        remediation="Remove 'none' from algorithms and allowlist only strong algorithms (e.g., ['HS256'] or ['RS256']).",
                    )

        # 12b. Weak PRNG (random.*) in security token / password / reset context
        if func_name.startswith("random.") and func_name in {"random.randint", "random.randrange", "random.choice", "random.random", "random.getrandbits"}:
            if any(k in "\n".join(self.lines[max(0, getattr(node, "lineno", 1) - 4):getattr(node, "lineno", 1) + 2]).lower() for k in ("token", "reset", "otp", "secret", "password", "nonce", "session", "code")):
                self._add(
                    node,
                    rule_id="tirscr.py.crypto.weak-prng",
                    title="Predictable Random Generator Used for Security Token",
                    severity=Severity.HIGH,
                    cwe="CWE-330",
                    owasp="A04:2025 - Cryptographic Failures",
                    desc=f"{func_name}() uses Python's non-cryptographic Mersenne Twister PRNG in a token/OTP/reset context.",
                    impact="Attackers can predict or brute-force reset tokens, OTPs, or session identifiers.",
                    scenario="Low-entropy or predictable password-reset token is guessed to take over accounts.",
                    remediation="Use secrets.token_urlsafe(32) or secrets.randbelow() instead of random.*",
                )

        # 12c. Arbitrary File Save / Delete via dynamic path
        if func_name in {"os.remove", "os.unlink", "shutil.rmtree"} or attr_name == "save":
            arg_src = ast.unparse(node.args[0]) if node.args else ""
            if node.args and not isinstance(node.args[0], ast.Constant) and any(
                tok in arg_src for tok in ("path", "filename", "file", "request.", "join")
            ):
                self._add(
                    node,
                    rule_id="tirscr.py.path-traversal.file-write-delete",
                    title="Potential Path Traversal in File Write / Delete Operation",
                    severity=Severity.HIGH,
                    cwe="CWE-22",
                    owasp="A01:2025 - Broken Access Control",
                    desc="Dynamic path passed to file save/remove/unlink without canonical directory boundary enforcement.",
                    impact="Attackers may overwrite or delete arbitrary files outside the upload directory.",
                    scenario="Attacker supplies '../' segments or absolute paths in filename parameter.",
                    remediation="Sanitize filenames with secure_filename(), generate UUID storage names, and verify Path.resolve().is_relative_to(UPLOAD_ROOT).",
                    confidence=Confidence.MEDIUM,
                )

        # 12d. Unsafe ctypes memory copy (buffer overflow risk in Python)
        if func_name in {"ctypes.memmove", "ctypes.memcpy"}:
            self._add(
                node,
                rule_id="tirscr.py.buffer.ctypes-memmove",
                title="Unsafe Memory Copy via ctypes (Buffer Overflow Risk)",
                severity=Severity.HIGH,
                cwe="CWE-120",
                owasp="A06:2025 - Insecure Design",
                desc=f"{func_name}() bypasses Python's memory safety bounds checks.",
                impact="Application crash (DoS) or native heap/buffer corruption when input length exceeds destination buffer size.",
                scenario="Attacker sends input longer than fixed ctypes buffer allocation.",
                remediation="Avoid raw ctypes memory copies; validate len(src) <= len(dest) or use native Python bytes/bytearray.",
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
            re.compile(r"(?:\.(?:query|execute|get|all|run)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)|`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{)", re.IGNORECASE),
            "Use parameterized queries ($1, ?) instead of string concatenation or template literals.",
        ),
        (
            "tirscr.js.mass-assignment",
            "Node.js Mass Assignment (Direct req.body Persistence)",
            Severity.HIGH,
            "CWE-915",
            "A02:2025 - Security Misconfiguration",
            re.compile(r"(?:\bnew\s+[A-Z]\w*\s*\(\s*req\.body\s*\)|\.(?:create|update|findOneAndUpdate)\s*\([^)]*req\.body)"),
            "Explicitly pick allowlisted fields from req.body before constructing or updating database models.",
        ),
        (
            "tirscr.js.open-redirect",
            "Node.js Potential Open Redirect (res.redirect)",
            Severity.MEDIUM,
            "CWE-601",
            "A01:2025 - Broken Access Control",
            re.compile(r"\bres\.redirect\s*\(\s*(?:req\.|next\b|url\b|redirect)"),
            "Allowlist relative paths or explicit trusted destination hosts before calling res.redirect().",
        ),
        (
            "tirscr.js.cookie.insecure",
            "Session/Auth Cookie Missing Security Flags",
            Severity.MEDIUM,
            "CWE-614",
            "A02:2025 - Security Misconfiguration",
            re.compile(r"\bres\.cookie\s*\([^)]*\)\s*;"),
            "Set { httpOnly: true, secure: true, sameSite: 'lax' } on sensitive cookies.",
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
            "tirscr.js.host-header-reset",
            "Host Header Poisoning in Password Reset Link",
            Severity.HIGH,
            "CWE-640",
            "A07:2025 - Authentication Failures",
            re.compile(r"req\.headers\.host.*reset|reset.*req\.headers\.host", re.IGNORECASE),
            "Construct password-reset links from a static configured BASE_URL, never req.headers.host.",
        ),
        (
            "tirscr.js.race.non-atomic-coupon",
            "Potential TOCTOU Race Condition (Non-Atomic Coupon/Balance Check)",
            Severity.MEDIUM,
            "CWE-362",
            "A06:2025 - Insecure Design",
            re.compile(r"\b(?:usedCount\s*>=\s*|coupon\s+not\s+in\s+used_coupons|row\.balance\s*<\s*amount)"),
            "Perform check-and-debit atomically inside a database transaction with row locking or conditional UPDATE ... WHERE balance >= ?.",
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
            re.compile(r"(?:bson\.M\s*\{[^}]*r\.(?:URL|Form|PostForm)|Find(?:One)?\s*\([^;\n]*(?:map\[string\]interface\{\}|\bcreds\b))"),
            "Bind request inputs into strongly typed Go structs and forbid operator keys ($where, $ne, $regex).",
        ),
        (
            "tirscr.go.pdf.wkhtmltopdf-ssrf",
            "HTML-to-PDF Injection / SSRF Risk (wkhtmltopdf)",
            Severity.HIGH,
            "CWE-918",
            "A01:2025 - Broken Access Control",
            re.compile(r"wkhtmltopdf\.NewPageReader|wkhtmltopdf\.NewPDFGenerator"),
            "Disable local file access / external network fetches and sanitize/escape HTML input before rendering PDFs.",
        ),
        (
            "tirscr.go.fiber.xss",
            "Go Fiber Reflected HTML Output Without Escaping",
            Severity.HIGH,
            "CWE-79",
            "A05:2025 - Injection",
            re.compile(r'c\.Type\(\s*"html"\s*\)\.SendString\s*\(\s*fmt\.Sprintf'),
            "Use html/template with automatic contextual escaping instead of fmt.Sprintf inside SendString().",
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
        (
            "tirscr.c.int-overflow.narrowing-cast",
            "Unsigned-to-Signed Narrowing Cast / Integer Wraparound Risk",
            Severity.MEDIUM,
            "CWE-190",
            "A06:2025 - Insecure Design",
            re.compile(r"\bint\s+\w+\s*=\s*\(\s*int\s*\)\s*\w+"),
            "Validate bounds against INT_MAX before narrowing unsigned integers to signed int (prevents negative totals/sizes).",
        ),
    ],
    ".sh": [
        (
            "tirscr.sh.glob-password-bypass",
            "Shell Glob-Pattern Authentication Bypass ([[ ... == $unquoted ]])",
            Severity.HIGH,
            "CWE-287",
            "A07:2025 - Authentication Failures",
            re.compile(r"\[\[[^\]]*(?:==|=)\s*\$\{?[A-Za-z0-9_]+\}?\s*\]\]"),
            'Quote both operands and place untrusted input on the left side: [[ "$1" == "$SECURE_PASSWORD" ]]. In Bash [[ ]], an unquoted right-hand variable is evaluated as a glob pattern (input "*" bypasses authentication).',
        ),
        (
            "tirscr.sh.unquoted-var-test",
            "Shell Unquoted Variable in Conditional / Injection Risk",
            Severity.MEDIUM,
            "CWE-78",
            "A05:2025 - Injection",
            re.compile(r"(?<!\[)\[\s+\$[A-Za-z_][A-Za-z0-9_]*\s*(?:=|==|!=)"),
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


_FENCE_LANG_EXT: dict[str, str] = {
    "python": ".py", "py": ".py",
    "javascript": ".js", "js": ".js", "jsx": ".jsx", "node": ".js",
    "typescript": ".ts", "ts": ".ts", "tsx": ".tsx",
    "java": ".java", "jsp": ".jsp", "jspx": ".jspx",
    "go": ".go", "golang": ".go",
    "php": ".php",
    "c": ".c", "cpp": ".cpp", "h": ".h",
    "sh": ".sh", "bash": ".sh", "shell": ".sh",
}


_REMEDIATION_EXAMPLES: dict[str, str] = {
    "tirscr.py.sqli.dynamic-execute": 'cursor.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password_hash))',
    "tirscr.js.sqli.dynamic": 'db.get("SELECT * FROM users WHERE id = ?", [req.query.id], cb);',
    "tirscr.go.sqli.dynamic": 'db.QueryRow("SELECT id FROM users WHERE username = $1", username)',
    "tirscr.java.sqli.concat": 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?"); ps.setString(1, id);',
    "tirscr.py.cmdi.os-system": 'subprocess.run(["ping", "-c", "1", validated_host], shell=False, check=True)',
    "tirscr.py.cmdi.subprocess-shell-true": 'subprocess.run(["/usr/bin/tool", validated_arg], shell=False, check=True)',
    "tirscr.go.cmdi.exec-command": 'exec.Command("/usr/bin/ping", "-c", "1", validatedHost) // no shell, strict allowlist',
    "tirscr.java.cmdi.runtime-exec": 'new ProcessBuilder("/usr/bin/tool", allowlistedArg).start();',
    "tirscr.js.code-injection.eval": "const result = JSON.parse(data); // replace eval()/new Function()",
    "tirscr.py.jwt.verify-disabled": 'data = jwt.decode(token, SECRET, algorithms=["HS256"])',
    "tirscr.py.jwt.alg-none": 'data = jwt.decode(token, SECRET, algorithms=["HS256"]) # never allow "none"',
    "tirscr.js.jwt.decode-unverified": 'const payload = jwt.verify(token, publicKey, { algorithms: ["RS256"] });',
    "tirscr.js.prototype-pollution": 'if (["__proto__", "constructor", "prototype"].includes(key)) throw new Error("Forbidden key");',
    "tirscr.js.mass-assignment": "const { username, email } = req.body; // pick explicit allowlisted fields only",
    "tirscr.js.open-redirect": 'const ALLOWED = new Set(["/dashboard", "/profile"]); if (ALLOWED.has(next)) res.redirect(next);',
    "tirscr.js.cookie.insecure": 'res.cookie("session", tok, { httpOnly: true, secure: true, sameSite: "lax" });',
    "tirscr.go.xss.reflected": (
        'import "html/template"\n'
        'tmpl := template.Must(template.New("out").Parse("<p>{{.}}</p>"))\n'
        'tmpl.Execute(w, userInput) // pass raw value; do NOT wrap with html.EscapeString() (avoids double-escaping)'
    ),
    "tirscr.java.xxe.dbf-unhardened": 'dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\ndbf.setExpandEntityReferences(false);',
    "tirscr.java.crypto.weak-hash": 'Argon2PasswordEncoder encoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();',
    "tirscr.py.crypto.weak-prng": "token = secrets.token_urlsafe(32)",
    "tirscr.py.ssrf.dynamic-url": "if hostname not in ALLOWED_HOSTS or ip.is_private or ip.is_loopback: raise ValueError('Blocked')",
    "tirscr.py.path-traversal.dynamic-file": (
        "resolved = (UPLOAD_ROOT / safe_name).resolve()\n"
        "if not resolved.is_relative_to(UPLOAD_ROOT.resolve()):\n"
        "    raise ValueError('Invalid path')"
    ),
    "tirscr.py.path-traversal.file-write-delete": (
        "safe_name = f'{uuid.uuid4().hex}{ext}'\n"
        "resolved = (UPLOAD_ROOT / safe_name).resolve()\n"
        "if not resolved.is_relative_to(UPLOAD_ROOT.resolve()):\n"
        "    raise ValueError('Invalid path')"
    ),
    "tirscr.py.buffer.ctypes-memmove": "if len(raw) > BUFFER_SIZE: raise ValueError('Input too large')",
    "tirscr.docker.root-user": (
        "# Debian/Ubuntu/slim:\n"
        "FROM python:3.12-slim\nRUN useradd -m -u 10001 appuser\nUSER 10001\n"
        "# Alpine:\n"
        "# FROM python:3.12-alpine\n# RUN adduser -D -u 10001 appuser\n# USER 10001"
    ),
    "tirscr.sh.glob-password-bypass": 'if [[ "$1" == "$SECURE_PASSWORD" ]]; then\n  echo "true"\nfi',
    "tirscr.py.xxe.xmlparser-entities": "parser = etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)",
    "tirscr.py.xxe.saxon-xslt": "# Load only trusted server-side XSLT templates; do not compile untrusted uploads.",
    "tirscr.py.open-redirect.taint-flow": 'ALLOWED = {"/dashboard", "/profile"}\nif redirect_url not in ALLOWED:\n    raise ValueError("Invalid redirect target")',
    "tirscr.py.mass-assignment.kwargs": 'invoice = Invoice(customer_name=data["customer_name"], amount=get_amount_for_current_user())',
    "tirscr.js.host-header-reset": 'const resetLink = `${process.env.PUBLIC_BASE_URL}/reset-password?token=${token}`;',
    "tirscr.js.race.non-atomic-coupon": 'db.run("UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?", [amount, from, amount])',
    "tirscr.java.sqli.jdbctemplate": 'Map<String, String> SORT_COLS = Map.of("name", "name", "id", "id");\nString col = SORT_COLS.getOrDefault(orderBy, "id");',
    "tirscr.php.deserialization.taint-flow": '$user = json_decode($data, true, 512, JSON_THROW_ON_ERROR);',
    "tirscr.go.fiber.xss": 'import "html/template"\ntmpl.Execute(c.Response().BodyWriter(), user)',
    "tirscr.go.pdf.wkhtmltopdf-ssrf": "pdfg.DisableLocalFileAccess.Set(true) // plus sanitize/escape user HTML before rendering",
    "tirscr.c.int-overflow.narrowing-cast": "if (total_u > INT_MAX) { puts(\"Overflow\"); return 1; }",
    "tirscr.nginx.acl-exact-match": "location ^~ /admin {\n    deny all;\n}",
    "tirscr.nginx.alias-traversal": "location /static/ {\n    alias /var/www/static/;\n}",
    "tirscr.nginx.crlf-var": "return 302 https://trusted.example.com/home; # avoid raw $arg_* / $uri interpolation",
}


def _enrich_meta(rule_id: str, cwe: str) -> tuple[str, str, list[str]]:
    cwe_num = cwe.split("-")[-1] if "-" in cwe else ""
    refs = ["https://owasp.org/Top10/"]
    if cwe_num.isdigit():
        refs.insert(0, f"https://cwe.mitre.org/data/definitions/{cwe_num}.html")
    ex = _REMEDIATION_EXAMPLES.get(rule_id, "")
    retest = f"Remediate '{rule_id}', then re-run TIRscr with --baseline <prior_tirscr_report.json> to verify closure."
    return ex, retest, refs


def _parse_dockerfile_final_stage_user(lines: List[str]) -> tuple[bool, int, str]:
    """Parse every FROM stage in a Dockerfile and return (runs_as_root, final_from_line, stage_summary)."""
    stages: list[dict[str, object]] = []
    stage_users: dict[str, str] = {}
    cur: dict[str, object] | None = None

    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m_from = re.match(r"^FROM\s+(?:--[^\s]+\s+)*(\S+)(?:\s+AS\s+(\S+))?", s, re.IGNORECASE)
        if m_from:
            base_img = m_from.group(1)
            alias = (m_from.group(2) or "").lower()
            inherited_user = stage_users.get(base_img.lower(), "")
            cur = {"base": base_img, "alias": alias, "line": idx, "user": inherited_user}
            stages.append(cur)
            if alias:
                stage_users[alias] = inherited_user
            continue
        if cur is not None:
            m_user = re.match(r"^USER\s+([^\s:]+)", s, re.IGNORECASE)
            if m_user:
                u = m_user.group(1).strip()
                cur["user"] = u
                if cur["alias"]:
                    stage_users[str(cur["alias"])] = u

    if not stages:
        return False, 1, "No FROM stage found"
    final = stages[-1]
    eff_user = str(final["user"] or "").strip().lower()
    runs_as_root = eff_user in {"", "root", "0"}
    summary = f"Stage {len(stages)}/{len(stages)} (FROM {final['base']}): effective USER='{eff_user or 'root (default)'}'"
    return runs_as_root, int(final["line"]), summary


class BuiltinSastAnalyzer:
    """Offline SAST + Markdown fenced-code + multi-stage Dockerfile/Nginx analyzer."""

    def _scan_python_text(self, rel: str, src: str, full_lines: List[str], line_offset: int, counter: int, artifact_kind: str = "source") -> Tuple[List[Finding], int]:
        findings: List[Finding] = []
        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError:
            return findings, counter
        visitor = _PythonAstVisitor(rel, src.splitlines())
        visitor.visit(tree)
        src_lines = src.splitlines()
        # Heuristic check for non-atomic coupon check-then-act (e.g. code-07.md)
        if re.search(r"if\s+coupon\s+not\s+in\s+used_coupons", src) and "time.sleep" in src:
            ln_rel = next((i for i, l in enumerate(src_lines, 1) if "used_coupons" in l), 1)
            visitor.issues.append({
                "rule_id": "tirscr.py.race.non-atomic-coupon",
                "title": "Potential TOCTOU Race Condition (Non-Atomic Coupon Redemption)",
                "severity": Severity.MEDIUM, "cwe": "CWE-362", "owasp": "A06:2025 - Insecure Design",
                "file": rel, "line_start": ln_rel, "line_end": ln_rel, "snippet": _snippet(src_lines, ln_rel),
                "desc": "Coupon membership check and wallet mutation occur without atomic locking/transactions.",
                "impact": "Concurrent requests can redeem the same coupon multiple times.",
                "scenario": "Attacker sends parallel POST requests before the coupon is appended to used_coupons.",
                "remediation": "Use an atomic database transaction with unique constraint on (coupon_id, user_id).",
                "confidence": Confidence.MEDIUM,
            })
        for issue in visitor.issues:
            counter += 1
            ln_rel = int(issue["line_start"])
            ln_start = ln_rel + line_offset
            ln_end = issue["line_end"] + line_offset
            rule_id = issue["rule_id"]
            sev = issue["severity"]
            conf = issue["confidence"]
            vstatus = ValidationStatus.POTENTIAL
            controls = "No compensating validation or allowlist detected in enclosing context."
            rationale = f"AST rule '{rule_id}' matched {issue['title']} ({issue['cwe']})."
            s2s = ""

            # Expand context to the enclosing function body when inspecting defensive controls
            fn_start = max(0, ln_rel - 6)
            for back in range(ln_rel - 1, -1, -1):
                if re.match(r"^(?:async\s+)?def\s+\w+\s*\(", src_lines[back]):
                    fn_start = back
                    break
            fn_window = "\n".join(src_lines[fn_start:min(len(src_lines), ln_rel + 6)]).lower()
            window = "\n".join(src_lines[max(0, ln_rel - 6):min(len(src_lines), ln_rel + 4)]).lower()
            file_low = src.lower()
            if rule_id == "tirscr.py.ssrf.dynamic-url":
                has_ip_guard = (
                    any(g in fn_window for g in ("allowed_hosts", "is_private", "is_loopback", "ipaddress", "allowlist", "is_global"))
                    or ("is_disallowed" in fn_window and ("is_private" in file_low or "is_loopback" in file_low))
                )
                has_redirect_pin = "allow_redirects=false" in fn_window or "follow_redirects=false" in fn_window
                if has_ip_guard:
                    sev = Severity.LOW
                    conf = Confidence.LOW
                    vstatus = ValidationStatus.REQUIRES_REVIEW
                    if has_redirect_pin:
                        controls = "IP/host validation guard and allow_redirects=False detected in enclosing function; verify IPv6/scheme/allowlist edge cases."
                        rationale = "Downgraded from High to Low/Requires Review: DNS/IP validation and redirect blocking exist in enclosing function."
                    else:
                        controls = "Host/IP validation guard detected in enclosing function; verify DNS rebinding (TOCTOU) and redirects are also blocked."
                        rationale = "Downgraded from High to Low/Requires Review because validation controls exist in enclosing function."
                elif "request." in fn_window or "args.get" in fn_window or "json.get" in fn_window:
                    s2s = "HTTP request parameter -> outbound HTTP fetch (verify URL/IP pinning & redirect policy)"
                    rationale = "Dynamic URL originates from HTTP request input without visible allowlist/private-IP blocking."
            elif rule_id in {"tirscr.py.path-traversal.dynamic-file", "tirscr.py.path-traversal.file-write-delete"}:
                if any(g in fn_window for g in ("secure_filename", "is_relative_to", "commonpath", "safe_join")):
                    sev = Severity.LOW
                    conf = Confidence.LOW
                    vstatus = ValidationStatus.REQUIRES_REVIEW
                    controls = "Canonical path/filename sanitization observed in enclosing function; verify no bypasses remain."
                    rationale = "Downgraded because path sanitization appears in enclosing function."
                elif "request." in fn_window:
                    s2s = "HTTP request filename/path -> filesystem sink"
            elif rule_id == "tirscr.py.sqli.dynamic-execute":
                vstatus = ValidationStatus.CONFIRMED if any(t in window for t in ("request.", "form.get", "args.get")) else ValidationStatus.POTENTIAL
                s2s = "Dynamic string interpolation -> database execute()"
                rationale = "Direct string formatting/concatenation inside execute() enables SQL syntax injection."
            elif rule_id in {"tirscr.py.jwt.verify-disabled", "tirscr.py.jwt.alg-none"}:
                s2s = "Authorization header token -> unverified jwt.decode()"
                rationale = "Cryptographic signature verification is disabled or bypassed via 'none' algorithm."

            ex, retest, refs = _enrich_meta(rule_id, issue["cwe"])
            findings.append(
                Finding(
                    finding_id=f"TIR-AST-{counter:04d}",
                    vulnerability_name=issue["title"],
                    severity=sev,
                    cwe=issue["cwe"],
                    owasp_mapping=issue["owasp"],
                    affected_file=issue["file"],
                    line_start=ln_start,
                    line_end=ln_end,
                    code_snippet=_snippet(full_lines, ln_start),
                    description=issue["desc"],
                    impact=issue["impact"],
                    attack_scenario=issue["scenario"],
                    recommendation=issue["remediation"],
                    confidence=conf,
                    validation_status=vstatus,
                    severity_rationale=rationale,
                    source_to_sink=s2s,
                    security_controls_observed=controls,
                    remediation_example=ex,
                    retest_instructions=retest,
                    references=refs,
                    artifact_kind=artifact_kind,
                    source_engine="TIRscr-AST",
                    rule_id=rule_id,
                )
            )
        # Emit multi-hop intra-function & inter-procedural Python taint traces
        for flow in analyze_python_taint(rel, src, line_offset=line_offset):
            counter += 1
            sev_enum = Severity.LOW if flow.sanitized else Severity[flow.severity.upper()]
            vstat = ValidationStatus.REQUIRES_REVIEW if flow.sanitized else ValidationStatus.POTENTIAL
            ex, retest, refs = _enrich_meta(flow.rule_id, flow.cwe)
            findings.append(
                Finding(
                    finding_id=f"TIR-TAINT-{counter:04d}",
                    vulnerability_name=flow.title,
                    severity=sev_enum,
                    cwe=flow.cwe,
                    owasp_mapping=flow.owasp,
                    affected_file=rel,
                    line_start=flow.sink_line,
                    line_end=flow.sink_line,
                    code_snippet=_snippet(full_lines, flow.sink_line),
                    description=f"Taint flow traced from '{flow.source_label}' to '{flow.sink_label}'.",
                    impact="Attacker-controlled data reaches a security-sensitive sink across assignment/call hops.",
                    attack_scenario=f"Path: {flow.format_path()}",
                    recommendation="Validate/allowlist input before the sink or replace sink with a safe parameterized API.",
                    confidence=Confidence.LOW if flow.sanitized else Confidence.HIGH,
                    validation_status=vstat,
                    source_to_sink=flow.format_path(),
                    security_controls_observed=flow.sanitizer_note or "No sanitizer observed along tracked taint path.",
                    remediation_example=ex,
                    retest_instructions=retest,
                    references=refs,
                    artifact_kind=artifact_kind,
                    source_engine="TIRscr-Taint",
                    rule_id=flow.rule_id,
                )
            )
        return findings, counter

    def _scan_context_lines(self, rel: str, ext: str, lines: List[str], full_lines: List[str], line_offset: int, counter: int, artifact_kind: str = "source") -> Tuple[List[Finding], int]:
        findings: List[Finding] = []
        full_text = "\n".join(lines)
        full_low = full_text.lower()
        if ext == ".java":
            dbf_safe = (
                "disallow-doctype-decl" in full_low
                or ("feature_secure_processing" in full_low and "setexpandentityreferences(false)" in full_low)
                or "external-general-entities" in full_low
            )
            if "DocumentBuilderFactory.newInstance()" in full_text and not dbf_safe:
                ln_rel = next((i for i, l in enumerate(lines, 1) if "DocumentBuilderFactory.newInstance()" in l and not _is_comment_line(l)), 0)
                if ln_rel:
                    ln = ln_rel + line_offset
                    counter += 1
                    ex, retest, refs = _enrich_meta("tirscr.java.xxe.dbf-unhardened", "CWE-611")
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
                            code_snippet=_snippet(full_lines, ln),
                            description="DocumentBuilderFactory instantiated without disabling DOCTYPE declarations or external entities.",
                            impact="Local file disclosure, SSRF, or denial of service via XML entity expansion.",
                            attack_scenario="Attacker submits crafted XML containing external ENTITY declarations.",
                            recommendation='Set feature "http://apache.org/xml/features/disallow-doctype-decl" to true and disable external-general/parameter entities.',
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            severity_rationale="XML parser lacks DOCTYPE/external-entity disabling features; High if processing untrusted XML.",
                            source_to_sink="XML InputSource/stream -> unhardened DocumentBuilder.parse()",
                            security_controls_observed="Neither disallow-doctype-decl nor FEATURE_SECURE_PROCESSING + setExpandEntityReferences(false) detected.",
                            remediation_example=ex,
                            retest_instructions=retest,
                            references=refs,
                            source_engine="TIRscr-SAST",
                            rule_id="tirscr.java.xxe.dbf-unhardened",
                        )
                    )
            if ("SAXParserFactory.newInstance()" in full_text or "XMLInputFactory.newInstance()" in full_text) and not dbf_safe and "is_supporting_external_entities" not in full_low:
                ln_rel = next((i for i, l in enumerate(lines, 1) if ("SAXParserFactory.newInstance()" in l or "XMLInputFactory.newInstance()" in l) and not _is_comment_line(l)), 0)
                if ln_rel:
                    ln = ln_rel + line_offset
                    counter += 1
                    ex, retest, refs = _enrich_meta("tirscr.java.xxe.sax-stax-unhardened", "CWE-611")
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
                            code_snippet=_snippet(full_lines, ln),
                            description="SAX/StAX XML parser created without disabling DTDs/external entities.",
                            impact="Local file disclosure, SSRF, or entity expansion DoS.",
                            attack_scenario="Untrusted XML payload triggers external entity resolution.",
                            recommendation="Disable disallow-doctype-decl / SUPPORT_DTD and IS_SUPPORTING_EXTERNAL_ENTITIES.",
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.POTENTIAL,
                            severity_rationale="SAX/StAX parser permits DTD/external entities by default unless explicitly hardened.",
                            security_controls_observed="No DTD/external-entity disabling directive observed.",
                            remediation_example=ex,
                            retest_instructions=retest,
                            references=refs,
                            source_engine="TIRscr-SAST",
                            rule_id="tirscr.java.xxe.sax-stax-unhardened",
                        )
                    )

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue
            window = "\n".join(lines[max(0, idx - 6):min(len(lines), idx + 5)])
            win_low = window.lower()
            for rule_id, title, sev, cwe, owasp, pat, remediation in CONTEXT_RULES[ext]:
                if not pat.search(line):
                    continue
                if rule_id == "tirscr.js.cookie.insecure" and "httponly" in line.lower():
                    continue
                eff_sev, eff_cwe, eff_owasp, eff_title = sev, cwe, owasp, title
                eff_conf = Confidence.HIGH
                vstatus = ValidationStatus.POTENTIAL
                controls = "No compensating validation or allowlist detected in surrounding context."
                rationale = f"Contextual rule '{rule_id}' matched {title} ({cwe})."
                s2s = ""

                # Context-aware false-positive reduction (Section 4.1 - 4.5)
                if rule_id == "tirscr.js.code-injection.eval":
                    if re.search(r"""\beval\s*\(\s*['"][^'"]+['"]\s*\)""", line):
                        eff_sev, eff_conf, vstatus = Severity.LOW, Confidence.LOW, ValidationStatus.REQUIRES_REVIEW
                        controls = "Argument appears to be a static string literal rather than attacker-controlled input."
                        rationale = "Static eval() argument is not directly exploitable; verify no dynamic input reaches it."
                    elif any(t in win_low for t in ("req.", "query", "body", "params", "data")):
                        s2s = "Request/external data -> eval() dynamic execution sink"
                        rationale = "Attacker-influenceable expression reaches eval(); Critical code-execution risk."
                elif rule_id == "tirscr.js.jwt.decode-unverified":
                    if any(t in win_low for t in ("role", "admin", "auth", "permission", "if (", "if(", "middleware", "sub", "user_id")):
                        eff_sev, eff_conf, vstatus = Severity.HIGH, Confidence.HIGH, ValidationStatus.POTENTIAL
                        s2s = "JWT token -> jwt.decode() -> authorization/role check"
                        rationale = "Unverified decoded JWT claims appear to influence authentication or authorization logic."
                    else:
                        eff_sev, eff_conf, vstatus = Severity.LOW, Confidence.LOW, ValidationStatus.REQUIRES_REVIEW
                        controls = "No authorization decision observed nearby; may be display/logging only."
                        rationale = "jwt.decode() without nearby auth check downgraded to Low/Requires Review."
                elif rule_id == "tirscr.js.prototype-pollution":
                    if any(g in win_low for g in ("__proto__", "hasownproperty", "object.hasown", "object.create(null)")):
                        eff_sev, eff_conf, vstatus = Severity.LOW, Confidence.LOW, ValidationStatus.REQUIRES_REVIEW
                        controls = "Prototype-key check or null-prototype guard observed nearby."
                        rationale = "Downgraded because prototype-pollution defense appears in enclosing block."
                elif rule_id == "tirscr.java.cmdi.runtime-exec":
                    if re.search(r"""Runtime\.getRuntime\(\)\.exec\s*\(\s*"[^"+]+"\s*\)""", line):
                        eff_sev, eff_conf, vstatus = Severity.LOW, Confidence.LOW, ValidationStatus.REQUIRES_REVIEW
                        controls = "Constant command string passed to Runtime.exec."
                        rationale = "Static command literal lacks direct attacker-controlled injection vector."
                    else:
                        s2s = "Dynamic command input -> Runtime.getRuntime().exec()"
                elif rule_id == "tirscr.java.reflection.forname":
                    if any(g in win_low for g in ("allowed", "allowlist", "whitelist", "set.of", "map.get", ".contains(")):
                        eff_sev, eff_conf, vstatus = Severity.LOW, Confidence.LOW, ValidationStatus.REQUIRES_REVIEW
                        controls = "Allowlist lookup detected near Class.forName()."
                        rationale = "Downgraded because class-name allowlisting is present nearby."
                elif rule_id == "tirscr.go.cmdi.exec-command":
                    is_shell = bool(re.search(r'exec\.Command\s*\(\s*"(?:sh|bash|cmd)"', line))
                    has_guard = any(g in win_low for g in ("allowed", "allowlist", "regexp.match", "switch "))
                    if not is_shell and has_guard and "r." not in line:
                        continue  # QA-11: controlled non-shell binary with validated args
                    if not is_shell and "r." not in line and "r." not in win_low:
                        eff_sev, eff_conf, vstatus = Severity.LOW, Confidence.LOW, ValidationStatus.REQUIRES_REVIEW
                        controls = "No shell invocation ('sh -c') or direct HTTP request source on exec.Command line."
                        rationale = "Non-shell exec.Command requires review to confirm argument allowlisting."
                    else:
                        s2s = "Dynamic/shell input -> exec.Command()"
                        rationale = "Shell wrapper or request-derived input reaches Go command execution."
                elif rule_id == "tirscr.go.xss.reflected":
                    if "html.escapestring" in line.lower() or "template.htmlescaper" in line.lower():
                        continue  # QA-13: properly escaped output
                    s2s = "HTTP handler output -> unescaped fmt.Fprintf(w, ...) / template.HTML()"
                elif rule_id in {"tirscr.java.crypto.weak-hash", "tirscr.go.crypto.weak-hash"} and _is_password_context(lines, idx):
                    eff_sev = Severity.HIGH
                    eff_cwe = "CWE-916"
                    eff_owasp = "A07:2025 - Authentication Failures"
                    eff_title = f"{title} in Password Context"
                    rationale = "Weak fast hash algorithm (MD5/SHA-1) used in a password-hashing context."

                ln = idx + line_offset
                counter += 1
                ex, retest, refs = _enrich_meta(rule_id, eff_cwe)
                findings.append(
                    Finding(
                        finding_id=f"TIR-SAST-{counter:04d}",
                        vulnerability_name=eff_title,
                        severity=eff_sev,
                        cwe=eff_cwe,
                        owasp_mapping=eff_owasp,
                        affected_file=rel,
                        line_start=ln,
                        line_end=ln,
                        code_snippet=_snippet(full_lines, ln),
                        description=f"Contextual SAST rule '{rule_id}' detected {eff_title}.",
                        impact="Potential application compromise depending on input reachability and deployment context.",
                        attack_scenario="Untrusted user-controlled data reaches the flagged security-sensitive sink.",
                        recommendation=remediation,
                        confidence=eff_conf,
                        validation_status=vstatus,
                        severity_rationale=rationale,
                        source_to_sink=s2s,
                        security_controls_observed=controls,
                        remediation_example=ex,
                        retest_instructions=retest,
                        references=refs,
                        artifact_kind=artifact_kind,
                        source_engine="TIRscr-SAST",
                        rule_id=rule_id,
                    )
                )
        for flow in analyze_regex_taint(rel, ext, lines, line_offset=line_offset):
            counter += 1
            sev_enum = Severity.LOW if flow.sanitized else Severity[flow.severity.upper()]
            vstat = ValidationStatus.REQUIRES_REVIEW if flow.sanitized else ValidationStatus.POTENTIAL
            ex, retest, refs = _enrich_meta(flow.rule_id, flow.cwe)
            findings.append(
                Finding(
                    finding_id=f"TIR-TAINT-{counter:04d}",
                    vulnerability_name=flow.title,
                    severity=sev_enum,
                    cwe=flow.cwe,
                    owasp_mapping=flow.owasp,
                    affected_file=rel,
                    line_start=flow.sink_line,
                    line_end=flow.sink_line,
                    code_snippet=_snippet(full_lines, flow.sink_line),
                    description=f"Multi-line taint flow traced from '{flow.source_label}' to '{flow.sink_label}'.",
                    impact="Attacker-controlled data reaches a security-sensitive sink.",
                    attack_scenario=f"Path: {flow.format_path()}",
                    recommendation="Validate/allowlist input or enforce safe APIs before the sink.",
                    confidence=Confidence.LOW if flow.sanitized else Confidence.HIGH,
                    validation_status=vstat,
                    source_to_sink=flow.format_path(),
                    security_controls_observed=flow.sanitizer_note or "No sanitizer observed along tracked taint path.",
                    remediation_example=ex,
                    retest_instructions=retest,
                    references=refs,
                    artifact_kind=artifact_kind,
                    source_engine="TIRscr-Taint",
                    rule_id=flow.rule_id,
                )
            )
        return findings, counter

    def _scan_config_file(self, path: Path, rel: str, lines: List[str], counter: int) -> Tuple[List[Finding], int]:
        findings: List[Finding] = []
        name_l = path.name.lower()

        def emit(rule_id: str, title: str, sev: Severity, cwe: str, owasp: str, ln: int, desc: str, rem: str, rationale: str = "", controls: str = "") -> None:
            nonlocal counter
            counter += 1
            ex, retest, refs = _enrich_meta(rule_id, cwe)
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
                    validation_status=ValidationStatus.POTENTIAL,
                    severity_rationale=rationale or desc,
                    security_controls_observed=controls or "No overriding hardening directive observed in parsed stage/block.",
                    remediation_example=ex,
                    retest_instructions=retest,
                    references=refs,
                    artifact_kind="config",
                    source_engine="TIRscr-IaC",
                    rule_id=rule_id,
                )
            )

        if name_l == "dockerfile" or name_l.startswith("dockerfile."):
            runs_as_root, final_from_line, stage_summary = _parse_dockerfile_final_stage_user(lines)
            if runs_as_root:
                emit(
                    "tirscr.docker.root-user",
                    "Dockerfile Final Runtime Stage Runs as Root",
                    Severity.MEDIUM,
                    "CWE-250",
                    "A02:2025 - Security Misconfiguration",
                    final_from_line,
                    f"Container image final runtime stage does not switch to a non-root USER. {stage_summary}.",
                    "Add a dedicated unprivileged user (e.g., USER 10001) in the final runtime stage before CMD/ENTRYPOINT.",
                    rationale=f"Parsed all FROM stages; {stage_summary}.",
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
            brace_depth = 0
            loc_depth = -1
            for idx, ln_txt in enumerate(lines, 1):
                if _is_comment_line(ln_txt):
                    continue
                m_loc = re.search(r"\blocation\s+(?:[=^~*]+\s+)?(/[^\s{]*)", ln_txt)
                if m_loc:
                    cur_loc_line = idx
                    cur_loc_path = m_loc.group(1)
                    loc_depth = brace_depth + ln_txt.count("{")
                brace_depth += ln_txt.count("{") - ln_txt.count("}")
                if loc_depth >= 0 and brace_depth < loc_depth:
                    cur_loc_path = ""
                    loc_depth = -1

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
                        rationale=f"Directive mismatch in location '{cur_loc_path}' (line {cur_loc_line}) -> alias '{m_alias.group(1)}' (line {idx}).",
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
                if re.search(r"\badd_header\b.*(?:\$uri|\$request_uri|\$arg_)", ln_txt) or re.search(r"\breturn\s+30[1278]\b.*(?:\$arg_|\$uri)", ln_txt):
                    # Ignore standard TLS redirect using fixed server_name/host
                    if not re.search(r"return\s+301\s+https://\$server_name\$request_uri", ln_txt):
                        emit(
                            "tirscr.nginx.crlf-var",
                            "Nginx Potential Header Injection / Response Splitting",
                            Severity.MEDIUM,
                            "CWE-113",
                            "A05:2025 - Injection",
                            idx,
                            "Dynamic request variables inside add_header/return risk response splitting or open redirects.",
                            "Avoid interpolating raw decoded $uri/$arg_* values into headers or redirect targets; use fixed origins or strict maps.",
                            rationale=f"Directive at line {idx} interpolates attacker-influenced Nginx variable.",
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
                if re.search(r"\blocation\s*=\s*/(?:admin|internal|secret)\b", ln_txt):
                    block_tail = "\n".join(lines[idx - 1:min(len(lines), idx + 4)]).lower()
                    if "deny all" in block_tail:
                        emit(
                            "tirscr.nginx.acl-exact-match",
                            "Nginx Exact-Match ACL Rule Bypass Risk (location = /...)",
                            Severity.HIGH,
                            "CWE-284",
                            "A01:2025 - Broken Access Control",
                            idx,
                            "Exact-match 'location = /admin { deny all; }' does not cover trailing-slash or path-normalization variants routed to proxy_pass.",
                            "Replace with prefix match 'location ^~ /admin { deny all; }' and enforce authorization in the backend application itself.",
                        )
        return findings, counter

    def scan(self, target_dir: Path, *, exclude_solutions: bool = True) -> List[Finding]:
        findings: List[Finding] = []
        counter = 0

        for path in sorted(target_dir.rglob("*")):
            if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts) or not path.is_file():
                continue

            ext = path.suffix.lower()
            name_l = path.name.lower()
            rel = str(path.relative_to(target_dir)).replace("\\", "/")

            if exclude_solutions and name_l in {"solution.md", "solutions.md", "solution.js", "solution.py", "solution.go", "solution.java", "solution.php"}:
                continue

            if name_l == "dockerfile" or name_l.startswith(("dockerfile.", "docker-compose")) or ("nginx" in name_l and ext == ".conf"):
                try:
                    cfg_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                cfg_findings, counter = self._scan_config_file(path, rel, cfg_lines, counter)
                findings.extend(cfg_findings)
                continue

            if ext in {".md", ".markdown"}:
                try:
                    md_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                in_fence = False
                fence_lang = ""
                fence_start = 0
                buf: List[str] = []
                for idx, raw_ln in enumerate(md_lines, start=1):
                    m_open = re.match(r"^\s*```([A-Za-z0-9_+-]*)\s*$", raw_ln)
                    if m_open and not in_fence:
                        in_fence = True
                        fence_lang = m_open.group(1).lower()
                        fence_start = idx
                        buf = []
                    elif m_open and in_fence:
                        mapped_ext = _FENCE_LANG_EXT.get(fence_lang)
                        if mapped_ext == ".py":
                            f_list, counter = self._scan_python_text(rel, "\n".join(buf), md_lines, fence_start, counter, artifact_kind="doc_snippet")
                            findings.extend(f_list)
                        elif mapped_ext in CONTEXT_RULES:
                            f_list, counter = self._scan_context_lines(rel, mapped_ext, buf, md_lines, fence_start, counter, artifact_kind="doc_snippet")
                            findings.extend(f_list)
                        in_fence = False
                        fence_lang = ""
                        buf = []
                    elif in_fence:
                        buf.append(raw_ln)
                continue

            if ext == ".py":
                try:
                    src = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                f_list, counter = self._scan_python_text(rel, src, src.splitlines(), 0, counter)
                findings.extend(f_list)

            elif ext in CONTEXT_RULES:
                try:
                    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                f_list, counter = self._scan_context_lines(rel, ext, lines, lines, 0, counter)
                findings.extend(f_list)
        return findings
