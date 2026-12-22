"""Deterministic static analysis, secret detection, redaction, and deduplication."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Optional

from schemas import Finding, SEVERITY_RANK, Severity


# ---------------------------------------------------------------------------
# Language Detection
# ---------------------------------------------------------------------------

EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".php": "php",
    ".rb": "ruby",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".rs": "rust",
    ".sh": "shell",
    ".bash": "shell",
    ".sql": "sql",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".html": "html",
    ".css": "css",
}


def detect_language(
    code: str,
    file_path: Optional[str] = None,
    explicit_language: Optional[str] = None,
) -> str:
    if explicit_language and explicit_language.strip().lower() not in {"", "auto"}:
        return explicit_language.strip().lower()

    if file_path:
        _, ext = os.path.splitext(file_path.lower())
        if ext in EXTENSION_LANGUAGE_MAP:
            return EXTENSION_LANGUAGE_MAP[ext]

    sample = code[:4000]
    if re.search(r"^\s*(def |class |import |from .+ import )", sample, re.MULTILINE):
        return "python"
    if re.search(r"\b(const |let |var |function |=>|require\(|module\.exports)\b", sample):
        if re.search(r":\s*(string|number|boolean|Record<|Promise<)", sample):
            return "typescript"
        return "javascript"
    if re.search(r"\b(public\s+class|System\.out\.println|package\s+[\w.]+;)\b", sample):
        return "java"
    if re.search(r"\b(package\s+main|func\s+\w+\(|fmt\.Print)\b", sample):
        return "go"
    if re.search(r"<\?php\b", sample):
        return "php"
    if re.search(r"#include\s*<", sample):
        return "cpp"
    return "unknown"


# ---------------------------------------------------------------------------
# Secret Detection & Redaction
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    cwe_id: str
    remediation: str
    secret_group: int = 0


SECRET_RULES: list[SecretRule] = [
    SecretRule(
        rule_id="SEC-PRIVKEY",
        title="Private cryptographic key embedded in source",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        cwe_id="CWE-798",
        remediation="Remove private keys from source control and load them from a secure secret manager or mounted runtime file.",
    ),
    SecretRule(
        rule_id="SEC-AWS",
        title="Hardcoded AWS Access Key ID",
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        severity=Severity.CRITICAL,
        cwe_id="CWE-798",
        remediation="Revoke the exposed AWS key immediately and use IAM roles or environment variables.",
        secret_group=1,
    ),
    SecretRule(
        rule_id="SEC-GITHUB",
        title="Hardcoded GitHub personal access token",
        pattern=re.compile(r"\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        severity=Severity.CRITICAL,
        cwe_id="CWE-798",
        remediation="Revoke the GitHub token and inject it via CI/CD secrets or environment variables.",
        secret_group=1,
    ),
    SecretRule(
        rule_id="SEC-LLM-KEY",
        title="Hardcoded AI / API secret key",
        pattern=re.compile(r"\b((?:gsk|sk-proj|sk-ant|sk_live|rk_live)_[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{24,})\b"),
        severity=Severity.CRITICAL,
        cwe_id="CWE-798",
        remediation="Rotate the API key immediately and store it in an environment variable or secrets vault.",
        secret_group=1,
    ),
    SecretRule(
        rule_id="SEC-DB-URI",
        title="Database connection URI with embedded credentials",
        pattern=re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:([^@\s]{3,})@[^\s\"']+"),
        severity=Severity.CRITICAL,
        cwe_id="CWE-798",
        remediation="Move database credentials out of connection strings into environment variables.",
        secret_group=1,
    ),
    SecretRule(
        rule_id="SEC-JWT",
        title="Hardcoded JSON Web Token (JWT)",
        pattern=re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        severity=Severity.HIGH,
        cwe_id="CWE-798",
        remediation="Do not commit signed tokens; generate or fetch tokens dynamically at runtime.",
        secret_group=1,
    ),
    SecretRule(
        rule_id="SEC-GENERIC-ASSIGN",
        title="Hardcoded credential or secret assignment",
        pattern=re.compile(
            r"""(?i)\b(?:db_password|password|passwd|pwd|secret_key|api_key|apikey|auth_token|access_token|private_key|jwt_secret|client_secret)\b\s*[:=]\s*["']([^"'\n]{4,})["']"""
        ),
        severity=Severity.HIGH,
        cwe_id="CWE-798",
        remediation="Replace hardcoded credentials with environment variables (e.g., os.getenv) or a secret manager.",
        secret_group=1,
    ),
]

PLACEHOLDER_SECRETS = {
    "changeme", "placeholder", "your_api_key", "your-api-key",
    "example", "test_password", "none", "null", "true", "false",
    "[redacted_secret]",
}


def redact_secrets(code: str) -> tuple[str, int]:
    """Redact detected secrets before sending code to an external AI provider."""
    redacted = code
    count = 0
    for rule in SECRET_RULES:
        def _replace(match: re.Match[str]) -> str:
            nonlocal count
            if rule.secret_group and match.lastindex and match.lastindex >= rule.secret_group:
                val = match.group(rule.secret_group)
                if val.strip().lower() in PLACEHOLDER_SECRETS or val.startswith("${"):
                    return match.group(0)
                start, end = match.span(rule.secret_group)
                full_start = match.start(0)
                rel_start = start - full_start
                rel_end = end - full_start
                count += 1
                return match.group(0)[:rel_start] + "[REDACTED_SECRET]" + match.group(0)[rel_end:]
            count += 1
            return "[REDACTED_SECRET]"

        redacted = rule.pattern.sub(_replace, redacted)
    return redacted, count


def scan_secrets(code: str, file_path: Optional[str] = None) -> list[Finding]:
    """Scan source code line-by-line for hardcoded secrets without leaking secret values."""
    findings: list[Finding] = []
    lines = code.splitlines()
    for line_no, line in enumerate(lines, start=1):
        for rule in SECRET_RULES:
            match = rule.pattern.search(line)
            if not match:
                continue
            if rule.secret_group and match.lastindex and match.lastindex >= rule.secret_group:
                val = match.group(rule.secret_group)
                if val.strip().lower() in PLACEHOLDER_SECRETS or val.startswith("${"):
                    continue
            safe_line, _ = redact_secrets(line.strip())
            findings.append(
                Finding(
                    category="hardcoded_secret",
                    severity=rule.severity,
                    title=rule.title,
                    description=f"Detected potential hardcoded secret ({rule.rule_id}) on line {line_no}.",
                    file_path=file_path,
                    line_start=line_no,
                    line_end=line_no,
                    line_range=str(line_no),
                    evidence=safe_line[:240],
                    remediation=rule.remediation,
                    scanner_source="secret_scanner",
                    scanner_sources=["secret_scanner"],
                    cwe_id=rule.cwe_id,
                )
            )
            break  # One secret finding per line
    return findings


# ---------------------------------------------------------------------------
# Multi-Language Deterministic Pattern SAST
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    category: str
    severity: Severity
    title: str
    description: str
    remediation: str
    cwe_id: Optional[str]
    pattern: re.Pattern[str]
    languages: Optional[set[str]] = None  # None = all languages


PATTERN_RULES: list[PatternRule] = [
    PatternRule(
        rule_id="SAST-SQLI-CONCAT",
        category="sql_injection",
        severity=Severity.HIGH,
        title="Potential SQL injection via dynamic query construction",
        description="SQL statement appears to be constructed with string concatenation, interpolation, or formatting instead of parameterized queries.",
        remediation="Use parameterized queries / prepared statements (e.g., cursor.execute('SELECT ... WHERE id = ?', (val,))).",
        cwe_id="CWE-89",
        pattern=re.compile(
            r"""(?i)(?:\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\+\s*[a-zA-Z_]\w*|\$\{[^}]+\}|%s|\{[^}]+\})|\.(?:execute|executemany|query|raw)\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\+|[^,)]+\+))"""
        ),
    ),
    PatternRule(
        rule_id="SAST-CMD-SHELL",
        category="command_execution",
        severity=Severity.HIGH,
        title="Unsafe OS command execution",
        description="Executing shell commands via os.system, shell=True, or child_process.exec can allow command injection if inputs are untrusted.",
        remediation="Use subprocess.run([...], shell=False) or execFile with an argument list and validate all inputs.",
        cwe_id="CWE-78",
        pattern=re.compile(
            r"""\b(?:os\.system|os\.popen|commands\.getoutput|child_process\.exec|execSync|shell_exec|passthru)\s*\(|subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True"""
        ),
    ),
    PatternRule(
        rule_id="SAST-EVAL-EXEC",
        category="command_execution",
        severity=Severity.HIGH,
        title="Dynamic code execution via eval/exec",
        description="Dynamic evaluation of strings with eval(), exec(), or new Function() can lead to arbitrary code execution.",
        remediation="Avoid eval/exec on untrusted data; use ast.literal_eval or explicit dispatch tables.",
        cwe_id="CWE-95",
        pattern=re.compile(r"""\b(?:eval|exec)\s*\(|new\s+Function\s*\("""),
    ),
    PatternRule(
        rule_id="SAST-DESER-PICKLE",
        category="unsafe_deserialization",
        severity=Severity.HIGH,
        title="Unsafe deserialization",
        description="Deserializing untrusted data with pickle, marshal, yaml.load (without SafeLoader), or PHP unserialize can execute arbitrary code.",
        remediation="Use JSON, yaml.safe_load(), or signed/validated schemas instead of unsafe binary/object deserialization.",
        cwe_id="CWE-502",
        pattern=re.compile(
            r"""\b(?:pickle\.loads?|cPickle\.loads?|marshal\.loads?|shelve\.open|unserialize)\s*\(|yaml\.load\s*\([^)]*(?!Loader\s*=\s*(?:yaml\.)?SafeLoader)[^)]*\)"""
        ),
    ),
    PatternRule(
        rule_id="SAST-TLS-NOVERIFY",
        category="insecure_pattern",
        severity=Severity.HIGH,
        title="TLS certificate verification disabled",
        description="Disabling SSL/TLS certificate validation exposes traffic to man-in-the-middle attacks.",
        remediation="Keep TLS certificate verification enabled (verify=True) and configure trusted CA bundles if needed.",
        cwe_id="CWE-295",
        pattern=re.compile(r"""verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|_create_unverified_context"""),
    ),
    PatternRule(
        rule_id="SAST-XSS-DOM",
        category="insecure_pattern",
        severity=Severity.MEDIUM,
        title="Potential DOM Cross-Site Scripting (XSS) sink",
        description="Assigning raw strings to innerHTML, document.write, or dangerouslySetInnerHTML can execute injected scripts.",
        remediation="Use textContent / safe DOM APIs or sanitize HTML with a trusted library like DOMPurify.",
        cwe_id="CWE-79",
        pattern=re.compile(r"""\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML"""),
        languages={"javascript", "typescript", "html"},
    ),
    PatternRule(
        rule_id="SAST-WEAK-HASH",
        category="insecure_pattern",
        severity=Severity.MEDIUM,
        title="Weak cryptographic hash algorithm (MD5/SHA-1)",
        description="MD5 and SHA-1 are cryptographically broken and unsuitable for passwords, signatures, or integrity checks.",
        remediation="Use Argon2, bcrypt, or scrypt for passwords, and SHA-256 or SHA-3 for general hashing.",
        cwe_id="CWE-327",
        pattern=re.compile(r"""\b(?:hashlib\.(?:md5|sha1)|crypto\.createHash\s*\(\s*['"](?:md5|sha1)['"]\))"""),
    ),
    PatternRule(
        rule_id="SAST-DEBUG-TRUE",
        category="code_quality",
        severity=Severity.MEDIUM,
        title="Debug mode enabled",
        description="Running web frameworks with debug=True in production can expose stack traces, configuration, or interactive debuggers.",
        remediation="Control debug mode via environment variables and disable it in production.",
        cwe_id="CWE-489",
        pattern=re.compile(r"""\b(?:DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)\b"""),
    ),
    PatternRule(
        rule_id="SAST-TEMPFILE-MKTEMP",
        category="insecure_pattern",
        severity=Severity.MEDIUM,
        title="Insecure temporary file creation (mktemp)",
        description="tempfile.mktemp() is vulnerable to race conditions (TOCTOU).",
        remediation="Use tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().",
        cwe_id="CWE-377",
        pattern=re.compile(r"""\btempfile\.mktemp\s*\("""),
        languages={"python"},
    ),
]


def _is_test_file(file_path: Optional[str]) -> bool:
    if not file_path:
        return False
    norm = file_path.replace("\\", "/").lower()
    parts = norm.split("/")
    fname = parts[-1]
    return (
        "tests" in parts
        or "test" in parts
        or fname.startswith("test_")
        or fname.endswith("_test.py")
    )


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_sql_string_expr(node: ast.AST) -> bool:
    """Return True if an AST expression dynamically builds a SQL statement."""
    sql_kw = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)

    def _contains_sql_literal(n: ast.AST) -> bool:
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return bool(sql_kw.search(n.value))
        for child in ast.iter_child_nodes(n):
            if _contains_sql_literal(child):
                return True
        return False

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _contains_sql_literal(node)
    if isinstance(node, ast.JoinedStr):
        return _contains_sql_literal(node)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _contains_sql_literal(node.func.value)
    return False


def scan_python_ast(code: str, file_path: Optional[str] = None) -> list[Finding]:
    """
    AST-based Python SAST to distinguish real executable calls/expressions
    from regex definitions, docstrings, comments, and inert string literals.
    Falls back to scan_patterns() if the snippet has a SyntaxError.
    """
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return scan_patterns(code, language="python", file_path=file_path)

    lines = code.splitlines()
    findings: list[Finding] = []

    def _evidence_at(lineno: int) -> Optional[str]:
        if 1 <= lineno <= len(lines):
            safe, _ = redact_secrets(lines[lineno - 1].strip())
            return safe[:240]
        return None

    def _add(
        lineno: int,
        end_lineno: Optional[int],
        category: str,
        severity: Severity,
        title: str,
        description: str,
        remediation: str,
        cwe_id: str,
    ) -> None:
        end_ln = end_lineno or lineno
        lr = f"{lineno}-{end_ln}" if end_ln != lineno else str(lineno)
        findings.append(
            Finding(
                category=category,
                severity=severity,
                title=title,
                description=description,
                file_path=file_path,
                line_start=lineno,
                line_end=end_ln,
                line_range=lr,
                evidence=_evidence_at(lineno),
                remediation=remediation,
                scanner_source="pattern_sast",
                scanner_sources=["pattern_sast"],
                cwe_id=cwe_id,
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node.func)
            lineno = getattr(node, "lineno", 1)
            end_lineno = getattr(node, "end_lineno", lineno)

            # Eval / Exec
            if name in {"eval", "exec"}:
                _add(
                    lineno, end_lineno,
                    "command_execution", Severity.HIGH,
                    "Dynamic code execution via eval/exec",
                    "Dynamic evaluation of strings with eval() or exec() can lead to arbitrary code execution. (AST-EVAL-EXEC)",
                    "Avoid eval/exec on untrusted data; use ast.literal_eval or explicit dispatch tables.",
                    "CWE-95",
                )

            # OS command execution
            elif name in {"os.system", "os.popen", "commands.getoutput"} or (
                name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"}
                and any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
            ):
                _add(
                    lineno, end_lineno,
                    "command_execution", Severity.HIGH,
                    "Unsafe OS command execution",
                    "Executing shell commands via os.system or subprocess with shell=True can allow command injection. (AST-CMD-SHELL)",
                    "Use subprocess.run([...], shell=False) with an argument list and validate all inputs.",
                    "CWE-78",
                )

            # Unsafe deserialization
            elif name in {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "marshal.load", "marshal.loads", "shelve.open"} or (
                name == "yaml.load"
                and not any(
                    kw.arg == "Loader" and "SafeLoader" in _call_name(kw.value)
                    for kw in node.keywords
                )
            ):
                _add(
                    lineno, end_lineno,
                    "unsafe_deserialization", Severity.HIGH,
                    "Unsafe deserialization",
                    "Deserializing untrusted data with pickle, marshal, or yaml.load without SafeLoader can execute arbitrary code. (AST-DESER)",
                    "Use JSON, yaml.safe_load(), or signed/validated schemas instead of unsafe object deserialization.",
                    "CWE-502",
                )

            # Disabled TLS verification
            elif name == "ssl._create_unverified_context" or any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            ):
                _add(
                    lineno, end_lineno,
                    "insecure_pattern", Severity.HIGH,
                    "TLS certificate verification disabled",
                    "Disabling SSL/TLS certificate validation (verify=False) exposes traffic to man-in-the-middle attacks. (AST-TLS-NOVERIFY)",
                    "Keep TLS certificate verification enabled (verify=True) and configure trusted CA bundles if needed.",
                    "CWE-295",
                )

            # Weak hashes
            elif name in {"hashlib.md5", "hashlib.sha1"}:
                _add(
                    lineno, end_lineno,
                    "insecure_pattern", Severity.MEDIUM,
                    "Weak cryptographic hash algorithm (MD5/SHA-1)",
                    "MD5 and SHA-1 are cryptographically broken and unsuitable for passwords or integrity checks. (AST-WEAK-HASH)",
                    "Use Argon2, bcrypt, or scrypt for passwords, and SHA-256 or SHA-3 for general hashing.",
                    "CWE-327",
                )

            # Insecure tempfile.mktemp
            elif name == "tempfile.mktemp":
                _add(
                    lineno, end_lineno,
                    "insecure_pattern", Severity.MEDIUM,
                    "Insecure temporary file creation (mktemp)",
                    "tempfile.mktemp() is vulnerable to race conditions (TOCTOU). (AST-TEMPFILE-MKTEMP)",
                    "Use tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().",
                    "CWE-377",
                )

            # Debug=True in app.run
            elif name.endswith(".run") and any(
                kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                _add(
                    lineno, end_lineno,
                    "code_quality", Severity.MEDIUM,
                    "Debug mode enabled",
                    "Running web frameworks with debug=True in production can expose interactive debuggers. (AST-DEBUG-TRUE)",
                    "Control debug mode via environment variables and disable it in production.",
                    "CWE-489",
                )

            # SQL injection in execute/executemany/raw
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"execute", "executemany", "raw"}
                and node.args
                and _is_sql_string_expr(node.args[0])
            ):
                _add(
                    lineno, end_lineno,
                    "sql_injection", Severity.HIGH,
                    "Potential SQL injection via dynamic query construction",
                    "SQL statement is constructed with string concatenation, interpolation, or .format() instead of parameterized queries. (AST-SQLI)",
                    "Use parameterized queries / prepared statements (e.g., cursor.execute('SELECT ... WHERE id = ?', (val,))).",
                    "CWE-89",
                )

        elif isinstance(node, ast.Assign):
            lineno = getattr(node, "lineno", 1)
            end_lineno = getattr(node, "end_lineno", lineno)
            if (
                any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in node.targets)
                and isinstance(node.value, ast.Constant)
                and node.value.value is True
            ):
                _add(
                    lineno, end_lineno,
                    "code_quality", Severity.MEDIUM,
                    "Debug mode enabled",
                    "DEBUG = True in production can expose stack traces and configuration. (AST-DEBUG-TRUE)",
                    "Control debug mode via environment variables and disable it in production.",
                    "CWE-489",
                )
            elif _is_sql_string_expr(node.value):
                _add(
                    lineno, end_lineno,
                    "sql_injection", Severity.HIGH,
                    "Potential SQL injection via dynamic query construction",
                    "SQL query string is constructed dynamically with concatenation or interpolation. (AST-SQLI)",
                    "Use parameterized queries / prepared statements instead of string concatenation.",
                    "CWE-89",
                )

    return findings


def scan_patterns(
    code: str,
    language: str,
    file_path: Optional[str] = None,
) -> list[Finding]:
    """Run deterministic multi-language pattern rules."""
    findings: list[Finding] = []
    lines = code.splitlines()
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        for rule in PATTERN_RULES:
            if rule.languages is not None and language not in rule.languages:
                continue
            if rule.pattern.search(line):
                safe_line, _ = redact_secrets(stripped)
                findings.append(
                    Finding(
                        category=rule.category,
                        severity=rule.severity,
                        title=rule.title,
                        description=f"{rule.description} ({rule.rule_id})",
                        file_path=file_path,
                        line_start=line_no,
                        line_end=line_no,
                        line_range=str(line_no),
                        evidence=safe_line[:240],
                        remediation=rule.remediation,
                        scanner_source="pattern_sast",
                        scanner_sources=["pattern_sast"],
                        cwe_id=rule.cwe_id,
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Bandit Python SAST
# ---------------------------------------------------------------------------

BANDIT_CATEGORY_MAP: dict[str, tuple[str, Optional[Severity], str]] = {
    "B608": ("sql_injection", Severity.HIGH, "Use parameterized SQL queries instead of string formatting."),
    "B602": ("command_execution", Severity.HIGH, "Avoid shell=True in subprocess calls; pass an argument list."),
    "B605": ("command_execution", Severity.HIGH, "Avoid os.system/os.popen; use subprocess.run with shell=False."),
    "B607": ("command_execution", Severity.MEDIUM, "Use full executable paths or validated commands."),
    "B102": ("command_execution", Severity.HIGH, "Avoid exec() on untrusted input."),
    "B307": ("command_execution", Severity.HIGH, "Avoid eval(); use ast.literal_eval for data parsing."),
    "B301": ("unsafe_deserialization", Severity.HIGH, "Avoid pickle on untrusted data; use JSON or safe formats."),
    "B403": ("unsafe_deserialization", Severity.LOW, "Avoid importing pickle for untrusted data."),
    "B506": ("unsafe_deserialization", Severity.HIGH, "Use yaml.safe_load() instead of yaml.load()."),
    "B105": ("hardcoded_secret", Severity.HIGH, "Move hardcoded password strings to environment variables."),
    "B106": ("hardcoded_secret", Severity.HIGH, "Move hardcoded password arguments to environment variables."),
    "B107": ("hardcoded_secret", Severity.HIGH, "Move hardcoded default passwords to environment variables."),
    "B501": ("insecure_pattern", Severity.HIGH, "Do not disable TLS certificate verification (verify=False)."),
    "B303": ("insecure_pattern", Severity.MEDIUM, "Replace MD5/SHA1 with SHA-256 or a password hashing algorithm."),
    "B324": ("insecure_pattern", Severity.MEDIUM, "Replace MD5/SHA1 with SHA-256 or a password hashing algorithm."),
    "B104": ("insecure_pattern", Severity.LOW, "Binding to 0.0.0.0 exposes the service on all interfaces; verify intent."),
}

BANDIT_SEVERITY_MAP: dict[str, Severity] = {
    "LOW": Severity.LOW,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
}


def scan_with_bandit(code: str, file_path: Optional[str] = None) -> list[Finding]:
    """Run Bandit SAST on Python source in an isolated temp file without executing code."""
    findings: list[Finding] = []
    with tempfile.TemporaryDirectory(prefix="codeguard_bandit_") as tmp_dir:
        target = os.path.join(tmp_dir, "snippet.py")
        with open(target, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(code)

        try:
            proc = subprocess.run(
                [sys.executable, "-m", "bandit", "-f", "json", "-q", target],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            return findings

        raw_out = (proc.stdout or "").strip()
        if not raw_out:
            return findings

        try:
            data = json.loads(raw_out)
        except json.JSONDecodeError:
            return findings

        for item in data.get("results", []):
            test_id = item.get("test_id", "")
            if test_id == "B101" and _is_test_file(file_path):
                continue
            bandit_sev = BANDIT_SEVERITY_MAP.get(
                str(item.get("issue_severity", "LOW")).upper(), Severity.LOW
            )
            cat, override_sev, remediation = BANDIT_CATEGORY_MAP.get(
                test_id,
                ("insecure_pattern", None, "Review and remediate the flagged Python security pattern."),
            )
            sev = override_sev or bandit_sev
            line_no = item.get("line_number")
            line_range_list = item.get("line_range") or ([line_no] if line_no else [])
            line_start = min(line_range_list) if line_range_list else line_no
            line_end = max(line_range_list) if line_range_list else line_no
            line_range = (
                f"{line_start}-{line_end}"
                if line_start and line_end and line_start != line_end
                else (str(line_start) if line_start else None)
            )
            cwe_obj = item.get("issue_cwe") or {}
            cwe_id = f"CWE-{cwe_obj['id']}" if cwe_obj.get("id") else None
            snippet = (item.get("code") or "").strip().splitlines()[0] if item.get("code") else None
            if snippet:
                snippet, _ = redact_secrets(snippet)

            findings.append(
                Finding(
                    category=cat,
                    severity=sev,
                    title=f"{item.get('test_name', 'Bandit finding')} ({test_id})",
                    description=item.get("issue_text", "Security issue detected by Bandit."),
                    file_path=file_path,
                    line_start=line_start,
                    line_end=line_end,
                    line_range=line_range,
                    evidence=snippet[:240] if snippet else None,
                    remediation=remediation,
                    scanner_source="bandit",
                    scanner_sources=["bandit"],
                    cwe_id=cwe_id,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Unified Deterministic Entrypoint & Deduplication
# ---------------------------------------------------------------------------

def run_deterministic_scans(
    code: str,
    file_path: Optional[str] = None,
    explicit_language: Optional[str] = None,
) -> tuple[list[Finding], list[str], str]:
    """Run all applicable deterministic scanners and return (findings, scanners_run, language)."""
    language = detect_language(code, file_path=file_path, explicit_language=explicit_language)
    scanners_run = ["secret_scanner", "pattern_sast"]
    findings: list[Finding] = []

    findings.extend(scan_secrets(code, file_path=file_path))
    if language == "python":
        findings.extend(scan_python_ast(code, file_path=file_path))
    else:
        findings.extend(scan_patterns(code, language=language, file_path=file_path))

    if language == "python":
        scanners_run.append("bandit")
        findings.extend(scan_with_bandit(code, file_path=file_path))

    return deduplicate_findings(findings), scanners_run, language


def compute_finding_fingerprint(finding: Finding) -> str:
    """Compute a deterministic 16-char hex fingerprint bound to file, rule, line, and content."""
    norm_evidence = " ".join((finding.evidence or "").split())
    raw = "|".join([
        finding.file_path or "",
        finding.category,
        finding.cwe_id or "",
        str(finding.line_start or 0),
        finding.title,
        norm_evidence,
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """
    Deduplicate overlapping findings on the same file, category, and nearby lines
    while preserving all contributing scanner sources and the highest severity.
    """
    merged: list[Finding] = []
    for item in findings:
        matched: Optional[Finding] = None
        for existing in merged:
            same_file = (existing.file_path or "") == (item.file_path or "")
            same_cat = existing.category == item.category
            if not (same_file and same_cat):
                continue
            l1 = existing.line_start or 0
            l2 = item.line_start or 0
            same_scanner = item.scanner_source in (existing.scanner_sources or [existing.scanner_source])
            if l1 == l2 or (not same_scanner and (l1 == 0 or l2 == 0 or abs(l1 - l2) <= 1)):
                matched = existing
                break

        if matched is None:
            sources = list(dict.fromkeys(item.scanner_sources or [item.scanner_source]))
            item.scanner_sources = sources
            item.scanner_source = "+".join(sources)
            merged.append(item)
        else:
            sources = list(
                dict.fromkeys(
                    (matched.scanner_sources or [matched.scanner_source])
                    + (item.scanner_sources or [item.scanner_source])
                )
            )
            matched.scanner_sources = sources
            matched.scanner_source = "+".join(sources)
            if SEVERITY_RANK[item.severity] > SEVERITY_RANK[matched.severity]:
                matched.severity = item.severity
                matched.title = item.title
                matched.description = item.description
                matched.remediation = item.remediation
            if not matched.cwe_id and item.cwe_id:
                matched.cwe_id = item.cwe_id
            if not matched.evidence and item.evidence:
                matched.evidence = item.evidence

    for f in merged:
        f.fingerprint = compute_finding_fingerprint(f)

    merged.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file_path or "", f.line_start or 0))
    return merged
