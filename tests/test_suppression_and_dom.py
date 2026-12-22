"""Targeted regression tests for narrow fingerprint suppressions, DOM XSS, and demo fixtures."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
AI_SERVICE = ROOT / "ai-service"
if str(AI_SERVICE) not in sys.path:
    sys.path.insert(0, str(AI_SERVICE))

import app as fastapi_app  # noqa: E402
from codeguard_cli.policy import apply_suppressions, evaluate_policy  # noqa: E402
from schemas import Severity  # noqa: E402
from scanners import run_deterministic_scans  # noqa: E402

client = TestClient(fastapi_app.app)


def test_frontend_executable_js_has_no_innerhtml_sinks():
    for fname in ("index.html", "repo.html", "gatekeeper.html"):
        text = (ROOT / "frontend" / fname).read_text(encoding="utf-8")
        assert ".innerHTML" not in text, f"Unexpected .innerHTML sink found in frontend/{fname}"


def test_demo_fixtures_still_detected_when_analyzed_via_api():
    examples = json.loads((ROOT / "frontend" / "fixtures" / "examples.json").read_text(encoding="utf-8"))

    for key, expected_sev in [("python_vuln", "high"), ("js_vuln", "high"), ("secrets", "critical")]:
        res = client.post(
            "/review",
            json={"code": examples[key]["code"], "language": examples[key]["lang"], "mode": "deterministic"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "completed"
        assert body["severity"] == expected_sev
        assert len(body["findings"]) >= 1

    safe_res = client.post(
        "/review",
        json={"code": examples["python_safe"]["code"], "language": "python", "mode": "deterministic"},
    )
    assert safe_res.status_code == 200
    assert safe_res.json()["severity"] == "clean"


def test_genuine_dom_xss_still_detected():
    js_xss = 'function show(u) { document.getElementById("out").innerHTML = u; }\n'
    findings, _, lang = run_deterministic_scans(js_xss, file_path="app.js")
    assert lang == "javascript"
    assert any(f.cwe_id == "CWE-79" and f.severity == Severity.MEDIUM for f in findings)


def test_narrow_suppression_requires_exact_file_fingerprint_and_justification():
    code = 'AWS_ACCESS_KEY = "AKIA1234567890ABCDEF"\n'
    findings, _, _ = run_deterministic_scans(code, file_path="src/app.py")
    assert len(findings) == 1
    fp = findings[0].fingerprint
    assert fp

    # 1. Arbitrary comment or missing justification or wrong file/fingerprint must NOT suppress
    bad_rules = [
        {"file_path": "other/app.py", "fingerprint": fp, "justification": "wrong file"},
        {"file_path": "src/app.py", "fingerprint": "0000000000000000", "justification": "wrong fp"},
        {"file_path": "src/app.py", "fingerprint": fp, "justification": "   "},  # blank justification
    ]
    active, suppressed = apply_suppressions(findings, bad_rules)
    assert len(active) == 1
    assert len(suppressed) == 0
    assert evaluate_policy("critical", "completed").exit_code == 1

    # 2. Exact match with justification suppresses and retains visibility
    good_rule = [{"file_path": "src/app.py", "fingerprint": fp, "justification": "Reviewed synthetic test"}]
    active2, suppressed2 = apply_suppressions(findings, good_rule)
    assert len(active2) == 0
    assert len(suppressed2) == 1
    assert suppressed2[0].suppressed is True
    assert suppressed2[0].suppression_justification == "Reviewed synthetic test"


def test_arbitrary_inline_comments_cannot_suppress_findings():
    code = (
        "# codeguard: ignore\n"
        "# suppress: CWE-89\n"
        'query = "SELECT * FROM users WHERE name = \'" + user + "\'"\n'
    )
    findings, _, _ = run_deterministic_scans(code, file_path="app.py")
    assert any(f.category == "sql_injection" for f in findings)


def test_ast_detects_executable_eval_exec_deser_tls_and_ignores_regex_rules():
    # Executable eval/exec, unsafe deserialization, and disabled TLS must be detected
    vuln_py = (
        "import pickle, yaml, requests\n"
        "def bad(x, data):\n"
        "    eval(x)\n"
        "    pickle.loads(data)\n"
        "    yaml.load(data)\n"
        "    requests.get('https://example.com', verify=False)\n"
    )
    findings, _, _ = run_deterministic_scans(vuln_py, file_path="app/handler.py")
    cats = {f.category for f in findings}
    assert "command_execution" in cats
    assert "unsafe_deserialization" in cats
    assert any(f.cwe_id == "CWE-295" for f in findings)

    # Regex/description strings about eval()/exec()/verify=False must NOT trigger false positives
    rule_def_py = (
        'RULE_DESC = "Avoid eval(), exec(), yaml.load(), and verify=False in production."\n'
        'PATTERN = r"\\b(?:eval|exec)\\s*\\("\n'
    )
    rule_findings, _, _ = run_deterministic_scans(rule_def_py, file_path="app/rules.py")
    assert rule_findings == []


def test_secrets_detected_in_comments_and_strings():
    code = '# Temporary debug key: AKIA1234567890ABCDEF\nTOKEN = "ghp_1234567890abcdef1234567890abcdef1234"\n'
    findings, _, _ = run_deterministic_scans(code, file_path="app/cfg.py")
    assert len(findings) == 2
    assert all(f.category == "hardcoded_secret" and f.severity == Severity.CRITICAL for f in findings)


def test_modified_fixture_content_invalidates_suppression():
    orig = 'AWS_ACCESS_KEY = "AKIA1234567890ABCDEF"\n'
    modified = 'AWS_ACCESS_KEY = "AKIA9999999999ZZZZZZ"\n'
    f1, _, _ = run_deterministic_scans(orig, file_path="fixtures/demo.py")
    f2, _, _ = run_deterministic_scans(modified, file_path="fixtures/demo.py")
    assert f1[0].fingerprint == f2[0].fingerprint  # Both redact secret to [REDACTED_SECRET]

    # Modifying SQLi or eval content changes the redacted evidence and invalidates the fingerprint
    sqli1 = 'q = "SELECT * FROM users WHERE name = \'" + u + "\'"\n'
    sqli2 = 'q = "SELECT * FROM accounts WHERE email = \'" + email + "\'"\n'
    s1, _, _ = run_deterministic_scans(sqli1, file_path="fixtures/demo.py")
    s2, _, _ = run_deterministic_scans(sqli2, file_path="fixtures/demo.py")
    assert s1[0].fingerprint != s2[0].fingerprint
    active, suppressed = apply_suppressions(
        s2, [{"file_path": "fixtures/demo.py", "fingerprint": s1[0].fingerprint, "justification": "old"}]
    )
    assert len(active) == 1 and len(suppressed) == 0
