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
