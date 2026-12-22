"""Shared enforcement policy evaluation for CodeGuard CLI and CI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable


SEVERITY_ORDER: dict[str, int] = {
    "clean": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    exit_code: int
    action: str  # "allow", "allow_with_warnings", "block"
    reason: str


def apply_suppressions(
    findings: list[Any],
    suppressions: list[dict[str, Any]],
) -> tuple[list[Any], list[Any]]:
    """
    Apply narrow, repository-controlled suppressions matched by BOTH exact file_path
    and exact finding fingerprint (plus optional category/cwe_id) with non-empty justification.
    Suppressed findings are retained in a separate list so they remain visible in reports.
    """
    valid_rules: list[dict[str, str]] = []
    for entry in suppressions or []:
        if not isinstance(entry, dict):
            continue
        fp = str(entry.get("file_path") or "").strip()
        fprint = str(entry.get("fingerprint") or "").strip()
        just = str(entry.get("justification") or "").strip()
        if not fp or not fprint or not just:
            continue
        valid_rules.append({
            "file_path": fp,
            "fingerprint": fprint,
            "category": str(entry.get("category") or "").strip(),
            "cwe_id": str(entry.get("cwe_id") or "").strip(),
            "justification": just,
        })

    active: list[Any] = []
    suppressed: list[Any] = []
    for f in findings:
        matched_rule = None
        for rule in valid_rules:
            if (f.file_path or "") != rule["file_path"]:
                continue
            if (f.fingerprint or "") != rule["fingerprint"]:
                continue
            if rule["category"] and f.category != rule["category"]:
                continue
            if rule["cwe_id"] and (f.cwe_id or "") != rule["cwe_id"]:
                continue
            matched_rule = rule
            break

        if matched_rule:
            f.suppressed = True
            f.suppression_justification = matched_rule["justification"]
            suppressed.append(f)
        else:
            active.append(f)

    return active, suppressed


def evaluate_policy(
    severity: str,
    status: str = "completed",
    block_on: Iterable[str] = ("critical", "high"),
    warn_on: Iterable[str] = ("medium", "low"),
    fail_closed: bool = True,
) -> PolicyDecision:
    """
    Evaluate CodeGuard enforcement policy:
    - failed required analysis -> block (if fail_closed)
    - critical / high -> block
    - medium / low -> allow with warnings
    - clean -> allow
    """
    norm_status = (status or "completed").strip().lower()
    norm_sev = (severity or "clean").strip().lower()
    block_set = {s.strip().lower() for s in block_on}
    warn_set = {s.strip().lower() for s in warn_on}

    if norm_status == "failed" and fail_closed:
        return PolicyDecision(
            allowed=False,
            exit_code=1,
            action="block",
            reason="Required CodeGuard analysis failed (fail-closed policy).",
        )

    if norm_sev in block_set:
        return PolicyDecision(
            allowed=False,
            exit_code=1,
            action="block",
            reason=f"Blocked by policy: severity '{norm_sev}' meets/exceeds block threshold.",
        )

    if norm_sev in warn_set:
        return PolicyDecision(
            allowed=True,
            exit_code=0,
            action="allow_with_warnings",
            reason=f"Allowed with warnings: severity '{norm_sev}' findings detected.",
        )

    return PolicyDecision(
        allowed=True,
        exit_code=0,
        action="allow",
        reason="No blocking or warning findings detected.",
    )
