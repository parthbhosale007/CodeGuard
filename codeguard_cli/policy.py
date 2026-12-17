"""Shared enforcement policy evaluation for CodeGuard CLI and CI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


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
