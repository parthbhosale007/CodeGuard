"""Strict Pydantic schemas for CodeGuard analysis, repository scans, and CLI/CI contracts."""

from __future__ import annotations

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    CLEAN = "clean"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CLEAN: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def max_severity(severities: list[Severity]) -> Severity:
    if not severities:
        return Severity.CLEAN
    return max(severities, key=lambda s: SEVERITY_RANK[s])


class AnalysisStatus(str, Enum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ScanMode(str, Enum):
    HYBRID = "hybrid"
    DETERMINISTIC = "deterministic"
    AI = "ai"


class Finding(BaseModel):
    category: str = Field(..., min_length=1, max_length=80)
    severity: Severity
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1, max_length=2000)
    file_path: Optional[str] = Field(default=None, max_length=500)
    line_start: Optional[int] = Field(default=None, ge=1)
    line_end: Optional[int] = Field(default=None, ge=1)
    line_range: Optional[str] = Field(default=None, max_length=40)
    evidence: Optional[str] = Field(default=None, max_length=500)
    remediation: str = Field(..., min_length=1, max_length=2000)
    scanner_source: str = Field(..., min_length=1, max_length=120)
    scanner_sources: list[str] = Field(default_factory=list)
    cwe_id: Optional[str] = Field(default=None, max_length=32)
    fingerprint: Optional[str] = Field(default=None, max_length=32)
    suppressed: bool = Field(default=False)
    suppression_justification: Optional[str] = Field(default=None, max_length=500)


class CodeRequest(BaseModel):
    code: str = Field(..., min_length=1, description="Source code to analyze")
    language: Optional[str] = Field(default=None, max_length=40)
    file_path: Optional[str] = Field(default=None, max_length=300)
    mode: ScanMode = Field(default=ScanMode.HYBRID)
    allow_partial: bool = Field(
        default=False,
        description="If True, return partial deterministic results when AI provider fails instead of HTTP 502/504.",
    )

    @field_validator("code")
    @classmethod
    def code_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Source code cannot be empty or whitespace-only.")
        return value


class AnalysisResponse(BaseModel):
    status: AnalysisStatus
    severity: Severity
    language: Optional[str] = None
    findings: list[Finding] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    security: list[str] = Field(default_factory=list)
    suggestions: list[str] = Field(default_factory=list)
    summary: str = ""
    ai_used: bool = False
    scanners_run: list[str] = Field(default_factory=list)
    redactions_applied: int = 0
    duration_ms: int = 0
    error: Optional[str] = None


class ErrorResponse(BaseModel):
    status: AnalysisStatus = AnalysisStatus.FAILED
    error: str
    detail: Optional[str] = None
    error_code: str = "analysis_failed"


class RepoRequest(BaseModel):
    repo_url: str = Field(..., min_length=3, max_length=300)
    branch: Optional[str] = Field(default=None, max_length=120)
    mode: ScanMode = Field(default=ScanMode.HYBRID)


class RepoJobCreated(BaseModel):
    job_id: str
    status: str
    poll_url: str


class RepoCoverageStats(BaseModel):
    files_discovered: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    skip_reasons: dict[str, int] = Field(default_factory=dict)
    deterministic_files_scanned: int = 0
    ai_files_scanned: int = 0
    limits_reached: list[str] = Field(default_factory=list)
    archive_bytes: int = 0
    extracted_bytes: int = 0


class RepoScanReport(BaseModel):
    job_id: str
    status: AnalysisStatus
    progress_percent: int = Field(default=0, ge=0, le=100)
    progress_stage: str = "queued"
    repository: str
    owner: str
    repo: str
    branch: Optional[str] = None
    commit_sha: Optional[str] = None
    severity: Severity = Severity.CLEAN
    findings: list[Finding] = Field(default_factory=list)
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    findings_by_file: dict[str, list[Finding]] = Field(default_factory=dict)
    coverage: RepoCoverageStats = Field(default_factory=RepoCoverageStats)
    scanners_run: list[str] = Field(default_factory=list)
    ai_used: bool = False
    redactions_applied: int = 0
    duration_ms: int = 0
    summary: str = ""
    error: Optional[str] = None
    markdown_report: Optional[str] = None
