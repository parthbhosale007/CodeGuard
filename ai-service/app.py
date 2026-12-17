"""FastAPI application for CodeGuard code review and repository security scanning."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from config import settings
from repo_scanner import RepoValidationError, get_repo_job, start_repo_scan_job
from reviewer import ReviewerError, analyze_code
from schemas import (
    AnalysisResponse,
    AnalysisStatus,
    CodeRequest,
    ErrorResponse,
    RepoJobCreated,
    RepoRequest,
    RepoScanReport,
)


# ---------------------------------------------------------------------------
# Rate Limiting & Concurrency Controls
# ---------------------------------------------------------------------------

class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                return False
            dq.append(now)
            return True


rate_limiter = SlidingWindowRateLimiter(
    max_requests=settings.rate_limit_requests,
    window_seconds=settings.rate_limit_window_seconds,
)
_REVIEW_SEMAPHORE = threading.Semaphore(settings.max_concurrent_reviews)


def _enforce_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    if not rate_limiter.allow(client_ip):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please wait before submitting more requests.",
        )


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="CodeGuard API",
    version=settings.app_version,
    description="AI-assisted code security, repository analysis, and commit gatekeeper API.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.exception_handler(ReviewerError)
async def reviewer_error_handler(_request: Request, exc: ReviewerError) -> JSONResponse:
    payload = ErrorResponse(
        status=AnalysisStatus.FAILED,
        error=str(exc),
        detail=str(exc),
        error_code=exc.error_code,
    )
    return JSONResponse(status_code=exc.status_code, content=payload.model_dump())


@app.exception_handler(HTTPException)
async def http_error_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    payload = ErrorResponse(
        status=AnalysisStatus.FAILED,
        error=str(exc.detail),
        detail=str(exc.detail),
        error_code=f"http_{exc.status_code}",
    )
    return JSONResponse(status_code=exc.status_code, content=payload.model_dump())


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/")
@app.get("/health")
def health() -> dict[str, object]:
    return {
        "message": "CodeGuard API Running",
        "version": settings.app_version,
        "ai_configured": bool(settings.groq_api_key),
        "limits": {
            "max_code_chars": settings.max_code_chars,
            "repo_max_archive_bytes": settings.repo_max_archive_bytes,
            "repo_max_files_scanned": settings.repo_max_files_scanned,
            "repo_max_ai_files": settings.repo_max_ai_files,
        },
    }


@app.post("/review", response_model=AnalysisResponse)
def review_code(req: CodeRequest, request: Request) -> AnalysisResponse:
    _enforce_rate_limit(request)

    if len(req.code) > settings.max_code_chars:
        raise HTTPException(
            status_code=413,
            detail=f"Submitted code exceeds maximum length ({settings.max_code_chars} characters).",
        )

    acquired = _REVIEW_SEMAPHORE.acquire(timeout=5.0)
    if not acquired:
        raise HTTPException(
            status_code=503,
            detail="Server is currently busy processing other reviews. Please retry shortly.",
        )

    try:
        return analyze_code(
            code=req.code,
            language=req.language,
            file_path=req.file_path,
            mode=req.mode,
            allow_partial=req.allow_partial,
        )
    finally:
        _REVIEW_SEMAPHORE.release()


@app.post("/review-repo", response_model=RepoJobCreated, status_code=202)
def create_repo_review(req: RepoRequest, request: Request) -> RepoJobCreated:
    _enforce_rate_limit(request)
    try:
        job = start_repo_scan_job(
            repo_url=req.repo_url,
            branch=req.branch,
            mode=req.mode,
        )
    except RepoValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return RepoJobCreated(
        job_id=job.job_id,
        status=job.progress_stage,
        poll_url=f"/review-repo/{job.job_id}",
    )


@app.get("/review-repo/{job_id}", response_model=RepoScanReport)
def poll_repo_review(job_id: str) -> RepoScanReport:
    job = get_repo_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Repository scan job '{job_id}' not found.")
    return job


@app.get("/review-repo/{job_id}/export")
def export_repo_review(
    job_id: str,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
):
    job = get_repo_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Repository scan job '{job_id}' not found.")

    filename_base = f"codeguard-{job.owner}-{job.repo}-{job.job_id}"
    if format == "markdown":
        md = job.markdown_report or job.summary or "No report generated."
        return PlainTextResponse(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename_base}.md"'},
        )

    return JSONResponse(
        content=job.model_dump(mode="json"),
        headers={"Content-Disposition": f'attachment; filename="{filename_base}.json"'},
    )
