"""Safe GitHub repository archive retrieval, extraction, and bounded hybrid scanning."""

from __future__ import annotations

import io
import os
import posixpath
import re
import tarfile
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlparse

import requests

from config import settings
from reviewer import ReviewerError, call_llm_review
from schemas import (
    AnalysisStatus,
    Finding,
    RepoCoverageStats,
    RepoScanReport,
    SEVERITY_RANK,
    ScanMode,
    Severity,
    max_severity,
)
from scanners import deduplicate_findings, redact_secrets, run_deterministic_scans


OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")

SUPPORTED_EXTENSIONS: set[str] = {
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".java", ".go", ".php", ".rb", ".c", ".h", ".cpp", ".cc", ".hpp",
    ".cs", ".rs", ".sh", ".bash", ".sql", ".yaml", ".yml", ".json",
    ".html", ".env",
}

SKIP_DIRS: set[str] = {
    "node_modules", ".git", "dist", "build", "__pycache__", ".venv", "venv",
    "vendor", "target", ".next", ".nuxt", "coverage", ".pytest_cache",
    ".mypy_cache", "out", "bin", "obj",
}

GENERATED_SUFFIXES: tuple[str, ...] = (
    ".min.js", ".min.css", ".bundle.js", ".map", ".lock", "-lock.json",
)

PRIORITY_FILENAME_HINTS: tuple[str, ...] = (
    "auth", "login", "session", "token", "jwt", "db", "sql", "query",
    "admin", "api", "route", "controller", "app", "server", "main",
    "config", "settings", "upload", "exec", "shell", "crypto", "secret",
)


class RepoValidationError(ValueError):
    pass


class UnsafeArchiveError(ValueError):
    pass


class RepoFetchError(RuntimeError):
    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_github_url(url: str) -> tuple[str, str]:
    """Validate and extract (owner, repo) from a public GitHub URL or 'owner/repo'."""
    raw = (url or "").strip()
    if not raw:
        raise RepoValidationError("Repository URL cannot be empty.")

    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        if parsed.scheme not in {"http", "https"} or parsed.netloc.lower() not in {
            "github.com", "www.github.com"
        }:
            raise RepoValidationError("Only public github.com repository URLs are supported.")
        path = parsed.path.strip("/")
    elif raw.lower().startswith("github.com/"):
        path = raw[len("github.com/"):].strip("/")
    else:
        path = raw.strip("/")

    parts = [p for p in path.split("/") if p]
    if len(parts) < 2:
        raise RepoValidationError("Repository URL must include owner and repository name.")

    owner = parts[0]
    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]

    if not OWNER_REPO_RE.match(owner) or not OWNER_REPO_RE.match(repo):
        raise RepoValidationError(f"Invalid GitHub owner or repository name: {owner}/{repo}")

    return owner, repo


def _github_headers() -> dict[str, str]:
    headers = {
        "User-Agent": "CodeGuard-Scanner/1.0",
        "Accept": "application/vnd.github.v3+json",
    }
    if settings.github_token:
        headers["Authorization"] = f"token {settings.github_token}"
    return headers


def _resolve_ref_via_git_http(
    owner: str, repo: str, requested_branch: Optional[str] = None
) -> tuple[str, str]:
    """Fallback: resolve (branch, commit_sha) via Git smart-HTTP info/refs (no REST API rate limit)."""
    info_url = f"https://github.com/{owner}/{repo}.git/info/refs?service=git-upload-pack"
    try:
        res = requests.get(info_url, headers={"User-Agent": "git/2.40"}, timeout=10)
    except requests.RequestException as exc:
        raise RepoFetchError(f"Failed to contact GitHub: {exc}", status_code=502) from exc

    if res.status_code in (401, 403, 404):
        raise RepoFetchError(
            f"Repository '{owner}/{repo}' was not found or is private (private repos are not supported).",
            status_code=404,
        )
    if res.status_code != 200:
        raise RepoFetchError(f"GitHub returned HTTP {res.status_code}.", status_code=502)

    body = res.text
    default_branch = "main"
    symref_match = re.search(r"symref=HEAD:refs/heads/([^\s\x00]+)", body)
    if symref_match:
        default_branch = symref_match.group(1)

    target_branch = (requested_branch or default_branch).strip()
    ref_match = re.search(
        rf"([0-9a-f]{{40}})\s+refs/heads/{re.escape(target_branch)}(?:\x00|\n|\r|$)",
        body,
    )
    if not ref_match:
        raise RepoFetchError(f"Branch '{target_branch}' not found in '{owner}/{repo}'.", status_code=404)

    return target_branch, ref_match.group(1)


def resolve_repo_ref(owner: str, repo: str, requested_branch: Optional[str] = None) -> tuple[str, str]:
    """Resolve (branch, commit_sha) for a public GitHub repository."""
    headers = _github_headers()
    repo_url = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        res = requests.get(repo_url, headers=headers, timeout=10)
    except requests.RequestException:
        return _resolve_ref_via_git_http(owner, repo, requested_branch)

    if res.status_code == 404:
        raise RepoFetchError(
            f"Repository '{owner}/{repo}' was not found or is private (private repos are not supported).",
            status_code=404,
        )
    if res.status_code in (401, 403, 429) or res.status_code != 200:
        return _resolve_ref_via_git_http(owner, repo, requested_branch)

    repo_meta = res.json()
    if repo_meta.get("private"):
        raise RepoFetchError("Private repositories are outside this release scope.", status_code=403)

    branch = (requested_branch or repo_meta.get("default_branch") or "main").strip()
    commit_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{branch}"
    try:
        c_res = requests.get(commit_url, headers=headers, timeout=10)
    except requests.RequestException:
        return _resolve_ref_via_git_http(owner, repo, branch)

    if c_res.status_code == 404:
        raise RepoFetchError(f"Branch '{branch}' not found in '{owner}/{repo}'.", status_code=404)
    if c_res.status_code != 200:
        return _resolve_ref_via_git_http(owner, repo, branch)

    commit_sha = c_res.json().get("sha", "")
    if not commit_sha:
        return _resolve_ref_via_git_http(owner, repo, branch)

    return branch, commit_sha


def download_repo_archive(owner: str, repo: str, commit_sha: str) -> bytes:
    """Download a repository tar.gz archive with strict size and timeout bounds."""
    tarball_url = f"https://codeload.github.com/{owner}/{repo}/tar.gz/{commit_sha}"
    headers = {"User-Agent": "CodeGuard-Scanner/1.0"}

    try:
        with requests.get(
            tarball_url,
            headers=headers,
            stream=True,
            timeout=settings.repo_download_timeout_seconds,
        ) as res:
            if res.status_code == 404:
                raise RepoFetchError("Repository archive not found.", status_code=404)
            if res.status_code != 200:
                raise RepoFetchError(f"Archive download failed with HTTP {res.status_code}.", status_code=502)

            buf = io.BytesIO()
            total = 0
            for chunk in res.iter_content(chunk_size=64 * 1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total > settings.repo_max_archive_bytes:
                    raise RepoFetchError(
                        f"Repository archive exceeds maximum allowed size ({settings.repo_max_archive_bytes // (1024 * 1024)} MB).",
                        status_code=413,
                    )
                buf.write(chunk)
            return buf.getvalue()
    except requests.RequestException as exc:
        raise RepoFetchError(f"Archive download error: {exc}", status_code=502) from exc


def safe_extract_tar_bytes(
    archive_bytes: bytes,
    dest_dir: str,
    max_extracted_bytes: Optional[int] = None,
    max_file_bytes: Optional[int] = None,
) -> tuple[Path, int, dict[str, int]]:
    """
    Safely extract a tar.gz archive into dest_dir.
    Blocks path traversal, symlinks/hardlinks, special devices, and decompression bombs.
    Returns (repo_root_path, total_extracted_bytes, skip_reasons).
    """
    extracted_limit = max_extracted_bytes or settings.repo_max_extracted_bytes
    single_file_limit = max_file_bytes or settings.repo_max_file_bytes
    dest_root = Path(dest_dir).resolve()
    total_extracted = 0
    skip_reasons: dict[str, int] = {}

    def _bump(reason: str) -> None:
        skip_reasons[reason] = skip_reasons.get(reason, 0) + 1

    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                raw_name = member.name
                if "\x00" in raw_name:
                    raise UnsafeArchiveError(f"Null byte in archive path: {raw_name!r}")

                norm = posixpath.normpath(raw_name.replace("\\", "/"))
                if (
                    norm.startswith("/")
                    or norm == ".."
                    or norm.startswith("../")
                    or re.match(r"^[A-Za-z]:", norm)
                ):
                    raise UnsafeArchiveError(f"Unsafe archive path traversal detected: {raw_name!r}")

                # Block symlinks, hardlinks, FIFOs, device nodes
                if member.issym() or member.islnk():
                    raise UnsafeArchiveError(f"Unsafe link entry in archive: {raw_name!r}")
                if not (member.isdir() or member.isfile()):
                    _bump("unsupported_special_entry")
                    continue

                target_path = (dest_root / norm).resolve()
                try:
                    target_path.relative_to(dest_root)
                except ValueError as exc:
                    raise UnsafeArchiveError(f"Archive entry escapes target directory: {raw_name!r}") from exc

                if member.isdir():
                    target_path.mkdir(parents=True, exist_ok=True)
                    continue

                if member.size < 0:
                    raise UnsafeArchiveError(f"Negative file size in archive: {raw_name!r}")

                total_extracted += member.size
                if total_extracted > extracted_limit:
                    raise UnsafeArchiveError(
                        f"Extracted archive exceeds maximum allowed size ({extracted_limit // (1024 * 1024)} MB)."
                    )

                if member.size > single_file_limit:
                    _bump("file_too_large")
                    continue

                target_path.parent.mkdir(parents=True, exist_ok=True)
                src_file = tf.extractfile(member)
                if src_file is None:
                    continue
                with src_file, open(target_path, "wb") as out_fh:
                    written = 0
                    while True:
                        chunk = src_file.read(64 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > single_file_limit:
                            raise UnsafeArchiveError(f"Decompression size mismatch in {raw_name!r}")
                        out_fh.write(chunk)
    except tarfile.TarError as exc:
        raise UnsafeArchiveError(f"Corrupt or invalid tar archive: {exc}") from exc

    # GitHub tarballs wrap files in a single top-level directory <owner>-<repo>-<sha>
    entries = list(dest_root.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0], total_extracted, skip_reasons
    return dest_root, total_extracted, skip_reasons


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _priority_score(rel_path: str, det_count: int) -> tuple[int, int, str]:
    lower = rel_path.lower()
    hint_hits = sum(1 for hint in PRIORITY_FILENAME_HINTS if hint in lower)
    return (det_count, hint_hits, rel_path)


def format_markdown_report(report: RepoScanReport) -> str:
    lines = [
        f"# CodeGuard Repository Security Report",
        "",
        f"- **Repository:** `{report.repository}`",
        f"- **Branch:** `{report.branch or 'unknown'}`",
        f"- **Commit SHA:** `{report.commit_sha or 'unknown'}`",
        f"- **Status:** `{report.status.value}`",
        f"- **Overall Severity:** `{report.severity.value.upper()}`",
        f"- **Scan Duration:** `{report.duration_ms} ms`",
        "",
        "## Coverage",
        f"- Files discovered: **{report.coverage.files_discovered}**",
        f"- Files scanned (deterministic): **{report.coverage.deterministic_files_scanned}**",
        f"- Files scanned (AI): **{report.coverage.ai_files_scanned}**",
        f"- Files skipped: **{report.coverage.files_skipped}**",
    ]
    if report.coverage.limits_reached:
        lines.append(f"- Limits reached: `{', '.join(report.coverage.limits_reached)}`")
    if report.coverage.skip_reasons:
        reasons = ", ".join(f"{k}: {v}" for k, v in sorted(report.coverage.skip_reasons.items()))
        lines.append(f"- Skip reasons: {reasons}")

    lines.extend(["", "## Findings Summary"])
    if not report.findings:
        lines.append("No vulnerabilities or quality issues detected within scanned coverage.")
    else:
        for sev in ("critical", "high", "medium", "low"):
            cnt = report.findings_by_severity.get(sev, 0)
            if cnt:
                lines.append(f"- **{sev.upper()}**: {cnt}")
        lines.extend(["", "## Detailed Findings"])
        for idx, f in enumerate(report.findings, start=1):
            loc = f"{f.file_path}:{f.line_range}" if f.file_path and f.line_range else (f.file_path or "unknown")
            cwe = f" ({f.cwe_id})" if f.cwe_id else ""
            lines.append(f"### {idx}. [{f.severity.value.upper()}] {f.title}{cwe}")
            lines.append(f"- **Location:** `{loc}`")
            lines.append(f"- **Scanner:** `{f.scanner_source}`")
            lines.append(f"- **Description:** {f.description}")
            lines.append(f"- **Remediation:** {f.remediation}")
            lines.append("")
    return "\n".join(lines)


def scan_extracted_directory(
    root_dir: Path,
    owner: str,
    repo: str,
    branch: Optional[str],
    commit_sha: Optional[str],
    job_id: str,
    mode: ScanMode = ScanMode.HYBRID,
    archive_bytes_len: int = 0,
    extracted_bytes_len: int = 0,
    initial_skip_reasons: Optional[dict[str, int]] = None,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> RepoScanReport:
    """Scan an already-extracted, validated directory within strict time and file bounds."""
    start = time.perf_counter()
    coverage = RepoCoverageStats(
        archive_bytes=archive_bytes_len,
        extracted_bytes=extracted_bytes_len,
        skip_reasons=dict(initial_skip_reasons or {}),
    )

    def _skip(reason: str) -> None:
        coverage.files_skipped += 1
        coverage.skip_reasons[reason] = coverage.skip_reasons.get(reason, 0) + 1

    eligible_files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
        for fname in sorted(filenames):
            coverage.files_discovered += 1
            fpath = Path(dirpath) / fname
            rel_path = fpath.relative_to(root_dir).as_posix()
            lower_name = fname.lower()

            if lower_name.endswith(GENERATED_SUFFIXES):
                _skip("generated_or_lockfile")
                continue

            _, ext = os.path.splitext(lower_name)
            if ext not in SUPPORTED_EXTENSIONS and lower_name not in {"dockerfile"}:
                _skip("unsupported_extension")
                continue

            if len(eligible_files) >= settings.repo_max_files_scanned:
                if "max_files_scanned" not in coverage.limits_reached:
                    coverage.limits_reached.append("max_files_scanned")
                _skip("file_count_limit")
                continue

            eligible_files.append((rel_path, fpath))

    all_findings: list[Finding] = []
    scanners_used: set[str] = set()
    file_contents: list[tuple[str, str, str, int]] = []
    total_redactions = 0

    for idx, (rel_path, fpath) in enumerate(eligible_files):
        if time.perf_counter() - start > settings.repo_max_scan_seconds:
            if "max_scan_duration" not in coverage.limits_reached:
                coverage.limits_reached.append("max_scan_duration")
            _skip("scan_timeout_limit")
            continue

        try:
            raw_bytes = fpath.read_bytes()
        except OSError:
            _skip("unreadable_file")
            continue

        if _is_binary_bytes(raw_bytes[:4096]):
            _skip("binary_file")
            continue

        text = raw_bytes.decode("utf-8", errors="replace")
        if not text.strip():
            _skip("empty_file")
            continue

        det_findings, det_scanners, lang = run_deterministic_scans(text, file_path=rel_path)
        scanners_used.update(det_scanners)
        all_findings.extend(det_findings)
        coverage.files_scanned += 1
        coverage.deterministic_files_scanned += 1
        file_contents.append((rel_path, text, lang, len(det_findings)))

        if progress_cb and idx % 10 == 0:
            pct = 35 + int(35 * (idx + 1) / max(len(eligible_files), 1))
            progress_cb(pct, f"Deterministic scan ({idx + 1}/{len(eligible_files)} files)")

    ai_used = False
    ai_error: Optional[str] = None
    status = AnalysisStatus.COMPLETED

    if mode in (ScanMode.HYBRID, ScanMode.AI) and file_contents:
        prioritized = sorted(
            file_contents,
            key=lambda item: _priority_score(item[0], item[3]),
            reverse=True,
        )[: settings.repo_max_ai_files]

        if len(file_contents) > settings.repo_max_ai_files:
            if "max_ai_files" not in coverage.limits_reached:
                coverage.limits_reached.append("max_ai_files")

        for idx, (rel_path, text, lang, _det_cnt) in enumerate(prioritized):
            if time.perf_counter() - start > settings.repo_max_scan_seconds:
                if "max_scan_duration" not in coverage.limits_reached:
                    coverage.limits_reached.append("max_scan_duration")
                status = AnalysisStatus.PARTIAL
                break

            if progress_cb:
                pct = 70 + int(25 * (idx + 1) / max(len(prioritized), 1))
                progress_cb(pct, f"AI review ({idx + 1}/{len(prioritized)}: {rel_path})")

            redacted_text, redactions = redact_secrets(text)
            total_redactions += redactions
            try:
                llm_findings, _, _ = call_llm_review(
                    redacted_code=redacted_text,
                    language=lang,
                    file_path=rel_path,
                )
                ai_used = True
                scanners_used.add("llm")
                all_findings.extend(llm_findings)
                coverage.ai_files_scanned += 1
            except ReviewerError as exc:
                ai_error = str(exc)
                status = AnalysisStatus.PARTIAL
                break

    if coverage.limits_reached and status == AnalysisStatus.COMPLETED:
        status = AnalysisStatus.PARTIAL

    deduped = deduplicate_findings(all_findings)
    overall = max_severity([f.severity for f in deduped])

    by_sev: dict[str, int] = {}
    by_file: dict[str, list[Finding]] = {}
    for f in deduped:
        by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
        key = f.file_path or "<unknown>"
        by_file.setdefault(key, []).append(f)

    duration_ms = int((time.perf_counter() - start) * 1000)
    summary = (
        f"Scanned {coverage.files_scanned} of {coverage.files_discovered} discovered files "
        f"({coverage.ai_files_scanned} AI-reviewed). Found {len(deduped)} issue(s); "
        f"overall severity: {overall.value}."
    )
    if coverage.limits_reached:
        summary += f" Partial coverage (limits reached: {', '.join(coverage.limits_reached)})."

    report = RepoScanReport(
        job_id=job_id,
        status=status,
        progress_percent=100,
        progress_stage="completed",
        repository=f"{owner}/{repo}",
        owner=owner,
        repo=repo,
        branch=branch,
        commit_sha=commit_sha,
        severity=overall,
        findings=deduped,
        findings_by_severity=by_sev,
        findings_by_file=by_file,
        coverage=coverage,
        scanners_run=sorted(scanners_used),
        ai_used=ai_used,
        redactions_applied=total_redactions,
        duration_ms=duration_ms,
        summary=summary,
        error=ai_error,
    )
    report.markdown_report = format_markdown_report(report)
    return report


# ---------------------------------------------------------------------------
# In-Memory Background Job Store (bounded)
# ---------------------------------------------------------------------------

_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, RepoScanReport] = {}
_JOB_TIMESTAMPS: dict[str, float] = {}
_JOB_TTL_SECONDS = 1800.0
_MAX_STORED_JOBS = 50
_REPO_SEMAPHORE = threading.Semaphore(settings.max_concurrent_repo_scans)


def _prune_expired_jobs_locked() -> None:
    now = time.monotonic()
    expired = [jid for jid, ts in _JOB_TIMESTAMPS.items() if now - ts > _JOB_TTL_SECONDS]
    for jid in expired:
        _JOBS.pop(jid, None)
        _JOB_TIMESTAMPS.pop(jid, None)


def get_repo_job(job_id: str) -> Optional[RepoScanReport]:
    with _JOBS_LOCK:
        _prune_expired_jobs_locked()
        return _JOBS.get(job_id)


def _update_job(job_id: str, **updates: object) -> None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return
        for k, v in updates.items():
            setattr(job, k, v)
        _JOB_TIMESTAMPS[job_id] = time.monotonic()


def start_repo_scan_job(
    repo_url: str,
    branch: Optional[str] = None,
    mode: ScanMode = ScanMode.HYBRID,
) -> RepoScanReport:
    """Validate URL, create job record, and launch background scan thread."""
    owner, repo = parse_github_url(repo_url)
    job_id = uuid.uuid4().hex[:12]

    initial = RepoScanReport(
        job_id=job_id,
        status=AnalysisStatus.PARTIAL,
        progress_percent=5,
        progress_stage="queued",
        repository=f"{owner}/{repo}",
        owner=owner,
        repo=repo,
        branch=branch,
    )

    with _JOBS_LOCK:
        _prune_expired_jobs_locked()
        # Keep memory bounded to last _MAX_STORED_JOBS jobs
        while len(_JOBS) >= _MAX_STORED_JOBS:
            oldest = next(iter(_JOBS))
            _JOBS.pop(oldest, None)
            _JOB_TIMESTAMPS.pop(oldest, None)
        _JOBS[job_id] = initial
        _JOB_TIMESTAMPS[job_id] = time.monotonic()

    def _worker() -> None:
        with _REPO_SEMAPHORE:
            try:
                _update_job(job_id, progress_percent=15, progress_stage="resolving_ref")
                resolved_branch, commit_sha = resolve_repo_ref(owner, repo, requested_branch=branch)
                _update_job(
                    job_id,
                    branch=resolved_branch,
                    commit_sha=commit_sha,
                    progress_percent=25,
                    progress_stage="downloading_archive",
                )

                archive_bytes = download_repo_archive(owner, repo, commit_sha)
                _update_job(job_id, progress_percent=35, progress_stage="extracting_archive")

                with tempfile.TemporaryDirectory(prefix="codeguard_repo_") as tmp_dir:
                    root_dir, extracted_len, skip_reasons = safe_extract_tar_bytes(archive_bytes, tmp_dir)
                    report = scan_extracted_directory(
                        root_dir=root_dir,
                        owner=owner,
                        repo=repo,
                        branch=resolved_branch,
                        commit_sha=commit_sha,
                        job_id=job_id,
                        mode=mode,
                        archive_bytes_len=len(archive_bytes),
                        extracted_bytes_len=extracted_len,
                        initial_skip_reasons=skip_reasons,
                        progress_cb=lambda pct, stage: _update_job(
                            job_id, progress_percent=pct, progress_stage=stage
                        ),
                    )
                with _JOBS_LOCK:
                    _JOBS[job_id] = report
            except (RepoValidationError, UnsafeArchiveError, RepoFetchError) as exc:
                _update_job(
                    job_id,
                    status=AnalysisStatus.FAILED,
                    progress_percent=100,
                    progress_stage="failed",
                    error=str(exc),
                    summary=f"Repository scan failed: {exc}",
                )
            except Exception as exc:
                _update_job(
                    job_id,
                    status=AnalysisStatus.FAILED,
                    progress_percent=100,
                    progress_stage="failed",
                    error=f"Unexpected scan error: {exc}",
                    summary="Repository scan failed due to an unexpected internal error.",
                )

    thread = threading.Thread(target=_worker, daemon=True, name=f"repo-scan-{job_id}")
    thread.start()
    return initial
