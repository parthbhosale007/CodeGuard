"""Environment-based configuration for the CodeGuard backend."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from dotenv import load_dotenv

load_dotenv()


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _get_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _get_list(name: str, default: list[str]) -> list[str]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    return [item.strip() for item in raw.split(",") if item.strip()]


DEFAULT_CORS_ORIGINS = [
    "https://code-guard-flame.vercel.app",
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:8000",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:5500",
    "http://localhost:5500",
]


@dataclass(frozen=True)
class Settings:
    app_version: str = "1.0.0"
    groq_api_key: str = field(default_factory=lambda: os.getenv("GROQ_API_KEY", "").strip())
    groq_model: str = field(default_factory=lambda: os.getenv("CODEGUARD_GROQ_MODEL", "openai/gpt-oss-120b").strip())
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", "").strip())

    # CORS
    cors_origins: list[str] = field(
        default_factory=lambda: _get_list("CODEGUARD_CORS_ORIGINS", DEFAULT_CORS_ORIGINS)
    )

    # Request & provider bounds
    max_code_chars: int = field(default_factory=lambda: _get_int("CODEGUARD_MAX_CODE_CHARS", 100_000))
    max_llm_chunk_chars: int = field(default_factory=lambda: _get_int("CODEGUARD_MAX_LLM_CHUNK_CHARS", 24_000))
    llm_timeout_seconds: float = field(default_factory=lambda: _get_float("CODEGUARD_LLM_TIMEOUT_S", 25.0))

    # Rate limiting & concurrency
    rate_limit_requests: int = field(default_factory=lambda: _get_int("CODEGUARD_RATE_LIMIT_REQUESTS", 30))
    rate_limit_window_seconds: int = field(default_factory=lambda: _get_int("CODEGUARD_RATE_LIMIT_WINDOW_S", 60))
    max_concurrent_reviews: int = field(default_factory=lambda: _get_int("CODEGUARD_MAX_CONCURRENT_REVIEWS", 4))
    max_concurrent_repo_scans: int = field(default_factory=lambda: _get_int("CODEGUARD_MAX_CONCURRENT_REPO_SCANS", 2))

    # Repository archive & scan limits
    repo_download_timeout_seconds: float = field(default_factory=lambda: _get_float("CODEGUARD_REPO_DOWNLOAD_TIMEOUT_S", 25.0))
    repo_max_archive_bytes: int = field(default_factory=lambda: _get_int("CODEGUARD_REPO_MAX_ARCHIVE_BYTES", 25 * 1024 * 1024))
    repo_max_extracted_bytes: int = field(default_factory=lambda: _get_int("CODEGUARD_REPO_MAX_EXTRACTED_BYTES", 50 * 1024 * 1024))
    repo_max_file_bytes: int = field(default_factory=lambda: _get_int("CODEGUARD_REPO_MAX_FILE_BYTES", 256 * 1024))
    repo_max_files_scanned: int = field(default_factory=lambda: _get_int("CODEGUARD_REPO_MAX_FILES_SCANNED", 250))
    repo_max_ai_files: int = field(default_factory=lambda: _get_int("CODEGUARD_REPO_MAX_AI_FILES", 8))
    repo_max_scan_seconds: float = field(default_factory=lambda: _get_float("CODEGUARD_REPO_MAX_SCAN_S", 90.0))


settings = Settings()
