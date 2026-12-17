"""Git index inspection and hook management helpers for CodeGuard CLI."""

from __future__ import annotations

import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


HOOK_BEGIN = "# BEGIN CODEGUARD HOOK"
HOOK_END = "# END CODEGUARD HOOK"
USER_BACKUP_NAME = "pre-commit.user-backup"


@dataclass(frozen=True)
class StagedFile:
    status: str  # A, M, R, C, D
    path: str
    old_path: Optional[str] = None


def find_repo_root(start_dir: Optional[str] = None) -> Path:
    proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=start_dir or os.getcwd(),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError("Not inside a Git repository.")
    return Path(proc.stdout.strip())


def get_hooks_dir(repo_root: Path) -> Path:
    proc = subprocess.run(
        ["git", "rev-parse", "--git-path", "hooks"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return repo_root / ".git" / "hooks"
    raw = Path(proc.stdout.strip())
    return raw if raw.is_absolute() else (repo_root / raw)


def get_staged_changes(repo_root: Path) -> list[StagedFile]:
    """
    List staged changes from the Git index using NUL-delimited output
    to handle added, modified, renamed, copied, and deleted files safely.
    """
    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-status", "-z"],
        cwd=str(repo_root),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to inspect staged changes: {proc.stderr.decode(errors='replace')}")

    tokens = proc.stdout.split(b"\x00")
    changes: list[StagedFile] = []
    i = 0
    while i < len(tokens):
        raw_status = tokens[i].decode("utf-8", errors="replace").strip()
        if not raw_status:
            i += 1
            continue
        code = raw_status[0]
        if code in ("R", "C"):
            if i + 2 >= len(tokens):
                break
            old_p = tokens[i + 1].decode("utf-8", errors="replace")
            new_p = tokens[i + 2].decode("utf-8", errors="replace")
            changes.append(StagedFile(status=code, path=new_p, old_path=old_p))
            i += 3
        else:
            if i + 1 >= len(tokens):
                break
            p = tokens[i + 1].decode("utf-8", errors="replace")
            changes.append(StagedFile(status=code, path=p))
            i += 2
    return changes


def read_staged_file(repo_root: Path, rel_path: str) -> bytes:
    """Read file contents directly from the Git index (:0:path), never the working tree."""
    proc = subprocess.run(
        ["git", "show", f":0:{rel_path}"],
        cwd=str(repo_root),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Unable to read staged file '{rel_path}' from Git index: "
            f"{proc.stderr.decode(errors='replace').strip()}"
        )
    return proc.stdout


def make_executable(path: Path) -> None:
    try:
        current = path.stat().st_mode
        path.chmod(current | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
