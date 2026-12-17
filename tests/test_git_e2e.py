"""End-to-end Git commit gatekeeper tests on a real disposable Git repository."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


def _codeguard(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "codeguard_cli.cli", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture()
def disposable_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "disposable_repo"
    repo.mkdir()
    assert _git(repo, "init").returncode == 0
    assert _git(repo, "config", "user.email", "tester@codeguard.local").returncode == 0
    assert _git(repo, "config", "user.name", "CodeGuard Tester").returncode == 0
    (repo / "README.md").write_text("# Test Repo\n", encoding="utf-8")
    assert _git(repo, "add", "README.md").returncode == 0
    assert _git(repo, "commit", "-m", "initial commit").returncode == 0
    return repo


def test_git_e2e_commit_gatekeeper_and_hook_preservation(disposable_repo: Path):
    repo = disposable_repo
    hooks_dir = repo / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    existing_hook = hooks_dir / "pre-commit"
    marker_file = repo / ".user_hook_ran"

    # Create a pre-existing user hook
    existing_hook.write_text(
        f'#!/bin/sh\necho "ran" >> "{marker_file.as_posix()}"\nexit 0\n',
        encoding="utf-8",
    )

    # 1. Init without --chain must report conflict and NOT overwrite
    res_conflict = _codeguard(repo, "init")
    assert res_conflict.returncode != 0
    assert "Conflict" in res_conflict.stderr
    assert "CODEGUARD" not in existing_hook.read_text(encoding="utf-8")

    # 2. Init with --chain preserves user hook and installs CodeGuard
    res_chain = _codeguard(repo, "init", "--chain")
    assert res_chain.returncode == 0, res_chain.stderr
    assert (hooks_dir / "pre-commit.user-backup").exists()

    # 3. Clean commit succeeds AND user hook ran
    (repo / "clean.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    assert _git(repo, "add", "clean.py").returncode == 0
    c_clean = _git(repo, "commit", "-m", "add clean function")
    assert c_clean.returncode == 0, c_clean.stdout + c_clean.stderr
    assert marker_file.exists()

    # 4. Medium-severity commit succeeds with warning
    (repo / "medium.py").write_text("DEBUG = True\n", encoding="utf-8")
    assert _git(repo, "add", "medium.py").returncode == 0
    c_med = _git(repo, "commit", "-m", "add medium warning")
    assert c_med.returncode == 0, c_med.stdout + c_med.stderr
    assert "WARN" in (c_med.stdout + c_med.stderr)

    # 5. High-severity commit is blocked (SQL injection)
    (repo / "high.py").write_text(
        'def q(c, u):\n    return c.execute("SELECT * FROM users WHERE name = \'" + u + "\'")\n',
        encoding="utf-8",
    )
    assert _git(repo, "add", "high.py").returncode == 0
    c_high = _git(repo, "commit", "-m", "attempt high vuln")
    assert c_high.returncode != 0
    assert "BLOCKED" in (c_high.stdout + c_high.stderr)
    _git(repo, "reset", "HEAD", "high.py")
    (repo / "high.py").unlink()

    # 6. Critical-severity commit is blocked (API key)
    (repo / "crit.py").write_text('KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
    assert _git(repo, "add", "crit.py").returncode == 0
    c_crit = _git(repo, "commit", "-m", "attempt critical secret")
    assert c_crit.returncode != 0
    assert "BLOCKED" in (c_crit.stdout + c_crit.stderr)
    _git(repo, "reset", "HEAD", "crit.py")
    (repo / "crit.py").unlink()

    # 7. Unstaged changes are NOT included in commit review:
    # Stage safe code, then write vulnerable code to working tree without staging.
    staged_file = repo / "staged_vs_unstaged.py"
    staged_file.write_text("def ok():\n    return 42\n", encoding="utf-8")
    assert _git(repo, "add", "staged_vs_unstaged.py").returncode == 0
    staged_file.write_text('API_KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
    c_staged = _git(repo, "commit", "-m", "commit safe staged version only")
    assert c_staged.returncode == 0, c_staged.stdout + c_staged.stderr
    # Restore working tree to clean state
    _git(repo, "checkout", "--", "staged_vs_unstaged.py")

    # 8. Failed required remote scan blocks commit (fail-closed)
    cfg_path = repo / ".codeguard.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["remote_ai_enabled"] = True
    cfg["api_url"] = "http://127.0.0.1:59999"  # unreachable
    cfg["timeout_seconds"] = 1
    cfg["fail_closed"] = True
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    (repo / "remote_test.py").write_text("x = 1\n", encoding="utf-8")
    assert _git(repo, "add", "remote_test.py").returncode == 0
    c_fail = _git(repo, "commit", "-m", "should block on API failure")
    assert c_fail.returncode != 0
    assert "BLOCKED" in (c_fail.stdout + c_fail.stderr)
    _git(repo, "reset", "HEAD", "remote_test.py")

    # 9. Uninstall restores original user hook
    res_uninst = _codeguard(repo, "uninstall")
    assert res_uninst.returncode == 0, res_uninst.stderr
    assert existing_hook.exists()
    assert "CODEGUARD" not in existing_hook.read_text(encoding="utf-8")
    assert not (hooks_dir / "pre-commit.user-backup").exists()
