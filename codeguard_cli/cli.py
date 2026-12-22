"""CodeGuard CLI — local deterministic + AI-assisted Git commit gatekeeper."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional

import requests

from codeguard_cli import __version__
from codeguard_cli.git_utils import (
    HOOK_BEGIN,
    HOOK_END,
    USER_BACKUP_NAME,
    find_repo_root,
    get_hooks_dir,
    get_staged_changes,
    make_executable,
    read_staged_file,
)
from codeguard_cli.policy import PolicyDecision, SEVERITY_ORDER, apply_suppressions, evaluate_policy


# Ensure ai-service modules (scanners, schemas) are importable when installed from repo
_REPO_AI_SERVICE = Path(__file__).resolve().parent.parent / "ai-service"
if _REPO_AI_SERVICE.is_dir() and str(_REPO_AI_SERVICE) not in sys.path:
    sys.path.insert(0, str(_REPO_AI_SERVICE))

from scanners import deduplicate_findings, redact_secrets, run_deterministic_scans  # noqa: E402
from schemas import Finding, SEVERITY_RANK, Severity, max_severity  # noqa: E402


CONFIG_FILENAME = ".codeguard.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "version": "1.0",
    "mode": "deterministic",
    "remote_ai_enabled": False,
    "api_url": "https://codeguard-qid9.onrender.com",
    "block_on": ["critical", "high"],
    "warn_on": ["medium", "low"],
    "fail_closed": True,
    "timeout_seconds": 25,
    "include_extensions": [
        ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
        ".java", ".go", ".php", ".rb", ".c", ".cpp", ".cs",
        ".rs", ".sh", ".sql", ".yaml", ".yml", ".json", ".html",
    ],
    "sensitive_filenames": [".env", ".env.local", ".env.production", "id_rsa", "id_ed25519"],
    "sensitive_extensions": [".pem", ".key", ".p12", ".pfx"],
}


def load_config(repo_root: Path, config_path: Optional[str] = None) -> dict[str, Any]:
    cfg_path = Path(config_path) if config_path else (repo_root / CONFIG_FILENAME)
    merged = dict(DEFAULT_CONFIG)
    if cfg_path.is_file():
        try:
            user_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(user_cfg, dict):
                merged.update(user_cfg)
        except (json.JSONDecodeError, OSError) as exc:
            raise RuntimeError(f"Invalid config '{cfg_path}': {exc}") from exc
    return merged


def _build_hook_script(has_user_backup: bool) -> str:
    python_exe = sys.executable.replace("\\", "/")
    lines = [
        "#!/bin/sh",
        HOOK_BEGIN,
        "# Installed by CodeGuard CLI (https://github.com/Parth/CodeGuard)",
        "# Note: Client-side Git hooks can be bypassed with --no-verify.",
    ]
    if has_user_backup:
        lines.extend([
            'HOOK_DIR="$(dirname "$0")"',
            f'if [ -x "$HOOK_DIR/{USER_BACKUP_NAME}" ]; then',
            f'  "$HOOK_DIR/{USER_BACKUP_NAME}" "$@"',
            "  USER_EXIT=$?",
            "  if [ $USER_EXIT -ne 0 ]; then",
            "    exit $USER_EXIT",
            "  fi",
            "fi",
        ])
    lines.extend([
        f'"{python_exe}" -m codeguard_cli.cli scan --staged',
        "CG_EXIT=$?",
        "exit $CG_EXIT",
        HOOK_END,
        "",
    ])
    return "\n".join(lines)


def cmd_init(args: argparse.Namespace) -> int:
    try:
        repo_root = find_repo_root()
    except RuntimeError as exc:
        print(f"[CodeGuard] Error: {exc}", file=sys.stderr)
        return 1

    cfg_path = repo_root / CONFIG_FILENAME
    if not cfg_path.exists() or args.force:
        cfg = dict(DEFAULT_CONFIG)
        if args.enable_remote_ai:
            cfg["remote_ai_enabled"] = True
            cfg["mode"] = "hybrid"
        if args.api_url:
            cfg["api_url"] = args.api_url.rstrip("/")
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        print(f"[CodeGuard] Wrote configuration: {cfg_path}")
    else:
        print(f"[CodeGuard] Keeping existing configuration: {cfg_path}")

    hooks_dir = get_hooks_dir(repo_root)
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    backup_path = hooks_dir / USER_BACKUP_NAME

    has_backup = backup_path.exists()
    if hook_path.exists():
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        is_codeguard_owned = HOOK_BEGIN in existing and HOOK_END in existing
        if not is_codeguard_owned:
            if not args.chain:
                print(
                    f"[CodeGuard] Conflict: Existing pre-commit hook found at {hook_path}.\n"
                    "CodeGuard will not overwrite it silently.\n"
                    "Re-run with 'codeguard init --chain' to preserve and chain your existing hook.",
                    file=sys.stderr,
                )
                return 1
            if not backup_path.exists():
                hook_path.replace(backup_path)
                make_executable(backup_path)
                has_backup = True
                print(f"[CodeGuard] Preserved existing hook at {backup_path}")

    hook_path.write_text(_build_hook_script(has_user_backup=has_backup), encoding="utf-8")
    make_executable(hook_path)
    print(f"[CodeGuard] Installed pre-commit hook at {hook_path}")
    print("[CodeGuard] Note: Client-side Git hooks can be bypassed with 'git commit --no-verify'. Pair with CI branch protection for team enforcement.")
    return 0


def cmd_uninstall(_args: argparse.Namespace) -> int:
    try:
        repo_root = find_repo_root()
    except RuntimeError as exc:
        print(f"[CodeGuard] Error: {exc}", file=sys.stderr)
        return 1

    hooks_dir = get_hooks_dir(repo_root)
    hook_path = hooks_dir / "pre-commit"
    backup_path = hooks_dir / USER_BACKUP_NAME

    if not hook_path.exists():
        print("[CodeGuard] No pre-commit hook found; nothing to remove.")
        return 0

    content = hook_path.read_text(encoding="utf-8", errors="replace")
    if HOOK_BEGIN not in content or HOOK_END not in content:
        print(
            f"[CodeGuard] {hook_path} is not owned by CodeGuard; leaving it untouched.",
            file=sys.stderr,
        )
        return 1

    hook_path.unlink()
    print(f"[CodeGuard] Removed CodeGuard pre-commit hook: {hook_path}")

    if backup_path.exists():
        backup_path.replace(hook_path)
        make_executable(hook_path)
        print(f"[CodeGuard] Restored original user hook from {backup_path}")

    return 0


def _call_remote_review(
    api_url: str,
    code: str,
    file_path: str,
    timeout_seconds: float,
) -> list[Finding]:
    redacted, _ = redact_secrets(code)
    url = f"{api_url.rstrip('/')}/review"
    try:
        res = requests.post(
            url,
            json={
                "code": redacted,
                "file_path": file_path,
                "mode": "ai",
                "allow_partial": False,
            },
            timeout=timeout_seconds,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"Remote CodeGuard API request failed ({url}): {exc}") from exc

    if not res.ok:
        detail = ""
        try:
            err_json = res.json()
            detail = err_json.get("error") or err_json.get("detail") or ""
        except ValueError:
            detail = res.text[:200]
        raise RuntimeError(f"Remote CodeGuard API returned HTTP {res.status_code}: {detail}")

    data = res.json()
    if data.get("status") == "failed":
        raise RuntimeError(data.get("error") or "Remote CodeGuard analysis failed.")

    remote_findings: list[Finding] = []
    for item in data.get("findings", []):
        remote_findings.append(Finding.model_validate(item))
    return remote_findings


def _print_terminal_report(
    findings: list[Finding],
    suppressed_findings: list[Finding],
    overall_severity: str,
    status: str,
    decision: PolicyDecision,
    scanned_files: list[str],
    scanners_used: list[str],
    error: Optional[str] = None,
) -> None:
    print("\n" + "=" * 64)
    print(f"CodeGuard Security Gatekeeper  |  Status: {status.upper()}  |  Severity: {overall_severity.upper()}")
    print("=" * 64)
    print(f"Files scanned ({len(scanned_files)}): {', '.join(scanned_files) if scanned_files else 'none'}")
    print(f"Scanners run: {', '.join(scanners_used) if scanners_used else 'none'}")

    if error:
        print(f"\n[ERROR] {error}")

    if findings:
        print(f"\nActive Findings ({len(findings)}):")
        for idx, f in enumerate(findings, start=1):
            loc = f"{f.file_path}:{f.line_range}" if f.file_path and f.line_range else (f.file_path or "general")
            cwe = f" ({f.cwe_id})" if f.cwe_id else ""
            print(f"  {idx}. [{f.severity.value.upper()}] {f.title}{cwe}")
            print(f"     Location: {loc}  |  Scanner: {f.scanner_source}  |  Fingerprint: {f.fingerprint or '-'}")
            print(f"     Fix: {f.remediation}")
    else:
        print("\nNo active security vulnerabilities or quality issues detected.")

    if suppressed_findings:
        print(f"\nSuppressed Findings ({len(suppressed_findings)}):")
        for idx, f in enumerate(suppressed_findings, start=1):
            loc = f"{f.file_path}:{f.line_range}" if f.file_path and f.line_range else (f.file_path or "general")
            print(f"  {idx}. [{f.severity.value.upper()}] {f.title} ({loc}) [fp:{f.fingerprint}]")
            print(f"     Justification: {f.suppression_justification}")

    print("-" * 64)
    if decision.allowed and decision.action == "allow_with_warnings":
        print(f"[WARN] {decision.reason} Commit proceeding with warnings.")
    elif decision.allowed:
        print(f"[PASS] {decision.reason}")
    else:
        print(f"[BLOCKED] {decision.reason}")
    print("=" * 64 + "\n")


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        repo_root = find_repo_root()
        cfg = load_config(repo_root, config_path=getattr(args, "config", None))
    except RuntimeError as exc:
        print(f"[CodeGuard] Error: {exc}", file=sys.stderr)
        return 1

    include_exts = {e.lower() for e in cfg.get("include_extensions", DEFAULT_CONFIG["include_extensions"])}
    sensitive_names = {n.lower() for n in cfg.get("sensitive_filenames", DEFAULT_CONFIG["sensitive_filenames"])}
    sensitive_exts = {e.lower() for e in cfg.get("sensitive_extensions", DEFAULT_CONFIG["sensitive_extensions"])}

    targets: list[tuple[str, bytes]] = []
    if args.files:
        for rel in args.files:
            p = (repo_root / rel).resolve()
            if p.is_file():
                targets.append((Path(rel).as_posix(), p.read_bytes()))
    else:
        # Staged mode (default)
        changes = get_staged_changes(repo_root)
        for ch in changes:
            if ch.status == "D":
                continue  # Deleted files have no staged content
            targets.append((ch.path, read_staged_file(repo_root, ch.path)))

    all_findings: list[Finding] = []
    scanners_used: set[str] = set()
    scanned_files: list[str] = []
    ai_candidates: list[tuple[str, str]] = []

    for rel_path, raw_bytes in targets:
        name_lower = os.path.basename(rel_path).lower()
        _, ext = os.path.splitext(name_lower)

        # Block staged .env or private key files locally without ever transmitting them
        if name_lower in sensitive_names or ext in sensitive_exts:
            scanned_files.append(rel_path)
            scanners_used.add("secret_scanner")
            all_findings.append(
                Finding(
                    category="hardcoded_secret",
                    severity=Severity.CRITICAL,
                    title="Sensitive environment or key file staged for commit",
                    description=f"'{rel_path}' appears to be a sensitive secrets/key file and must not be committed.",
                    file_path=rel_path,
                    line_start=1,
                    line_end=1,
                    line_range="1",
                    remediation="Unstage the file (git reset HEAD <file>) and add it to .gitignore.",
                    scanner_source="secret_scanner",
                    scanner_sources=["secret_scanner"],
                    cwe_id="CWE-798",
                )
            )
            continue

        if ext not in include_exts:
            continue
        if b"\x00" in raw_bytes[:4096]:
            continue

        text = raw_bytes.decode("utf-8", errors="replace")
        if not text.strip():
            continue

        scanned_files.append(rel_path)
        det_findings, det_scanners, _lang = run_deterministic_scans(text, file_path=rel_path)
        scanners_used.update(det_scanners)
        all_findings.extend(det_findings)
        ai_candidates.append((rel_path, text))

    remote_ai = bool(cfg.get("remote_ai_enabled", False)) and not args.deterministic_only
    api_url = (args.api_url or cfg.get("api_url") or DEFAULT_CONFIG["api_url"]).strip()
    timeout_s = float(cfg.get("timeout_seconds", 25))
    fail_closed = bool(cfg.get("fail_closed", True))

    status = "completed"
    error_msg: Optional[str] = None

    if remote_ai and ai_candidates:
        for rel_path, text in ai_candidates[:5]:
            try:
                remote_findings = _call_remote_review(
                    api_url=api_url,
                    code=text,
                    file_path=rel_path,
                    timeout_seconds=timeout_s,
                )
                scanners_used.add("llm")
                all_findings.extend(remote_findings)
            except RuntimeError as exc:
                status = "failed"
                error_msg = str(exc)
                break

    deduped = deduplicate_findings(all_findings)
    active_findings, suppressed_findings = apply_suppressions(
        deduped, cfg.get("suppressions", [])
    )
    overall_sev = max_severity([f.severity for f in active_findings]).value

    decision = evaluate_policy(
        severity=overall_sev,
        status=status,
        block_on=cfg.get("block_on", ["critical", "high"]),
        warn_on=cfg.get("warn_on", ["medium", "low"]),
        fail_closed=fail_closed,
    )

    if args.json:
        out = {
            "status": status,
            "severity": overall_sev,
            "allowed": decision.allowed,
            "action": decision.action,
            "reason": decision.reason,
            "scanned_files": scanned_files,
            "scanners_run": sorted(scanners_used),
            "findings": [f.model_dump(mode="json") for f in active_findings],
            "suppressed_findings": [f.model_dump(mode="json") for f in suppressed_findings],
            "error": error_msg,
        }
        print(json.dumps(out, indent=2))
    else:
        _print_terminal_report(
            findings=active_findings,
            suppressed_findings=suppressed_findings,
            overall_severity=overall_sev,
            status=status,
            decision=decision,
            scanned_files=scanned_files,
            scanners_used=sorted(scanners_used),
            error=error_msg,
        )

    return decision.exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguard",
        description="CodeGuard — AI-assisted code security & Git commit gatekeeper CLI",
    )
    parser.add_argument("--version", action="version", version=f"codeguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize .codeguard.json and install pre-commit hook")
    p_init.add_argument("--enable-remote-ai", action="store_true", help="Consent to sending redacted staged code to remote CodeGuard API")
    p_init.add_argument("--api-url", default=None, help="CodeGuard API base URL")
    p_init.add_argument("--chain", action="store_true", help="Preserve and chain an existing pre-commit hook")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing .codeguard.json")
    p_init.set_defaults(func=cmd_init)

    p_scan = sub.add_parser("scan", help="Scan staged Git changes or specific files")
    p_scan.add_argument("--staged", action="store_true", default=True, help="Scan staged changes from Git index (default)")
    p_scan.add_argument("--files", nargs="*", help="Explicit file paths to scan instead of staged index")
    p_scan.add_argument("--deterministic-only", action="store_true", help="Run only local deterministic scanners (no network)")
    p_scan.add_argument("--api-url", default=None, help="Override configured CodeGuard API URL")
    p_scan.add_argument("--config", default=None, help="Path to trusted .codeguard.json config file")
    p_scan.add_argument("--json", action="store_true", help="Output JSON report")
    p_scan.set_defaults(func=cmd_scan)

    p_uninst = sub.add_parser("uninstall", help="Remove CodeGuard-owned pre-commit hook")
    p_uninst.set_defaults(func=cmd_uninstall)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
