# 🛡️ CodeGuard v1.0 — AI-Assisted Code Security, Repository Analysis & Git Commit Gatekeeper

CodeGuard is a hybrid security analysis platform combining **deterministic static analysis** (Bandit Python SAST, multi-language pattern rules, and regex secret detection/redaction) with **Groq-hosted AI code review** across three core workflows:

1. **Code Analyzer**: Interactive web analyzer for pasted source code with line-level findings, CWE identifiers, scanner provenance, and remediation.
2. **Repository Analyzer**: Safe archive-based scanner for public GitHub repositories with branch/commit SHA resolution, background progress polling, coverage reporting, and JSON/Markdown export.
3. **Git Commit Gatekeeper & CI**: An installable Python CLI (`codeguard`) for `pre-commit` enforcement plus a hardened GitHub Actions workflow (`.github/workflows/ci.yml`).

### 🌐 Live Deployments
- **Frontend (Vercel)**: https://code-guard-flame.vercel.app (`index.html`, `repo.html`, `gatekeeper.html`)
- **Backend API (Render)**: https://codeguard-qid9.onrender.com (`/health`, `/review`, `/review-repo`)

### 📸 Screenshots
| Code Analyzer | Repository Analyzer |
| --- | --- |
| ![Code Analyzer](docs/screenshots/code_analyzer.png) | ![Repository Analyzer](docs/screenshots/repo_analyzer.png) |

| Git Gatekeeper — Install & Config | Git Gatekeeper — Simulated Terminal Demo |
| --- | --- |
| ![Git Gatekeeper Install](docs/screenshots/gatekeeper_install.png) | ![Git Gatekeeper Demo](docs/screenshots/gatekeeper_demo.png) |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    Dev["Developer / Browser"] -->|"Paste code"| FE1["frontend/index.html (Vercel)"]
    Dev -->|"GitHub URL"| FE2["frontend/repo.html (Vercel)"]
    Dev -->|"git commit (staged index)"| CLI["codeguard CLI (pre-commit)"]
    GH["GitHub Actions (push / PR)"] -->|"codeguard scan"| CLI

    FE1 -->|"POST /review"| API["FastAPI Backend (ai-service/app.py on Render)"]
    FE2 -->|"POST /review-repo + Poll"| API
    CLI -->|"Local SAST + Optional /review"| API

    API -->|"Archive tarball"| GHAPI["GitHub API / Codeload"]
    API -->|"Deterministic SAST"| SAST["Bandit + Pattern SAST + Secret Redactor"]
    API -->|"Redacted untrusted code"| LLM["Groq LLM (openai/gpt-oss-120b)"]
```

---

## 🎯 Three Primary Use Cases

### A. Code Analyzer (`frontend/index.html` + `POST /review`)
- Supports pasted source code with auto/manual language selection and `Hybrid (SAST + AI)` or `Deterministic Only` mode.
- Returns validated severity (`clean`, `low`, `medium`, `high`, `critical`), completion status (`completed`, `partial`, `failed`), line numbers, CWE IDs, scanner provenance, and actionable remediation.
- Fails explicitly with HTTP `429`/`502`/`503`/`504` on provider errors—never disguising a failed scan as `low` or `clean`.

### B. Repository Analyzer (`frontend/repo.html` + `POST /review-repo`)
- Validates public `github.com/{owner}/{repo}` URLs, resolves branch & commit SHA, and streams a `tar.gz` archive into an isolated temporary directory.
- Blocks archive path traversal, symlinks/hardlinks, decompression bombs, and oversized files; skips binary/generated/dependency directories with explicit skip reasons.
- Runs deterministic scanners across eligible files and bounded per-file AI review on prioritized files (never concatenating an entire repo into one LLM prompt).
- Reports `completed` vs `partial` status honestly whenever file-count, AI-file, or duration limits are reached, and supports JSON & Markdown export.

### C. Git Commit Gatekeeper (`codeguard` CLI + GitHub Actions)
- **`codeguard init`**: Creates `.codeguard.json` and installs `.git/hooks/pre-commit` without silently overwriting existing hooks (use `--chain` to preserve and run existing hooks).
- **`codeguard scan`**: Reads **staged** file contents directly from the Git index (`git show :0:<path>`), ignoring unstaged working-tree edits and deleted files.
- **`codeguard uninstall`**: Removes only CodeGuard-owned hook integration and restores any chained user hook.
- **`codeguard --version`**: Prints the installed CLI version (`1.0.0`).

---

## ⚙️ Technology Stack

- **Backend**: Python, FastAPI, Pydantic v2, Uvicorn, Bandit, Requests, Groq SDK
- **Frontend**: Vanilla HTML5, CSS3, JavaScript (deployed on Vercel)
- **CLI**: `codeguard-cli` (`pyproject.toml`, `codeguard_cli/`)
- **CI/CD**: GitHub Actions (`.github/workflows/ci.yml`)

---

## 🚀 CLI Installation & Usage

```bash
# Install from repository root
pip install -e .

# Verify installation
codeguard --version

# Initialize in a Git repository (local deterministic-only by default)
codeguard init

# Or preserve an existing pre-commit hook by chaining
codeguard init --chain

# Optionally consent to remote AI review (redacted code sent to CodeGuard API)
codeguard init --enable-remote-ai --api-url https://codeguard-qid9.onrender.com

# Manually scan staged changes
codeguard scan --staged

# Remove CodeGuard hook (restores chained user hook if present)
codeguard uninstall
```

### Repository Configuration (`.codeguard.json`)
`codeguard init` generates `.codeguard.json`:
```json
{
  "version": "1.0",
  "mode": "deterministic",
  "remote_ai_enabled": false,
  "api_url": "https://codeguard-qid9.onrender.com",
  "block_on": ["critical", "high"],
  "warn_on": ["medium", "low"],
  "fail_closed": true
}
```

---

## 🚦 Enforcement Policy

| Condition | Commit / CI Decision | Exit Code |
| --- | --- | --- |
| `critical` or `high` | **Blocked** | `1` |
| `medium` or `low` | **Allowed with warnings** | `0` |
| `clean` | **Allowed** | `0` |
| `failed` required analysis | **Blocked (fail-closed)** | `1` |

---

## 🔄 GitHub Actions Integration & Branch Protection

[.github/workflows/ci.yml](.github/workflows/ci.yml) runs on `push` and `pull_request` to `main`:
- Computes the exact diff base for `pull_request` (`origin/<base_ref>...HEAD`) and `push` (`before..HEAD`).
- Runs `codeguard scan --deterministic-only --json` on changed files using minimal `contents: read` / `pull-requests: write` permissions.
- Never executes untrusted PR code or exposes privileged secrets to fork PRs.

### Configuring Branch Protection
1. In GitHub, open **Settings → Branches → Add branch protection rule** for `main`.
2. Enable **Require status checks to pass before merging**.
3. Select **CodeGuard Security Check** as a required status check.

> **Important Security Boundary:** Client-side Git `pre-commit` hooks can be bypassed with `git commit --no-verify`. Always pair the local CLI hook with GitHub branch protection and required CI status checks for organizational enforcement.

---

## 🔐 Security & Privacy Model

- **Untrusted Input Isolation**: Source code and comments are wrapped in `<untrusted_code>` delimiters with explicit system instructions so embedded prompt-injection comments cannot override severity or suppress findings.
- **Deterministic Non-Suppression**: Confirmed findings from Bandit, pattern SAST, and the secret scanner are never suppressed by LLM output.
- **Secret Redaction**: Detected API keys, tokens, private keys, and credential assignments are replaced with `[REDACTED_SECRET]` before transmitting code to external AI providers. Staged `.env`, `.pem`, and `.key` files are blocked locally and never uploaded.
- **Zero Code Execution**: CodeGuard never executes analyzed code or installs dependencies from target repositories.
- **Local Deterministic Mode**: `remote_ai_enabled: false` (default in `codeguard init`) keeps all scanning 100% local with zero external network calls.

---

## 📊 Scanner Coverage & Known Limitations

- **Supported Scanners**:
  - `secret_scanner`: AWS keys, GitHub tokens, AI/API keys, private keys, JWTs, DB URIs with embedded passwords, generic secret assignments.
  - `bandit`: Python AST security checks (SQLi, `subprocess` shell, `eval`/`exec`, `pickle`/`yaml.load`, weak hashes, TLS `verify=False`).
  - `pattern_sast`: Multi-language regex SAST for Python, JS/TS, Java, Go, PHP, C/C++, HTML (SQLi, command execution, deserialization, DOM XSS, TLS bypass, weak hashes, `DEBUG=True`).
  - `llm`: Groq-hosted semantic review (`openai/gpt-oss-120b`) on redacted code.
- **Limitations**:
  - Private GitHub repositories are outside v1.0 scope.
  - Large repositories are bounded by Render-compatible limits (`25 MB` archive, `50 MB` extracted, `250` files scanned, `8` AI-reviewed files, `90s` scan timeout) and report `status: "partial"` when limits are reached.
  - Multi-file taint/dataflow analysis is not performed beyond single-file AST/pattern + per-file LLM review.

---

## 🧪 Evaluation Results

Executed against the controlled security evaluation dataset and a live disposable Git repository (`pytest -v --durations=0`):

- **Total Tests**: **14 passed, 0 failed** (`84.81s` total runtime)
- **Core Security & Backend Suite** (`tests/test_codeguard_core.py`):
  - Safe code, SQL injection, hardcoded credentials + secret redaction, unsafe command execution, multi-severity sorting (`1.37s–2.01s` per case)
  - Invalid LLM JSON → HTTP `502` / `InvalidModelOutputError` (`1.47s`)
  - Provider timeout & rate limiting → typed `ProviderTimeoutError` / `ProviderRateLimitError` (`2.88s`)
  - Prompt-injection resistance: deterministic SQLi findings preserved even when mocked LLM returned `clean` (`1.63s`)
  - Unsafe archive extraction (path traversal, symlinks, decompression bomb) blocked (`0.02s`)
  - Findings beyond the legacy 2,000-char boundary detected + partial coverage limits enforced (`13.80s` across 6 files)
- **Live Git E2E Gatekeeper** (`tests/test_git_e2e.py`, `49.75s` across 9 end-to-end Git operations):
  - Conflict detection without `--chain`, safe hook chaining with `--chain`, clean commit pass + user hook execution, medium-severity commit allowed with warning, high-severity SQLi blocked, critical-severity AWS key blocked, unstaged changes excluded from staged index review, fail-closed block on unreachable remote API, and clean `uninstall` restoring original user hook.

### Live Production Acceptance (`https://codeguard-qid9.onrender.com`)
- **Code Analyzer (`POST /review`)**:
  - Deterministic Only (`safe_python`, `sqli_python`, `creds_python`, `cmd_python`, `js_vuln`): **673 ms – 1,890 ms** (`HTTP 200`, `completed`, 2/2 secret redactions).
  - Hybrid (`SAST + AI`): **2,179 ms – 4,456 ms** (`HTTP 200`, `completed`, `ai=True`), including prompt-injection resistance (`prompt_inj` → `high` in `2,881 ms`).
- **Repository Analyzer (`POST /review-repo`)**:
  - Invalid URL (`gitlab.com`) rejected with `HTTP 400`.
  - Public GitHub repo (`parthbhosale007/CodeGuard` @ `main` `e2a7f5b`): **87.44 s** end-to-end (`20` discovered, `16` deterministic-scanned, `4` AI-reviewed, `4` skipped `unsupported_extension`, honest `partial` status due to `max_ai_files`), plus `HTTP 200` Markdown (`39,935` bytes) and JSON (`167,790` bytes) exports.
- **Fresh-Venv Git Gatekeeper (`codeguard 1.0.0`)**:
  - Local deterministic mode: `4.21 s – 6.31 s` per commit (`clean` allowed, `medium` warned, `high`/`critical` blocked, original hook restored on `uninstall`).
  - Explicitly authorized remote-AI mode: `6.91 s – 9.02 s` per commit (`clean` allowed, `high` SQLi blocked).
- **GitHub Actions CI**: Verified passing `CodeGuard Security Gate` run (`50009971962`).

---

## 🛠️ Deployment Instructions

### Local Development
```bash
python -m venv .venv
# Windows: .\.venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r ai-service/requirements.txt
pip install --no-deps -e .

# Start FastAPI backend
cd ai-service
uvicorn app:app --host 127.0.0.1 --port 8000 --reload

# Serve frontend (in another terminal)
cd frontend
python -m http.server 5500
```
Open `http://127.0.0.1:5500/index.html` (automatically targets `http://127.0.0.1:8000` when served on localhost).

### Render (Backend) & Vercel (Frontend)
- **Render**: Root directory `ai-service`, build command `pip install -r requirements.txt`, start command `uvicorn app:app --host 0.0.0.0 --port 10000`, environment variables `GROQ_API_KEY` and optional `GITHUB_TOKEN`.
- **Vercel**: Root directory `frontend` (static HTML/JS).
