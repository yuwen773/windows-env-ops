<sub>🌐 <a href="README.md">中文</a> · <b>English</b></sub>

<div align="center">

# Windows Env Ops | Developer Environment, PATH Shadowing & Drift Master

> *"Python 3.13 is at the top of User PATH yet `python` still launches Anaconda; `python3` pops up the Microsoft Store; `java -version` silently dies with exit code -1; CP936/GBK breaks scripts; and exporting a migration snapshot risks leaking API keys."*

[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-windows--env--ops-blueviolet)](SKILL.md)
[![skills.sh](https://skills.sh/b/yuwen773/windows-env-ops)](https://skills.sh/yuwen773/windows-env-ops)
[![Windows CI](https://github.com/yuwen773/windows-env-ops/actions/workflows/ci.yml/badge.svg)](https://github.com/yuwen773/windows-env-ops/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-blue)](SKILL.md)
[![Runtime](https://img.shields.io/badge/Runtime-Antigravity%20%7C%20Claude%20Code%20%7C%20Codex%20%7C%20Cursor-10b981)](SKILL.md)
[![Zero API](https://img.shields.io/badge/API%20Key-Zero%20Required-brightgreen)](SKILL.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**An evidence-first, fail-closed Windows 10/11 developer environment operations skill: zero-admin `APPEXECLINK` reparse inspection (separates Store Python stubs from real MSIX apps like `pwsh`/`wt`/`winget`), semantic `Machine`-vs-`User` PATH & paired toolchain auditing, `REG_EXPAND_SZ`-preserving reversible fixes with single UAC & LIFO undo, and 12-metric drift diffing + zero-secret baseline exports.**

</div>

---

<img src="assets/demo.gif" alt="windows-env-ops live verified demo" width="100%" />
<sub>Live verified 4-scene replay (Zero-Admin 6-Phase Audit & `APPEXECLINK` decoding → Safety & Auth Guardrails → Isolated Sandbox Dry-Run / Execute / LIFO Undo → 12-Metric Before/After Drift Diff & Secret-Redacted Export). Fully reproducible via <a href="demo/capture-real-demo.ps1">demo/capture-real-demo.ps1</a> and <a href="demo/render_demo_gif.py">demo/render_demo_gif.py</a>.</sub>

---

## Verified Live Workstation Result (Anonymized)

Full 4-stage run on a Windows 11 Build 26200 developer laptop (`zh-CN/en-US`, `ACP=936` GBK — full case in [examples/real-workstation-case.md](examples/real-workstation-case.md)):

| Metric | Before | After | Delta |
|---|---|---|---|
| **Broken Primary Toolchains (`java`)** | `1` (Oracle shim `Exit=-1`) | **`0`** (Corretto 21 LTS `Exit=0`) | **`-1`** |
| **Store Stub Primary Hijacks (`python3`)** | `1` (`PythonRedirector`) | **`0`** (`pwsh`/`wt`/`winget` untouched) | **`-1`** |
| **Store Stub Total Residuals** | `2` (`python` + `python3`) | **`0`** | **`-2`** |
| **Dead Path-Like Env Vars** | `2` (`CATALINA_HOME` / `ERLANG_HOME`) | **`0`** | **`-2`** |
| **Win32 `LongPathsEnabled`** | `OFF (0)` | **`ON (1)`** | **Unlocked** |
| **Windows Developer Mode** | `OFF (0)` | **`ON (1)`** | **Unlocked** |
| **`PYTHONUTF8` (Layered UTF-8)** | `OFF (0)` | **`ON (1)`** (`sys.flags.utf8_mode = 1`) | **Enabled** |
| **Git `core.quotepath = false`** | `OFF (0)` | **`ON (1)`** | **Enabled** |
| **Machine `Path` Registry Kind** | `REG_SZ` (degraded) | **`REG_EXPAND_SZ`** | **Restored** |
| **Ranked Findings (`P0/P1/P2`)** | `2 / 9 / 3` | **`0 / 4 / 1`** | **`-9` (0 P0 left)** |

---

## Quick Start

```bash
# Option 1: Install via skills CLI (recommended)
npx skills add yuwen773/windows-env-ops

# Option 2: Clone directly into your Agent skills directory
git clone https://github.com/yuwen773/windows-env-ops ~/.agents/skills/windows-env-ops
```

First prompt to give your Agent:
```text
Run a read-only Windows developer environment audit first (do not modify Registry or PATH). Check Machine-vs-User PATH shadowing, WindowsApps Store stubs vs real MSIX apps, broken toolchains, encoding/LongPaths/Developer Mode switches, and dead env vars, then let me choose fixes via options.
```

---

## Why It Stands Out

- **Zero-Admin `IO_REPARSE_TAG_APPEXECLINK` (`0x8000001B`) Decoder**: Reads reparse targets directly via `FSCTL_GET_REPARSE_POINT` — removes only `AppInstallerPythonRedirector.exe` stubs and hard-refuses stripping `WindowsApps` from PATH or touching `pwsh.exe`/`wt.exe`/`winget.exe`.
- **Semantic Shadowing & Paired Health Checks**: Eliminates same-directory false positives (`npm` + `npm.cmd`), separates `Machine` / `User` / `Process` planes, and verifies live `java -version` exit code vs `JAVA_HOME` plus `python`/`pip` root pairing.
- **Layered Encoding Guardrails**: Hard-refuses forcing OS-wide Beta UTF-8 (`ACP=65001`), using safe `PYTHONUTF8=1` + Git `core.quotepath=false` instead.
- **`REG_EXPAND_SZ` Preservation & Targeted Backups**: Writes `Path` with `.NET RegistryKey.SetValue(..., ExpandString)` + `WM_SETTINGCHANGE`, backs up ONLY mutated keys (never copying untouched secrets), and generates LIFO `undo.ps1` + single UAC `run_admin_env.cmd` / `run_undo_admin.cmd`.
- **Fail-Closed Redacted Baseline & Drift Diff**: Word-boundary secret regex (never false-positives on `PATHEXT` or `*_PATH`) + value-prefix post-export self-check that deletes any file leaking a token pattern.

---

## Verification

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-skill.ps1
python scripts/build_skill.py --check
```

---

## Acknowledgments

- Inspired by Windows developer environment practices across [WinGet Configuration](https://github.com/microsoft/winget-cli), [chezmoi](https://github.com/twpayne/chezmoi), [Scoop](https://github.com/ScoopInstaller/Scoop), and the [skills.sh](https://skills.sh/) ecosystem.
- Polished and live-verified against a real Windows 11 Build 26200 workstation following the Luban skill-craftsmanship workflow.

---

## License

[MIT](LICENSE)

---

<div align="center">

*Windows Workstation Ops Quintet — Evidence first, reversible cuts only.*

[windows-storage-ops](https://github.com/yuwen773/windows-storage-ops) · [windows-network-ops](https://github.com/yuwen773/windows-network-ops) · [windows-app-migrate](https://github.com/yuwen773/windows-app-migrate) · [windows-perf-ops](https://github.com/yuwen773/windows-perf-ops) · [windows-env-ops](https://github.com/yuwen773/windows-env-ops)

</div>
