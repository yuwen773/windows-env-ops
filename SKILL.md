---
name: windows-env-ops
description: >-
  Windows 开发环境与工具链运维大师 (Windows Env Ops) — Evidence-first Windows 10/11
  PATH shadowing, AppExecLink Store-stub, encoding/switch, drift, and redacted baseline
  diagnostician and reversible tuner. Use when diagnosing multi-version Python/Node/Java
  PATH hijacks, Machine-overrides-User PATH traps, Microsoft Store python/python3 stubs,
  broken Oracle javapath shims, GBK/CP936 encoding, 260-char MAX_PATH, non-admin symlink
  failures, dead env vars, or exporting a redacted baseline & drift diff. Workflow:
  (1) zero-admin 6-phase audit (AppExecLink reparse decoding, semantic grouping, pairing);
  (2) AskUserQuestion gate; (3) Dry-Run, single UAC launcher, REG_EXPAND_SZ & LIFO undo;
  (4) 12-metric diff & fail-closed redacted baseline. Triggers: 环境体检, PATH阴影,
  工具链冲突, WindowsApps空壳, GBK乱码, PYTHONUTF8, 长路径260, 开发者模式, 环境漂移,
  换机快照, Windows PATH hijack, App Execution Alias, env drift. Do NOT use for
  Linux/macOS, forcing system Beta UTF-8, or unredacted secret export.
---

# Windows Env Ops — Windows 开发环境与工具链运维大师

An evidence-first, fail-closed Windows 10/11 developer environment, toolchain shadowing,
encoding/switch, and drift operations skill. It combines **zero-admin `IO_REPARSE_TAG_APPEXECLINK`
reparse inspection** (accurately separating Microsoft Store `AppInstallerPythonRedirector.exe`
stubs from real MSIX apps like `pwsh.exe`, `wt.exe`, and `winget.exe`), **semantic PATH
precedence & paired-toolchain health checks**, **Dry-Run + split-privilege reversible fixes
that preserve `REG_EXPAND_SZ` with LIFO undo**, and **fail-closed secret-redacted baseline
exports with drift diffing**.

---

## Core Safety & Interaction Rules (Non-Negotiable)

1. **Hard-Refused Red Lines (Enforced in Code)**:
   NEVER apply high-blast-radius OS hacks:
   - Never force Windows system-wide **Beta: Use Unicode UTF-8 (`ACP=65001`)** (`force_system_beta_utf8` / `set_system_acp_utf8`) — it breaks legacy CJK/enterprise/campus desktop apps. Use layered, zero-side-effect UTF-8 controls (`PYTHONUTF8=1`, Git `core.quotepath=false`, terminal/profile UTF-8) instead.
   - Never strip protected Windows system paths (`%SystemRoot%\System32`, `%SystemRoot%`, `WindowsPowerShell\v1.0`) or the entire `%LOCALAPPDATA%\Microsoft\WindowsApps` folder from PATH (real MSIX apps `winget.exe`, `wt.exe`, `pwsh.exe` live there).
   - Never delete any `WindowsApps` alias without first proving via `FSCTL_GET_REPARSE_POINT` (`0x8000001B`) that its target is `AppInstallerPythonRedirector.exe`.
   - Never export unredacted secrets (`export_unredacted_secrets`).
2. **Read-Only Discovery First & Semantic Grouping**:
   Always run [env-audit.ps1](./scripts/env-audit.ps1) before proposing changes. Never confuse same-directory multi-extension wrappers (`npm` + `npm.cmd`) or same-install `conda` subdirs with cross-install shadowing, and always verify `Machine` vs `User` vs `Process` PATH planes.
3. **Preserve `REG_EXPAND_SZ` & Broadcast `WM_SETTINGCHANGE`**:
   Never mutate `Path` via `[Environment]::SetEnvironmentVariable('Path', ...)` (which silently degrades `REG_EXPAND_SZ` into `REG_SZ`). Always write `Path` via `.NET RegistryKey.SetValue(..., RegistryValueKind.ExpandString)` and broadcast `WM_SETTINGCHANGE` (`Environment`).
4. **Mandatory `AskUserQuestion` Checkpoints & Dual-Switch Auth Gate**:
   - Use the host runtime's structured choice tool (`ask_question` / `AskUserQuestion`) to let the user pick fixes and preferred default runtimes (never guess which Python/JDK/Node version the user wants!).
   - Always preview via default **Dry-Run** (0 mutations); execute ONLY with `-Execute -ConfirmedByUser` after explicit approval.
5. **Split Privilege Planes, UAC UX, Targeted Backups & LIFO Rollback**:
   - Execute User-plane actions (`User` env vars, Git config, verified `AppInstallerPythonRedirector` alias removal) immediately and generate `undo.ps1`.
   - Back up ONLY the specific keys/values touched by the plan — never copy untouched user secrets into backup files.
   - Package all Machine-plane actions (`Machine` PATH/env vars, `LongPathsEnabled`, `Developer Mode`) into **ONE** UAC `.cmd` launcher via [new-admin-launcher.ps1](./scripts/new-admin-launcher.ps1) with matching `run_undo_admin.cmd`.
   - **UAC Trigger UX**: Ask explicit authorization via `AskUserQuestion` before triggering UAC. In non-interactive agent terminals where Windows rejects `runas` (`The request is not supported`), transparently provide the single `run_admin_env.cmd` path (with `Win + R` one-liner) and wait for `=== ADMIN APPLY COMPLETE ===`.

---

## End-to-End 4-Stage Workflow

Resolve `<SKILL_DIR>` to the directory containing this `SKILL.md`.

### Stage 1: Zero-Admin 6-Phase Read-Only Audit
1. Load [env-diagnosis-playbook.md](./references/env-diagnosis-playbook.md) for Windows PATH precedence, `APPEXECLINK` reparse internals, `REG_EXPAND_SZ` rules, and encoding guardrails.
2. Run [env-audit.ps1](./scripts/env-audit.ps1) to capture the **Before** JSON baseline:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\env-audit.ps1" -OutJson "<TEMP>\env_before.json"
   ```
   Collects 100% read-only without Admin:
   - **Locale & Encoding**: OS build, `SystemACP`/`OEMCP`, `PYTHONUTF8`, PS 5.1/7 & ExecutionPolicy, profiles.
   - **Developer Switches & Git**: `LongPathsEnabled`, `Developer Mode`, Git `core.autocrlf`/`longpaths`/`quotepath`, `http.sslcainfo` existence check.
   - **Dual-Plane PATH Topology**: `Machine` vs `User` raw unexpanded entries, Registry kind (`ExpandString` vs `String`), length, dead/duplicate entries.
   - **Semantic Shadowing & `APPEXECLINK` Inspection**: `where.exe` grouped by directory, `FSCTL_GET_REPARSE_POINT` target decoding (`STORE_REDIRECTOR_STUB` vs `REAL_MSIX_APP`), `Machine`-shadows-`User` precedence inversion detection.
   - **Paired Toolchain Health**: Live `java -version` exit code vs `JAVA_HOME`, `python` vs `pip` root match, `node`/`npm`/`go`/`rustc`/`dotnet`/`pwsh`/`winget` probes.
   - **Env Hygiene (Fail-Closed Redaction)**: Dead path-like env vars (`*_HOME`/`*_DIR`/`*_ROOT`/`*_PATH`) with word-boundary + token-prefix redaction (never redacts `PATHEXT` or `*_PATH`, always redacts `*_API_KEY`/`*_TOKEN`/`*_PASSWORD`/`*_PAT`).
3. Present ranked P0/P1/P2 findings and **STOP** — use `AskUserQuestion` to let the user choose fixes and preferred default runtimes.

### Stage 2: Build Reversible Plan & Dry-Run Preview
1. Construct a declarative JSON plan per [plan-schema.md](./references/plan-schema.md) containing only user-approved items.
2. Run default **Dry-Run** preview (0 mutations):
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\invoke-env-plan.ps1" -PlanPath "<PLAN_JSON>"
   ```
3. Confirm exact Dry-Run actions, privilege split, and rollback coverage via `AskUserQuestion`.

### Stage 3: Split-Privilege Execution & Single UAC Launcher
Run with both authorization switches after explicit approval:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\invoke-env-plan.ps1" -PlanPath "<PLAN_JSON>" -Execute -ConfirmedByUser
```
- User-plane actions apply immediately and generate `<runDir>\undo.ps1`.
- Machine-plane actions package into `<runDir>\run_admin_env.cmd` + `<runDir>\run_undo_admin.cmd`.
- Run the single UAC launcher and wait for `=== ADMIN APPLY COMPLETE ===`.

### Stage 4: 12-Metric Verification, Drift Diff & Sanitized Baseline Export
1. Capture the **After** snapshot with `-RefreshProcessEnv` (so stale inherited IDE `PATH` does not mask Registry updates) and compare:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\env-audit.ps1" -RefreshProcessEnv -OutJson "<TEMP>\env_after.json"
   powershell -NoProfile -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\compare-env.ps1" -BeforeJson "<TEMP>\env_before.json" -AfterJson "<TEMP>\env_after.json"
   ```
2. Optionally export a fail-closed redacted baseline bundle for drift tracking or guided workstation rebuilds:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File "<SKILL_DIR>\scripts\export-baseline.ps1" -OutDir "<OUT_DIR>"
   ```
   (Pass `-SkipWinget` for fast offline/CI exports; post-export secret self-check automatically deletes any file matching secret token prefixes.)
