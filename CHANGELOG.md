# Changelog

All notable changes to `windows-env-ops` will be documented in this file.

## [1.0.0] - 2026-12-03

### Added
- **Zero-Admin 6-Phase Environment Auditor (`scripts/env-audit.ps1`)**:
  - Zero-admin `IO_REPARSE_TAG_APPEXECLINK` (`0x8000001B`) reparse target decoder (`FSCTL_GET_REPARSE_POINT`) separating Microsoft Store `AppInstallerPythonRedirector.exe` stubs from legitimate MSIX apps (`pwsh.exe`, `wt.exe`, `winget.exe`).
  - Dual-plane `Machine` vs `User` vs `Process` PATH topology analysis, `REG_EXPAND_SZ` degradation detection, same-directory multi-extension false-positive filtering (`npm` vs `npm.cmd`), and paired toolchain health checks (`java` vs `JAVA_HOME`, `python` vs `pip`).
  - Developer switch & encoding audit (`LongPathsEnabled`, Developer Mode, `ACP`/`OEMCP`, `PYTHONUTF8`, Git `core.quotepath`/`longpaths`/`autocrlf`/`http.sslcainfo`).
  - `-RefreshProcessEnv` flag for accurate post-remediation verification inside existing IDE/agent shells.
- **Reversible Split-Privilege Execution Engine (`scripts/invoke-env-plan.ps1`)**:
  - Hard-refused safety guards blocking system-wide Beta UTF-8 forcing, protected Windows/`WindowsApps` PATH stripping, and non-Python MSIX alias tampering.
  - Default Dry-Run preview (0 mutations) + dual-switch authorization gate (`-Execute -ConfirmedByUser`).
  - Preserves `REG_EXPAND_SZ` on Registry `Path` writes, broadcasts `WM_SETTINGCHANGE`, backs up only targeted mutated keys (zero untouched secrets copied), and generates LIFO `undo.ps1` + single UAC `run_admin_env.cmd` / `run_undo_admin.cmd`.
- **12-Metric Verification & Drift Diff (`scripts/compare-env.ps1`)**:
  - Compares any two `env-audit.ps1` snapshots for both before/after verification and ongoing environment drift hunting.
- **Fail-Closed Redacted Baseline Exporter (`scripts/export-baseline.ps1`)**:
  - Word-boundary secret name + token-prefix redaction (zero false positives on `PATHEXT` / `*_PATH`) with post-export fail-closed secret self-check, portable `%USERPROFILE%` topology, optional `winget export --disable-interactivity`, and human-auditable `restore-guide.md`.
- **Automated Verification & Packaging (`scripts/verify-skill.ps1`, `scripts/build_skill.py`, `.github/workflows/ci.yml`)**:
  - Full PowerShell 5.1 AST, privacy hygiene, secret-redaction unit check, hard-refused guard tests, auth gate, and isolated HKCU + temp `.gitconfig` sandbox Dry-Run → Execute → LIFO Undo verification.
  - Reproducible 4-scene terminal showcase (`demo/capture-real-demo.ps1`, `demo/render_demo_gif.py`, `assets/demo.gif`).
