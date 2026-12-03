# Real Workstation Case Study (Anonymized)

Full end-to-end live verification of `windows-env-ops` on a Windows 11 Build 26200 developer laptop
(`SystemLocale=zh-CN`, `UILocale=en-US`, `SystemACP=936` GBK). All personal usernames, local drive
aliases, and secret keys have been anonymized.

---

## 1. Initial Zero-Admin 6-Phase Audit (`Before`)

Running `env-audit.ps1 -OutJson env_before.json` without Administrator rights uncovered **2 P0, 9 P1, and 3 P2** issues on a heavily maintained dev workstation:

- **[P0] Broken Primary `java` Toolchain (`ORACLE_JAVAPATH_SHIM`)**:
  - `C:\Program Files\Common Files\Oracle\Java\javapath\java.exe` sat at **Machine PATH `[2]`** (above `C:\Windows\system32`) and exited silently with **`ExitCode = -1`** (empty stdout/stderr), completely hijacking the healthy `JAVA_HOME` (`C:\Users\<USER>\.jdks\corretto-21.0.7\bin\java.exe`, OpenJDK 21.0.7 LTS at Machine PATH `[12]`).
- **[P0] Microsoft Store `python3` Stub Hijack**:
  - `FSCTL_GET_REPARSE_POINT` (`0x8000001B`) decoded `WindowsApps\python3.exe` → `AppInstallerPythonRedirector.exe` (`STORE_REDIRECTOR_STUB`), while accurately classifying `WindowsApps\pwsh.exe` (PowerShell 7.7), `wt.exe`, and `winget.exe` as **`REAL_MSIX_APP`** (zero false alarms).
- **[P1] Developer Switches & GBK Codepage Traps**:
  - `LongPathsEnabled = 0` (260-char Win32 `MAX_PATH` active)
  - `Developer Mode` off (non-admin symlink creation blocked)
  - `SystemACP = 936` (GBK) with `PYTHONUTF8` unset (previously forcing manual `python -X utf8`)
- **[P1] Machine-Overrides-User Precedence Inversion & Dead Env Vars**:
  - Machine PATH `conda` Python 3.14 shadowed User PATH `[1-2]` standalone Python 3.13 (user intentionally chose to keep `conda` as default).
  - Dead Machine variables: `CATALINA_HOME` and `ERLANG_HOME` pointing to uninstalled directories.
- **[P2] Git `core.quotepath` & Registry `Path` Kind Degradation**:
  - `core.quotepath` unset (CJK filenames rendered as octal escapes); Machine & User `Path` both degraded from `REG_EXPAND_SZ` to `REG_SZ`.
- **Fail-Closed Secret Redaction**:
  - 3 real User secret variables (`*_API_KEY`, `*_PASSWORD`, `*_PASS`) automatically redacted to `<REDACTED>` while `PATHEXT`, `PLAYWRIGHT_BROWSERS_PATH`, and `CLAUDE_CODE_GIT_BASH_PATH` were preserved without false positives.

---

## 2. User-Approved Reversible Plan (Split Privilege)

After interactive `AskUserQuestion` selection and **Dry-Run** preview (0 mutations), 9 actions executed via `-Execute -ConfirmedByUser`:
- **User Plane (4 actions, immediate, zero UAC)**:
  1. Set User `PYTHONUTF8 = 1`
  2. Set Git global `core.quotepath = false`
  3. Disable verified `WindowsApps\python.exe` Store redirector stub
  4. Disable verified `WindowsApps\python3.exe` Store redirector stub
- **Admin Plane (5 actions, single UAC `.cmd` launcher + `run_undo_admin.cmd`)**:
  5. Remove broken `C:\Program Files\Common Files\Oracle\Java\javapath` from Machine PATH (restoring `REG_EXPAND_SZ`)
  6. Enable `LongPathsEnabled = 1`
  7. Enable Windows Developer Mode (`AllowDevelopmentWithoutDevLicense = 1`)
  8. Remove dead Machine `CATALINA_HOME`
  9. Remove dead Machine `ERLANG_HOME`

---

## 3. Verified 12-Metric Before / After & Drift Comparison

Captured with `env-audit.ps1 -RefreshProcessEnv -OutJson env_after.json` and `compare-env.ps1`:

| Metric | Before | After | Delta |
|---|---|---|---|
| Broken Primary Toolchains | 1 | 0 | -1 |
| Store Stub Primary Hijacks | 1 | 0 | -1 |
| Store Stub Total Residuals | 2 | 0 | -2 |
| Multi-Install Shadowed Cmds | 5 | 3 | -2 |
| Dead PATH Entries | 0 | 0 | 0 |
| Dead Path-Like Env Vars | 2 | 0 | -2 |
| Win32 LongPathsEnabled | OFF (0) | ON (1) | CHANGED |
| Windows Developer Mode | OFF (0) | ON (1) | CHANGED |
| PYTHONUTF8 Effective | OFF (0) | ON (1) | CHANGED |
| Git `core.quotepath = false` | OFF (0) | ON (1) | CHANGED |
| Active `java` Target | `Oracle\Java\javapath\java.exe` (`healthy=False`) | `corretto-21.0.7\bin\java.exe` (`healthy=True`) | CHANGED |
| Ranked Findings (`P0/P1/P2`) | `2/9/3` | `0/4/1` | **`-9`** |

### Direct Live Smoke Checks (After)
- `java -version` → `ExitCode = 0`, `openjdk version "21.0.7" 2025-04-15 LTS (Corretto-21.0.7.6.1)`
- `python -c "import sys; print(sys.flags.utf8_mode, sys.getdefaultencoding())"` → `1 utf-8`
- `where.exe python3` → no Microsoft Store redirector hijack
- `export-baseline.ps1` → `Secret Self-Check: PASSED (0 secret patterns leaked)` (3 User secret keys exported solely as `<TODO_SET_SECRET>` placeholders)
