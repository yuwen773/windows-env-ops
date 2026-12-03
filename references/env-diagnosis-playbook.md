# Windows Environment Diagnosis Playbook

Deep reference for diagnosing Windows 10/11 developer environment drift, PATH shadowing,
App Execution Aliases, encoding traps, and safe reversible remediation.

---

## 1. Windows PATH Precedence & Registry Corruption Traps

### 1.1 Machine PATH Always Wins Over User PATH
When Windows constructs a process's `PATH`, it concatenates:
```text
Effective PATH = HKLM\...\Environment\Path  +  ";"  +  HKCU\Environment\Path
```
**Consequence**: Even if a developer puts `D:\Tools\python313\` at position `[1]` of **User PATH**,
any older or conflicting Python inside **Machine PATH** (even at position `[21]`, e.g., an all-users
Anaconda or Oracle Java install) will **permanently shadow** the User PATH entry.

`env-audit.ps1` tracks three distinct planes (`Machine`, `User`, and `Process` session-injected)
so it reports true `MACHINE_SHADOWS_USER` inversions without misclassifying session-injected paths
like `condabin`.

### 1.2 The `REG_EXPAND_SZ` → `REG_SZ` Degradation Bug
Calling `[Environment]::SetEnvironmentVariable('Path', $val, 'User'|'Machine')` in .NET / PowerShell
silently overwrites `Path` as **`REG_SZ` (`String`)** instead of **`REG_EXPAND_SZ` (`ExpandString`)**.
Once degraded, any `%SystemRoot%`, `%JAVA_HOME%`, or `%USERPROFILE%` entry stops expanding dynamically.
- Always read raw unexpanded values via `RegistryKey.GetValue('Path', '', RegistryValueOptions.DoNotExpandEnvironmentNames)`.
- Always write `Path` back via `RegistryKey.SetValue('Path', $val, RegistryValueKind.ExpandString)`.
- Always broadcast `WM_SETTINGCHANGE` (`lParam = "Environment"`) via `user32.dll` `SendMessageTimeoutW`.

### 1.3 Post-Mutation Verification in IDE/Agent Terminals
Child processes inherit their parent IDE's environment block. Updating Registry `Path` + broadcasting
`WM_SETTINGCHANGE` updates Explorer and newly launched top-level shells, NOT an already-running
IDE's integrated terminal. Pass `-RefreshProcessEnv` to `env-audit.ps1` (or call `Sync-ProcessEnv`)
during Stage 4 verification so `where.exe` and `java -version` reflect the fresh Registry state.

---

## 2. Zero-Admin `IO_REPARSE_TAG_APPEXECLINK` Inspection

`%LOCALAPPDATA%\Microsoft\WindowsApps` contains 0-byte reparse points (`0x8000001B`,
`IO_REPARSE_TAG_APPEXECLINK`). **NEVER remove `WindowsApps` from PATH** — legitimate Store/MSIX
developer tools (`winget.exe`, `wt.exe`, Store `pwsh.exe`) live there.

To separate Store redirector traps from real MSIX apps **without Admin rights**:
1. Open the file with `CreateFileW(path, 0, FILE_SHARE_READ|WRITE|DELETE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL)`.
2. Call `DeviceIoControl(FSCTL_GET_REPARSE_POINT = 0x000900A8)`.
3. Verify tag `0x8000001B` (`[uint32]`, note PowerShell 5.1 signed `Int32` literal trap: compare in C# as `0x8000001Bu`).
4. Skip the 12-byte header (4B tag + 2B length + 2B reserved + 4B version) and split the UTF-16LE payload on `\0`:
   - `[0]` PackageFamilyName (e.g. `Microsoft.DesktopAppInstaller_8wekyb3d8bbwe`)
   - `[1]` AppUserModelId / EntryPoint (e.g. `...!PythonRedirector` vs `...!App`)
   - `[2]` Target executable path:
     - **`AppInstallerPythonRedirector.exe`** → **`STORE_REDIRECTOR_STUB`** (safe to disable)
     - **`pwsh.exe` / `wt.exe` / `winget.exe`** → **`REAL_MSIX_APP`** (NEVER touch!)

---

## 3. Common Toolchain Shadowing & Failure Signatures

| Signature | Root Cause | Verification Method |
|---|---|---|
| `java -version` returns `ExitCode = -1` with empty stdout/stderr | Orphaned `C:\Program Files\Common Files\Oracle\Java\javapath` shim at top of Machine PATH masking healthy `JAVA_HOME` JDK | Run `Invoke-NativeCapture` on primary `java.exe` and check `ExitCode == 0` + `JAVA_HOME` root match |
| `python3` opens Microsoft Store or prints Store redirect message | `WindowsApps\python3.exe` (`AppInstallerPythonRedirector.exe`) is the first hit in PATH | Decode `APPEXECLINK` reparse buffer via `FSCTL_GET_REPARSE_POINT` |
| `pip install` installs packages invisible to `python` | `pip` and `python` resolve to different prefixes (e.g. Anaconda vs standalone Python) | Compare `pip --version` site-packages path against `python -c "import sys; print(sys.executable)"` |
| Same-dir false positive (`npm` + `npm.cmd`) | `where.exe` lists both POSIX shell shim and `.cmd` batch wrapper in the same directory | Group `where.exe` hits by normalized parent directory before flagging multi-install shadowing |

---

## 4. Encoding & Developer Switches (Why Layered > Nuclear)

| Setting | Recommendation | Why |
|---|---|---|
| **System Beta UTF-8 (`HKLM\...\CodePage\ACP = 65001`)** | **HARD REFUSED by default** | Breaks legacy GBK/Shift-JIS/Big5 Windows GUI apps, campus clients, industrial tools, and older scripts expecting ANSI codepage |
| **`PYTHONUTF8 = 1` (User Env)** | **Recommended** | Enables Python UTF-8 Mode (PEP 540) cleanly across all Python 3.7+ invocations without touching OS ANSI codepage |
| **`LongPathsEnabled = 1`** | **Recommended (Admin)** | Unlocks >260-char Win32 paths for `node_modules`, Python venvs, Cargo, and Rust/C++ builds |
| **Developer Mode (`AllowDevelopmentWithoutDevLicense = 1`)** | **Recommended (Admin)** | Allows non-admin symbolic link creation (`pnpm`, HuggingFace cache, Git symlinks, venvs) |
| **Git `core.quotepath = false`** | **Recommended (User)** | Displays CJK/UTF-8 filenames cleanly instead of `\344\270\255` octal escapes |
| **Git `core.autocrlf`** | **Report only, ask user** | `input` suits WSL2/Linux-heavy repos; `true` suits Windows-only teams — never silently rewrite without user choice |

---

## 5. Fail-Closed Secret Redaction & UAC Host Boundaries

1. **Word-Boundary Regex**: Match secret env var names using delimiter boundaries (`(^|[_-])(KEY|APIKEY|TOKEN|SECRET|PASS|PASSWORD|PWD|CRED|AUTH|COOKIE|BEARER|PAT|PRIVATE|CERT|SAS|DSN|CONNSTR)($|[_-])`), explicitly excluding `PATH`/`PATHEXT`/`PSModulePath` so `PAT` never falsely redacts `PATHEXT` or `PLAYWRIGHT_BROWSERS_PATH`.
2. **Value-Level Guard**: Also redact values matching known token prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `AIza`, `xox[baprs]-`, JWT `eyJ...`, PEM private keys). `export-baseline.ps1` runs a post-export self-check and deletes any generated file that trips the value guard.
3. **Targeted Backups Only**: `invoke-env-plan.ps1` backs up ONLY the specific keys mutated by the plan so untouched secrets in `HKCU\Environment` are never copied into run logs or backup JSONs.
4. **Non-Interactive Agent Terminals & UAC**: Inside redirected-stdio agent terminals, `Start-Process -Verb RunAs` fails with `The request is not supported` and `Shell.Application` COM hangs without a desktop window station. Always generate ONE clean `run_admin_env.cmd` + `run_undo_admin.cmd` via `new-admin-launcher.ps1` so the user confirms UAC once from their desktop session (e.g., via `Win + R` or double-click).
