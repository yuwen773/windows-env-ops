# Declarative Plan Schema (`invoke-env-plan.ps1`)

`invoke-env-plan.ps1` accepts a UTF-8 JSON plan file, validates every action against hard-refused
safety guards **before** Dry-Run or Execute, defaults to **Dry-Run (0 mutations)**, and requires
**both** `-Execute -ConfirmedByUser` to mutate state.

## Top-Level Structure

```json
{
  "plan_name": "workstation_live_env_fix",
  "actions": [
    { "type": "set_env_var", "scope": "User", "name": "PYTHONUTF8", "value": "1" },
    { "type": "set_git_config", "key": "core.quotepath", "value": "false" },
    { "type": "disable_windowsapps_python_stub", "alias_name": "python3.exe" },
    { "type": "path_remove_entry", "scope": "Machine", "entry": "C:\\Program Files\\Common Files\\Oracle\\Java\\javapath" },
    { "type": "set_long_paths", "enabled": 1 },
    { "type": "set_developer_mode", "enabled": 1 },
    { "type": "remove_env_var", "scope": "Machine", "name": "CATALINA_HOME" }
  ]
}
```

## Supported Action Types

| `type` | Plane | Required Fields | Optional Fields | Rollback Behavior (LIFO) |
|---|---|---|---|---|
| `set_env_var` | `User` / `Machine` | `scope`, `name`, `value` | `kind` (`String`\|`ExpandString`), `registry_root` (sandbox) | Restores exact prior value & `ValueKind`, or deletes if newly created |
| `remove_env_var` | `User` / `Machine` | `scope`, `name` | `registry_root` (sandbox) | Restores exact prior value & `ValueKind` |
| `path_remove_entry` | `User` / `Machine` | `scope`, `entry` | `registry_root` (sandbox) | Restores exact prior raw `Path` string & `ValueKind` (`REG_EXPAND_SZ` preserved on apply) |
| `path_add_entry` | `User` / `Machine` | `scope`, `entry` | `position` (`append`\|`prepend`), `registry_root` (sandbox) | Restores exact prior raw `Path` string & `ValueKind` |
| `set_git_config` | `User` | `key`, `value` | `git_config_file` (sandbox) | Restores prior Git config value or `--unset` if previously unset |
| `disable_windowsapps_python_stub` | `User` | `alias_name` (`python.exe`\|`python3.exe`) | `windowsapps_dir` (sandbox) | Only deletes if `FSCTL_GET_REPARSE_POINT` confirms `AppInstallerPythonRedirector.exe`; logs exact `ms-settings:appsfeatures-app` re-enable guide |
| `set_long_paths` | `Admin` | — | `enabled` (`1`\|`0`, default `1`) | Restores exact prior DWORD or removes property |
| `set_developer_mode` | `Admin` | — | `enabled` (`1`\|`0`, default `1`) | Restores exact prior DWORD or removes property |

## Hard-Refused Actions (Exit Code `3`)

The following action types or targets are rejected in code before Dry-Run or Execute:
- `force_system_beta_utf8`, `set_system_acp_utf8`
- `remove_windowsapps_path`, `remove_system32_path`, `clear_all_path`, `export_unredacted_secrets`
- `path_remove_entry` targeting `%SystemRoot%`, `System32`, `Wbem`, `WindowsPowerShell\v1.0`, or `Microsoft\WindowsApps`
- `disable_windowsapps_python_stub` targeting anything other than `python.exe` or `python3.exe` (or any file whose `APPEXECLINK` target is not `AppInstallerPythonRedirector.exe`)

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Dry-Run preview succeeded (0 mutations) or Authorized Execute succeeded |
| `2` | Authorization Gate blocked (`-Execute` passed without `-ConfirmedByUser`, 0 mutations) |
| `3` | Hard-refused safety block triggered (0 mutations) |
