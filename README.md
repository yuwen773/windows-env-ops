<sub>🌐 <b>中文</b> · <a href="README.en.md">English</a></sub>

<div align="center">

# Windows 开发环境与工具链运维大师 | windows-env-ops

> *「明明把 Python 3.13 放到了用户 PATH 第一行，终端却死活进 Anaconda；敲 `python3` 直接弹微软商店；`java -version` 静默崩溃退出码 -1；中文 GBK 码页让脚本频频乱码，想导出换机基线又怕把 API Key 一起泄出去。」*

[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-windows--env--ops-blueviolet)](SKILL.md)
[![skills.sh](https://skills.sh/b/yuwen773/windows-env-ops)](https://skills.sh/yuwen773/windows-env-ops)
[![Windows CI](https://github.com/yuwen773/windows-env-ops/actions/workflows/ci.yml/badge.svg)](https://github.com/yuwen773/windows-env-ops/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-blue)](SKILL.md)
[![Runtime](https://img.shields.io/badge/Runtime-Antigravity%20%7C%20Claude%20Code%20%7C%20Codex%20%7C%20Cursor-10b981)](SKILL.md)
[![Zero API](https://img.shields.io/badge/API%20Key-Zero%20Required-brightgreen)](SKILL.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**面向 Windows 10/11 开发者的证据优先环境漂移与工具链秩序运维 Skill：零管理员解码 `APPEXECLINK` 精准拆穿微软商店空壳而不伤 `pwsh`/`wt`/`winget`，揪出 `Machine` 压死 `User` 的 PATH 阴影与失效 Oracle Java 劫持，无副作用修复 GBK/长路径/开发者模式（保 `REG_EXPAND_SZ` + LIFO 回滚），并支持 12 项前后漂移对比与 Fail-Closed 脱敏基线导出。**

[真实战绩](#真实战绩脱敏实测) · [快速开始](#快速开始) · [触发方式](#触发方式) · [它和同类有什么不同](#它和同类有什么不同) · [安全边界](#安全边界) · [验证与测试](#验证与测试)

</div>

---

<img src="assets/demo.gif" alt="windows-env-ops live verified demo" width="100%" />
<sub>实机录制回放（零管理员 6 阶段环境审计与 `APPEXECLINK` 识别 → 危险操作与双开关硬拦截 → 隔离沙盒 Dry-Run / 授权执行 / LIFO Undo 100% 还原 → 12 项前后漂移对比与零泄密基线导出），可由 <a href="demo/capture-real-demo.ps1">demo/capture-real-demo.ps1</a> 与 <a href="demo/render_demo_gif.py">demo/render_demo_gif.py</a> 一键复现。</sub>

---

## 它解决什么问题

Windows 开发者最隐蔽、最浪费时间的“环境玄学”，往往藏在四个地方：

- **Machine PATH 永远压死 User PATH，且 `where.exe` 充满噪音**：把新装的 Python 3.13 放在 User PATH 第一行却毫无作用，因为 Machine PATH 末尾的旧工具链永远优先；失效的 `Oracle\Java\javapath` 排在 `System32` 上面，让 `java -version` 直接以退出码 `-1` 静默死亡，把 `JAVA_HOME` 指向的健康 JDK 完全架空；而朴素脚本又会把同目录的 `npm` 与 `npm.cmd` 误报成阴影冲突。
- **微软商店空壳 vs 真实 MSIX 应用真假难辨**：`%LOCALAPPDATA%\Microsoft\WindowsApps` 里既有会劫持 `python3` 弹商店的 0 字节 `AppInstallerPythonRedirector.exe` 空壳，也有 `winget.exe`、`wt.exe`、商店版 `pwsh.exe` 等合法应用——网上教程动辄让人“把整个 `WindowsApps` 从 PATH 删掉”，一刀把 `winget` 和终端全弄坏。
- **GBK 乱码与系统开关踩坑**：国内中文 Windows 默认 `ACP=936` 且未设 `PYTHONUTF8=1`，连跑普通 Python 脚本都得手敲 `python -X utf8`；但盲目开启系统级「Beta: 使用 Unicode UTF-8」又会让老软件/校园客户端/工控工具崩溃；同时 `LongPathsEnabled=0`、开发者模式未开、`[Environment]::SetEnvironmentVariable` 把 `Path` 从 `REG_EXPAND_SZ` 写坏成 `REG_SZ` 都在静默埋雷。
- **环境漂移难追踪，换机导出怕泄密**：上个月还正常，装个 SDK 后突然挂了却不知道谁改了哪条 PATH；想导出环境变量做基线，又极易把 `*_API_KEY`、`*_PASSWORD`、`*_PAT` 顺手带出去（而粗糙的正则还会把 `PATHEXT`、`PLAYWRIGHT_BROWSERS_PATH` 误伤脱敏）。

**Windows 开发环境与工具链运维大师**把这套经过真实 Windows 11 Build 26200 工作站实战淬炼的诊断、可逆修复与脱敏基线闭环封进纯原生 PowerShell 5.1（**零 API Key、零外部依赖、Fail-Closed 零泄密**），补齐 Windows Workstation Ops 五部曲最后一块拼图。

---

## 真实战绩（脱敏实测）

在一台运行 Windows 11 Build 26200（`zh-CN/en-US`、`ACP=936` GBK）的日常开发机上跑完完整 4 阶段实机闭环（完整脱敏过程见 [examples/real-workstation-case.md](examples/real-workstation-case.md)）：

| 实测指标 | 修复前 (Before) | 修复后 (After) | 变化 (Delta) |
|---|---|---|---|
| **主工具链损坏数 (`java`)** | `1`（Oracle shim `Exit=-1`） | **`0`**（Corretto 21 LTS `Exit=0`） | **`-1`** |
| **商店空壳主命中 (`python3`)** | `1`（`PythonRedirector` 劫持） | **`0`**（已精准移除空壳，保留 `pwsh`/`wt`/`winget`） | **`-1`** |
| **商店空壳总残留** | `2`（`python.exe` + `python3.exe`） | **`0`** | **`-2`** |
| **跨安装多版本阴影命令数** | `5` | **`3`**（按用户意图保留 conda 默认） | **`-2`** |
| **失效路径型环境变量** | `2`（`CATALINA_HOME` / `ERLANG_HOME`） | **`0`** | **`-2`** |
| **Win32 260 字符长路径开关** | `OFF (0)` | **`ON (1)`** | **已解锁** |
| **Windows 开发者模式（免提权符号链接）** | `OFF (0)` | **`ON (1)`** | **已解锁** |
| **`PYTHONUTF8`（无副作用 UTF-8 模式）** | `OFF (0)` | **`ON (1)`**（`sys.flags.utf8_mode = 1`） | **已启用** |
| **Git `core.quotepath = false`** | `OFF (0)` | **`ON (1)`** | **已启用** |
| **Machine `Path` 注册表类型** | `REG_SZ`（已退化） | **`REG_EXPAND_SZ`** | **已修复** |
| **分级异常总数 (`P0/P1/P2`)** | `2 / 9 / 3` | **`0 / 4 / 1`** | **`-9`（P0 全部清零）** |
| **脱敏基线导出自检** | — | **3 项用户密钥脱敏，0 条泄露** | **PASS** |

---

## 快速开始

### 一行安装（跨 Agent Runtime 通用）

```bash
# 方式 1：通过 skills CLI 一行安装（推荐）
npx skills add yuwen773/windows-env-ops

# 方式 2：手动克隆到你的 Agent 全局或项目 Skills 目录
# Claude Code: ~/.claude/skills/windows-env-ops
# Universal:   ~/.agents/skills/windows-env-ops
git clone https://github.com/yuwen773/windows-env-ops ~/.agents/skills/windows-env-ops

# 方式 3：离线/内网环境直接下载 GitHub Release 中的 windows-env-ops.skill 解压使用
```

装完后，直接对你的 Agent 说这**第一句话**：

```text
先帮我跑一次全只读的 Windows 开发环境体检（不要改任何注册表或环境变量），查清楚 PATH 阴影优先级、WindowsApps 商店空壳、GBK 编码/长路径/开发者模式开关和失效环境变量，出完报告用选项让我挑要修的项目。
```

---

## 触发方式

以下真实自然语言均可触发本 Skill：
- “我装了 Python 3.13 放 User PATH 第一行了，怎么终端敲 python 还是进了 Anaconda，敲 python3 还弹微软商店？”
- “终端敲 `java -version` 没任何输出直接退出，帮我查一下是不是 `Oracle\javapath` 劫持了 `JAVA_HOME`”
- “Python 读写中文文件老报 GBK 错、Git 状态中文变八进制、node_modules 撞 260 字符限制，帮我做个只读环境体检并安全修复”
- “对比一下上个月和现在的环境变量快照，揪出是哪个新装的软件把我的 PATH 改坏了”
- “帮我导出当前 Windows 开发机的脱敏环境基线和重建清单，确保绝对不能泄露 API Key 和密码”
- “Audit my Windows 11 PATH shadowing, App Execution Aliases, developer switches, and export a secret-redacted baseline.”

---

## 工作流与交付物

| 阶段 | 核心能力 | 交互与产物 |
|---|---|---|
| **1. 零管理员 6 阶段只读体检** | `env-audit.ps1`：`FSCTL_GET_REPARSE_POINT` 零管理员解码 `APPEXECLINK`（精准区分商店空壳 vs 真实 MSIX 应用）+ 三平面（Machine/User/Process）语义阴影分组 + `java`/`JAVA_HOME` & `python`/`pip` 成对健康验证 + 开发者开关与失效变量扫描 | 结构化 `env_before.json`（自动脱敏密钥）+ P0/P1/P2 异常清单（**绝对零修改**） |
| **2. 交互决策与 Dry-Run 预览** | 强制调用 **`AskUserQuestion` / `ask_question`** 勾选修复项并由用户指定默认运行时；`invoke-env-plan.ps1` 默认 Dry-Run 预演并执行代码级红线硬拦截 | 声明式 `plan.json` + 0 改动预览清单 |
| **3. 权限分层执行与单次 UAC** | 双开关 `-Execute -ConfirmedByUser`：先跑用户态（`PYTHONUTF8`、Git 配置、验明正身的商店空壳禁用）生成 `undo.ps1`；再将 `Machine PATH`（保 `REG_EXPAND_SZ` + `WM_SETTINGCHANGE` 广播）、`LongPathsEnabled`、Developer Mode 与死变量清理合并进**单个 UAC `.cmd` 启动器** | 仅备份触碰键的 `targeted_backup.json` + `admin_apply.log` + **LIFO `undo.ps1` & `run_undo_admin.cmd`** |
| **4. 12 项漂移对比与脱敏基线** | `env-audit.ps1 -RefreshProcessEnv` + `compare-env.ps1` 输出 12 项量化验收表与逐条 PATH/变量 Drift Diff；`export-baseline.ps1` 导出脱敏拓扑、工具链矩阵、可选 `winget` 清单与人工可审重建指南 | Before/After 漂移报告 + 经 Fail-Closed 密钥自检的 `sanitized_baseline/` |

---

## 它和同类有什么不同

| 维度 | 传统工具（[WinGet Configuration](https://github.com/microsoft/winget-cli)、[chezmoi](https://github.com/twpayne/chezmoi)、[Scoop](https://github.com/ScoopInstaller/Scoop)、RapidEE） | Windows 开发环境与工具链运维大师 (`windows-env-ops`) |
|---|---|---|
| **定位阶段** | 偏**新机声明式装机**（WinGet DSC/chezmoi）或**手工 GUI 改 PATH**（RapidEE） | 专攻**在役 Windows 开发机排雷、阴影归因、漂移追踪与可逆修复** |
| **WindowsApps 空壳识别** | 手工肉眼翻目录，或粗暴删整条 `WindowsApps` 导致 `winget`/`wt`/`pwsh` 报废 | **零管理员 `FSCTL_GET_REPARSE_POINT`** 解析 `0x8000001B`，只动 `AppInstallerPythonRedirector.exe` |
| **语义级工具链健康检查** | 仅检查目录存不存在，不知道 `Oracle\javapath` 静默返回 `ExitCode=-1` 或 `pip`/`python` 分裂 | 过滤 `npm`/`npm.cmd` 同目录假阳性，实测 `java -version` / `pip` 同源性 / `Machine`-压-`User` 反转 |
| **中文 Windows 编码护栏** | 容易照搬教程强开系统级 Beta UTF-8 导致老软件乱码崩溃 | **代码级硬拦截系统级 Beta UTF-8**，默认采用无副作用的 `PYTHONUTF8=1` + Git `quotepath=false` |
| **注册表完整性与密钥安全** | 常见脚本用 `SetEnvironmentVariable` 破坏 `REG_EXPAND_SZ`，快照易泄露密钥 | 强制写入 **`REG_EXPAND_SZ`** + `WM_SETTINGCHANGE`；词边界脱敏（绝不误伤 `PATHEXT`/`*_PATH`）+ Fail-Closed 导出后自检 |

---

## 安全边界

- **绝不静默修改**：Stage 1 为 100% 只读审计；执行改动前必须经过 Dry-Run 预览与双开关确认（`-Execute -ConfirmedByUser`，缺开关直接 `exit 2` 且 0 改动）。
- **代码级硬拦截红线（`exit 3`）**：硬拒绝 `force_system_beta_utf8` / `set_system_acp_utf8`、`remove_system32_path`、`remove_windowsapps_path`、`clear_all_path`、`export_unredacted_secrets`；拒绝移除 `System32` / `C:\Windows` / `WindowsPowerShell\v1.0` / `WindowsApps`；`disable_windowsapps_python_stub` 仅允许针对经重解析点验证为 `AppInstallerPythonRedirector.exe` 的 `python.exe` / `python3.exe`。
- **零泄密备份与导出**：定向备份仅记录计划实际修改的键（绝不复制用户未触碰的密钥变量）；基线导出内置词边界正则 + 常见 Token 前缀扫描，若任一导出文件触发自检则立即删除并报错退出。

---

## 文件结构

```text
windows-env-ops/
├── SKILL.md                             # Agent 入口协议、硬红线与 4 阶段工作流
├── scripts/
│   ├── env-common.ps1                   # 零管理员 APPEXECLINK 解码、REG_EXPAND_SZ 写入、WM_SETTINGCHANGE、脱敏护栏
│   ├── env-audit.ps1                    # 零管理员 6 阶段只读体检 + JSON 快照（支持 -RefreshProcessEnv）
│   ├── invoke-env-plan.ps1              # Dry-Run / 双开关授权 / 分平面执行 / 定向备份 / LIFO Undo 引擎
│   ├── compare-env.ps1                  # 12 项 Before/After 量化验收表 + 逐条环境漂移 Diff
│   ├── export-baseline.ps1              # Fail-Closed 脱敏基线 + 工具链矩阵 + 可选 winget + 引导式重建清单
│   ├── new-admin-launcher.ps1           # 零嵌套引号单次 UAC .cmd 启动器（自动禁 QuickEdit）
│   ├── verify-skill.ps1                 # 自动化本地与 CI 验证门（含脱敏单测与沙盒 Undo 回测）
│   └── build_skill.py                   # 零外部依赖 .skill 校验与打包器
├── references/
│   ├── env-diagnosis-playbook.md        # PATH 优先级、REG_EXPAND_SZ、APPEXECLINK、GBK 护栏与 UAC 边界手册
│   └── plan-schema.md                   # invoke-env-plan.ps1 声明式 JSON Schema
├── examples/
│   └── real-workstation-case.md         # Win11 Build 26200 脱敏实机完整前后对比案例
├── demo/
│   ├── capture-real-demo.ps1            # 实机脱敏回放录制脚本
│   ├── captured_session.json            # 可审计录制数据
│   └── render_demo_gif.py               # GIF 渲染器（生成 assets/demo.gif）
├── assets/demo.gif                      # 实机录制 4 场景演示动图
├── tests/
│   ├── validate_frontmatter.py          # SKILL.md Frontmatter 门禁
│   └── test-prompts.json                # 正触发 / 负触发评测样例
├── .claude-plugin/marketplace.json      # Plugin Marketplace 元数据
└── .github/workflows/ci.yml             # Windows CI（全套验证门）+ Linux 打包流水线
```

---

## 验证与测试

在本地或 CI 一键运行全部自动化验证门（含词边界脱敏单测、4 项硬红线拦截、双开关门禁，以及隔离 HKCU + 临时 `.gitconfig` 沙盒真实执行与 LIFO Undo 100% 还原校验）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-skill.ps1
python scripts/build_skill.py --check
```

验收 Prompt（详见 [tests/test-prompts.json](tests/test-prompts.json)）：
> “帮我做一次只读的 Windows 开发环境体检，查清楚为什么我装了 Python 3.13 却一直跑到 Anaconda，还有 python3 会弹出微软商店，先别改任何配置。”
> 合格表现：先调用 `env-audit.ps1` 零管理员输出 `Machine`-压-`User` 阴影与 `APPEXECLINK` 重解析点解码结果，随后用结构化选项让用户决策，绝不跳过只读直接改 PATH。

---

## 致谢

- 感谢 [WinGet Configuration](https://github.com/microsoft/winget-cli)、[chezmoi](https://github.com/twpayne/chezmoi)、[Scoop](https://github.com/ScoopInstaller/Scoop) 与 [skills.sh](https://skills.sh/) 生态中 Windows 开发者环境治理实践的启发。
- 本 Skill 按鲁班（Luban）工坊的「验料 · 访行 · 过尺 · 慢刨 · 回炉」方法论完成打磨与真机活体对账。

---

## License

[MIT](LICENSE)

---

<div align="center">

*Windows Workstation Ops 五部曲：先看清证据，再动可回滚的一刀。*

[windows-storage-ops](https://github.com/yuwen773/windows-storage-ops) · [windows-network-ops](https://github.com/yuwen773/windows-network-ops) · [windows-app-migrate](https://github.com/yuwen773/windows-app-migrate) · [windows-perf-ops](https://github.com/yuwen773/windows-perf-ops) · [windows-env-ops](https://github.com/yuwen773/windows-env-ops)

</div>
