# Q8B 移植工作入口

**Windows 下必须使用新版 PowerShell（`pwsh.exe`，7.x 或更高版本）。** 首次执行命令时用 `$PSVersionTable.PSVersion` 确认版本。若默认终端为 Windows PowerShell 5.1，请先切换到 `pwsh.exe`。若 PATH 中找不到可用版本，可直接使用 `$HOME\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe`。禁止回退到旧版 `powershell.exe` 执行项目命令。

接手内核分支先看[内核与 SoftwareAES 交接](evidence/Q8B-kernel-handoff.md)，核对工作树分工、诊断包版本和本地缓存。

新会话可从仓库根目录运行 `python scripts/dev.py context --json`。先看 `goal`、`todo.P0` 和 `git`。用 `documented.hardware`、`documented.qemu` 对照 [STATUS.md](STATUS.md) 的实机和模拟记录。`last_local_runs` 按用例列出各自最近一次测试，可能来自不同提交或有未提交改动的工作区。

- 使用已有测试包时，先用 `python scripts/dev.py doctor` 检查路径。日常验证使用 `boot`，只改主机工具时可以先用 `test`。
- 改动影响多个启动阶段时用 `python scripts/dev.py regress`。首轮保存本地基线，后续按同名用例自动比较。先读 `summary.json`，再按需查看原始日志。
- `PASS` 表示符合该用例的预期，可能包含 panic。仅凭模拟结果不能勾选实机待办。不同版本的对照可用 `python scripts/dev.py diff 旧日志 新日志` 分析。

## 跨项目对照与系统验证

优先读 `context` 的 `references` 和 `last_system`。按问题运行 `python scripts/dev.py refs --topic launchd --json`，将主题替换为 `boot`、`kernel`、`adt`、`storage`、`apfs`、`dyld`、`services` 或 `graphics`。用 `refs --check` 核对 [references.toml](references.toml) 固定的仓库、提交和文件。缺少本地副本时仍可离线读取索引。仅将参考源码用于分析，保留在已忽略的 `out/references/`，不要加入 Git、打包或自动执行参考脚本。

- QEMU 的虚拟设备优先对照 UniXNU-qemu，主程序入口验证对照 macOS-ForSheng，同版依赖与 IOAESAccelerator 对照 UniXNU-sheng。保持本项目固定的 macOS 27.3 / 26C5035r / arm64e / 16 KiB 配置。保留所有签名、AMFI、Image4 和卷认证检查。
- 通过 `python scripts/dev.py refs --collection out/v09/beta5/usb --json` 核对同版接口。通过 `python scripts/dev.py refs --restore out/v09/beta4/ipsw/26C5035r --json` 检查 syslogd 的原始任务、程序和直接依赖。离线检查通过后仍需验证运行行为。
- 先跑 `python scripts/dev.py boot static` 确认 dyld，再用 `python scripts/dev.py system --goal services --seconds 120 --json` 检查主程序和服务进程。该命令独立于快速回归，未达目标时返回非零。进程名、服务进程出现和服务实际可用是三个不同结论。

- 对照 SoftwareAES 和 syslogd 时按 [独立卷复测步骤](evidence/Q8B-syslogd.md) 使用同一 62 文件镜像。保留原 60 文件包。`context` 的 `last_syslogd` 按提供者列出各自最近的观测，比较前检查镜像摘要与采样时长。区分 IOAESAccelerator 服务等待返回、ignition_blob 读取返回和 launchd 主程序入口。

更多用法和各用例的预期终点见 [README](README.md#一键开发与回归) 和 [参考项目验证记录](evidence/Q8B-references.md)。
