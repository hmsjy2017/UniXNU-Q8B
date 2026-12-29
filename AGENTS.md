# Q8B 移植工作入口

**Windows 下必须使用新版 PowerShell（`pwsh.exe`，7.x 或更高版本）。** 首次执行命令时用 `$PSVersionTable.PSVersion` 确认版本。若默认终端为 Windows PowerShell 5.1，请先切换到 `pwsh.exe`。若 PATH 中找不到可用版本，可直接使用 `$HOME\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe`。禁止回退到旧版 `powershell.exe` 执行项目命令。

接手内核分支先看[内核与 SoftwareAES 交接](evidence/Q8B-kernel-handoff.md)，核对工作树分工、诊断包版本和本地缓存。

新会话可从仓库根目录运行 `python scripts/dev.py context --json`。先看 `goal`、`todo.P0` 和 `git`。用 `documented.hardware`、`documented.qemu` 对照 [STATUS.md](STATUS.md) 的实机和模拟记录。`last_local_runs` 按用例列出各自最近一次测试，可能来自不同提交或有未提交改动的工作区。

- 使用已有测试包时，先用 `python scripts/dev.py doctor` 检查路径。日常验证使用 `boot`，只改主机工具时可以先用 `test`。
- 改动影响多个启动阶段时用 `python scripts/dev.py regress`。首轮保存本地基线，后续按同名用例自动比较。先读 `summary.json`，再按需查看原始日志。
- `PASS` 表示符合该用例的预期，可能包含 panic。仅凭模拟结果不能勾选实机待办。不同版本的对照可用 `python scripts/dev.py diff 旧日志 新日志` 分析。

## 强制进度汇报机制

- 开工前先在聊天里简述目标、第一步和预计耗时。没有可靠估计时说明下次检查时间。
- 持续工作期间约每 60 秒主动发一条简短消息。阶段完成、发现错误或阻塞变化时立即汇报，并从这次消息重新计时。不要等全部任务跑完才汇总。
- 下载、编译、QEMU、Actions 和子 Agent 任务优先放在后台运行，每 30～60 秒检查一次。主 Agent 负责汇总并发到聊天。没有新输出时，报告已等待多久、当前状态和下次检查时间。
- 按「已完成 / 正在进行 / 当前问题 / 下一步」组织消息，可省略空项。只报告实际观测到的进度、速率和测试结果。出错时区分已知事实与初步判断，说明处理方案，修复后报告复验结果。
- 汇报后立即继续，不等用户回复。需要用户介入时，先完成不受阻的任务，再说明缺少什么、用户要做什么及如何判断成功。
- 终端日志不能代替聊天消息。若客户端不支持中途发消息，尽早说明限制，将带时间戳的进度追加到当前工作树的 `out/dev/progress.log`，并告知用户如何用 `Get-Content -LiteralPath out/dev/progress.log -Tail 10 -Wait` 实时查看。

## 跨项目对照与系统验证

优先读 `context` 的 `references` 和 `last_system`。按问题运行 `python scripts/dev.py refs --topic launchd --json`，将主题替换为 `boot`、`kernel`、`adt`、`storage`、`apfs`、`dyld`、`services` 或 `graphics`。用 `refs --check` 核对 [references.toml](references.toml) 固定的仓库、提交和文件。缺少本地副本时仍可离线读取索引。仅将参考源码用于分析，保留在已忽略的 `out/references/`，不要加入 Git、打包或自动执行参考脚本。

- QEMU 的虚拟设备优先对照 UniXNU-qemu，主程序入口验证对照 macOS-ForSheng，同版依赖与 IOAESAccelerator 对照 UniXNU-sheng。保持本项目固定的 macOS 27.3 / 26C5035r / arm64e / 16 KiB 配置。保留所有签名、AMFI、Image4 和卷认证检查。
- 通过 `python scripts/dev.py refs --collection out/v09/beta5/usb --json` 核对同版接口。通过 `python scripts/dev.py refs --restore out/v09/beta4/ipsw/26C5035r --json` 检查 syslogd 的原始任务、程序和直接依赖。离线检查通过后仍需验证运行行为。
- 先跑 `python scripts/dev.py boot static` 确认 dyld，再用 `python scripts/dev.py system --goal services --seconds 120 --json` 检查主程序和服务进程。该命令独立于快速回归，未达目标时返回非零。进程名、服务进程出现和服务实际可用是三个不同结论。

- 对照 SoftwareAES 和 syslogd 时按 [独立卷复测步骤](evidence/Q8B-syslogd.md) 使用同一 62 文件镜像。保留原 60 文件包。`context` 的 `last_syslogd` 按提供者列出各自最近的观测，比较前检查镜像摘要与采样时长。区分 IOAESAccelerator 服务等待返回、ignition_blob 读取返回和 launchd 主程序入口。

更多用法和各用例的预期终点见 [README](README.md#一键开发与回归) 和 [参考项目验证记录](evidence/Q8B-references.md)。
