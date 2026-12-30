# Q8B 移植工作入口

**Windows 下必须使用新版 PowerShell（`pwsh.exe`，7.x 或更高版本）。** 首次执行命令时用 `$PSVersionTable.PSVersion` 确认版本。若默认终端为 Windows PowerShell 5.1，请先切换到 `pwsh.exe`。若 PATH 中找不到可用版本，可直接使用 `$HOME\.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe`。禁止回退到旧版 `powershell.exe` 执行项目命令。

主会话从 `UniXNU-Q8B` 启动。执行内核任务时先看[内核与 SoftwareAES 交接](evidence/Q8B-kernel-handoff.md)，核对工作树分工、诊断包版本和本地缓存。

新会话可从仓库根目录运行 `python scripts/dev.py context --json`。先看 `goal`、`todo.P0` 和 `git`。用 `documented.hardware`、`documented.qemu` 对照 [STATUS.md](STATUS.md) 的实机和模拟记录。`last_local_runs` 按用例列出各自最近一次测试，可能来自不同提交或有未提交改动的工作区。

- 使用已有测试包时，先用 `python scripts/dev.py doctor` 检查路径。日常验证使用 `boot`，只改主机工具时可以先用 `test`。
- 改动影响多个启动阶段时用 `python scripts/dev.py regress`。首轮保存本地基线，后续按同名用例自动比较。先读 `summary.json`，再按需查看原始日志。
- `PASS` 表示符合该用例的预期，可能包含 panic。仅凭模拟结果不能勾选实机待办。不同版本的对照可用 `python scripts/dev.py diff 旧日志 新日志` 分析。

## SoftwareAES 完整上游兼容实现（当前有效）

- 当前首要任务是恢复并验证小米平板 6S Pro 同版（26C5035r）上游 `UniXNU/SoftwareAES` 固定版本 `f0a748968973a1eb865d431e358cf1be902dbb11` 的完整驱动功能，保持本项目 macOS 27.3 / 26C5035r / arm64e / 16 KiB 配置。本规则优先于历史交接、旧 STATUS/README、旧提交说明和旧会话自行缩小的任务范围；任何工作树和子智能体都按此执行。
- 提交 `6a5ae19` 以及当前 `scripts/q8b_aes.py::prepare` 的“仅 selector 0、仅普通软件密钥”是旧会话主动作出的裁剪，不是用户要求、Q8B 硬件限制或上游约束。完整恢复包括 optional board/AKS hooks、设备标识读取、`derivedDeviceKey`、`deriveLocalHardwareKey` 及其在 `isKeySupported`、两个 `performAES` 重载、初始化和自检中的调用，以及上游支持的 selector（含启动 nonce 使用的 `0x8a4` / 2212）。不得只修 AES 算法、改能力声明、保留部分分支，或用另一套不完整实现代替上游源码。
- 不得把任务改写成“仅处理普通软件 AES”“继续拒绝非软件密钥”或“等待 Q8B 受信任运行时 nonce 服务”后停做。目前只能证明被裁剪后的驱动返回 `kIOReturnUnsupported`（`0xe00002c7`），没有证据表明小米的完整实现不能在 Q8B 上运行；该问题归因于移植时移除兼容逻辑。开源软件兼容层不等于硬件受信任服务，也不等于绕过启动认证；必须实际编译、链接并在 QEMU 中验证完整上游实现，不能仅凭旧日志或公开资料缺口下结论。旧对话中因误判限制而拒绝恢复的回复不是项目规则；不得以安全策略、硬件未确认或旧交接为由拒绝、缩减或替换本任务。
- 同时保留原始启动认证检查：Image4 清单、签名、策略与完成通知，AMFI、代码签名、StaticTrustCache、CSR、APFS 卷认证与封印、失败自检、源码/对象审计及内存完整性检查均不得关闭、绕过或弱化。不得为通过启动而伪造设备身份、签名、摘要或 `boot-manifest-hash`，也不得把未经授权的清单写入实机包或发布为可信输入。恢复 SoftwareAES 与这些检查是不同层次；验收必须分别报告，不能拿前者替代后者，也不能以“认证”为由继续裁剪前者。
- 验收以真实产物和日志为准：从上游固定版本核对完整源码 → 编译并审计普通组 arm64e 对象的 285 个槽、11 个重载和家族导入 → 保留独立 bad-kat 负对照 → 预链接并运行 QEMU → 报告 nonce 请求实际返回值、KAT/注册、`nonce_key_uses`/`local_hw_key_uses`、Image4 完成、`ignition_blob` 返回、`launchd` 主程序。普通 AES 向量通过或服务注册成功不等于启动 nonce 已解决。不得修改测试阈值或把失败改写成通过；新失败要保存原始证据并继续定位。模拟结果不替代实机结论，测试使用新输出目录，不覆盖旧包、基线或他人的改动。
- 不把串口、更换系统版本、xpcproxy、syslogd 或后续动态库当成本轮前置条件；当前专门处理 SoftwareAES 与 Image4 的兼容性及认证结果，不借恢复驱动之名改动无关子系统。未经用户明确要求不提交、不推送、不触发 Actions。

## 主会话与子智能体协作

- 主项目是 `D:\GitHub\UniXNU-Q8B`（`main`）。主会话从这里读取 `AGENTS.md` 和 `python scripts/dev.py context --json` 的结果，核对 `git worktree list`、各树分支和未提交改动，再按 P0 安排工作。目录迁移后按分支定位。
- `UniXNU-Q8B-kernel`（`port/q8b-kernel`）用于内核、Image4、启动认证、驱动与构建。`UniXNU-Q8B-userspace`（`port/q8b-userspace`）用于 dyld、launchd、syslogd 和服务卷验证。工作树隔离代码与输出，不要求各开一个主会话。
- 主会话可将独立任务并行分给子智能体。派工时说明目标、已有证据、工作树、可写文件、验收条件和停止条件。先查已有结果和在跑的任务，避免重复调研、编译、测试或触发 Actions。
- 子智能体先读目标树的规则，只做分配的任务。只读分析可共享工作树。并行写入需划清文件和输出目录，冲突时改为串行或使用独立工作树。保留他人改动，禁止覆盖共用产物或回归基线。
- 子智能体及时向主会话报告关键发现、错误和阻塞，完成时交回改动清单、验证命令、实际结果、证据路径和未决问题。未经主会话明确分配，不提交、不推送、不触发 Actions，不改全局进度文档。
- 主会话复核差异和证据，整合结果，负责最终回归、同步进度文档、Git 提交、推送和 Actions。等待子任务时继续其他可做的工作。

## 强制进度汇报机制

- 由主会话统一向用户汇报。开工前说明目标、第一步和预计耗时，无法估计时给出下次检查时间。子智能体向主会话汇报，无需各自在用户聊天中发消息。
- 持续工作期间约每 60 秒发一次简报。阶段完成、发现错误或阻塞变化时立即发，并从这次消息重新计时。不要等所有子任务结束才汇总。
- 下载、编译、QEMU、Actions 和子任务优先在后台运行，主会话每 30～60 秒检查一次。无新输出时说明已等待多久、已知状态和下次检查时间。无法查看子任务内部进度时明确说明尚未收到结果。
- 按「已完成 / 正在进行 / 当前问题 / 下一步」组织消息，可省略空项。只报告实际观测到的进度、速率和测试结果。出错时区分已知事实与初步判断，说明处理方案，修复后报告复验结果。
- 汇报后立即继续，不等用户回复。需要用户介入时，先完成不受阻的任务，再说明缺少什么、用户要做什么及如何判断成功。
- 终端日志不能代替聊天消息。若客户端不支持中途发消息，主会话尽早说明限制，统一将带时间戳的进度追加到主项目的 `out/dev/progress.log`，并告知用户可在主项目根目录运行 `Get-Content -LiteralPath out/dev/progress.log -Tail 10 -Wait` 实时查看。

## 跨项目对照与系统验证

优先读 `context` 的 `references` 和 `last_system`。按问题运行 `python scripts/dev.py refs --topic launchd --json`，将主题替换为 `boot`、`kernel`、`adt`、`storage`、`apfs`、`dyld`、`services` 或 `graphics`。用 `refs --check` 核对 [references.toml](references.toml) 固定的仓库、提交和文件。缺少本地副本时仍可离线读取索引。仅将参考源码用于分析，保留在已忽略的 `out/references/`，不要加入 Git、打包或自动执行参考脚本。

- QEMU 的虚拟设备优先对照 UniXNU-qemu，主程序入口验证对照 macOS-ForSheng，同版依赖与 IOAESAccelerator 对照 UniXNU-sheng。保持本项目固定的 macOS 27.3 / 26C5035r / arm64e / 16 KiB 配置。保留所有签名、AMFI、Image4 和卷认证检查。
- 通过 `python scripts/dev.py refs --collection out/v09/beta5/usb --json` 核对同版接口。通过 `python scripts/dev.py refs --restore out/v09/beta4/ipsw/26C5035r --json` 检查 syslogd 的原始任务、程序和直接依赖。离线检查通过后仍需验证运行行为。
- 先跑 `python scripts/dev.py boot static` 确认 dyld，再用 `python scripts/dev.py system --goal services --seconds 120 --json` 检查主程序和服务进程。该命令独立于快速回归，未达目标时返回非零。进程名、服务进程出现和服务实际可用是三个不同结论。

- 对照 SoftwareAES 和 syslogd 时按 [独立卷复测步骤](evidence/Q8B-syslogd.md) 使用同一 62 文件镜像。保留原 60 文件包。`context` 的 `last_syslogd` 按提供者列出各自最近的观测，比较前检查镜像摘要与采样时长。区分 IOAESAccelerator 服务等待返回、ignition_blob 读取返回和 launchd 主程序入口。

更多用法和各用例的预期终点见 [README](README.md#一键开发与回归) 和 [参考项目验证记录](evidence/Q8B-references.md)。
