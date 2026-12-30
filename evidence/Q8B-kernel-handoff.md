# Q8B 内核与 SoftwareAES 交接

2026-12-29 快照 · 代码基线 `9b45426` · `port/q8b-kernel` · Dragon Q8B / SC8280XP · macOS 27.3 / 26C5035r / arm64e / 16 KiB

**[SoftwareAES 原生构建 #9](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52473104112) 已成功，五份产物和四组 QEMU 对照均已核验。** [验收记录](Q8B-ignition.md#第-9-次原生构建)包含本地目录和逐组差异。直接复用内核树的 `out/v09/beta6/52473104112`，无需重新触发或下载。普通组解除服务等待，保留 Image4 匹配时仍为 magazine 7。#9 没有生成 USB 包。

**当前首要任务（优先于本页历史交接）**：按本树 [AGENTS.md](../AGENTS.md) 恢复并验证小米平板 6S Pro 同版（26C5035r）上游 `UniXNU/SoftwareAES` 固定版本 `f0a748968973a1eb865d431e358cf1be902dbb11` 的完整功能。旧 `6a5ae19` 和 `scripts/q8b_aes.py::prepare` 删除了设备标识读取、optional board/AKS hooks、派生密钥及查询/请求分支，只接受 selector 0；这些是旧会话的主动裁剪，不是用户要求或 Q8B 硬件限制。选择器 2212 的 `kIOReturnUnsupported` 仅描述旧裁剪版，不能证明上游完整实现不可用；不要再等受信任运行时服务或厂商答复才做软件兼容性验证。完整恢复与实际编译、链接、QEMU 复测并行保留原始 Image4、AMFI、签名、StaticTrustCache、CSR、卷认证、源码/对象审计和失败自检，分别记录 nonce 返回值、Image4 完成、`ignition_blob` 返回和 launchd；不伪造设备身份、签名、摘要或 `boot-manifest-hash`。保留缺失输入、错误自检、bad-kat 负对照，不把旧 #9 裁剪产物当完整上游基线。beta.6 实机结果与历史研究保留作证据，不把串口、换系统版本、xpcproxy、syslogd 当本轮前置条件；本轮仅修订指令与文档，未改驱动源码、重测或上板。

## 发给接手会话

主会话接手提示词当前只以主项目 `UniXNU-Q8B/evidence/Q8B-deepseek.md` 和三项目 `AGENTS.md` 为准；本文件不再内嵌旧裁剪版的接手文本，避免旧范围限制被当作当前指令复制给新会话。已接到内核子任务时直接看当前规则、主接手提示词和下方「开始前核对」，只执行分配的部分。

当前首要任务：恢复并验证小米平板 6S Pro 同版（26C5035r）固定上游 `UniXNU/SoftwareAES` `f0a748968973a1eb865d431e358cf1be902dbb11` 的完整实现（含 optional board/AKS hooks、设备标识读取、派生密钥函数及 `isKeySupported`、两个 `performAES` 重载中的对应分支，涵盖 `0x8a4` / 2212），实际编译、链接、预链接并用 QEMU 实测。旧 `6a5ae19` 后“仅 selector 0 / 仅普通软件密钥”的裁剪范围已撤销，旧 `0xe00002c7`、magazine 7 和硬件服务调研不能作为不兼容或停做的理由。同时保留原始 Image4、AMFI、代码签名、StaticTrustCache、CSR、卷认证、源码/对象审计和失败自检，不伪造设备身份、签名、摘要或 `boot-manifest-hash`；普通 AES 向量通过或服务注册成功不等于启动 nonce 已解决。旧 #9 仅用于历史复核，不是当前基线；未经用户明确要求不提交、不推送、不触发 Actions。

[工作树](#开始前核对) · [启动证据](#证据与判断) · [认证待办](#下一步与验收) · [内核复现](#内核复现与缓存) · [普通 AES](#普通-softwareaes) · [构建验收](#第-9-次构建验收)

## 开始前核对

主会话从主项目启动新版 PowerShell，先完成主线检查。执行内核子任务时从切换到内核树的命令开始。若目录已移动，根据 `git worktree list` 调整路径。

```powershell
$PSVersionTable.PSVersion
if ($PSVersionTable.PSVersion.Major -lt 7) { throw '需要 pwsh 7+' }
Set-Location -LiteralPath "D:\GitHub\UniXNU-Q8B" -ErrorAction Stop
if ((git branch --show-current) -ne 'main') { throw '请核对主项目' }
Get-Content AGENTS.md
git worktree list
git status -sb
$env:PYTHONUTF8 = '1'
python scripts/dev.py context --json

# 内核任务使用独立工作树
Set-Location -LiteralPath "D:\GitHub\UniXNU-Q8B-kernel" -ErrorAction Stop
if ((git branch --show-current) -ne 'port/q8b-kernel') { throw '请核对内核工作树' }
Get-Content AGENTS.md
foreach ($tree in '.', '../UniXNU-Q8B', '../UniXNU-Q8B-userspace') {
    git -C $tree status -sb
    git -C $tree log -1 --oneline
}
$env:PYTHONUTF8 = '1'
if (Test-Path out/tools) { $env:PYTHONPATH = (Resolve-Path out/tools).Path }
python scripts/dev.py context --json
python scripts/dev.py doctor --usb static=out/strict/usb --usb ignition=out/strict/usb --json
```

| 工作树与快照 | 接手边界 |
| --- | --- |
| `UniXNU-Q8B-kernel` · `9b45426` | 在这里修改内核、驱动、认证、交接和构建。先看 [P0](../STATUS.md#todo) 和 [验证记录](Q8B-ignition.md)。 |
| `UniXNU-Q8B` · `main` · `e1f96ed` | 主线维护独立清单实验、Ignition、62/63 文件卷与 xpcproxy。快照时领先本地 origin/main 三个提交，另有未提交的 `scripts/q8b_aes.py`、`scripts/q8b_aes_link.py` 和向量测试。动这些文件前先只读核对主线最新差异。其本地 HANDOFF.md 仍停在 beta.5。 |
| `UniXNU-Q8B-userspace` · `port/q8b-userspace` · `5c97863` | 负责 launchd、syslogd、依赖与挂载验证。读该树 `evidence/Q8B-userspace.md`。五次采样只见只读 md0 和 devfs，独立可写挂载待核实，归用户态协作事项，普通 AES 不涉及。 |

快照只用于定位。以当前 Git 状态和各自工作树内的报告为准，其他树的本地改动不要重置、暂存或代为推送。主会话分配各树任务，避免并行修改相同文件或共用输出目录。

本文合并内核交接 `84b6915` 与主树本地 `HANDOFF-AES.md`（07:54 UTC 版）。内核和 AES 使用各自工作树的脚本与缓存。主树的小写 `handoff/` 是启动代码目录。内核交接记录与普通 AES 的授权范围分开，本文未把临时提交合入任一分支。

## 证据与判断

| 环境 | 已确认 | 尚待确认 |
| --- | --- | --- |
| [实机固件 v1](Q8B-firmware-v1.txt) | 0x60260825，SecureBoot 0，SetupMode 1，AuditMode、DeployedMode 缺失。退出启动服务前 SCM、TCG2 可见，QSEECom、KMS 未找到。 | 未调用厂商服务或密钥。交接后的运行时能力未知，不能沿用启动服务指针。 |
| [实机 beta.6](Q8B-ignition.md#beta6-实机验证) | Image4、AMFI 注册，md0 已挂载且认证待完成，随后 `IOKit.cpp:45` 报 magazine 7。 | 屏幕绿色 v0.8 为内核标签。照片没有测量启动包，也没有证明触发 nonce。 |
| [QEMU 直启 beta.6](Q8B-ignition.md#完整载荷回读) | 映射内核、boot_args、ADT、128 MiB md0 和静态缓存五项回读通过。CSR 0，首次清单查询 7，nonce 使用次数 0。卷 UUID 对齐后终点相同。 | 直启未走 UEFI，回读无法认证实际启动集合。UUID 修正版只做了本地验证。 |
| [主线 QEMU 独立实验](Q8B-ignition.md#清单实验与诊断包隔离) | 62/63 文件卷有参考清单时进入 dyld EL0，`_darwin_el2_entangle_nonce` 请求 2212、128 位、16 字节、操作 0、带 IV，返回 `0xe00002c7`。一次不支持的密钥请求，未使用硬件或 nonce 密钥。 | 同一返回码也出现在 SecureRootName，须按调用点区分。未见 Image4 完成、ignition_blob 返回、launchd main 或 syslogd。 |
| [离线卷与票据](Q8B-ignition.md#三卷回读与封印核对) | OS 恢复卷缺封印，SystemOS 和 App 元数据树与原票据根摘要匹配。 | 原厂票据未证明重链接的 Q8B 内核、ADT 与启动卷获授权。尚缺同版已安装封印卷及匹配快照。 |

## 下一步与验收

1. **启动认证**。读 [小米同版时序](Q8B-ignition.md#小米同版清单交接时序)、[首次查询](Q8B-ignition.md#逐次核对输入) 和 [离线核对代码](../scripts/image4_inputs.py)。小米发布位置晚于本分支模拟中的首次查询。先确认授权方、覆盖的实际字节及允许的重定位，再验证首次读取之前的交接。保留缺失或不匹配输入应被拒绝的对照。无授权依据不发布 `boot-manifest-hash`，实验清单不进实机包。
2. **nonce**。读 [运行时服务范围](Q8B-ignition.md#运行时服务范围)、[驱动](../ci/Q8BSoftwareAES.cpp) 和 [观测点](../tests/qemu_provider.py)。首要路径是按 AGENTS.md 恢复并实测同版固定上游 `UniXNU/SoftwareAES` 的完整软件兼容实现，含设备标识、AKS hooks 与派生密钥分支（`0x8a4` / 2212），不要继续裁剪或等待硬件服务。旧裁剪版只接受 selector 0，不能用来判断上游是否兼容；QTEE/QSEECOM/固件调研仅说明公开资料没有确认硬件受信任服务，不是软件兼容层的阻塞条件，也不得伪造硬件身份或启动认证输入。仅改能力声明不够，必须真实集成完整上游并核对 nonce 返回值、KAT/注册、密钥使用计数、Image4 完成、ignition_blob 返回和 launchd，所有原始认证检查保留。
3. **后续交接**。保持 Image4、AMFI、CSR、签名与卷认证检查。分别记录首次查询、Image4 完成、nonce 操作结果和 ignition_blob 返回。若出现新终点，保存旧对照并复核调用顺序，再由主会话安排用户态子任务验证 launchd main 和服务。只有新包可区分新的实机假设时才请用户上板，附摘要、操作和观察点。不要分发 Apple 载荷、照片或参考源码。

## 内核复现与缓存

`out/` 不随 Git 同步。先检查路径和摘要，避免重复下载或重编。内核树 `out/UniXNU` 是指向主树缓存的目录联接，只读复用。参考源码限本地静态阅读。下列命令按需要选择。

```powershell
# 离线核对 UUID 修正版，预期 boot_authenticated 和 handoff_written 均为 false
$usb = 'out/dev/20261229T051511.683869Z/usb'
python scripts/dev.py image4 $usb --json

# 直接复测已有载荷，不生成 USB 包
$kit = 'out/XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30'
python -B tests/qemu_provider.py --board --usb $usb --kit $kit

# 四组驱动对照与完整回归分开执行
python scripts/dev.py provider out/v09/beta6/52345175600 --usb out/strict/usb --json
python scripts/dev.py regress --usb static=out/strict/usb --usb ignition=out/strict/usb
python scripts/dev.py diff --case ignition
python out/UniXNU/scripts/porting-record.py check --device .
```

| 资料 | 相对内核树的路径或外部缓存 |
| --- | --- |
| 原实机诊断包记录 / UUID 修正版记录 | `out/dev/20261229T043446.474125Z/board.json` 和 `out/dev/20261229T051511.683869Z/board.json`。包摘要各异，重新生成的 ADT 也会变化。 |
| 离线核对所需原厂输入 | `out/ipsw/26C5035r`、`out/v07/ipsw/26C5035r`、`out/v09/beta4/ipsw/26C5035r`。三卷缓存在 `D:\UniXNU-Q8B-kernel\ipsw\26C5035r`，OS、SystemOS 解包文件在其 `extracted`，App 在上一级。已按需下载成员。 |
| 96 项单测和七组启动回归 | `out/dev/20261229T074149.139878Z/summary.json`，七组 unchanged。 |
| 四组驱动和 beta.6 | `out/dev/20261229T074142.584829Z/provider.json`、`out/trust-dev/board-full-entry.log`。与前轮比对只新增内核、参数和 md0 摘要。本表的内核 summary.json 和 provider.json 均在提交前生成，记录的是 `5371f62` 加工作区改动。 |
| 主线清单对照 | 主树 `out/dev/20261229T*/system.json`。62 文件卷对照 `062829.313706Z`、`062840.369252Z`，63 文件卷对照 `062854.103119Z`、`062903.660339Z`。每对前者无清单，后者有参考清单。 |

**PASS 允许预期 panic。** 先看报告的 git、输入摘要和用例终点，再用 `python scripts/dev.py diff 旧日志 新日志` 比较同类记录。更新 STATUS.md、README.md、porting.toml 和 evidence。按 `git ls-files -z` 顺序对跟踪文件原始字节生成 SHA256SUMS，排除自身，使用 LF。不要提交缓存。

[9b45426 的 Actions](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52475828177) 中 host 和 firmware 通过。[内核分支检查](../.github/workflows/kernel-check.yml)按路径触发，纯文档提交不触发。[原生构建](../.github/workflows/q8b.yml)单独运行，按需选择 prelink、aes_object、aes_link。首次阅读本记录无需重建。

## 普通 SoftwareAES

**以下相对路径均从主工作树 `UniXNU-Q8B` 计算。** 本段及后续各节是旧裁剪版的历史记录。此前“该任务只处理普通软件密钥、继续保留非软件密钥拒绝、需要更改就先停下”的范围限制已由当前用户要求和三项目 [AGENTS.md](../AGENTS.md) 撤销。当前首要任务是完整恢复固定上游 SoftwareAES（optional board/AKS hooks、设备标识读取、`derivedDeviceKey`、`deriveLocalHardwareKey`、`isKeySupported`、两个 `performAES` 重载及初始化/自检中的对应逻辑），真实编译、链接并运行 QEMU；不等待受信任运行时硬件服务，不沿用仅 selector 0 的准备逻辑作为目标。同时继续保留原始认证、签名、Image4/AMFI、CSR、卷认证、完整性、权限判定、指针认证、源码/对象审计及失败自检，不伪造设备身份、签名、摘要或 `boot-manifest-hash`。不要修改测试阈值、加入无出处的等待或重试，也不把存储、用户态、时钟、电源、DMA、MMIO 当成本轮前置条件。

### 源码和分支

- 主树 `main` 为 `e1f96ed4d6e77c6744d0d8a5b5bf75ed735f04df`。临时分支 [verify/q8b-software-aes-20261229-152755](https://github.com/hmsjy2017/UniXNU-Q8B/commit/7d99ae4468ab3c7286ca09ea7a4c455d14083127) 基于当时的 `origin/main`（`603f31b1a3f6202a3b5698d1fda2117243b14998`）。仅授权把下表三个文件推送至临时分支，运行已有 macOS 工作流。该提交未包含本地领先的三个提交，未新建工作流、PR 或合并，未推送 main。
- 已逐字节核对主树三个文件与临时副本 `7d99ae4` 一致。主树改动仍未提交。补丁 `out/dev/20261229T072337.046049Z/SoftwareAES-Q8B.diff` 已体现在工作区，勿重复应用。主树的 SHA256SUMS 尚未同步这三个文件，发布前需单独处理。
- 上游 [UniXNU/SoftwareAES f0a7489](https://github.com/UniXNU/SoftwareAES/tree/f0a748968973a1eb865d431e358cf1be902dbb11) 使用 BSD-2-Clause-Patent。已核对的两份源文件在 `out/v09/beta5/SoftwareAES/`。沿用上游算法，生成的普通版源码 SHA-256 为 `bc7c2207d4037388cbbdeadbe1ad4a56b7f196ad355fa8f43f93c3e343afd54e`。

| 临时提交中的文件 | 已完成的调整 |
| --- | --- |
| `scripts/q8b_aes.py` | `prepare_variants` 分别准备普通版和故意使用错误已知答案的 bad-kat 版源文件、头文件，保留各自固定摘要。 |
| `scripts/q8b_aes_link.py` | 两组分别保留 NativeAES.cpp、NativeAES.o、late.o，复用公共适配器，避免 bad-kat 覆盖普通组中间文件。 |
| `tests/test_q8b_aes_vectors.py` | 对照上游标准模式和两个 performAES 重载，覆盖公开向量、分块、原地解密、IV、错误码和正负自检。CBC 和描述符由主机提供，原生 corecrypto 与 IOKit 仍需单独验证。 |

### 已有结果

主树复核目录 `$w` 为 `out/dev/aes-recheck-20261229-152755`。这里的编译输入、主机测试和内核树的 96 项单测各有独立记录，测试数量不能相加。

| 环境 | 结果和证据 |
| --- | --- |
| 主工作树 | `out/dev/20261229T072720.697463Z/summary.json` 通过 73 项测试，旧包七组快速回归均 unchanged。 |
| 临时提交的干净副本 | `$w/source/out/dev/20261229T074325.276845Z/unit.log` 补齐已有 dtc 路径后通过 62 项。两树均执行了四项新增测试。 |
| #7 对象 | 历史 NativeAES.o 通过 285 个虚表槽及 11 个重载检查。对象摘要仅适用于本次构建。 |
| [#8 输入](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52345175600) | `out/v09/beta6/52345175600/Q8B-{software,bad-kat}.zip` 对应 `965cdd9575c3420f4a4f9c9c6826a81316272ba7`。在 `$w` 重建的四份集合均与历史摘要一致，未解析引用和占位函数均为 0。 |
| #8 驱动对照 | `out/dev/20261229T073117.920622Z/provider.json` 四组符合预期。software 自检 1、注册 1、服务等待返回。bad-kat 自检 2、注册 0、等待未返回。缺清单的 software-service 复现 magazine 7。 |
| #8 独立清单实验 | `out/dev/20261229T075201.604715Z/system.json` 的 62 文件卷系统目标失败。提供者已注册，硬件密钥使用 0，nonce 请求返回不支持后 panic。未见 Image4 完成、ignition_blob 返回、launchd main 或 syslogd。 |

`$w/Q8B-trusted-services.md` 补充瑞莎打包分支、内核配置及存储加密适用范围。其配套 `$w/Q8B-firmware-v1.txt` 与[内核树实机转录](Q8B-firmware-v1.txt)字节一致，来源为 `5371f62` 的同一次实测。还需实机启动后的实际设备树、内核配置、驱动绑定记录和厂商授权说明。旧资料包 `$w/Q8B-AES-handoff-20261229.zip` 含合并前的交接稿。

## 第 9 次构建验收

**已完成。** 内核树 `out/v09/beta6/52473104112/audit.json` 记录下载摘要和对象复核，`diff-vs-8.json` 记录相对 #8 的变化。新集合的实测报告在内核树 `out/dev/20261229T081546.328393Z/provider.json`。如需复测，在内核树运行 `python scripts/dev.py provider out/v09/beta6/52473104112 --usb out/strict/usb --json`。保留 #8 的实机包固定摘要和两个版本的独立目录。

以下为主树从零重建的备用步骤，只有现有缓存无法复用时才需要。原计划的 `$w/native` 与本次内核树的验收目录不同。

在 [hmsjy2017/UniXNU-Q8B 的运行 52473104112](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52473104112) 查看最新状态、任务和产物。工作流 `.github/workflows/q8b.yml`，参数 `mode=prelink`、`aes_object=true`、`aes_link=true`。如失败，先看首个失败步骤与 Q8B-logs。重建前由主会话核对在跑的任务，避免重复构建。

### 1. 定位临时源码和输出目录

另开 pwsh 7 终端，避免混用内核树的环境变量。新输入按脚本所在仓库 HEAD 校验，使用 `$src` 的 prelink.py，保留修订检查及固定摘要。旧 #8 输入有专用摘要匹配逻辑。

```powershell
$PSVersionTable.PSVersion
if ($PSVersionTable.PSVersion.Major -lt 7) { throw '需要 pwsh 7+' }
Set-Location -LiteralPath "D:\GitHub\UniXNU-Q8B" -ErrorAction Stop
if ((git branch --show-current) -ne 'main') { throw '请核对主工作树' }
Get-Content AGENTS.md
Get-Content STATUS.md -Head 16
$env:PYTHONUTF8 = '1'
$env:PATH = "$(Resolve-Path out/ucrt64/bin);$(Resolve-Path out/dev/aes-tools/ziglang);$env:PATH"
$env:PYTHONPATH = (Resolve-Path out/dev/inspect-lib).Path
$env:UNIXNU = (Resolve-Path out/UniXNU).Path
$env:Q8B_AES_SOURCE = (Resolve-Path out/v09/beta5/SoftwareAES).Path
$w = (Resolve-Path out/dev/aes-recheck-20261229-152755).Path
$src = Join-Path $w source
$target = Join-Path $w native
$kit = (Resolve-Path out/XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30).Path
$cache = (Resolve-Path out/v07/ipsw/26C5035r/kernelcache.decompressed).Path
python scripts/dev.py context --json
python scripts/dev.py doctor
if ($LASTEXITCODE) { throw 'doctor failed' }
if ((git -C $src rev-parse HEAD) -ne '7d99ae4468ab3c7286ca09ea7a4c455d14083127' -or (git -C $src status --porcelain)) { throw 'check source checkout' }
if (Test-Path -LiteralPath $target) {
    Get-ChildItem -LiteralPath $target
} else {
    New-Item -ItemType Directory -Path $target -ErrorAction Stop
}
```

### 2. 核对同一次构建的产物

确认运行的 head_sha 为 `7d99ae4468ab3c7286ca09ea7a4c455d14083127`。检查 `$target` 已有内容，缺少时再从该运行下载 `Q8B-SoftwareAES-object.zip`、`Q8B-software.zip`、`Q8B-bad-kat.zip`。逐个核对 GitHub 产物摘要和 ZIP 内容，不混用 #7、#8、#9。核对对象的 report.json 和两份输入的 input.json，用临时副本的 `q8b_aes.audit` 复核 NativeAES.o。普通组的 `provider.object_sha256` 必须与本次普通对象的 SHA-256 一致。

### 3. 预链接与回归

仅在上一步核验通过后，于同一主树终端执行。若已有部分结果，先复核日志，再为缺失项选择新输出路径。不要覆盖原目录。

```powershell
foreach ($name in 'software','bad-kat','software-service','bad-kat-service') {
    if ((Test-Path "$target/$name") -or (Test-Path "$target/$name-assembly.log")) {
        throw "已存在 $name 的输出或日志，请先复核"
    }
}
foreach ($variant in 'software','bad-kat') {
    $common = @("$src/scripts/prelink.py",'assemble',"$target/Q8B-$variant.zip",'--kit',$kit,'--cache',$cache,'--md0-probe','--provider',$variant)
    foreach ($suffix in '','-service') {
        $flags = @()
        if ($suffix) { $flags += '--image4-service' }
        $name = "$variant$suffix"
        python -B @common @flags --output "$target/$name" *> "$target/$name-assembly.log"
        if ($LASTEXITCODE) { throw "check $target/$name-assembly.log" }
    }
}
python -B scripts/dev.py provider $target --json
if ($LASTEXITCODE) { throw 'provider comparison failed' }
python -B scripts/dev.py regress --json
if ($LASTEXITCODE) { throw 'regression failed' }
```

### 4. 判读新结果

先查新 provider.json 与 summary.json。只有 provider 显式采用上述四份新集合，快速回归仍用历史包。按同名用例与 #8 日志做 diff。系统采样还固定了集合摘要和观测位置，新摘要有变化时先记录并重新核验，勿直接替换常量。主树 `evidence/Q8B-manifest.md` 与 `evidence/Q8B-syslogd.md` 记录独立清单和服务卷条件。单独报告原生编译、对象审计、预链接、QEMU 和实机结论。普通 AES 成功不能证明受保护的 nonce 操作可用。

## 接手进展（2026-12-29 晚 · 内核分支 `port/q8b-kernel`）

本段记录接手后在内核分支上的增量；上文保留为 `c426d50` 时的交接快照。

- **SoftwareAES 主树成果整合**：提交 `2f056b3` 把主树未提交的 `prepare_variants`（正常组/bad-kat 源文件分别保留）、`q8b_aes_link.py` 的分组中间文件隔离以及 `tests/test_q8b_aes_vectors.py` 带入内核树，更新 `SHA256SUMS`。本机以 `out/dev/aes-tools/ziglang` 编译并运行 4 项向量测试通过（正负 KAT、CBC/ECB/CTR 分块/原地解密、拒绝路径）。推送触发 [Actions 52493631656](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52493631656)：host 100 tests OK、firmware OK。重跑 `dev.py regress`：7 组 QEMU 全 PASS 且全部 `unchanged`；重跑 `dev.py provider out/v09/beta6/52473104112 --usb out/strict/usb --json`（`out/dev/20261229T094900.619382Z/provider.json`）：四组全 PASS，与 #9 结论一致（software 自检 1/注册 1/服务等待返回，bad-kat 自检 2/注册 0，software-service magazine 7）。**没有重新触发原生构建，也没有生成新实机包。#7/#8/#9 产物未混用。**
- **Image4 nonce 静态契约**：提交 `02349dd`（工具延迟导入修复 `0ee15f7`）。`scripts/image4_nonce_contract.py` 以只读方式校验固定内核缓存 SHA-256 与 33 个符号地址后反汇编：`_darwin_el2_entangle_nonce` 在栈上构造 `IOAESKeyData{bits=128, selector=0x8a4}`，op=0，IV 为 16 字节零，经 vtable+0x890 调用 `performAES(IOMemoryDescriptor...)`（调用点 `0xfffffe00095925dc`，返回点 +0x2fc，失败在 +0x440 `bl __panic_npx`，格式串 `panic: encryption failed: 0x%lx`）；`query_nonce` 不用 selector 也不用 AES；`_magazineEntangleSlots` 链经 `_encryptInit` 以 `/chosen/gid-aes-key` 门控才连接 `IOAESAccelerator`。`tests/test_image4_nonce_contract.py` 26 项；无 `kc_image`/`capstone` 的宿主机整体 skip。证据见 [Q8B-nonce-contract.md](Q8B-nonce-contract.md)。
- **受信任运行时服务调研（历史）**：`evidence/Q8B-runtime-services.md` 与 `.json`。对照 `radxa/kernel@7c93d231`（与 `strongtz@d0f5deb` 逐字节一致）的 `qcom_scm/qcom_qseecom/qcomtee/ice/tpm` 及上游文档：SCM/QSEECOM/QTEE 只是通信框架，公开 QSEECOM 客户端仅 `qcom.tz.tpm`（仅 fTPM 透传）与 `qcom.tz.uefisecapp`（EFI 变量），ICE 仅块 I/O 内联加密且 SC8280XP DTS 无节点，KMS 实机 absent 且语义不符，TPM 不符。**公开渠道没有任何可核验的硬件服务承接 selector 0x8a4**；私有固件能力无法从公开资料排除。§6 给出实机只读观测方案与厂商文档方向。当时没有修改 SoftwareAES；旧“仅 selector 0 / 拒绝非软件密钥”的裁剪范围已撤销，当前按 AGENTS.md 恢复固定上游完整实现并 QEMU 实测，不以该硬件调研替代或阻塞。
- **系统卷封印只读核验**：`scripts/apfs_seal.py` 增量加入 OMAP 环检测、APSB 物理 B 树根（extentref subtype 15 / snapmeta 16 / fext 31）的校验和/类型/键值计数与 `num_snapshots` 一致性、volume role 检查，保留全部旧字段与退出码语义。`tests/test_apfs_seal.py` 4→9 项。对缓存三卷只读重算：OS 恢复卷 `141-22233-021.dmg` 未封印（sealed=false, integrity_oid=0, fext_oid=0, num_snapshots=0）；SystemOS `141-22145-021.dmg` 封印匹配 cssy（7765 节点 / 500175 叶记录，事务 23）；App `141-22106-021.dmg` 匹配 casy（321 / 15274，事务 18）。缓存中未发现同版已安装系统卷。**这不是整机启动认证，也未执行 Image4 策略。** 证据见 [Q8B-installed-volume.md](Q8B-installed-volume.md)。
- **测试与 CI 现状**：本地 `python scripts/dev.py test` → 128 tests PASS（`out/dev/20261229T104637.502948Z/summary.json`）；`python -B -m unittest tests.test_apfs_seal tests.test_volume_policies tests.test_image4_nonce_contract` → 41 项 OK。首轮推送 `02349dd` 的宿主 CI 因 Ubuntu 无 `kc_image` 模块报 ImportError（[52502852824](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52502852824) host failure，firmware success）；修复提交 `0ee15f7` 后 [Actions 52504272423](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52504272423) host（105 tests，skipped=5）与 firmware 均 success。
- **仍需用户/外部资料**：(1) 覆盖 Q8B 实际重链接内核、ADT 与启动卷的受信启动路径（不得将实验清单发布为受信 `boot-manifest-hash`）；(2) 公开资料仍未确认固件 0x60260825 的受信任启动 nonce 服务；(3) 同版已安装且有 APFS 封印的系统卷。这些是认证与实机资料的缺口，不是恢复固定上游完整 SoftwareAES 的前置条件；不要等待厂商答复才做软件兼容性编译、链接和 QEMU 验证，也不要重复 beta.6 与固件探针 v1 的同一终点。

## 2026-12-29 晚补充 · 实板 Linux 运行时只读观测

用户提供了在实板 Q8B 上以 Ubuntu 26.04.1 LTS（内核 `7.0.11-5-qcom #5 SMP PREEMPT_DYNAMIC Thu Aug 20 08:46:10 UTC 2026 aarch64`）只读采集的文本，归档为 [Q8B-runtime-linux-20261229.txt](Q8B-runtime-linux-20261229.txt)（41,750 字节，SHA-256 `8e98467c276a03be738900667c16b89d1606203242381d7b4c7545acc8ed43c7`，与用户回传原件逐字节一致），分析见 [Q8B-runtime-linux-20261229.md](Q8B-runtime-linux-20261229.md)。采集只读 `/proc`、`/sys`、`/dev` 目录名、`dmesg`/`journalctl` 和内核配置，未写 NVRAM/固件、未加载模块、未打开 `/dev/tpm*` 或 `/dev/tee*`、未发送 SCM/QSEECOM/QTEE 请求。

观测事实（行号指上述 txt）：`bios_version` 为 `6.0.260825.BOOT.MXF.1.1.c1-00167-MAKENA-1`（`bios_date` 08/25/2026），与 UEFI 探针 `FirmwareRevision 0x60260825` 格式不同，不能证明是同一固件修订/组件。dmesg 第 34–38 行：`qcom_scm: convention: smc arm 64`、`qcom_scm firmware:scm: qseecom: found qseecom with version 0x1402000`、`setting up client for qcom.tz.tpm`、`setting up client for qcom.tz.uefisecapp`、`scm storage size 33554432 bytes`；第 158–159 行：`qcomtee: QTEE version 0.0.0`、`qcom_scm_storage … scm storage 0x0 registered with size 33554432 bytes`。`journalctl -k -b` 与 dmesg 关键行逐条一致。sysfs：`/sys/bus/auxiliary/devices/qcom_qseecom.tpm.0` 与 `qcom_qseecom.uefisecapp.0`；`/sys/class/tee/tee0` 与 `/dev/tee0`；`/sys/bus/platform/drivers/qcomtee/` 已绑定（module `qcomtee` 已加载，`CONFIG_QCOMTEE=m`）；`/dev/tpm0`、`/dev/tpmrm0`、`/sys/class/tpm/tpm0` 位于 `qcom_qseecom.tpm.0` 之下且 `tpm_version_major=2`；`qcom-ice` 平台驱动已注册但 `/sys/bus/platform/devices/` 无匹配设备、`/proc/device-tree` 无 `inline-crypto` 节点。内核配置（`/boot/config-7.0.11-5-qcom` 与 `/proc/config.gz` 一致）：`CONFIG_QCOM_SCM=y`、`QCOM_QSEECOM=y`、`QCOM_QSEECOM_UEFISECAPP=y`、`TCG_QCOM_TPM_QSEE=y`、`QCOM_INLINE_CRYPTO_ENGINE=y`、`TEE=y`、`OPTEE=m`、`QCOMTEE=m`。

判定：这确认了 A/B 层（协议/驱动/框架绑定）与 C 层两个公开 QSEECOM 客户端（`qcom.tz.tpm`、`qcom.tz.uefisecapp`）在实板真实加载绑定，fTPM 注册了 TPM2 芯片；`QTEE version 0.0.0` 由 `qcomtee_probe()` 无条件打印，而 `qcomtee_get_qtee_feature_list()` 为 `void` 且失败即返回，零值不能证明任何对象/TA 服务可用；ICE 仅块内联加密且未实例化。**D 层（支持 Image4 selector `0x8a4` 的受信任硬件操作语义）仍无任何证据**：全部输出没有 `0x8a4`/`2212`/`nonce`/`performAES`/`IOAESAccelerator` 或设备密钥服务名称。这只是公开资料与硬件服务边界，不决定 Q8B 能否运行上游开源 SoftwareAES，也不是继续保留旧裁剪的理由；无需重复本次同一组采集。

仍需外部资料（用于认证/硬件服务研究，不作为上游 SoftwareAES 兼容性实验的前置条件）：向 Radxa/Qualcomm 确认该固件（UEFI 上报 `0x60260825`，DMI 字符串 `6.0.260825.BOOT…`）是否除 `qcom.tz.tpm` 与 `qcom.tz.uefisecapp` 外还预加载了其它 QSEECOM 应用/QTEE 服务，或提供用设备绑定密钥对内存缓冲做带 IV AES 的受信任操作及调用契约；以及覆盖 Q8B 实际重链接内核/ADT/启动卷的受信启动路径与同版已安装系统卷。
