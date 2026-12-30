# 瑞莎 Dragon Q8B · UniXNU v0.9.0-beta.6

**[支持状态与 TODO](STATUS.md)** · [内核与 SoftwareAES 交接](evidence/Q8B-kernel-handoff.md) · [启动进度](STATUS.md#启动进度) · [beta.6 实机诊断](ci/APFS-image4.txt) · [普通包操作说明](ci/USB.txt) · [构建工作流](.github/workflows/q8b.yml)

目标为 SC8280XP 上的 macOS 27.3（26C5035r）。**当前首要任务是按 [AGENTS.md](AGENTS.md) 恢复并验证同版固定上游完整 SoftwareAES，保留原始启动认证检查。** beta.6 是旧裁剪版诊断包，已在实机复现 Image4 magazine panic 7，启动卷认证尚未完成，不把它当作完整上游实现的结果。

| 环境 | 最新进展 |
| --- | --- |
| Q8B 实机 · beta.6 | [md0 挂载后出现 Image4 panic 7](evidence/Q8B-ignition.md#beta6-实机验证)，位置为 `IOKit.cpp:45`。 |
| Q8B 实机 · beta.3 | [单核 XNU 已挂载 APFS 内存盘](evidence/Q8B-md0.md#beta3-实机验证)，PID 1 收到 SIGKILL（9/0x1）。 |
| ARM64 QEMU · beta.4 | [已找到 dyld](evidence/Q8B-md0.md#arm64-qemu-结果)，launchd 和 dyld 的签名检查均被拒绝，最终为 9/0x8。 |
| ARM64 QEMU · beta.5 | [两次签名检查通过](evidence/Q8B-md0.md#beta5-用户态入口)，dyld 进入 EL0。[PID 1 写出 292 字节后读取 ignition_blob](evidence/Q8B-ignition.md)。 |
| ARM64 QEMU · beta.6 | [直接复测诊断包的载荷](evidence/Q8B-ignition.md#beta6-实机诊断包)。保留原始 Image4 匹配，CSR 为 0，在进程签名检查前触发 magazine 7。 |
| ARM64 QEMU · 独立清单实验 | [复核两轮实验](evidence/Q8B-ignition.md#清单实验与诊断包隔离)。使用 62 文件服务卷和另含 xpcproxy 的 63 文件卷时均观察到启动 nonce 加密错误。尚无实际 Q8B 启动集合授权，实验输入不进入 USB 包。 |
| 独立 UEFI 探针 v1 | [Q8B 实机报告](evidence/Q8B-firmware-v1.txt)显示 SCM、TCG2 已注册，QSEECom、KMS 未找到。交接后的服务能力待验证。 |
| 下一步 | 以 [AGENTS.md](AGENTS.md) 为准，恢复并验证固定上游完整 SoftwareAES（optional board/AKS hooks、设备标识读取、派生密钥与查询/两个 `performAES` 重载），保留原始 Image4、AMFI、签名、StaticTrustCache、CSR 和卷认证检查；实际编译、链接并用 QEMU 复测后分别报告 nonce 返回值、KAT/注册、密钥使用计数、Image4 完成、`ignition_blob` 返回和 launchd。下表为旧裁剪版与历史研究；旧 `0xe00002c7`、未确认硬件服务不作为停做或继续裁剪的依据。[查看待办](STATUS.md#todo) |
| 认证契约 · 静态 | [nonce 静态契约](evidence/Q8B-nonce-contract.md)：`_darwin_el2_entangle_nonce` 构造 `bits=128, selector=0x8a4`、op 0、16 字节零 IV 并调 `performAES`；`_magazineEntangleSlots` 经 `/chosen/gid-aes-key` 门控。只读反汇编，不代表实机行为。`python scripts/image4_nonce_contract.py --json`。 |
| 运行时服务调研 | [公开资料核对](evidence/Q8B-runtime-services.md)：SCM/QSEECOM/QTEE 只是通道，公开 QSEECOM 客户端仅 fTPM/EFI 变量，ICE 仅块 I/O，KMS/TPM 语义不符；无公开可核验的硬件服务承接 `0x8a4`。该硬件服务边界不证明开源 SoftwareAES 与 Q8B 不兼容，也不是本轮恢复完整上游的前置条件。 |
| 实板 Linux 运行时观测 | [只读采集与分析](evidence/Q8B-runtime-linux-20261229.md)（Ubuntu 26.04.1，7.0.11-5-qcom）：`qseecom: found qseecom with version 0x1402000`，`qcom.tz.tpm` 与 `qcom.tz.uefisecapp` 两个客户端已绑定，fTPM 注册 TPM2 芯片；`qcomtee` 已绑定但 `QTEE version 0.0.0`；ICE 驱动已注册但设备树无节点、未实例化。确认框架与公开客户端绑定，**未发现支持 `0x8a4` 语义的硬件服务**；该历史观测不等于 Q8B 不兼容上游 SoftwareAES。 |
| 系统卷封印核验 | [增量校验与三卷复核](evidence/Q8B-installed-volume.md)：OS 恢复卷未封印，SystemOS/App 封印与票据根匹配，缓存无同版已安装系统卷。 |

<details>
<summary>v0.1 至 beta.2 的实机里程碑</summary>

v0.1 至 v0.3 已在 Q8B 上完成固件探测、EL1 交接和启动核定时器中断测试。v0.4 实机截图中的三个青色方块确认执行到了 XNU 的 start_first_cpu。v0.5 实机已显示全部六个方块，确认执行到调用 arm_vm_init 前。[v0.6 实机](evidence/Q8B-v06.md) 已进入信任缓存初始化，确认 Image4 和 AMFI 均未注册。[v0.7 实机](evidence/Q8B-v07.md) 确认两个接口已注册，信任缓存初始化返回，随后触发内核文本保护状态未初始化的断言。[完整 v0.8 实机](evidence/Q8B-v08.md) 已越过旧断言，显示 `IOFindBSDRoot waitForService`，确认到达 BSD 根设备等待调用点。[v0.8.0-md0 实机](evidence/Q8B-md0.md) 已选中空白内存盘，挂载返回 ENODEV 后重试。v0.9.0-beta.1 在实机上挂载了空 APFS 卷，执行 `/sbin/launchd` 返回 ENOENT（2）。beta.2 在实机和 QEMU 上执行同一路径的纯文本文件均返回 ENOEXEC（8）。

</details>

**旧包提示**　当前六份历史对照的 ADT 均继承了允许未认证根卷的设置。请保留作离线对照，暂缓上板。新生成的 Q8B ADT 关闭这项例外，QEMU 只收紧内存副本。[CSR 实测与范围](evidence/Q8B-ignition.md#根卷策略复测)

## 独立固件检查

Q8B 已完成本轮检查，无需重测。固件版本 `0x60260825`，SecureBoot 为 0，SetupMode 为 1。UEFI 变量和协议查询不能代替 Image4 验证。2026-12-29 晚的实板 Linux 运行时只读观测（Ubuntu 26.04.1 + 7.0.11-5-qcom）见 [Q8B-runtime-linux-20261229.md](evidence/Q8B-runtime-linux-20261229.md)：QSEECOM 0x1402000、两个公开客户端已绑定、fTPM TPM2 已注册、qcomtee 已绑定（version 0.0.0）、ICE 未实例化；该观测的 DMI `bios_version` 字符串与探针 `FirmwareRevision 0x60260825` 格式不同，不视为同一固件修订的证明，也不证明存在 `0x8a4` 受信任服务。[QEMU 入口回读](evidence/Q8B-ignition.md#完整载荷回读)核对映射后的内核、完整 boot_args、重定位后的 ADT、128 MiB 内存盘和静态信任缓存。测量只在直启模拟中执行，未验证实机载荷或启动授权。

执行 `python scripts/dev.py firmware-probe --json` 编译单独的 ARM64 EFI，检查 PE 头并用 QEMU 启动。只有收到完整串口报告并回读 ZIP 成功才返回 `archive`。使用 clang、lld-link、qemu-system-aarch64 和 EDK2 固件，可通过 QEMU_EFI 指定固件路径。若同时指定 QEMU_EFI_VARS，则使用 pflash 和模板的临时副本。CI 单独使用 AAVMF_CODE.secboot.fd 与 AAVMF_VARS.fd。Windows 下在 Debian WSL 编译，在 Windows 运行 QEMU。Mu 头文件使用与 scripts/checkout.sh 相同的固定提交，首次准备可执行下列命令。

```sh
git clone --filter=blob:none --sparse https://github.com/microsoft/mu_basecore.git out/mu-6500085
git -C out/mu-6500085 sparse-checkout set MdePkg/Include
git -C out/mu-6500085 checkout --detach 6500085b307d2ff2b3631d58a53a48e6719a3a32
```

[测试包操作](ci/FirmwareProbe.txt)使用单独的空白 FAT32 U 盘，保持固件安全设置。程序未签名，启动被拒时保留提示即可。报告仅列出固件版本、四个标准变量和四个交接前的协议查询结果。[验证范围和后续判断](evidence/Q8B-ignition.md#只读固件检查)不包括 Image4 授权或 nonce 加密成功。

## beta.6 实机诊断

使用已有的 software-service 集合，在本机构造独立测试包。需要现有 beta.5 的 60 文件 APFS 镜像、同版原始静态信任缓存、dtc、7z 和已固定的构建工具。无需重新编译内核。

```powershell
python scripts/dev.py board-probe out/v09/beta6/52345175600/software-service --json
```

新包名含 `md0-UUID`。[卷标识对照](evidence/Q8B-ignition.md#恢复盘卷标识与挂载后的认证分支)修正了 ADT 与恢复盘不一致的问题，QEMU 终点未变。原包保持不变，两个版本的菜单相同，使用文件名和摘要区分。现阶段无需重测。

成功后按返回的 `archive` 查找 ZIP，或使用同一目录的 `usb/EFI`。此命令只写本地输出，未写入物理测试盘。按[实机说明](ci/APFS-image4.txt)操作。QEMU 直接启动内核，不覆盖 UEFI 交接。该诊断与 beta.5 的 dyld 对照分开验收。

[离线票据核对](evidence/Q8B-ignition.md#beta6-实机验证)也可直接接收该包的 `usb` 根目录。使用 `python scripts/dev.py image4 <USB目录> --json` 检查部署前载荷，结果中的 `staged_usb.md0_uuid_matches` 比对实际 APFS 卷与设备树，原包为 false，修正包为 true。另查 `adt_before_relocation.original_adt_match` 是否与原厂设备树一致。核对通过仅表示输入符合诊断预期，授权状态另见 `boot_authenticated`。

## 一键开发与回归

使用 `python scripts/dev.py volumes --json` [核验小米同版签名头](evidence/Q8B-ignition.md#小米卷策略与实际介质)。提供原始逻辑卷后，使用 `--seals` 复核票据和 APFS 封印元数据，或用 `--roundtrip <临时目录>` 在普通文件中组合并回读三卷和独立块表。加 `--progress` 可在标准错误流查看每个数据流的进度、平均速度与剩余时间，JSON 可单独重定向。[26C5035r 实测](evidence/Q8B-ignition.md#三卷回读与封印核对)中三卷回读通过，OS 恢复卷缺少封印，封印核对返回非零。工具不写入设备，不发布启动清单。

内核分支 `port/q8b-kernel` 的代码推送触发 [主机检查](.github/workflows/kernel-check.yml)，验证文件摘要、小米同版策略头签名和单测。该任务无需 Apple 文件，不编译 XNU。另用 `python scripts/dev.py image4 out/v09/beta6/52345175600/software-service --json` 做[本地离线票据核对](evidence/Q8B-ignition.md#同版原厂票据)。

已有测试包时，在仓库根目录使用 Python 3.11+ 运行以下命令。新会话先读 `context`，日常调试用 `boot`，提交前用 `regress`。

```powershell
python scripts/dev.py context --json
python scripts/dev.py doctor
python scripts/dev.py boot
python scripts/dev.py regress
python scripts/dev.py diff
```

| 命令 | 范围 |
| --- | --- |
| `context` 或 `status` | 读取板级配置、移植区域、Git 版本和改动、实机与模拟记录、分级待办、各用例最近一次本地结果。无需 QEMU。 |
| `doctor` | 检查 ARM64 QEMU、固定版本 XnuPrelink、包版本、必要文件、ADT 摘要及诊断包策略。`archived_csr_adjustment` 表示旧包需要在内存副本收紧 CSR。原文件保持不变，镜像哈希和轨迹由原测试脚本验证。 |
| `test` | 只跑仓库单元测试。依赖与原有 unittest 相同。 |
| `boot [用例]` | 单次 QEMU 测试，默认 `static`。例如 `boot restore` 复测 beta.4。 |
| `regress` | 顺序跑单测和全部七组 QEMU。可用 `--case restore --case static` 缩小范围。某项失败仍继续，任一未通过时退出码非零。 |
| `diagnose 日志` | 从单次 md0 或 ignition 输出提取里程碑、关键返回值、退出原因和 EL0 证据。 |
| `diff [旧日志 新日志]` | 省略路径时比较同一用例最近两次本地记录，默认 `static`，可用 `--case` 指定。 |

所有命令支持 `--json`，标准输出为单个 UTF-8 对象。运行类命令的 `ok` 表示测试是否符合预期。分析类命令的 `ok` 表示读取成功，需另看 `pass_marker`、`error` 和 `trend`。每次测试单独保存到 `out/dev/<UTC时间>/`，包含原始输出、`summary.json` 和与同用例上次运行的差异。历史只保留在本机。工具不会修改启动包或自动写入实机结论。

| 用例 | 默认目录 | 验证终点 |
| --- | --- | --- |
| `blank` | `out/v08/md0-rebuilt` | 空白 md0 挂载返回 19，再次查找根设备 |
| `empty` | `out/v09/usb` | 空卷查找 launchd 返回 2 |
| `lookup` | `out/v09/beta2/usb` | 文本可读，执行返回 8 |
| `macho` | `out/v09/beta3/usb` | 找不到 dyld，退出原因 9/0x1 |
| `restore` | `out/v09/beta4/usb` | dyld 加载成功，退出原因 9/0x8 |
| `static` | `out/v09/beta5/usb` | dyld 进入 EL0 并发起系统调用 |
| `ignition` | `out/v09/beta5/usb` | PID 1 控制台写入、Image4 服务等待及 ignition_blob 读取等待 |

工具优先使用 `UNIXNU`，否则查找 `out/UniXNU` 或相邻的 UniXNU，并在上游 kits 和 `out/XnuPrelink-*` 中按原脚本摘要选择工具。可用 `--kit 路径` 以及可重复的 `--usb 用例=路径` 覆盖。缺包时先按下方说明准备，或只选已有用例。

```powershell
python scripts/dev.py doctor --case static --usb static=out/static-usb
python scripts/dev.py boot static --usb static=out/static-usb --json
python scripts/dev.py diff out/v09/beta4/macho.log out/v09/beta4/restore.log --json
```

差异分析忽略地址和重复 I/O，合并相邻的同名系统调用。里程碑序列延长或缩短分别标为 `advanced`、`fewer_milestones`，其他变化标为 `changed`，相同为 `unchanged`。缺少通过标志或出现异常时标为 `inconclusive`。不同用例的目标不同，不能据此直接判定代码回退。`first_nonzero` 指向挂载、读取、签名或执行等关键操作的首个非零返回，可能属于预期对照。`el0` 区分实际观测、明确未观察到及日志未覆盖。详见[回归记录](evidence/Q8B-dev.md)。

### 参考库与系统测试

在 Windows 使用 `pwsh` 7 或更高版本。[参考索引](references.toml) 按九个主题对比 Q8B 与 UniXNU-qemu、macOS-ForSheng 和 UniXNU-sheng，列出可复用方法和使用条件。`context --json` 的 `references` 提供本地路径和版本，`last_system` 单独列出最近一次系统测试。参考副本放在 `out/references/`，不进入提交。离线查索引无需克隆，复建方式见[验证记录](evidence/Q8B-references.md)。

```powershell
python scripts/dev.py refs --topic launchd --json
python scripts/dev.py refs --check --json
python scripts/dev.py refs --collection out/v09/beta5/usb --json
python scripts/dev.py refs --restore out/v09/beta4/ipsw/26C5035r --json
python scripts/dev.py system --goal services --seconds 120 --json
```

`refs --check` 要求所选主题的源码存在、远端与提交匹配且已跟踪文件无改动。`--collection` 额外核对同版 IOCryptoAcceleratorFamily 接口元数据，不能证明服务注册。

`refs --restore` 用 7z 只读检查同版原始恢复盘中的 syslogd、启动任务和直接依赖。目录需包含 `141-22079-021.dmg`、`141-22079-021.dmg.trustcache` 和 `141-22233-021.dmg.aea.trustcache`。检查只在内存中进行，不修改测试包。

`system` 是独立于回归矩阵的长时观测。默认使用 beta.5 包、`out/v09/beta4/verified` 中的原始 dyld 和 launchd，可通过 `--usb 路径`、`--tree 路径`、`--kit 路径` 指定。仅接受当前已核验的内核集合。默认在 getpid 后观测 30 秒，`--seconds` 接受 1 至 300。结果保存在 `out/dev/<UTC时间>/system.json`。未达目标会返回非零，六个快速对照和 ignition 的验收条件各自保留。

| 目标 | 通过条件 |
| --- | --- |
| `--goal observe` | 进入 dyld EL0，核对本次 PID 1 身份并完成进程采样 |
| `--goal main`（默认） | 另外要求命中配对的 LC_MAIN、字节匹配并执行首条指令 |
| `--goal services` | 另外要求结束采样中出现 syslogd、logd、notifyd、configd、coreservicesd、recoveryosd 或 WindowServer 的运行态进程。服务响应还需单独验证 |
| `--goal syslogd` | 需要 `--service-image` 指定独立 62 文件卷，要求 main 通过且结束时存在运行态 syslogd |

按[服务卷复测步骤](evidence/Q8B-syslogd.md)使用 `tests/syslogd_volume.py` 创建独立测试卷。用同一个卷对照 SoftwareAES 自检成功和失败两组。查看 `provider_status`、`image4_events` 和 `ignition_handler_returned`，分别判断提供者注册、服务等待返回和数据读取返回。

## 首次构建内核输入

已有 v0.8 预链接 md0 对照包时，可直接做下方 APFS 测试，无需重新运行 Actions。

打开 **Actions → Q8B XNU → Run workflow**，选择 **main** 分支和默认的 **prelink** 模式。工作流只读仓库，按需下载指定版本的上游源码，使用 macos-26 和 Xcode 26 系列。无需自行配置密钥。私有仓库使用 macOS 构建机可能产生费用，任务设置了 180 分钟超时。

| 模式 | 任务 | Artifacts |
| --- | --- | --- |
| prelink | 编译带链式重定位和分段重定位信息的内核，检查预链接需要的符号 | Q8B-v0.8-Input 和 Q8B-logs，输入包不能启动 |
| kernel | 运行全部检查，编译单核实验内核，核对构建记录、哈希、Mach-O 入口和 EFI 文件后打包 | 成功时提供 Q8B-v0.8-Standalone-USB 和 Q8B-logs |
| check | 只检查设备配置、EFI、设备树、补丁及测试样例 | Q8B-logs |

常规失败也会尝试收集日志。先看首个失败步骤与 native.log 或 check.log，再看对应的详细编译日志。上游为生成编译记录会先执行一次引导编译，该阶段单独出现的链接错误可能被上游接受。以最终失败步骤为准。

### v0.8 本地预链接

[第 9 次构建](evidence/Q8B-ignition.md#第-9-次原生构建)已完成本地核验，复测用 `python scripts/dev.py provider out/v09/beta6/52473104112 --usb out/strict/usb --json`。第 8 次构建仍用于 beta.6 诊断包。运行 `python scripts/dev.py provider out/v09/beta6/52345175600 --json` 可复测[四组独立候选](evidence/Q8B-ignition.md#复测)，包括预期 panic。

可选的 `aes_object` 默认关闭。启用后会在 `prelink` 成功后复用本次 IOKit 编译参数，单独检查 SoftwareAES 对象。检查通过才生成 `Q8B-SoftwareAES-object`。此对象未链接，不能启动。已有完整预链接构建树和同版 SoftwareAES 子模块时，可用 `python scripts/q8b_aes.py --compile` 单独复测。可选的 `aes_link` 复用该对象并增量链接两份非启动输入。推送到 main 时，仅工作流列出的驱动接入文件会触发这项构建。正常输入与自检错误对照均需在本地核验。详见[验证边界](evidence/Q8B-ignition.md#独立驱动对象)。

**不要将 Q8B-v0.8-Input.zip 写入 U 盘。** 请使用可信的本仓库 Actions 产物，检出同一提交。运行 `scripts/checkout.sh` 准备固定版本依赖，设置 `UNIXNU` 指向该 UniXNU 目录，并安装 Python 3.11+ 和 dtc。系统组件和最终集合保留在本机。

在 macOS 或已配置 LZFSE 的 Linux 上，可用上游工具从 Apple 官方恢复镜像按需提取 KernelCache。已有解压文件时可跳过提取。Windows 可使用同一解压文件执行后两条 Python 命令。

```sh
export UNIXNU="$PWD/../UniXNU"
"$UNIXNU/unixnu" ipsw fetch KernelCache -D "$PWD" --out "$PWD/out/host" --os macos-27
python3 scripts/prelink.py check --cache out/host/ipsw/26C5035r/kernelcache.decompressed
python3 scripts/prelink.py assemble Q8B-v0.8-Input.zip --cache out/host/ipsw/26C5035r/kernelcache.decompressed
```

工具校验输入提交、哈希、上游预链接工具和 26C5035r 的 mac17j KernelCache。组装时只在无签名输入副本中预留内核校验字段，再复核内核和 corecrypto 的完整性校验值。它使用上游指定的 AMFI 早期初始化入口，拒绝缺失映射、占位实现和不符合 DarwinBoot 布局的集合。检查成功后，`out/prelinked-usb/build.json` 的 `mode` 为 `prelinked`。只复制该目录下的 EFI 到测试盘，保留原盘备份。此流程没有添加外部静态信任缓存或根卷。结构检查无法确认扩展能在 Q8B 上启动。

`kernel` 模式保留 v0.6 的独立内核对照路径，`mode` 为 `native-only`，预期仍会报告 Image4 缺失。两种路径均需手动确认交接。若需要在本地编译预链接输入，执行 `scripts/build-native.sh prelink`，将 `out/prelink-input/` 下的 native.noctf 和 input.json 放到 ZIP 根目录。

### 可选的 md0 空白盘测试

默认配置继续等待根设备。要单独测试内存盘读取和挂载失败后的重试，可用同一提交的预链接输入另建目录。需要上面的依赖和支持 AArch64 TCG 的 QEMU。

```sh
python3 scripts/prelink.py check --md0-probe --cache out/host/ipsw/26C5035r/kernelcache.decompressed
python3 scripts/prelink.py assemble Q8B-v0.8-Input.zip --md0-probe --cache out/host/ipsw/26C5035r/kernelcache.decompressed --output out/md0-usb
python3 tests/qemu_md0.py out/md0-usb
```

菜单带 `md0 probe` 的包会额外预链接 APFS 及其依赖，启用上游加载探针，使用 4 MiB 全零内存盘。QEMU 直接交接给内核，仅在临时副本中设置 virt 中断控制器和内存地址。通过标准包括读取 md0、`vfs_mountroot` 返回 `ENODEV`（19）和再次查找根设备。[测试记录](evidence/Q8B-md0.md) 列出了对照结果和限制。该测试没有可挂载的卷，未验证实机存储控制器。

### v0.9.0-beta.1 空 APFS 卷测试

这是独立的内存盘测试包。菜单显示包版本和内核源提交号，绿色首行仍显示原内核的 v0.8。保留上一节生成的 md0 对照目录，使用 Debian 的 apfsprogs 提供 mkapfs 和 apfsck。Windows 下脚本通过 WSL Debian 直接调用这两个工具，也可以用 `--tools` 指定解包后的工具目录。脚本只格式化新建的临时镜像文件。

```sh
python3 scripts/apfs_probe.py out/md0-usb --output out/apfs-usb
python3 tests/qemu_md0.py out/apfs-usb --apfs
```

本测试要求挂载返回 0。空卷不包含 `/sbin/launchd`，预期看到 PID 1 执行失败并报告 ENOENT（2）。详见[操作说明](ci/APFS.txt)和[验证记录](evidence/Q8B-md0.md)。普通包和空白盘的说明仍见 [ci/USB.txt](ci/USB.txt)。

### v0.9.0-beta.2 APFS 文件读取测试

使用[测试记录](evidence/Q8B-md0.md)中的方法制作带文本标记的独立镜像。脚本将可信镜像复制到临时目录，运行 apfsck，核对容器大小和标记。原始字节检查只能发现误用空盘等问题，路径和执行结果需通过 QEMU 验证。

```sh
python3 scripts/apfs_probe.py out/md0-usb --output out/lookup-usb --lookup-image out/lookup.apfs
python3 tests/qemu_md0.py out/lookup-usb --file-probe
```

菜单显示 `v0.9.0-beta.2 | APFS lookup`。挂载返回 0 后，模拟脚本检查 `/sbin/launchd` 的文件读取返回 0、执行返回 ENOEXEC（8）和预期的 PID 1 panic。EFI 菜单中的 `Power key = confirm` 在 Q8B 上用键盘 Enter 确认。红色 PANIC 是本次测试终点。详见[测试说明](ci/APFS-lookup.txt)。

### v0.9.0-beta.3 Mach-O 加载测试

使用[最小 ARM64 程序](tests/probe.c)替换 beta.2 的纯文本文件。按[制作记录](evidence/Q8B-md0.md#v090-beta3-mach-o-加载测试)在新的空卷副本里放入程序，不添加 dyld。镜像打包和验证命令如下。

```sh
python3 scripts/apfs_probe.py out/md0-usb --output out/macho-usb --macho-image out/macho.apfs
python3 tests/qemu_md0.py out/macho-usb --macho-probe
```

实机和 QEMU 均在挂载后报告 `unexpected SIGKILL of init`，最终退出原因为 `namespace 9 code 0x1`。QEMU 还记录了测试程序的签名验证失败，随后动态加载器查找返回 ENOENT。实机照片无法单独确认这两个中间步骤。尚未验证用户态运行，见[实机记录](evidence/Q8B-md0.md#beta3-实机验证)和[读屏说明](ci/APFS-macho.txt)。

### v0.9.0-beta.4 恢复环境程序加载测试

从固定的 26C5035r IPSW 的 k114cap 清单取 RestoreRamDisk 和 RestoreTrustCache 两个原始组件。本地需要 Python 3.11 以上和支持 APFS 的 7z。下例假定两份组件已放在 out 目录下。脚本校验清单摘要，提取原始文件并离线核对两个 ARM64 切片的依赖、代码目录哈希和主 CodeDirectory 的每个 16 KiB 代码槽。若已有之前提取的目录，可直接执行只读复核，无需重复解压。

```sh
python3 scripts/restore_probe.py out/141-22079-021.dmg out/141-22079-021.dmg.trustcache --output out/restore-files
python3 scripts/restore_probe.py out/restore-files out/141-22079-021.dmg.trustcache --audit-existing
```

按[制作记录](evidence/Q8B-md0.md#v090-beta4-恢复环境程序加载测试)将提取的文件写入独立的 128 MiB APFS 测试镜像。只使用本地制作的测试卷。保留原始恢复盘和配套缓存，测试包不加载恢复缓存。镜像和生成包仅供本地使用。

```sh
python3 scripts/apfs_probe.py out/md0-usb --output out/restore-usb --restore-image out/restore.apfs
python3 tests/qemu_md0.py out/restore-usb --restore-probe
```

本次 PASS 要求重复观察到两次签名拒绝、dyld 查找和加载返回 0、执行策略错误 9/0x8 及 PID 1 panic。新增跟踪点还检查信任缓存查询与 MAC 凭证更新，并通过 PSTATE 区分低地址的 EL1 启动代码和 EL0。独立 QEMU 正对照通过。beta.4 复测的六次查询均返回 KERN_NOT_FOUND，未观察到 EL0。尚未验证用户态入口或桌面。实机请核对菜单版本并按[读屏说明](ci/APFS-restore.txt)记录最后一屏。

### v0.9.0-beta.5 静态信任缓存与 dyld 入口

沿用 beta.4 的 128 MiB APFS 镜像和 v0.8 空白 md0 包。从同一份 26C5035r 的 k114cap 清单取 `StaticTrustCache` 原件 `Firmware/141-22233-021.dmg.aea.trustcache`。脚本核对原件 SHA-384 和封装后的 SHA-256，只装入原始 v2 模块。v1 恢复缓存仍仅用于离线检查。

```sh
python3 scripts/apfs_probe.py out/md0-usb --output out/static-usb --restore-image out/restore.apfs --static-cache out/141-22233-021.dmg.aea.trustcache
python3 tests/qemu_md0.py out/static-usb --static-probe
```

[模拟验收](evidence/Q8B-md0.md#beta5-用户态入口)要求两次签名检查通过、执行请求成功、dyld 首两个 EL0 执行块匹配，并观察到同进程的系统调用。运行 `python scripts/dev.py boot ignition` 复测等待，再用 `python scripts/dev.py diff --case ignition` 对比。实机可暂缓，保留 [beta.5 操作说明](ci/APFS-static.txt)供对照。无需重编内核。

### 实机读屏

沿用原来的 1080p 显示连接，按 2 并确认启动，建议全程录像。请记录最多出现几个方块、最后一个阶段名和红色错误全文。各标记的含义如下。

| 画面 | 可确认的进度 |
| --- | --- |
| 三个青色方块 | 已进入 start_first_cpu |
| 再加一至三个琥珀色方块 | 依次为重定位及签名函数返回、static_if 初始化返回、即将调用 arm_vm_init |
| 第七个方块为绿色 | arm_vm_init 和 PE_create_console 均已返回，已能通过 XNU 的新映射写屏 |
| 绿色文字 | 关键启动阶段、IOKit 返回点和 Image4、AMFI 注册状态 |
| BSD root 和 vfs_mountroot 结果行 | 新版内核保留最近一次根设备查找和挂载结果。空白 md0 预期返回 errno=19 |
| 琥珀色文字 | 最近报告的启动阶段，可能仍在执行 |
| 红色 PANIC | 屏幕诊断启用后捕获到的首条 panic，最多 288 个字符 |

页表切换前会停用临时映射上的绘制。后续只在启动核已识别实机显示参数，且当前控制台映射覆盖完整帧缓冲时写屏。若仍只见六块，无法区分虚拟内存初始化未返回、控制台尚未就绪或映射不匹配。后续清屏也可能覆盖标记。

[验证记录](evidence/Q8B-v05.md) 区分了实机观测、原版 v0.5 内核模拟结果和 v0.6 独立显示测试。v0.6 使用 `--skip-prelink`，未打包上游 macOS 配置列出的 `com.apple.security.AppleImage4` 和 `com.apple.driver.AppleMobileFileIntegrity`。v0.8 使用四字节状态报告 Q8B 未启用 Apple CTRR。新编译的内核增加 BSD 和根设备查找的阶段提示。本地设备树对照包沿用 v0.7 内核时，绿色版本号仍为 v0.7，最后一条琥珀色提示可能停在 `PE_lockdown_iokit`。

### v0.5 启动验证

v0.4 的独立内核带有 `LC_DYLD_CHAINED_FIXUPS`，`__TEXT,__thread_starts` 为空。QEMU 下首次数据异常发生在 `_static_if_init + 0x40`。v0.5 通过上游 arm64e-threaded-starts.patch 选择 ld-classic 的 -threaded_starts_section，让 XNU 在进入 static_if_init 前重定位普通指针，并为需要认证的指针生成签名。构建和打包都检查重定位表，build.json 中的 threaded_starts 记录有效链头数。设备树同时发布 GIC 的 phandle 和 AAPL,phandle，供 IOKit 解析定时器的 interrupt-parent。

正式 v0.5 内核在 QEMU virt 上两次进入 IOKit，随后在 `trust_cache_runtime_init` 报告 `image4 interface not available`。实机照片只确认了前六个方块，尚未确认实机出现相同错误。

### 首次链接失败的修复

第 1 次 Actions 构建最终链接缺少 11 个符号。Q8B 单核版使用独立 ArmCpu 副本，不注册平台休眠或 PSCI 深度空闲钩子，保留 GIC 和定时器初始化。附加 XNU 补丁去掉可选退出跟踪，未选择 GPU 或根卷组件时继续使用标准 MAC 和文件认证检查。未给链接器加忽略未定义符号的选项。

v0.3 已验证的是固件帧缓冲。内核原生显示、GPU 加速、系统休眠和唤醒仍需要对应驱动。这些驱动接入时应重新检查板级补丁与编译开关。通用 GitHub Actions 跟随 v7，UniXNU 使用经过补丁检查的固定提交。更新后需在 Actions 中从 main 新建运行，旧运行的 Re-run jobs 会复用旧代码。

### 测试包内容和边界

- 使用 v0.3 在实机验证过的三个 EFI 文件，保存于 ci/loader，校验值见同目录 SHA256SUMS。重建步骤见下文。v0.8 菜单只在手动确认第 2 项后交接给内核。
- 设备树基于本机公开化的单核参数 evidence/q8b-cpu0.dtsi，每次构建生成临时平台标识。离线候选区为从 4 GiB 开始的 12 GiB 连续区。DarwinBoot 启动时重新申请 1 GiB，并将实际地址和大小写入设备树。不要把这个实验标识用于正式系统。
- 独立内核对照构建使用 macOS 27.3 兼容配置、arm64e、16 KiB 页和 --skip-prelink。board.toml 选择上游构建完成完整性处理的 .unstripped 文件。打包检查 kernel.json 和对应的 .crypto-hmac.json 与产物是否一致。检查通过也不代表系统能启动。
- 本地单元测试覆盖重定位表、设备树、打包及异常输入。tests/boot_v04_menu.py 在 QEMU 使用 v0.3 接收程序验证菜单、确认、参数、设备树和交接，需要先生成 out/v03。
- 生成的 USB 包只用于该 Q8B 的启动实验。停止后请断电退出，详细步骤见 [ci/USB.txt](ci/USB.txt)。本工程不含原始报告、照片、Apple 系统二进制或可刷写固件。

## v0.3 单核定时器中断

基础编译完成后用实机报告打包。只将 **out/v03/usb/EFI** 复制到 Q8B 专用测试盘。菜单第 2 项需要手动确认。会重做 v0.2 的检查，然后尝试进入 EL1 IRQ 向量。请用原来的显示连接，拍摄完整结果，断电退出。

```sh
python3 scripts/build-handoff.py --irq /path/to/Q8B000.TXT
python3 tests/boot_v02.py out/v03/usb
```

实机版要求启动核 MIDR、MPIDR、计时器频率和显示参数匹配原报告。在模拟器上应得到 [LAB PASS](evidence/qemu-v03-board.png)，此处还没有访问 GIC。下列命令仅用于 QEMU virt，**不可把 out/virt03 复制到实机**。模拟器版使用 virt 专用 GIC 地址，实测结果为 [VIRT PASS](evidence/qemu-v03-irq.png)。

```sh
python3 scripts/build-handoff.py --virt-irq /path/to/Q8B000.TXT
python3 tests/boot_v02.py out/virt03/usb --virt-irq
```

测试会临时配置 GICD、启动核 GICR、ICC 和 PPI 27，设置约 10 ms 的虚拟定时器，只在汇编等待段开放 IRQ。要求进入向量、读取到 INTID 27 且定时器已到期，才显示通过。等待带超时，无法保证总线访问出错时能恢复。测试按断电退出设计，不恢复固件状态，不启动副核，不写磁盘。已在该 Q8B 上实测通过。

## 保留的 v0.2 重建步骤

实机观察及验证范围见 [Q8B 记录](evidence/Q8B-v02.md)。下方基础编译步骤完成后，使用以下命令。Python 3.11+，请保留上游固定版本。原始报告由使用者本地保管。

```sh
python3 scripts/build-handoff.py /path/to/Q8B000.TXT
python3 tests/boot_v02.py
python3 tests/highmem.py
```

复制 **out/v02/usb/EFI** 到专用 U 盘。第 2 项手动确认后将退出固件并停机显示结果。不要将此诊断用 ADT 或平台种子用于真实系统。第 1 项继续运行 v0.1 探测程序。高地址测试采用稀疏虚拟内存，无需分配实际 32 GiB 物理内存。模拟器的结果截图见 [QEMU virt](evidence/qemu-v02.png)。

## 验证边界

| 项目 | 结果 |
| --- | --- |
| UniXNU 格式 2 | 已解析本地 SC8280XP、arm64e、16 KiB 和 macOS 27.3 配置，通过上游移植记录校验 |
| 板级描述 | 单核和八核合成样本均通过 dtc、上游 make-adt.py 和独立 ADT 解码检查 |
| 原生 ARM64 EFI | 交叉编译完成。QEMU virt 从 FAT32 进入 UniXNU，加载 DarwinBoot，生成并读回检测报告 |
| 交接 | 在 QEMU 退出 Boot Services 后，用专用 Mach-O 测试程序验证 EL1、boot_args 和 ADT 中的实际内存范围。没有运行 XNU |
| 实机 | 已确认 UEFI EL1、GOP、内存描述符、启动核 PAC 与 16 KiB 特性位。实机已验证退出固件后的 16 KiB 页别名和 PACIA/AUTIA，已收到 INTID 27。其他核心与 PSCI 尚未验证 |
| 桌面 | 已挂载临时 APFS 根卷。完整系统卷、Data 和桌面会话仍待验证。仍需适配存储、USB、显示、Adreno 690、网络、音频与电源管理 |

[evidence](evidence/) 保存测试输出。qemu-report.txt 来自 QEMU，不能用于板级配置。旧版 tests/virt.S 只供模拟器使用，使用 virt 专属 PL011 地址，**不可在实机运行**。v0.2 包含 handoff/ 下的独立 GOP 测试程序。移植记录见 [porting.toml](porting.toml)。

## 构建并测试

在全新父目录中解压源码，使用无空格路径。已测试 Debian 13 x86_64、Python 3.11 以上、Clang/LLD/LLVM 19、GNU Make、GCC、uuid-dev、NASM、patch、git、dtc 1.7.2。模拟测试需要 qemu-system-arm、qemu-efi-aarch64、mtools 和 dosfstools。解压器若没有保留可执行位，先执行 `chmod +x scripts/*.sh`。

```sh
cd UniXNU-q8b
export PATH="/usr/lib/llvm-19/bin:$PATH"
scripts/checkout.sh
scripts/check.sh
scripts/build-efi.sh
scripts/smoke.sh
scripts/smoke.sh handoff
```

checkout.sh 将固定版本下载到同级 UniXNU 和 mu_basecore 目录。已有源码可直接设置 UNIXNU、UNIXNU_EDK2 的绝对路径，跳过下载。模拟器固件可通过 QEMU_EFI 指定。此步骤编译 v0.1 基础组件，结果位于 out/usb/EFI，模拟测试在 out/virt.* 下新建临时 FAT 镜像。check.sh 验证配置、移植记录和单元测试。build-efi.sh 只在 out/edk 内的 DarwinBoot 副本上应用补丁。

## 单独生成用于开发的候选树

先用 U 盘测试包采集 Q8B000.TXT，再执行以下命令。只读报告检查不依赖上游代码。生成候选树需要 UniXNU 源码、dtc 和本地非零十六进制平台种子，使用固定私有值并在后续构建中保留。

```sh
python3 scripts/report.py /path/to/Q8B000.TXT
# 仅首次生成，并自行妥善保留此值
export UNIXNU_UNIQUE_CHIP_ID="$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
python3 scripts/report.py /path/to/Q8B000.TXT --adt
```

- 固件不提供 FDT 标识时，人工核对板型后可加 `--confirmed-q8b`。如果存在明确不匹配的兼容列表，工具会拒绝生成。
- 默认只启用 MPIDR 亲和值为 0 的启动核。附加 `--smp` 要求采到全部八核对应的特性和计时器。没有 MP 服务时仍能做启动核测试。CPU 类型、GICv3 地址和 PSCI 接口来自 Linux DTSI，E/P 是相对性能分类。计时器频率取自报告。
- 上游 DarwinBoot 的入口要求 EL1。16 KiB 页、PAC 地址与通用认证特性位，以及 GOP 格式都要核对。启动核 EL1 的 PACIA/AUTIA 已实测，EL0 尚未验证。若处于 EL2，当前加载器不能直接交接。
- 只取可容纳 1 GiB 窗口和对齐余量的连续可写回 EFI 常规内存作为候选。报告不会授权内存分配。用打过补丁的 DarwinBoot 交接时，加载器重新分配单个完整窗口，并将真实地址和大小写入 /chosen 的 dram-base 和 dram-size。未启用跨区分配和窗口外内存回收。1 GiB 是早期验证参数，不能推算桌面可用内存。
- 输出在 out/board 下，包含 measured.dtsi、hardware.dtb 和 kernel.macho.adt。实机首次测试请保存报告、固件版本、内存容量、所用显示口和最后一屏照片。未确认保留区、DMA 和热管理前不要执行持续负载。

## 后续内核开发

核心配置由 board.toml、configs、dts 和 soc/sc8280xp 组成。上游 macOS 配置采用 XNU 12377.121.6 及兼容补丁。当前选择 ArmDTPlatform、ArmCpu、DarwinBoot 与 XnuPrelink。没有套用 SM8550 的 UFS、Adreno 740 或电源控制驱动。Q8B 的存储介质和外设需要独立验证。

### 补丁检查与原生内核候选

执行 scripts/checkout.sh 和 scripts/check.sh 后可复测以下步骤。使用 Git 和支持 arm64e 的 Clang。已有该提交的本地 Git 仓库可以直接将路径传给 check-xnu.py。

```sh
git init -q out/xnu-src
git -C out/xnu-src fetch --depth=1 https://github.com/apple-oss-distributions/xnu.git ac9718fb1af618d5ce8678d0dc6e8a58f252216f
git -C out/xnu-src checkout --detach FETCH_HEAD
python3 scripts/check-xnu.py out/xnu-src
```

v0.4 已在临时副本中逐个应用 181 个 XNU 补丁并单独汇编 Q8B 冷启动标记，结果见 [检查记录](evidence/xnu-v04-link.txt)。上游 macOS 配置通过补丁将 Darwin 26 接口移至 XNU 12377。SoC 补丁为上游进度补丁提供所需的条件块，板级补丁随后移除整个块，脚本核对 bsd_init.c 中没有残留的 sheng_pmgr_run 调用。

原生内核开发用以下命令。需要具备完整 Xcode、iPhoneOS SDK、CMake、Ninja、unifdef 的 macOS 主机，或已部署上游 UniXNU Linux 交叉工具链的开发机。会联网获取依赖。工具链需提供 ld-classic。此处选择源代码提供的启动组件与 --skip-prelink，未加入原系统内核扩展。

```sh
scripts/build-native.sh
```

预期输出为 out/host/q8b/macos-27.3-26C5035r/q8b_macos/kernel/kernel.macho。匹配的实机显示模式下，start_first_cpu 会在左上角画三个青色方块。临时引导页表只额外映射覆盖标记的 12 个 16 KiB 帧缓冲页。右侧三个琥珀色方块分别表示重定位及签名函数返回、static_if 初始化返回、即将进入 arm_vm_init。请录像记录方块数和最后一屏，详见 [U 盘操作说明](ci/USB.txt)。

开发者如已有为本机编译的可信 UniXNU arm64e MH_EXECUTE 内核，可用下面的命令在全新 out/dev 目录准备单独的开发文件。此命令只用于组织文件，内核头检查不能验证来源、版本或可启动性。若有匹配的 UniXNU 信任缓存包，可加 `--cache /path/to/kernel.macho.trustcache`。

```sh
python3 scripts/stage.py /path/to/Q8B000.TXT /path/to/kernel.macho
```

开发目录仍默认运行检测，实验内核条目需手动确认。v0.7 已用实际 Actions 输入完成本地打包。尚未验证实际存储控制器、实机用户态或 Data 初始化方案。完整系统构建另需匹配的 Apple SDK、工具链、系统材料和 macOS 构建步骤。当前进展见[支持状态与 TODO](STATUS.md)。

## 来源与版本

- [瑞莎 Q8B 规格](https://docs.radxa.com/dragon/q8b) 和 [UEFI 入口](https://docs.radxa.com/dragon/q8b/other-system/debian)
- [Q8B 板型兼容字符串](https://lore-kernel.gnuweeb.org/linux-pci/20261009-q8b-dts-v2-4-eda11e5dea8b%40radxa.com/) 和 [SC8280XP DTSI](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/arch/arm64/boot/dts/qcom/sc8280xp.dtsi)
- [UniXNU](https://github.com/UniXNU/UniXNU/tree/32f40716dffe7b051b6412dc8330e80bb00a63ca) 与 [macOS profile](https://unixnu.com/porting/macos)、[arm64e 要求](https://unixnu.com/porting/arm64e)
- [DarwinBoot](https://github.com/UniXNU/DarwinBoot/tree/e27fa7b0708023282b7bc9850e2b913efe96b51c) 和 [Mu Basecore](https://github.com/microsoft/mu_basecore/tree/6500085b307d2ff2b3631d58a53a48e6719a3a32)

原始代码与第三方组件的许可见 LICENSE 和 licenses 目录。
