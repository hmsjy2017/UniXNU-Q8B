# Q8B 支持状态与 TODO

更新于 2026-12-30 · Dragon Q8B / SC8280XP · macOS 27.3（26C5035r）· [构建与测试](README.md) · [移植记录](porting.toml) · [内核与 SoftwareAES 交接](evidence/Q8B-kernel-handoff.md) · [Image4 nonce 契约](evidence/Q8B-nonce-contract.md) · [运行时服务调研](evidence/Q8B-runtime-services.md) · [实板 Linux 运行时观测](evidence/Q8B-runtime-linux-20261229.md) · [系统卷封印核验](evidence/Q8B-installed-volume.md)

**当前 QEMU owner-root 路线已越过 launchd mount-phase-1/2，但停在 applekeystored SIGABRT → MACH Reboot。** QEMU 中 GpuAddon 写入的 `apfs_boot_util` shim 两次返回 0，`init_data_protection`、`rc.temporaryDataVolume`、`MobileAssetEarlyBootTask`、`cc_fips_test`、`applekeystored` 均被 launchd 启动；msgbuf 证据表明 PID 11 `applekeystored` 以 namespace 2 / subcode 0x6 退出。当前候选缺少 AppleKeyStore 兼容服务，Q8B 内核树已接入固定 `AppleKeyStoreState@f08daaa` 源码、`KeyStoreProbe` 适配、独立 patch 与根输入编译/链接脚本，但尚未在 macOS 构建机重编译预链接或复测。实机仍停在旧 beta.3 / 旧认证阻塞记录，QEMU 结果不代表实机通过。

> **当前任务（优先于下列历史状态）**：按 [AGENTS.md](AGENTS.md) 恢复并验证小米平板 6S Pro 同版（26C5035r）固定上游 `UniXNU/SoftwareAES` `f0a748968973a1eb865d431e358cf1be902dbb11` 的完整实现，撤销 `6a5ae19` / `scripts/q8b_aes.py::prepare` 的“仅 selector 0 / 仅普通软件密钥”旧裁剪，包括设备标识读取、optional board/AKS hooks、两个派生函数及查询/请求路径。旧 QEMU 的 `kIOReturnUnsupported`、magazine 7 和未确认硬件服务只描述裁剪版或公开资料缺口，不能证明上游软件与 Q8B 不兼容，也不得据此停做。保留 Image4、AMFI、签名、StaticTrustCache、CSR、卷认证、源码/对象审计和失败自检；不伪造身份、签名、摘要或 `boot-manifest-hash`。本轮仅修订规则与文档，未修改驱动源码、测试阈值或重新运行 QEMU。

| 最近进展 | 结果 |
| --- | --- |
| 最新模拟 · KeyStore 阻塞定位与接入 | [QEMU 根路线 round 80–81](evidence/Q8B-qemu-root-route.md)。`apfs_boot_util` shim 两次返回 0、launchd 启动早期用户态任务后，`applekeystored` SIGABRT 并 `MACH Reboot`；固定 `AppleKeyStoreState@f08daaa`、Q8B KeyStore probe、独立补丁与根构建脚本已写入内核树，156 项单元测试通过；尚未在 macOS 完成新对象编译/预链接/QEMU 复测。 |
| 实板 Linux 运行时观测 | [只读采集与分析](evidence/Q8B-runtime-linux-20261229.md)。`qcom_scm: convention: smc arm 64`；`qseecom: found qseecom with version 0x1402000`；`setting up client for qcom.tz.tpm` / `qcom.tz.uefisecapp`（两个 aux 设备）；`/dev/tpm0` 为 TPM2；`qcomtee` 已绑定、`/dev/tee0` 存在但 `QTEE version 0.0.0`（FeatureVersions 查询无有效版本）；`CONFIG_QCOM_INLINE_CRYPTO_ENGINE=y` 但无 `inline-crypto` 节点、未实例化；`CONFIG_QCOM_QSEECOM=y`、`CONFIG_TCG_QCOM_TPM_QSEE=y`、`CONFIG_QCOMTEE=m`。**确认框架与两个公开客户端真实绑定，D 层（0x8a4 操作语义）仍无证据**。DMI 版本字符串与 UEFI 探针 `FirmwareRevision 0x60260825` 格式不同，不视为同一修订证明。 |
| 静态契约 · Image4 nonce | [只读反汇编](evidence/Q8B-nonce-contract.md)。`_darwin_el2_entangle_nonce` 构造 `IOAESKeyData{bits=128, selector=0x8a4}`、op 0、16 字节零 IV，经 vtable+0x890 调 `performAES`；`query_nonce` 不使用同一 selector；`_magazineEntangleSlots` 经 `_encryptInit` 的 `/chosen/gid-aes-key` 门控连接 IOAESAccelerator。这是接口事实，不是继续裁剪的依据。 |
| 运行时服务调研 | [公开资料核对](evidence/Q8B-runtime-services.md)。对照 Radxa 7.3.6 内核源码与 UEFI/QTEE 文档：SCM/QSEECOM/QTEE 只是通道，公开 QSEECOM 客户端仅 fTPM 与 EFI 变量，ICE 仅块 I/O，KMS/TPM 语义不符。**没有公开可核验的受信任服务能承接 selector 0x8a4**；给出实机只读观测方案。 |
| 系统卷只读核验 | [APFS 封印元数据增量校验与三卷复核](evidence/Q8B-installed-volume.md)。OS 恢复卷未封印；SystemOS/App 封印与票据根匹配；缓存中未发现同版已安装系统卷。这不证明整机启动认证。 |
| SoftwareAES 整合 | [提交 `2f056b3`](https://github.com/hmsjy2017/UniXNU-Q8B/commit/2f056b3) 带入主树 `prepare_variants`、分组链接隔离与公开 AES 向量测试；[Actions 52493631656](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52493631656) 宿主与固件任务均通过，本地 100 项单测与向量测试通过。 |
| 审查记录 | [认证边界与工具变更审查](evidence/Q8B-independent-review.md)：原独立审查子 Agent 因平台错误中止，本记录为主 Agent 自查＋机器复核（128 项单测、回归、摘要与旧报告零回归核对、受保护路径未改动）；结论有条件通过，建议后续补独立复核。 |
| 最新实机 · 固件探针 v1 | [完整读屏](evidence/Q8B-firmware-v1.txt)显示 0x60260825，SecureBoot 为 0，SetupMode 为 1。SCM、TCG2 已注册，QSEECom、KMS 未找到。 |
| 内核实机 · beta.6 | [实机照片记录](evidence/Q8B-ignition.md#beta6-实机验证)显示 Image4、AMFI 已注册，md0 挂载后出现 `Image4: unable to initialize magazine: 7`。 |
| 最新测试包 · 独立固件探针 v1 | [只读检查](ci/FirmwareProbe.txt)在 Q8B 和 ARM64 QEMU 均显示完整报告。无需重测。独立 EFI，不含内核或系统卷。 |
| 内核测试包 · beta.6 | [Image4 实机诊断](ci/APFS-image4.txt)。菜单 `v0.9.0-beta.6 \| Image4 probe \| 965cdd9`，绿色内核标识仍为 v0.8。禁止混用旧包 EFI。 |
| 主机核验 · 同版策略 | [三卷及独立块表回读](evidence/Q8B-ignition.md#三卷回读与封印核对)通过。OS 恢复卷未封印，SystemOS、App 元数据树匹配票据中的根摘要。未验证 Q8B 启动授权。 |
| 独立模拟 · 日志复核 | [两轮清单实验](evidence/Q8B-ignition.md#清单实验与诊断包隔离)中，带清单组进入 dyld EL0，驱动记录一次不支持的密钥请求。后续六次跟踪有四次观察到 Ignition 入口，均未见读取返回。该实验没有证明 Q8B 获得启动授权。 |
| 最新模拟 · beta.6 诊断包 | [XNU 入口](evidence/Q8B-ignition.md#完整载荷回读)回读内核、启动参数、ADT、md0 和静态信任缓存通过，仍缺启动清单。 [新旧卷 UUID 对照](evidence/Q8B-ignition.md#恢复盘卷标识与挂载后的认证分支)均为 magazine 7。SecureRootName 返回不支持。md0 进入 RAM disk 分支，未执行 bsd_init 的系统卷封印检查。 |
| 历史模拟 · beta.5 | 签名通过，dyld 进入 EL0。PID 1 写出 292 字节。IOAESAccelerator 在采样点的实例计数为 0，见 [Ignition 读取等待](evidence/Q8B-ignition.md)。 |
| 系统观测 | [独立 62 文件卷，两组各 120 秒](evidence/Q8B-syslogd.md)。自检失败组停在 gate，正常组进入 Ignition 轮询，结束时均仅见 kernel_task 与 launchd。 |
| 回归 | [一键回归](README.md#一键开发与回归)通过 128 项单元测试和 7 组 ARM64 QEMU 对照，组内比较无差异。beta.4 仍复现 9/0x8。 |
| 驱动对象 | [第 9 次构建](evidence/Q8B-ignition.md#第-9-次原生构建)的 5 个 ZIP 校验通过。四组 QEMU 与 #8 同组日志仅映射内核摘要变化，software-service 仍为 magazine 7。 |
| 历史驱动对象 | [Actions #7 与本地复核](evidence/Q8B-ignition.md#独立驱动对象)通过 285 个认证槽与 11 个家族导入检查。[第 8 次构建的四组 QEMU 对照](evidence/Q8B-ignition.md#同版服务与-image4-对照)已复测，软件密钥正常组解除服务等待。 |

## 启动进度

勾选表示该项观测已有记录。对照测试复现预期错误也可勾选，启动成功另行验收。

- [x] **v0.1–v0.3**　实机完成 UEFI 探测、EL1 交接、16 KiB 页与 CPU0 定时器中断测试。
- [x] **v0.4–v0.8**　实机进入 XNU，完成早期内存初始化，注册 Image4、AMFI，进入 BSD 根设备查找。
- [x] **v0.8.0-md0**　实机选中空白内存盘，挂载返回 ENODEV（19）后重试。
- [x] **beta.1–beta.2**　实机挂载 APFS，空卷缺文件（2）和文本文件格式错误（8）两组对照有区别。
- [x] **beta.3**　实机和 QEMU 均观察到 PID 1 被终止（9/0x1）。仅在模拟中跟踪到 dyld 查找失败。
- [x] **beta.4**　提取 60 个原始文件，离线匹配 120 个切片的代码目录哈希。QEMU 复现执行策略拒绝（9/0x8）。
- [x] **诊断增强**　独立 QEMU 对照成功识别 EL1→EL0；新增逐页签名哈希核验及只读目录审计。此项不表示 beta.4 已进入 EL0。
- [x] **beta.5 模拟**　同版官方静态信任缓存生效，PID 1 进入 dyld，观察到 shared_region_check_np、getpid、open 和 write 的入口。
- [x] **beta.5 模拟诊断**　关联签名检查与 PID 1 的系统调用，核对打开路径、写入长度和 Image4 等待。
- [x] **beta.6 模拟**　原始 Image4 匹配及软件密钥服务共同启用，诊断包复现清单查询失败。
- [x] **beta.6 实机**　内核布局和 panic 与模拟对照一致。照片未包含菜单，无法单凭照片确认包摘要。
- [ ] **launchd 主程序**　验证 dyld 完成加载并交接，确认 launchd 能持续运行并启动基础服务。
- [ ] **系统卷**　验证真实介质读取、系统卷认证和 Data 卷挂载。
- [ ] **交互桌面**　验证 WindowServer、登录界面和桌面会话，实测键鼠输入及画面持续刷新。

## 支持状态

| 功能 | 当前状态 | 已确认的范围与限制 |
| --- | --- | --- |
| 构建、预链接、打包 | 已验证 | [Actions 内核输入](evidence/Q8B-v08.md)与本地预链接可用。beta.6 复用第 8 次构建的正常软件密钥集合，实机到达 Image4 panic。 |
| 本地开发工具 | 已验证 | [项目上下文、回归、日志诊断和对比](evidence/Q8B-dev.md)。只记录本机运行，不自动认定实机通过。 |
| 参考库与系统观测 | 已接入 | [三个参考项目、九项实现差异](references.toml)。支持入口验证和进程采样，完整系统环境仍待建立。 |
| 交接前的固件状态 | 实机通过 | [独立探针](evidence/Q8B-ignition.md#固件探针实机与内核交接)显示四个变量和四个协议的查询结果。未验证实机 nonce 服务或启动授权。 |
| 实板 Linux 运行时服务 | 实机观测（Ubuntu 26.04.1 + 7.0.11-5-qcom） | [Q8B-runtime-linux-20261229.md](evidence/Q8B-runtime-linux-20261229.md)：QSEECOM 0x1402000、两个公开客户端已绑定、fTPM TPM2 已注册、qcomtee 已绑定（version 0.0.0）、ICE 未实例化。**不证明存在 selector 0x8a4 的受信任服务**，也不改变 XNU 侧认证结论。 |
| 原厂 UEFI、DarwinBoot | 实机通过 | [板型识别、报告保存、退出固件并交接 EL1](evidence/Q8B-v02.md)。 |
| CPU0、GICv3、定时器 | 实机通过 | [19.2 MHz、INTID 27、PAC 指令往返](evidence/Q8B-v03.md)。 |
| 多核、PSCI | 未验证 | 仅启用 CPU0。八核合成设备树通过格式检查，尚未启动副核。 |
| 内存、页表 | 部分支持 | 实机使用 1 GiB 早期窗口、16 KiB 页。全内存接管、DMA 和 SMMU 待验证。 |
| XNU、IOKit、BSD | 实机通过早期启动 | [进入根设备查找](evidence/Q8B-v08.md)。未验证长期稳定性。 |
| 屏幕诊断 | 实机通过 | 1080p 固件帧缓冲可显示启动阶段和 panic。原生显示驱动待适配。 |
| md0、APFS | 实机通过挂载测试 | [临时根卷可挂载并读取文件](evidence/Q8B-md0.md)。未确认系统卷认证。 |
| 实体存储、系统卷、Data | 未验证 | 尚未选定 XNU 存储驱动。固件能读取 U 盘只覆盖交接前阶段。 |
| Image4、AMFI、代码签名 | 部分支持 | 实机确认接口注册，beta.6 的 Image4 初始化失败。beta.5 仅在模拟中观察到 launchd 和 dyld 签名检查通过。 |
| launchd、dyld | **QEMU 已进入 Ignition** | 实机未确认 EL0，模拟未确认 launchd 主程序开始执行。 |
| USB、键鼠 | 仅固件阶段 | 菜单可用键盘。XNU 下的 xHCI 和 HID 事件未验证。 |
| Adreno 690、Metal | 未启用 | 当前配置关闭原生 GPU，尚无 Metal 支持。 |
| 图形会话、桌面 | 未验证 | 尚未启动 WindowServer、登录界面或桌面会话。 |
| 网络、音频 | 待适配 | 双网口收发、音频播放和录音均未验证。 |
| 电源、温控、睡眠 | 待适配 | 调频、温度管理、休眠和唤醒均未验证。 |

## TODO

### P0 · 定位 Image4 等待并跟踪 dyld 交接

- [x] 建立参考索引，核对同版 IOAESAccelerator 接口元数据，使用原版 launchd 的 LC_MAIN 设定独立验收点。
- [x] 离线核对同版 syslogd 任务、程序与直接依赖。现有 md0 缺少该程序及其启动配置。
- [x] 在 Image4 等待点核实 IOAESAccelerator 类大小、父类链和扩展归属，确认该时刻实例计数为 0。
- [x] 旧裁剪版记录：固定 SoftwareAES 上游两份文件后删除设备身份与派生密钥分支、仅接受 selector 0，准备独立对象检查；该范围与产物不是当前目标。
- [x] 在有匹配工具链的构建机上运行 prelink 并启用 aes_object，核对 285 个槽位的认证信息与驱动重载。
- [x] 旧裁剪版记录：在独立 QEMU 候选接入仅接受软件密钥的旧服务，验证自检、注册及 AppleImage4 服务等待返回；不代表完整上游实现已在 QEMU 验证。
- [x] [区分 IODTNVRAM 查询与启动清单读取](evidence/Q8B-ignition.md#逐次核对输入)。保留匹配的 QEMU 对照在清单查询后返回错误 7。
- [x] [离线复核原厂票据](evidence/Q8B-ignition.md#同版原厂票据)。两份票据的签名关系和八项摘要匹配，Q8B 重链接集合与原厂集合不同。
- [x] 关闭 Q8B 继承的根卷认证例外。四组驱动对照实测 CSR 均为 0，尚未验证系统卷认证。
- [x] 核验 beta.6 的上板载荷，复现软件密钥服务注册、CSR 为 0 和 magazine 7。
- [x] 实机与 QEMU 均复现 magazine 7，文件名和行号一致。
- [x] 直接核对 beta.6 包内 EFI、内核、ADT、静态缓存和 APFS 输入，区分本地一致性与启动授权。
- [x] [核对小米的交接位置](evidence/Q8B-ignition.md#小米同版清单交接时序)。QEMU 中 beta.6 在进入 load_init_program 前已触发 Image4 panic。
- [x] 核对小米三个签名头与同版 profile。修正新诊断包的 md0 卷标识，在 QEMU 跟踪平台服务及 RAM disk 分支。
- [x] 核对三卷的 BuildManifest 摘要与小米块表，复核两棵封印元数据树及 OS 缺少封印时的拒绝结果。重链接集合和重定位前的 ADT 均与原厂不同。
- [x] 独立复核清单实验，两轮共同观测一致。诊断包拒绝预置清单和非空 NVRAM 代理，四组驱动对照均核对密钥使用计数。
- [x] 用主机模拟接口和 ARM64 QEMU 验证只读固件探针，检查异常值和报告完整性。
- [x] 实机完整报告已核对。版本与早期报告一致，交接前查到 SCM 和 TCG2。
- [x] QEMU 直接启动时从 XNU 入口回读映射后的内核、完整启动参数、ADT、md0 及静态缓存，复测四组驱动和 beta.6。
- [ ] 按 AGENTS.md 恢复并验证小米同版固定上游完整 SoftwareAES（含 optional board/AKS hooks、设备标识读取、派生密钥函数与 `isKeySupported`、两个 `performAES` 重载的完整调用）；实际编译、链接并运行 QEMU，报告 nonce 请求返回值、KAT/注册、密钥使用计数、Image4 完成、ignition_blob 返回和 launchd。保留全部原始启动认证检查，不以旧裁剪版的拒绝结果或硬件服务未确认作为停做理由。
- [x] [实板 Linux 只读运行时观测](evidence/Q8B-runtime-linux-20261229.md)：QSEECOM 版本查询成功（0x1402000），`qcom.tz.tpm`/`qcom.tz.uefisecapp` 两个客户端已绑定，fTPM 注册 TPM2 芯片，qcomtee 已绑定（`QTEE version 0.0.0`），ICE 驱动已注册但无设备树节点/实例；内核配置 `QCOM_QSEECOM=y`、`TCG_QCOM_TPM_QSEE=y`、`QCOMTEE=m`、`QCOM_INLINE_CRYPTO_ENGINE=y`。仅确认框架与公开客户端绑定，**未发现支持 0x8a4 语义的硬件服务**；该事实不等于开源 SoftwareAES 不兼容，不作为本轮恢复完整上游实现的阻塞依据。
- [x] [只读反汇编固定内核](evidence/Q8B-nonce-contract.md)核对 `_darwin_el2_entangle_nonce` 的 `bits=128`、`selector=0x8a4`、op 0、16 字节零 IV 与 `panic: encryption failed` 路径；确认 `query_nonce` 不用同一 selector，`_magazineEntangleSlots` 经 `/chosen/gid-aes-key` 门控接入 `IOAESAccelerator`。工具 26 项单测在本机执行通过，无依赖宿主 CI 按预期 skip。
- [x] [对照 Radxa 7.3.6 内核源码与公开文档](evidence/Q8B-runtime-services.md)核查 QSEECOM/QTEE/ICE/TPM/KMS 候选：SCM 仅通信通道，公开 QSEECOM 客户端仅 fTPM 与 EFI 变量，QTEE 无公开服务清单，ICE 仅块 I/O，KMS/TPM 语义不符。无公开可核验的受信任服务承接 selector 0x8a4，给出只读实机观测方案。
- [x] [增量校验并只读复核](evidence/Q8B-installed-volume.md) OS/SystemOS/App 的 APFS 物理 B 树根（extentref/snapmeta/fext）、快照计数与 volume role；确认 OS 恢复卷未封印、SystemOS/App 匹配票据根，缓存中无同版已安装系统卷。
- [ ] 取得能在保留根认证的条件下验证的同版已安装系统卷，核对签名根、卷和快照的对应关系。
- [ ] 确定能认证 Q8B 实际内核、ADT 和启动卷的受信启动路径，在 Image4 首次查询前验证交接。缺少该证据时不发布 boot-manifest-hash。
- [ ] 验证 ignition_blob 读取返回、共享缓存和运行期依赖，观测 launchd 主程序入口。
- [x] 生成并复核含原版 syslogd 和任务配置的独立 APFS 卷，实测两组均未到达 main。
- [ ] 在独立测试卷验证 launchd 启动 syslogd，确认进程持续存活并能响应日志请求。
- [x] 通过 `scripts/dev.py` 统一读取结构化上下文、运行 QEMU 矩阵、提取里程碑和比较历史日志。
- [x] 核对并使用同版官方 v2 StaticTrustCache。v1 RestoreTrustCache 仅作离线核对，未修改或加载。
- [x] 记录 dyld 打开的路径和系统调用返回值。首次 errno 45 后继续执行，随后进入 ignition_blob 读取等待。
- [x] 完成 beta.4 逐页审计和增强复测。两组三次缓存查询均返回 KERN_NOT_FOUND，MAC 凭证更新阶段返回 EPERM。
- [x] 用独立 ARM64 QEMU 正对照验证 EL0 检测，再以 dyld 入口、首个分支和同进程系统调用核实 beta.5。

### P1 · 建立可用的启动环境

- [ ] 核对运行期依赖、服务配置与首个子进程。当前恢复环境子集只覆盖静态加载依赖。
- [ ] 确认板载或外接存储控制器、总线、中断和 DMA 映射，先完成只读扇区及 GPT 校验。
- [ ] 使用匹配的系统材料验证系统卷认证、Data 挂载及重启后的持久性。
- [ ] 验证 xHCI 枚举、键盘按键和鼠标事件，确认退出固件后仍能输入。
- [ ] 验证显示接管、基础图形输出、WindowServer、登录与桌面交互，分别记录结果。

### P2 · 扩展硬件支持

- [ ] 从第二颗核心开始验证启动、核间中断与调度，再扩展到其余核心。
- [ ] 检查内存保留区、SMMU 和设备 DMA，逐步扩大可用内存。
- [ ] 验证 Adreno 命令提交和画面呈现，再评估 Metal 支持。
- [ ] 验证两个网口的设备枚举、链路建立和数据收发。
- [ ] 验证音频端点、播放和录音。
- [ ] 记录温度和时钟基线，再测试调频、关机、重启、睡眠和唤醒。
- [ ] 暂缓启动菜单键盘提示调整，保留现有 Enter 确认说明。

## 更新记录

| 日期 | 版本 | 本次变化 | 剩余问题 |
| --- | --- | --- | --- |
| 2026-12-30 | owner root QEMU 用户态推进 | [round 80–81](evidence/Q8B-qemu-root-route.md)：GpuAddon 写入 owner `apfs_boot_util` shim，launchd mount-phase-1/2 均返回 0；msgbuf 显示 `applekeystored` PID 11 SIGABRT 后 `MACH Reboot`。已接入固定 `AppleKeyStoreState@f08daaa` 源码、Q8B KeyStoreProbe、独立 patch 和根构建脚本；156 项单元测试通过。 | 需在 macOS 构建机重新编译 KeyStore 对象、预链接 root input 并重建 QEMU 样本，验证 `applekeystored` 存活、`native_keyevents_stage/status` 与后续服务。 |
| 2026-12-29 | 规则与文档清理 | 三项目 AGENTS.md 及关联接手/交接文档撤销旧会话的 SoftwareAES 裁剪限制，明确恢复固定上游完整实现、保留原始认证检查和独立验收。 | 仅修订指令与历史口径，驱动源码、测试阈值与运行结果未改 |
| 2026-12-29 | 实板 Linux 运行时观测 | [用户回传的只读采集](evidence/Q8B-runtime-linux-20261229.md)归档并分析：QSEECOM 0x1402000、两个公开客户端绑定、fTPM TPM2、qcomtee 绑定但 version 0.0.0、ICE 未实例化；运行时服务调研证据与 JSON 同步补充。无代码改动。 | 硬件受信服务仍无证据，但这不决定 Q8B 能否运行完整上游开源 SoftwareAES |
| 2026-12-29 | 认证边界与工具 | [nonce 静态契约](evidence/Q8B-nonce-contract.md)、[运行时服务调研](evidence/Q8B-runtime-services.md)、[系统卷封印核验](evidence/Q8B-installed-volume.md)落地；128 项单测与 7 组 QEMU 回归通过；[Actions 52504272423](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52504272423) 宿主/固件通过。 | 实际启动集合授权与受信任 nonce 服务仍未确认，无实机结论 |
| 2026-12-29 | 旧裁剪版 SoftwareAES 整合 | [主树 AES 改动带入内核分支](https://github.com/hmsjy2017/UniXNU-Q8B/commit/2f056b3)，当时公开向量与正负 KAT 测试通过；[Actions 52493631656](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52493631656) 通过。 | 该历史产物仍裁剪设备密钥路径并拒绝 selector 2212；不作为完整上游实现验收 |
| 2026-12-29 | [SoftwareAES #9 验收](evidence/Q8B-ignition.md#第-9-次原生构建) | 预链接与四组直启模拟符合预期，无新实机包。 | 未到达 nonce 请求 |
| 2026-12-29 | 固件实测与入口回验 | [实机和模拟分开核对](evidence/Q8B-ignition.md#固件探针实机与内核交接)。Q8B 的 Linux 分支有 QSEECOM 客户端，未见启动 nonce 接口。 | 缺受信服务及实际启动集合的授权依据 |
| 2026-12-29 | 固件探针 v1 | [单独的 ARM64 EFI](evidence/Q8B-ignition.md#只读固件检查)已通过 QEMU。七组内核和四组驱动对照无变化。 | 实机协议、启动集合授权与受信任 nonce 操作未确认 |
| 2026-12-29 | 卷标识 | 固定恢复盘两个超级块的 UUID 一致。修正 ADT 三处卷标识后，QEMU 首次清单查询仍返回 7。 | 无系统卷认证或新实机结果 |
| 2026-12-29 | 清单时序 | [四组 QEMU 及原包交叉验证](evidence/Q8B-ignition.md#小米同版清单交接时序)，原始匹配组在小米发布位置之前查询清单。 | 缺少可在首次读取前交接的受信结果 |
| 2026-12-29 | beta.6 实机 | [实机与 QEMU 对齐到 IOKit.cpp:45](evidence/Q8B-ignition.md#beta6-实机验证)，新增对实际诊断包的离线核对。 | 尚无实际启动集合的认证证据 |
| 2026-12-29 | beta.6 | [本地诊断包及 QEMU 复测](evidence/Q8B-ignition.md#beta6-实机诊断包)，四组驱动与七组启动对照均无变化。 | 等待实机记录，启动清单认证仍未解决 |
| 2026-12-29 | 服务卷 | [62 文件 APFS 卷和 SoftwareAES 成功、失败对照](evidence/Q8B-syslogd.md) | ignition_blob 未返回，未观察到 main 或 syslogd |
| 2026-12-29 | 旧裁剪版驱动构建准备 | [旧版仅软件密钥驱动输入与独立对象检查](evidence/Q8B-ignition.md#独立驱动对象)是历史记录。当时 50 项单测和七组 QEMU 通过。 | 该产物仅完成当时的裁剪目标，不代替完整上游验收 |
| 2026-12-29 | 参考库与系统观测 | [三轮长时观测与 syslogd 离线核对](evidence/Q8B-references.md)已完成，未观察到 Image4 等待返回。 | 服务注册、主程序与基础服务待验证 |
| 2026-12-29 | QEMU 实例检查 | [加速器基类已初始化，采样时实例数为零](evidence/Q8B-ignition.md#加速器实例)。 | 尚未验证服务注册 |
| 2026-12-29 | beta.5 诊断 | [定位 PID 1 的控制台输出和两处等待](evidence/Q8B-ignition.md)，七组 QEMU 回归一致。 | 需要服务阳性对照，实机仍为 beta.3 |
| 2026-12-28 | 开发工具 | [两轮回归](evidence/Q8B-dev.md)覆盖六组对照，差异分析识别出 beta.4 到 beta.5 的用户态变化。 | 实机和 launchd 主程序仍待验证 |
| 2026-12-28 | beta.5 | 加入官方静态缓存后，模拟中 PID 1 首次进入 dyld 的 EL0 入口。[记录](evidence/Q8B-md0.md#beta5-用户态入口) | 实机和 launchd 主程序待验证 |
| 2026-12-28 | beta.4 诊断增强 | 60 个文件的 3,482 个代码槽通过复核，完成独立 EL0 正对照。[记录](evidence/Q8B-md0.md#诊断增强与复测边界) | 六次缓存查询均未命中 |
| 2026-12-28 | beta.4 | 原始 launchd、dyld 和依赖已核对。模拟中 dyld 查找从 ENOENT 变为成功。[记录](evidence/Q8B-md0.md#v090-beta4-恢复环境程序加载测试) | 签名拒绝，实机待测 |
| 2026-12-28 | beta.3 | 自编译 Mach-O 在实机和模拟中均触发 9/0x1。[记录](evidence/Q8B-md0.md#beta3-实机验证) | 模拟中缺少 dyld |
| 2026-12-28 | beta.1–beta.2 | 从空卷推进到可读取的文本文件，实机错误从 2 变为 8。[记录](evidence/Q8B-md0.md#beta2-实机验证) | 尚未测试 Mach-O |

每次收到实机结果、完成关键回归、生成新包或发现阻塞变化时，同步更新页首、对应支持项和 TODO，并在表首追加变化。实机与模拟分别记录，历史错误保留在 [evidence](evidence/)。
