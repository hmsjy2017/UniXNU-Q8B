# Q8B 受信任运行时服务调研（SC8280XP / 固件 0x60260825）

2026-12-29 · 瑞莎 Dragon Q8B / Qualcomm SC8280XP · 目标 macOS 27.3（26C5035r）· arm64e · 16 KiB 页
任务：查清固件 0x60260825 上是否存在可公开核验、能承接 Image4 启动 nonce 操作（`IOAESAccelerator` selector 0x8a4 / 2212，128 位，16 字节，op 0，带 IV）的受信任运行时服务。

> **性质**：只读桌面调研。本次没有连接实板、没有执行任何厂商 SCM/QSEECOM/QTEE 调用、没有写 NVRAM/固件、没有读取或派生任何密钥。参考仓库源码只读；新下载的公开源码缓存位于被 Git 忽略的 `out/dev/research-runtime/`。本文未修改任何现有文件、未改 `SHA256SUMS`、未提交。
>
> **2026-12-29 晚补充（实板 Linux 运行时只读观测）**：用户从 Q8B 上的 Ubuntu 26.04.1（内核 `7.0.11-5-qcom`）回传了只读采集文本，已归档为 [Q8B-runtime-linux-20261229.txt](Q8B-runtime-linux-20261229.txt) 并分析于 [Q8B-runtime-linux-20261229.md](Q8B-runtime-linux-20261229.md)。要点：SCM 初始化成功，`qseecom: found qseecom with version 0x1402000`，`qcom.tz.tpm` 与 `qcom.tz.uefisecapp` 两个客户端均成功建立（fTPM 注册 TPM2 芯片 `/dev/tpm0`）；`qcomtee` 模块已绑定并注册 `/dev/tee0`，但 `qcomtee: QTEE version 0.0.0`（驱动以 void 方式查询 FeatureVersions，失败或未实现时打印零值，不能证明任何对象服务可用）；`qcom-ice` 驱动已注册但设备树无 `inline-crypto` 节点、未实例化。**这确认了 B 层（驱动/框架绑定）与 C 层的两个公开 QSEECOM 客户端，但 D 层（支持 selector 0x8a4 的受信任硬件操作语义）仍无证据**。注意 DMI `bios_version` 字符串 `6.0.260825.BOOT…` 与 UEFI 探针 `FirmwareRevision 0x60260825` 格式不同，不能证明是同一固件修订/组件。
>
> **当前任务口径（优先于本文旧结论）**：本文的“拒绝非软件密钥/保持 selector 0”是旧 `6a5ae19` 裁剪版的实验范围，已被用户的当前要求和 [AGENTS.md](../AGENTS.md) 取代。恢复并验证开源 `UniXNU/SoftwareAES` 固定上游完整实现（含设备标识、AKS hooks、派生密钥及 `0x8a4` / 2212）是首要任务；它与保留 Image4、AMFI、代码签名、StaticTrustCache、CSR、卷认证和失败自检同时成立。没有确认硬件受信任服务，不等于上游软件实现与 Q8B 不兼容，也不能作为停做或继续裁剪的理由。本文保留作硬件服务调研，不作为恢复软件兼容性的阻塞清单。

## 0. 结论（先给）

| 问题 | 结论 | 依据等级 |
|---|---|---|
| 是否有公开材料说明某个可核验运行时服务能承接 selector 0x8a4 的 128 位 AES 启动 nonce 操作？ | **没有。未确认，不存在公开依据。** | 未找到（覆盖 Radxa 文档、Linux 驱动源码与内核配置、上游 QTEE 文档、UEFI 协议头） |
| 是否存在可确认的传输通道/框架？ | **有**：SCM（SMCCC）、QSEECOM（经 SCM 的 SEE 应用框架）、QTEE（`qcomtee`）。它们只证明“有到安全世界的通信/对象调用机制”。 | 静态源码 + 实机 UEFI 探针（SCM present） |
| 公开的内核客户端能否承接？ | **不能**。QSEECOM 仅注册 `qcom.tz.tpm`（只支持 fTPM 后端，仅 TPM2 命令透传）和 `qcom.tz.uefisecapp`（仅 Get/Set/GetNext/QueryVariableInfo）。QTEE 只提供通用对象调用框架，公开资料未给出任何预加载 TA、服务 UUID 或启动 nonce 操作契约。 | 源码事实 |
| ICE / KMS / TPM(TCG2) 能否承接？ | **不能**。ICE 是块 I/O 内联加密（AES-256-XTS keyslot），SC8280XP/Q8B 设备树里没有启用 ICE 节点；UEFI KMS 协议探针 absent，且 KMS 语义是密钥生成/存取；TPM/TCG2 是测量/密封，不提供 Image4 启动 nonce 的内存 AES 操作。 | 源码事实 + 探针转录 |
| 是否意味着固件“一定没有”私有能力？ | **不能这样推断**。QSEECOM `app_send` 可向任意已加载且能查到 ID 的 SEE 应用转发不透明请求，SCM 也可能有未公开的私有服务；公开渠道无法枚举，需厂商文档或实机只读观测。 | 事实边界 |
| 旧裁剪版是否触发了上游的本地派生兼容分支？ | **没有**。QEMU 报告 `nonce_key_uses=0`、`local_hw_key_uses=0`，该产物只接受 selector 0。旧会话曾将其写成项目范围限制，现已按 [AGENTS.md](../AGENTS.md) 改为恢复并验证固定上游完整 SoftwareAES，不把该历史结果等同于本地合成、绕过认证或硬件限制。 | 历史实验记录与当前规则 |

**一句话**：在可公开核验的范围内，**没有受信任硬件服务可被认定为该启动 nonce 操作的提供者**；这并不决定开源 SoftwareAES 的兼容性。当前首要任务是恢复并 QEMU 验证固定上游完整软件兼容层，不只改算法或能力声明；不得继续把旧“仅 selector 0”的裁剪当成任务边界。

## 1. 已有实机证据与本次观测边界

### 1.1 实机固件探针 v1（事实）

来自内核工作树 [Q8B-firmware-v1.txt](Q8B-firmware-v1.txt)（源提交 `5371f628c3a3eaff223cfc970da68013f49f5585` 的同一台 Q8B，本次未重测）：

| 字段 | 读数 | 说明 |
|---|---|---|
| FirmwareRevision | `0x60260825` | 与主板 `Q8B000.TXT` 的版本号一致 |
| SecureBoot / SetupMode | 0 / 1 | 安全启动未启用，设置模式 |
| AuditMode / DeployedMode | missing | — |
| SCM | present | UEFI 引导服务可见的 SCM 协议（GUID 见 §6） |
| TCG2 | present | UEFI TCG2 协议已安装 |
| QSEECom / KMS | absent | 在该时刻未安装对应 UEFI 协议 |

探针源码 [Q8bTrust.c](../Q8bPkg/Q8bTrust.c) 第 33–40、53–89 行只做 `LocateProtocol` 和 `GetVariable`，不解引用厂商接口、不调用密钥。

**能证明**：ExitBootServices 之前，该固件暴露了 SCM 与 TCG2 两个 UEFI 协议；没有暴露 QSEECom、KMS 的 UEFI 协议。
**不能证明**：TPM 功能可用；TCG2 能执行任何具体命令；内核在运行时能通过 SCM 获得 QSEECOM 或 QTEE；更不能证明存在 0x8a4 对应的加密服务。

### 1.2 选择器 0x8a4 的观测来自 QEMU，不是实机（事实）

本地主线 QEMU 报告 `out/dev/20261229T075201.604715Z/system.json`（62 文件服务卷、参考启动清单、SoftwareAES 正常自检组）：

- `nonce_request`：`interface=IOMemoryDescriptor`、`selector=2212`、`bits=128`、`bytes=16`、`operation=0`、`iv_present=true`、`ioreturn=0xe00002c7`。
- `aes_at_stop`：`unsupported_key=1`、`last_unsupported_selector=2212`、`last_unsupported_bits=128`、`bad_requests=0`、`nonce_key_uses=0`、`local_hw_key_uses=0`、`key_queries=0`。
- `provider_status`：`kat=1`、`registered=1`、`hardware_key_uses=0`；`panic` 在 `_darwin_el2_entangle_nonce`，`image4_complete_entered=false`。

**能证明**：当时 Q8B XNU 集合里唯一注册的 `IOAESAccelerator` 提供者是旧裁剪版 SoftwareAES；它只接受软件密钥 selector 0，按裁剪设计拒绝了 selector 2212，且没有走任何本地派生路径。这是 `6a5ae19` 及 `scripts/q8b_aes.py::prepare` 主动移除上游兼容逻辑的结果，不是 Q8B 硬件限制、上游不支持或继续裁剪的理由。
**不能证明**：真实 Q8B 的固件是否具备可响应该操作的私有能力；也不能证明实机已经触发过该请求（实机 beta.6 停在 Image4 magazine 7，尚未到该调用点）。详见 [Q8B-ignition.md](Q8B-ignition.md) 的“运行时服务范围”“清单实验与诊断包隔离”两节。

## 2. 参考材料与固定版本

### 2.1 本地已有仓库（只读）

| 本地目录 `out/references/…` | 提交 | 说明 |
|---|---|---|
| `radxa-linux-qcom-8a5dd3e` | `8a5dd3eae17a5b366f722f3d2da37b2476da99fc` | `radxa-pkg/linux-qcom` 7.3.6-1 Debian 打包仓库；本地为 `blob:none` 部分克隆，`ls-tree` 36 项，含 gitlink `src` |
| `radxa-kernel-7c93d23` | 空 | 本地只是一个未取回对象的目录；本次改为按固定提交从 GitHub 取文件到 `out/dev/research-runtime/`，未写回参考目录 |
| `UniXNU-sheng-core` | `45d3308c932cc32ee3b604900ed4e347a4ba59d1` | 设备记录；grep `q8b` 只命中 kenzo 条目（无关）；0x8a4 命中均描述 SoftwareAES 用法，不是受信任服务 |
| `UniXNU-sheng` | `68e4e530477c6629341bcb4603cd3306bd337d9f` | SM8550 参考；`package/QcomScm.h` 只有 PAS/PIL 调用（SVC_PIL 0x02）与 SMC 编码辅助，无 AES/nonce 调用 |
| `UniXNU-qemu` / `macOS-ForSheng` / `VerifiedRoot` | 见 `references.toml` | 无 0x8a4、QSEECOM、QTEE、ICE 或启动 nonce 服务实现 |

在 `radxa-linux-qcom-8a5dd3e` 中核对到的事实（GitHub API + raw 文件，已缓存到 `out/dev/research-runtime/radxa-pkg-*`）：

- `.gitmodules`：[submodule `src` → `https://github.com/radxa/kernel.git`，branch `linux-7.3.6`](https://github.com/radxa-pkg/linux-qcom/blob/8a5dd3eae17a5b366f722f3d2da37b2476da99fc/.gitmodules)。gitlink 固定为 `7c93d2312baa996dc147885b0053b8853fa64056`（`git ls-tree HEAD src` 与 GitHub tree 一致）。提交信息 `arm64: dts: qcom: radxa-cm-q64: Lower passive thermal trips`，2026-12-11。
- `debian/patches/series` 只有两个补丁（[series](https://github.com/radxa-pkg/linux-qcom/blob/8a5dd3eae17a5b366f722f3d2da37b2476da99fc/debian/patches/series)）：`0001-feat-Radxa-common-kernel-config.patch`、`0002-feat-Radxa-custom-kernel-config.patch`。两份补丁均**未出现** `QCOM_QSEECOM`、`QCOM_TEE`、`QCOMTEE`、`TCG_QCOM_TPM_QSEE`、`QCOM_ICE`、`QCOM_INLINE_CRYPTO_ENGINE`、`CRYPTO_DEV_QCE` 等新增配置项（仅普通 USB/显示/电源等）。
- `debian/changelog` 首条：`linux-qcom (7.3.6-1) unstable`，`chore: switch to linux-7.3.6`，2026-12-14。
- 瑞莎内核开发文档 [Kernel Development](https://docs.radxa.com/en/dragon/q8b/low-level-dev/build-system/kernel) 指定 `https://github.com/radxa-pkg/linux-qcom.git` 为源码入口；即打包仓库是官方分发路径，但其内容只是配置补丁 + 子模块指针。

### 2.2 本次下载的公开源码（固定提交，缓存于 `out/dev/research-runtime/`）

| 来源 | 固定提交 | 用途 |
|---|---|---|
| `radxa/kernel` branch `linux-7.3.6` | `7c93d2312baa996dc147885b0053b8853fa64056` | 打包仓库实际指向的内核树。取回 `qcom_scm.c/.h`、`qcom_qseecom.c`、`qcom_qseecom_uefisecapp.c`、`qcomtee/*`、`tpm_qcom_qsee.c`、`ice.c`、`Kconfig`/`Makefile`、`sc8280xp.dtsi`、`sc8280xp-radxa-dragon-q8b.dts`、`arch/arm64/configs/defconfig`、`qce` 等 |
| `strongtz/linux-radxa-qcom` branch `linux-7.3.6` | `d0f5deb35f581653130cb379ce594798941cd289` | 与 `radxa/kernel` 逐字节比对用，并与已有证据的行号对照 |
| `radxa-pkg/linux-qcom` | `8a5dd3e…`（同上） | `.gitmodules`、补丁、`debian/changelog` |
| `quic/quic-teec`（Linux TEE 客户端库） | `736419e25a2036aac3292a10a93e394a90750ca3`（HEAD，2026-07-25） | 查看用户态库是否公开了任何 TA/服务名；仅列举文件与 README 结构，见 §6 |
| `edk2-porting/edk2-msm` `QcomPkg.dec`；`Android-Boot-Manager/droidboot_generic_uefi` `Abm.dec`；`tianocore/edk2` `MdePkg/Include/Protocol/Kms.h` | 路径最后改动提交依次为 `95b766ac…`、`7b434cec…`、`6f73fbea…` | 核对探针使用的 UEFI 协议 GUID 与 KMS 语义 |
| 瑞莎文档 | 在线页面，2026-12-29 抓取 | [Dragon Q8B 文档](https://docs.radxa.com/en/dragon/q8b)、[BIOS Description](https://docs.radxa.com/en/dragon/q8b/low-level-dev/bios)、[Resource Downloads](https://docs.radxa.com/en/dragon/q8b/download)、[BIOS changelog](https://dl.radxa.com/dragon/q8b/images/dragon-q8b-bios-changelog.md) |

**逐字节比对结果**：`strongtz/d0f5deb` 与 `radxa/kernel 7c93d231` 的 `qcom_scm.c`、`qcom_scm.h`、`qcom_qseecom.c`、`qcom_qseecom_uefisecapp.c`、`include/linux/firmware/qcom/qcom_scm.h`、`qcomtee/{core.c,call.c,qcomtee_msg.h}`、`ice.c`、`tpm_qcom_qsee.c`、`arch/arm64/configs/defconfig`、`sc8280xp-radxa-dragon-q8b.dts` **完全相同**（SHA-256 一致）；仅 `sc8280xp.dtsi` 在 fastrpc `compute-cb@*` 节点处有 11 行增 / 16 行删的无关差异（radxa 的节点编号更完整），SCM 节点（第 365 行）及 2529–2534 行 PRNG 节点两侧一致。因此下文行号对两个提交都适用（`sc8280xp.dtsi` 仅引用 radxa 版本行号）。

### 2.3 瑞莎公开文档能提供什么

- [BIOS Description](https://docs.radxa.com/en/dragon/q8b/low-level-dev/bios)：只介绍 BIOS 菜单（Debug 串口、Hypervisor、Device Tree、第三方 OS 兼容项、efivars 补丁开关等），**没有任何关于 QSEECOM、QTEE、ICE、TPM、安全世界服务或启动 nonce 的说明**。页面中的固件示例版本为 `6.0.260821.BOOT.MXF.1.1.c1-00167-MAKENA-1`（25 位），与本次探针读到的 `0x60260825` 不是同一格式，不能直接对应。
- [Resource Downloads](https://docs.radxa.com/en/dragon/q8b/download)：只提供系统镜像、BIOS flat build ZIP、EDL 工具、示意图；没有 BIOS/ABL/TZ 源码或服务接口文档。
- [BIOS changelog](https://dl.radxa.com/dragon/q8b/images/dragon-q8b-bios-changelog.md)：26 个条目的主要改动均为启动、显示、网络、USB、频率、DTB 更新等，**没有出现 TEE、QSEE、fTPM、nonce、Image4 或密钥服务**。其中 `260923`、`260818`、`260731` 等条目只是“更新 q8b dtb 到 linux-qcom 7.0.11-x”。

## 3. 候选服务逐项核对

判定维度（每个候选都区分这四层，不混为一谈）：
**A. 协议/传输是否存在 → B. 驱动是否绑定/注册 → C. 具体 TA/应用是否加载 → D. 是否支持 0x8a4 所需的操作语义**。

### 3.1 SCM（Secure Channel Manager，ARM SMCCC）

| 项 | 内容 |
|---|---|
| 接口/协议 | ARM SMCCC SMC64，SiP owner=2（`ARM_SMCCC_OWNER_SIP`）与 Trusted OS owner=50；`qcom_scm.c` 的 `qcom_scm_call()` 统一打包 `struct qcom_scm_desc {owner, svc, cmd, arginfo, args[]}`（`drivers/firmware/qcom/qcom_scm.h` 第 53–67 行） |
| 设备树/驱动 | `sc8280xp.dtsi` 第 363–369 行：`firmware { scm: scm { compatible = "qcom,scm-sc8280xp", "qcom,scm"; ... } }`。`qcom_scm.c` 第 3195–3223 行 `of_match_table` 含 `"qcom,scm"`，`subsys_initcall(qcom_scm_init)`。Kconfig `QCOM_SCM` 在 `drivers/firmware/qcom/Kconfig` 第 27–31 行 `default y if ARCH_QCOM`（arm64 defconfig 因此不显式列它） |
| 实机 | UEFI 层 `SCM` 协议 present（§1.1）；内核层是否 probe 成功未测 |
| 已包装的 SCM 服务（`qcom_scm.h` 第 88–172 行的定义，`qcom_scm.c` 对应导出函数） | BOOT（冷/热启动地址、download mode）、PIL/PAS（外设镜像认证加载）、IO（寄存器读写）、INFO（`is_call_available`）、MP（TZ memory assign、SHM bridge 等）、OCMEM、**ES**（ICE：`INVALIDATE_ICE_KEY 0x03`、`CONFIG_SET_ICE_KEY 0x04`、`DERIVE_SW_SECRET 0x07`、`GENERATE_ICE_KEY 0x08`、`PREPARE_ICE_KEY 0x09`、`IMPORT_ICE_KEY 0x0a`）、HDCP、LMH、SMMU、**STORAGE**（0x1a）、**TPM_INFO**（`QUERY_TYPE 0x01`）、WAITQ、GPU、以及 `SMCINVOKE`（owner 50，svc 0x06，cmd `INVOKE 0x02` / `CB_RSP 0x01`，供 QTEE 用） |
| 是否有 AES/nonce 类 SCM 命令？ | **公开源码中没有**。所有 `svc/cmd` 常量见上，无“derive boot nonce”“AES encrypt 16 bytes”“device key”类操作；qcom_scm.c 全文没有 `nonce`、`0x8a4`、`2212`、`performAES` 字样 |
| 密钥生命周期 | 不适用（SCM 只是通道；ES 服务的密钥是存储加密密钥，见 §3.4） |
| 满足 0x8a4？ | **否**。SCM 存在只证明通信通道存在。未公开的私有 SVC/CMD 无法确认，也无法从公开资料写出“受支持的调用” |
| 证据 | `radxa/kernel@7c93d231`（= `strongtz@d0f5deb`）`drivers/firmware/qcom/qcom_scm.c` 第 2117–2149、2151–2643、3024–3223 行；`include/linux/firmware/qcom/qcom_scm.h`；`sc8280xp.dtsi` 第 365 行 |

### 3.2 QSEECOM（Qualcomm SEE 应用框架，经 SCM）

| 项 | 内容 |
|---|---|
| 接口/协议 | 三个 SCM 调用：`qcom_scm_qseecom_get_version`（owner 2 / svc 6 / cmd 3，feature 10，返回 TrustZone 中 QSEECOM 版本，`qcom_scm.c` 第 2237–2256 行）；`qcom_scm_qseecom_app_get_id`（owner 50 / svc 1 / cmd 3，传 64 字节应用名，返回 `resp_type=0xEE01` 的 app_id，第 2270–2313 行）；`qcom_scm_qseecom_app_send`（owner 48 / svc 0 / cmd 1，5 个参数 `app_id, req_phys, req_size, rsp_phys, rsp_size`，第 2331–2365 行）。TZ 内存必须由 `qcom_tzmem` 分配（`include/linux/firmware/qcom/qcom_qseecom.h` 第 28–52 行注释） |
| 驱动/板级授权 | Kconfig `QCOM_QSEECOM`（`depends on QCOM_SCM=y`，`select AUXILIARY_BUS`；第 64–79 行）。初始化需两步：先版本查询成功（失败则 `return 0` 静默不打印，第 2440–2442 行），再匹配 `qcom_scm_qseecom_allowlist`；**第 2410 行 `{ .compatible = "radxa,dragon-q8b" }` 在列**（第 2371–2413 行）。不匹配会打印 `qseecom: untested machine, skipping`（第 2447 行）；匹配后打印 `qseecom: found qseecom with version 0x%x`（第 2444 行）并注册平台设备 `qcom_qseecom`（第 2455–2461 行） |
| 驱动绑定（客户端） | `qcom_qseecom.c` 第 86–89 行静态表只有两项：`{ "qcom.tz.tpm", "tpm" }`、`{ "qcom.tz.uefisecapp", "uefisecapp" }`。probe 时逐项 `app_get_id`，返回 `-ENOENT` 则跳过（第 45–48 行），否则 `auxiliary_device_add` 并打印 `setting up client for %s`（第 50 行）。注释明确：应用须已由 bootloader 预加载且 ID 可查（第 81–85 行） |
| defconfig | `arch/arm64/configs/defconfig` 第 275–277 行：`CONFIG_QCOM_TZMEM_MODE_SHMBRIDGE=y`、`CONFIG_QCOM_QSEECOM=y`、`CONFIG_QCOM_QSEECOM_UEFISECAPP=y`。这是仓库跟踪的 arm64 defconfig，**不等于实机运行内核的最终 `.config`**（未取得 Radxa 发行内核 config） |
| 客户端 1：`qcom.tz.tpm` | `tpm_qcom_qsee.c`：probe 先 `qcom_scm_query_tpm_type`（第 337–345 行），**仅当类型等于 `QCOM_TPM_TYPE_FTPM (0x6654504d)` 才继续**，否则 `-ENODEV`；随后 `qcom_tpm_qsee_query_info`、映射 3 页控制区、建 SHM bridge、`tpm_chip_alloc`（`flags |= TPM_CHIP_FLAG_TPM2 | TPM_CHIP_FLAG_SYNC`）、`tpm_chip_register`（第 347–373 行）。Kconfig `TCG_QCOM_TPM_QSEE` 说明“TrustZone 预加载 `qcom.tz.tpm` 且仅支持 fTPM 后端”（`drivers/char/tpm/Kconfig` 第 246–253 行）。该驱动只把 TPM2 命令帧（`QCOM_TPM_QSEE_CMD_SEND_COMMAND`）发往 TPM 应用，**不暴露任意 AES、密钥派生或 16 字节缓冲加密**。**在 defconfig 与 Radxa 补丁中都未找到 `CONFIG_TCG_QCOM_TPM_QSEE`**（defconfig 只显式有 `CONFIG_TCG_TPM=y` 第 607 行及若干 TIS 传输，均非 QSEE） |
| 客户端 2：`qcom.tz.uefisecapp` | `qcom_qseecom_uefisecapp.c`：只定义并实现 4 个命令 `QSEE_CMD_UEFI_GET_VARIABLE/SET_VARIABLE/GET_NEXT_VARIABLE/QUERY_VARIABLE_INFO`（第 30–34 行），注册为 `efivar_operations`（第 794–799 行）供 `efivarfs` 访问 EFI 变量；没有其他请求类型 |
| 是否有 AES/nonce 操作？ | 静态客户端表里**没有**；QSEECOM 框架本身只“按 app 私有请求转发”，公开资料没有给出任何预加载应用能处理 0x8a4 语义的请求格式。UEFI 层 `QSEECom` 协议 absent（§1.1）不能排除内核经 SCM 使用 QSEECOM（两者是不同接口层），但也不能证明 TA 已加载或支持该操作 |
| 密钥生命周期 | 无相关密钥服务。QSEECOM 不定义密钥；若某私有 TA 持有密钥，公开资料完全未提及 |
| 满足 0x8a4？ | **否（公开范围）/ 未确认（私有范围）**。允许向已加载 app 发送任意请求是协议事实，但“存在这样的 app 且其请求格式/授权/密钥用途可用”没有任何公开依据，不能编造 |
| 证据 | `radxa/kernel@7c93d231` `drivers/firmware/qcom/qcom_scm.c`、`qcom_qseecom.c`、`qcom_qseecom_uefisecapp.c`、`drivers/char/tpm/tpm_qcom_qsee.c`、`Kconfig`；`arch/arm64/configs/defconfig` |

### 3.3 QTEE / `qcomtee`（Qualcomm Trusted Execution Environment 对象调用）

| 项 | 内容 |
|---|---|
| 接口/协议 | Linux 内核文档 [QTEE (Qualcomm Trusted Execution Environment)](https://docs.kernel.org/tee/qtee.html)（抓取时页面标注 7.4.0）：底层为 SMCCC；SCM 提供 `QCOM_SCM_SMCINVOKE_INVOKE`（直接调用）与 `QCOM_SCM_SMCINVOKE_CB_RSP`（回调应答）；其上为 QTEE Transport Message（inbound/outbound 双缓冲，header + 参数数组：输入/输出对象、输入/输出缓冲）；再上层为通用 TEE 子系统 `/dev/teeN` 与 `TEE_IOC_OBJECT_INVOKE`（`include/uapi/linux/tee.h` 第 478 行；`drivers/tee/tee_core.c` 第 984–985 行）。用户态库为 `quic/quic-teec`（`libqcomtee`）。文档强调“服务以对象表示，可被调用产生结果或其他对象”。**文档未列出任何具体服务 UUID/TA 名** |
| 驱动探测/注册 | `qcom_scm.c` 第 2621–2643 行 `qcom_scm_qtee_init()`：在 SCM probe 内最后调用 `qcom_scm_qtee_invoke_smc(0, 0, 0, 0, &result, &response_type)`（svc `QCOM_SCM_SVC_SMCINVOKE=0x06`，cmd `QCOM_SCM_SMCINVOKE_INVOKE=0x02`，owner 50，第 2493–2523 行）；**只有返回 `-EIO` 才跳过**，否则（含预期失败）`platform_device_register_data(scm->dev, "qcomtee", …)`（第 2632–2638 行）。`qcomtee` 平台驱动 `probe` 分配 `tee_device_alloc(&qcomtee_desc…)` 并 `tee_device_register`（`drivers/tee/qcomtee/call.c` 第 699–730 行），`pr_info("QTEE version %u.%u.%u\n", …)`（第 759 行） |
| Kconfig/defconfig | `drivers/tee/qcomtee/Kconfig`：`QCOMTEE tristate`，`depends on ARCH_QCOM || COMPILE_TEST`，`select QCOM_SCM`，`select QCOM_TZMEM_MODE_SHMBRIDGE`。defconfig 第 1857–1859 行：`CONFIG_TEE=y`、`CONFIG_OPTEE=y`、`CONFIG_QCOMTEE=m`。即 QCOMTEE 为模块，需 initramfs/根文件系统加载模块且固件探测通过才会出现 `/dev/teeN` |
| 调用方授权 | `tee_core.c` `tee_open()`（第 114–129 行）无额外权限检查，节点权限由 devtmpfs/udev 默认（通常 root）。`qcomtee_object_invoke()`（`call.c` 第 394–447 行）对 root object 的 ops 检查只禁止 3 个特权操作，并阻止用户态用 `TEE_OBJREF_NULL` 凭据注册（第 359–384 行）；其余对象调用按对象 ID 查找。授权在 TEE 内部（凭据对象、UID 等）完成，公开代码看不到 TA 侧的授权策略 |
| 密钥生命周期 | 公开资料没有描述任何“启动 nonce”类密钥的生成、绑定、使用、销毁规则；`qcomtee` 自身不管理密钥 |
| 已知服务名 | 公开源码里只出现框架内部常量：`QCOMTEE_MSG_OBJECT_ROOT (1)`、`QCOMTEE_ROOT_OP_*`（注册/域变更/ADCI）、`QCOMTEE_CLIENT_ENV_OPEN (0)`、`QCOMTEE_FEATURE_VER_UID (2033)`（FeatureVersions service）。**没有任何与 Image4 / 启动 nonce / AES 相关的服务名或 UUID**；`quic-teec` 仓库只含库与一个 `smcinvoke_skeleton_ta` 示例测试 TA |
| 满足 0x8a4？ | **否（公开范围）/ 未确认（私有范围）**。通信框架存在且 `TEE_IOC_OBJECT_INVOKE` 对用户开放，但没有公开的 TA/对象/操作契约；不能把“可以发任意对象调用”当作“固件中存在并支持该操作” |
| 证据 | `radxa/kernel@7c93d231` `drivers/firmware/qcom/qcom_scm.c` 第 2479–2562、2614–2643、3166–3181 行；`drivers/tee/qcomtee/{Kconfig,call.c,core.c,qcomtee_msg.h}`；`drivers/tee/tee_core.c`；`include/uapi/linux/tee.h`；[docs.kernel.org/tee/qtee.html](https://docs.kernel.org/tee/qtee.html)；`quic/quic-teec@736419e` |

### 3.4 ICE（Inline Crypto Engine）

| 项 | 内容 |
|---|---|
| 接口/协议 | 驱动 `drivers/soc/qcom/ice.c`（`compatible = "qcom,inline-crypto-engine"`，第 772–787 行）通过 SCM `QCOM_SCM_SVC_ES` 编程 keyslot：`qcom_scm_ice_set_key(slot, key, key_size, cipher, data_unit_size)`（`qcom_scm.c` 第 1571–1603 行）、`qcom_scm_ice_invalidate_key(slot)`（第 1536–1548 行）；wrap-key 相关 `qcom_scm_derive_sw_secret`（第 1634–1672 行）、`generate/prepare/import_ice_key`（第 1685–1817 行），由 `qcom_scm_has_wrapped_key_support()` 逐项 `is_call_available` 判定 |
| 操作语义 | `qcom_ice_program_key()` 只接受 `BLK_ENCRYPTION_MODE_AES_256_XTS`（第 399–405 行），raw key 必须 64 字节（第 415–418 行）并转成大端 32 位字写入 keyslot（第 421–427 行）；数据由 UFS/eMMC 控制器在块 I/O 中内联加解密。`qcom_ice_derive_sw_secret()` 只从“硬件包装密钥（HWKM wrapped key）”派生 `BLK_CRYPTO_SW_SECRET_SIZE` 的 software secret（第 460–483 行），不是对普通内存缓冲的 AES 操作，也不是启动 nonce |
| 可用性 | 1) **SC8280XP 设备树与 Q8B DTS 中未找到 `qcom,inline-crypto-engine` 节点**（对 `sc8280xp.dtsi` 与 `sc8280xp-radxa-dragon-q8b.dts` grep `inline-crypto|qcom,ice|ice@|hwkm@` 仅命中无关 `q6apm/q6prm`）；Q8B DTS 启用的是 `&ufs_mem_hc`（第 1619–1628 行）且没有 `ice` 属性；整份 `sc8280xp.dtsi`（radxa 与 strongtz 固定提交两侧）也没有 `qcom,inline-crypto-engine` 节点。2) 驱动 probe 需 `qcom_scm_is_available()` 且 `qcom_scm_ice_available()`（第 568–572 行）——即 TrustZone 必须支持 ES 0x03 与 0x04；这是**运行时查询**，不能从 DTS 缺席反推固件一定不支持。3) `CONFIG_QCOM_INLINE_CRYPTO_ENGINE` 是隐藏符号（`drivers/soc/qcom/Kconfig` 第 297–299 行，`tristate; select QCOM_SCM`），由块设备驱动 select；defconfig 未显式出现 |
| 密钥生命周期 | keyslot 由块层在挂载/解锁时编程，evict 时 invalidate；HWKM 可选（需模块参数 `qcom_ice.use_wrapped_keys=1` 且固件支持四项 wrap SCM，第 179–190 行）。与 Image4 的每设备 UID 绑定密钥、每启动 nonce 语义无关 |
| 满足 0x8a4？ | **否**。即使固件支持 ICE SCM，它是存储数据单元（512 B 倍数）内联加解密通道，不提供“用受保护密钥对 16 字节内存缓冲 + IV 做 AES”的接口；也没有 selector 概念 |
| 证据 | `radxa/kernel@7c93d231` `drivers/soc/qcom/ice.c`、`drivers/firmware/qcom/qcom_scm.c` 第 1509–1817 行、`drivers/firmware/qcom/qcom_scm.h` 第 133–139 行、`drivers/soc/qcom/Kconfig` 第 297–299 行、`sc8280xp.dtsi`、`sc8280xp-radxa-dragon-q8b.dts`、`arch/arm64/configs/defconfig` |

### 3.5 UEFI KMS（Key Management Service）

| 项 | 内容 |
|---|---|
| 接口/协议 | `EFI_KMS_PROTOCOL`（GUID 在 `MdePkg/Include/Protocol/Kms.h` 第 18 行）：向固件请求生成、存储、读取、检索密钥及密钥属性（`GetKey`、`GetKeyAttributes`、`GetKeyByAttributes` 等，第 1130–1180 行）；头文件注释说明其背后可以是网络上的密钥服务器、挂接的 HSM “or anything else capable of providing the key management service”（第 2–10 行） |
| 实机 | UEFI 探针在 ExitBootServices 前 `LocateProtocol` 返回 **absent**（§1.1）。即使 present，UEFI 协议在 `ExitBootServices` 成功后不可再用（UEFI 2.10 §7.4.6，已在 [Q8B-ignition.md](Q8B-ignition.md) 引用） |
| 操作语义/生命周期 | 密钥的生成/存取/属性，不是“输入 16 字节明文 + IV 返回密文”的 AES 服务；无 selector 概念；与 Image4 启动 nonce 无公开关联 |
| 满足 0x8a4？ | **否**（协议缺席；且语义不符） |
| 证据 | 实机探针 [Q8B-firmware-v1.txt](Q8B-firmware-v1.txt)；本地缓存 `out/dev/research-runtime/uefi/Kms.h`（`tianocore/edk2` 路径最后改动提交 `6f73fbea977818342dd3992aa443f867957ad1c4`）；[Q8bTrust.c](../Q8bPkg/Q8bTrust.c) 第 5、9、74 行 |

### 3.6 TPM / TCG2

| 项 | 内容 |
|---|---|
| 接口/协议 | UEFI `EFI_TCG2_PROTOCOL`（标准 TCG PC Client 接口）用于哈希/PCR 扩展/事件日志；Linux TPM 子系统经 QSEE 客户端 `qcom.tz.tpm` 访问 fTPM（TPM2 命令集，见 §3.2 客户端 1） |
| 实机 | UEFI `TCG2` present（§1.1）。但 present 只说明协议安装，不说明有可用 TPM 后端、也不说明已启用测量 |
| 操作语义/生命周期 | PCR 测量、密封/解封、随机数、NV 存储；TPM 保护密钥的生成与使用由 TPM 命令集定义。没有任何标准 TPM 命令接收“XNU IOAESAccelerator selector 2212 + 16 字节缓冲 + IV”并返回加密结果 |
| 满足 0x8a4？ | **否**。TPM 不提供该内存 AES 操作；这是硬件/协议语义判断，不否定开源 SoftwareAES 的软件兼容实现，也不能用于继续裁剪或绕过原始认证检查 |
| 补充 | Q8B DTS 中唯一出现 `TPM` 字样的地方是 GPIO 保留范围注释 `<125 5>; /* SPI (TPM) */`（`sc8280xp-radxa-dragon-q8b.dts` 第 1803 行），没有启用的 TPM 节点；defconfig 有 `CONFIG_TCG_TPM=y` 及 `TCG_TIS_SPI` 等通用传输，但无 `CONFIG_TCG_QCOM_TPM_QSEE` |
| 证据 | [Q8B-firmware-v1.txt](Q8B-firmware-v1.txt)；`radxa/kernel@7c93d231` `drivers/char/tpm/{tpm_qcom_qsee.c,Kconfig}`、`arch/arm64/configs/defconfig` |

### 3.7 其他候选（Q8B 设备树/内核配置里出现的）

- **QCE（`drivers/crypto/qce`）**：独立硬件块加密卸载引擎，服务 Crypto API 的 skcipher/aead/sha 请求，不是“受信任设备密钥”服务；`sc8280xp.dtsi` / Q8B DTS 中未找到 QCE 节点（grep `qce@|qcom,qce|crypto@` 无命中），defconfig 也没有 `CONFIG_CRYPTO_DEV_QCE`。**不承接**。
- **PRNG `rng@10d3000`（`qcom,prng-ee`）**：只产生随机数，时钟引用了 `RPMH_HWKM_CLK`（`sc8280xp.dtsi` 第 2529–2534 行）。PRNG 输出不是密钥，不提供带密钥 AES。注意 `RPMH_HWKM_CLK` 的存在只说明 SoC 有硬件密钥管理时钟，**不能**证明 Q8B 固件启用/授权了 HWKM 或 KEK，更不能证明有启动 nonce 服务。
- **SCM STORAGE（SPI NOR）**：`qcom_scm_storage_allowlist` 也列出 `radxa,dragon-q8b`（`qcom_scm.c` 第 2724–2731 行），提供 SPI NOR 的 init/read/write/erase；与 AES/nonce 无关。
- **UEFI QSEECom 协议**（GUID `a74862ce-680f-4fe1-a311-df41f4030391`，见 `Abm.dec` 第 79 行；探针参照的 `QcomPkg.dec` 中只找到 SCM 协议 GUID `77ed108d-8524-4b8b-9d2e-34987aecb9c1`，第 34 行，未找到 QSEECom/KMS/TEE 相关 GUID）：实机 absent；它是 UEFI 引导服务层协议，与内核 QSEECOM 驱动是两套东西，absent 不排除内核经 SCM 使用 QSEECOM（[Q8B-ignition.md](Q8B-ignition.md#运行时服务范围) 已说明）。

## 4. 与 selector 0x8a4 请求的语义对照

### 4.1 请求本身（事实，来自 QEMU 观测）

`IOAESAccelerator::performAES(IOMemoryDescriptor *input, IOMemoryDescriptor *output, …, IOAESIV *iv, IOAESOperation op, IOAESKeyData *key, …)`（符号见 `UniXNU-sheng` 的 `scripts/software-aes-26C5035r.json` 第 1157 行），`key->selector=0x8a4`、`key->bits=128`，输入 16 字节、`op=0`、`iv_present=true`。在 Apple 平台上 selector 0x8a4 属于 per-device UID1（parent 2000）派生的受保护密钥域（对 0x899/0x89c/0x8a4 的说明见 `UniXNU/SoftwareAES@f0a7489` `NativeAES.cpp` 第 46–58 行注释；这是社区逆向得出的 ABI 语义，不是 Apple 或 Qualcomm 文档）。

### 4.2 逐项对照

| 要求 | SCM | QSEECOM（TPM/EFI 客户端） | QTEE `qcomtee` | ICE（若固件支持） | UEFI KMS |
|---|---|---|---|---|---|
| 受信任执行环境通道 | 有 | 有（需版本查询 + allowlist 通过） | 有（需 `SMCINVOKE` 非 `-EIO` 且加载模块） | 需 ES SCM 0x03/0x04 | 无（协议 absent） |
| 设备绑定密钥来源（每设备 UID 派生） | 未公开 | 未公开 | 未公开 | HWKM 可选，但键由 TZ 生成/包装，用于存储 | 未公开 |
| 对普通内存缓冲做 AES + IV | 无此命令 | 无此客户端/请求 | 无公开服务/TA | 仅块 I/O 数据单元内联加密 | 无此语义 |
| 16 字节块长 | — | TPM2 命令帧 | 未公开 | 数据单元 ≥512 B | — |
| selector 0x8a4/2212 映射 | 无（selector 是 XNU IOAESAccelerator ABI 概念） | 无 | 无 | 无 | 无 |
| 返回语义（完成回调/IOKit 返回码） | 不适用 | 不适用 | 不适用 | 不适用 | 不适用 |
| 公开可核验的调用方授权与生命周期 | 无 | 仅 TPM/EFI 变量客户端有文档 | 框架有，服务无 | 有存储加密文档，语义不符 | 有协议文档，语义不符 |

**判定**：没有一个公开候选能同时满足“受信任 + 设备绑定密钥 + 对 16 字节内存缓冲做 AES(−) + 带 IV + 与 0x8a4 语义对应”。这不是算法实现缺口，而是**缺少受信任服务提供方及其契约**。

### 4.3 上游软件兼容分支与旧裁剪版对照（当前口径）

- `UniXNU/SoftwareAES@f0a7489` `NativeAES.cpp` 第 38–58、96–199、217–234、428–467 行含上游的 optional board/AKS hooks、设备标识读取、`derivedDeviceKey`、`deriveLocalHardwareKey` 和 `isKeySupported`/`performAES` 中的兼容分支（含 0x8a4、0x899、0x89c 与可配置本地 selector）。这是小米同版开源驱动的组成部分；此前 Q8B 的 `scripts/q8b_aes.py::prepare` 裁剪了这部分，`nonce_key_uses=0` 只说明旧裁剪版未触发，不能用来断言上游与 Q8B 不兼容或证明硬件不兼容。
- 小米/国光开源移植和 `UniXNU-sheng-core` 的记录用于核对同版源码和实现差异，不用于证明 Q8B 硬件存在受信任服务，也不等于实机认证。当前按 [AGENTS.md](../AGENTS.md) 完整恢复上游固定版本并实际编译、链接和 QEMU 验证，不能继续压缩为只保留普通 AES 或改一个能力返回值。旧版写作“不能移植到 Q8B”是未经实测的范围判断，现撤销；兼容性以完整上游实现的实际编译、链接和 QEMU 结果为准。软件兼容层与硬件信任服务分别判断，不将二者混为一谈。
- 当前同时保留 Image4 清单/签名/策略与完成通知、AMFI、CSR、代码签名、StaticTrustCache、APFS 卷认证与封印、源码/对象审计和失败自检；不得伪造设备身份、签名、摘要或 `boot-manifest-hash`，不把实验清单发布为可信输入或写入实机包。旧“不移植/no local key/保留拒绝”的自我范围限制不再是规则。

## 5. 当前项目状态（只读核对）

- 项目代码（内核树 `Q8bPkg/`、`ci/`、`patches/`、`soc/`、`scripts/`、`configs/`、`handoff/`）中**没有**任何 QSEECOM/QTEE/SCM/ICE/TPM 的 XNU 驱动或 SMC 客户端；grep `qseecom|qcomtee|qtee|qcom_scm|trustzone` 只命中 [Q8bTrust.c](../Q8bPkg/Q8bTrust.c) 的协议探针与 `porting.toml:30` 的探针结论记录。
- `UniXNU-sheng` 的 `package/ShengScm.c`、`QcomScm.h` 只提供 PAS/PIL（SVC 0x02）调用的 SMC 编码与互斥锁；无 AES/nonce 调用。这是 x86 参考项目的代码范围；当前 Q8B 的首要任务是按同版小米驱动恢复完整 SoftwareAES 兼容层并实测，不是等相同硬件服务。
- 实机历史终点仍是 beta.6 的 Image4 magazine 7（见 [Q8B-ignition.md](Q8B-ignition.md#beta6-实机验证)）；0x8a4 的 0xe00002c7 来自旧裁剪版 QEMU 独立清单实验，不代表完整上游实现的结果。

## 6. 硬件受信任服务的后续只读资料清单（可选，不是恢复 SoftwareAES 的前置条件）

**作用范围**：这是硬件服务可核验资料的后续清单，不是恢复完整上游 SoftwareAES 的前置步骤。用户已提供 `Q8B-runtime-linux-20261229.txt` 的实板只读采集，无需重复同一组观测。下列命令为只读基线；本轮指令修订未执行它们、未上板、未发送 SCM 或 QTEE 请求。

| # | 观测（只读命令） | 能证明 | 不能证明 |
|---|---|---|---|
| 1 | `cat /sys/class/dmi/id/bios_version; cat /proc/device-tree/model` | 实机固件版本是否仍为 0x60260825（SMBIOS/UEFI 暴露的版本字符串格式可能不同）；板型 `radxa,dragon-q8b` | 与探针 `FirmwareRevision` 字段完全同一含义（格式可能不同，需对照） |
| 2 | `cat /proc/device-tree/firmware/scm/compatible; ls /sys/firmware/devicetree/base/firmware/scm` | 运行内核看到的 SCM 节点 compatible | SCM 服务可用或支持某 SVC |
| 3 | `dmesg \| grep -iE 'qcom[-_ ]?scm\|qseecom\|qcomtee\|qtee\|QTEE\|tpm\|ice\|HWKM'` | 是否出现 `qseecom: found qseecom with version 0x…`（QSEECOM 版本查询成功）或静默失败；是否出现 `untested machine, skipping`；是否出现 `setting up client for qcom.tz.tpm` / `qcom.tz.uefisecapp`（应用 ID 可查、已注册 aux 设备）；是否出现 `QTEE version x.y.z`（QTEE 对象调用探测通过且驱动绑定）；是否出现 `failed to query TPM type` / `unsupported TPM type`；是否出现 `ICE SCM interface not found`；qcomtee 模块加载失败原因 | 任何 TA 内部是否提供 0x8a4 操作；QSEECOM 版本成功只证明框架存在 |
| 4 | `ls -l /sys/bus/auxiliary/devices/ \| grep qcom_qseecom` | 两个 QSEE 客户端设备是否真正创建（需内核启用 `CONFIG_QCOM_QSEECOM` 且 app 已预加载） | 客户端能处理 TPM2 以外的请求 |
| 5 | `ls -l /sys/bus/platform/drivers/qcomtee/ /sys/bus/platform/devices/qcomtee` | `qcomtee` 平台设备/驱动是否绑定（需 `CONFIG_QCOMTEE` 模块已加载） | 任何具体服务/TA 存在 |
| 6 | `ls -l /sys/class/tee/ /dev/tee*`；`cat /sys/class/tee/tee0/…`（若存在） | 通用 TEE 设备节点是否注册（`tee0` 命名） | 任何对象/服务存在；`/dev/tee*` 是通用节点，不是“启动 nonce 服务” |
| 7 | `ls -l /dev/tpm* /sys/class/tpm/tpm0/ 2>/dev/null; cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null` | 是否存在 TPM 字符设备及 TPM2（fTPM 客户端绑定成功的间接指标） | TPM 可提供 nonce AES（语义上不可能） |
| 8 | `ls -l /sys/bus/platform/drivers/qcom-ice /sys/bus/platform/devices/*inline-crypto* 2>/dev/null`；`grep -rl 'inline-crypto' /proc/device-tree 2>/dev/null` | 运行 DT 是否有 ICE 节点、驱动是否绑定（结合 SCM `is_call_available` 只能由驱动日志间接看） | ICE 能承接 0x8a4（语义不符） |
| 9 | `cat /proc/device-tree/chosen/unique-chip-id 2>/dev/null \| wc -c` 只确认 ADT 是否有该属性；此项仅是 Linux 只读观测，不用于从宿主或固件提取/伪造身份。本轮不执行该条，开发验证以固定上游在 QEMU 中的实际行为为准。 | — | 不是硬件受信任服务的证明，也不决定 SoftwareAES 源码能否在 Q8B 编译和运行 |

**另外不需要做的**：无需重复 v1 固件探针（它已经给出 SCM/TCG2 present、QSEECom/KMS absent）；不要编写“调用 selector 8a4 的 SCM 命令”之类脚本——没有公开定义，属于猜测接口。

**如需继续核实硬件受信任服务，可向厂商/上游索取以下资料**（不是当前恢复并验证完整 SoftwareAES 的前置条件）：
1. Radxa / Qualcomm 对固件 `0x60260825`（或对应 BIOS 包 `dragon-q8b_flat_build_wp_*`、ABL/TZ 镜像）的发布说明、安全启动/Image4 信任链说明、预加载 SEE 应用与 TA 列表、各服务的调用方授权、密钥来源与用途、生命周期和失败语义。
2. 该固件是否提供与 Apple `IOAESAccelerator` 等价的“设备根密钥派生 + 16 字节带 IV 对称操作”服务；若有，其公开调用契约。
3. 如需继续核查硬件服务，Radxa 发行内核的最终 `.config` 与 `/boot/config-*`（确认 `CONFIG_QCOM_QSEECOM`、`CONFIG_QCOMTEE`、`CONFIG_TCG_QCOM_TPM_QSEE`、`CONFIG_QCOM_INLINE_CRYPTO_ENGINE` 实际取值）可用于对照；仓库 defconfig 不等于发行配置，已有实板只读日志已确认部分绑定，不重复采集。此项不阻塞完整上游 SoftwareAES 的恢复和 QEMU 验证。

**给用户的极简结论**：若继续核实固件是否有受信任硬件服务，可查看已采集的 `dmesg` 中 `qseecom:`/`QTEE version`/`qcom-ice` 日志；即使显示成功，也只是“框架存在/驱动绑定”。这项硬件研究不再是当前首要任务，不能用来阻止或替代固定上游完整 SoftwareAES 的源码恢复、编译、链接和 QEMU 验证。

## 7. 明确结论

1. **未确认**：没有公开可核验的材料证明 SC8280XP / Dragon Q8B / 固件 0x60260825 存在可承接 `IOAESAccelerator` selector 0x8a4（2212）的受信任运行时服务。
2. **不存在公开依据**：对“该操作受支持”的调用语义、调用方授权、设备绑定密钥来源、密钥生命周期、失败约定，公开渠道（Radxa 文档与 BIOS changelog、radxa/kernel 7.3.6 源码与配置、strongtz 分支、上游 QTEE 文档、quic-teec、UEFI 协议头）均无记载。
3. **有传输、无契约**：SCM、QSEECOM、QTEE 只提供通信/框架；QSEECOM 的两个公开内核客户端（fTPM、UEFI 变量）和 QTEE 的通用对象调用都不能按公开文档承接该 AES 操作。SCM 的 ICE/STORAGE/TPM_INFO 等 ES 服务语义不符。
4. **协议存在 ≠ 运行时可用 ≠ TA 已加载 ≠ 操作受支持**：四层必须分别举证；本次对 Q8B 最多只有第 1 层（UEFI 层的 SCM、TCG2 present）的实机证据。
5. **行动**：以上是硬件服务公开资料与实机观测的边界，不是恢复软件兼容性的阻塞条件。按 [AGENTS.md](../AGENTS.md) 优先恢复并验证固定上游完整 SoftwareAES（含可选 board/AKS hooks、设备标识、派生密钥、查询及请求中的兼容分支），实际编译、链接并 QEMU 复测；保留原始 Image4、AMFI、CSR、签名、卷认证与失败自检，不伪造身份、摘要或启动认证输入。已有 Linux 只读采集无需重复；不再以“等厂商确认受信任服务”为由继续裁剪或停做。

## 8. 证据索引

### 8.1 本地文件

- [Q8B-firmware-v1.txt](Q8B-firmware-v1.txt)：实机 v1 探针转录（内核树，SHA-256 `3fdcfe31872ec14ad0fb029f9ff6d8f2664da71afbb6457728dba97cc8dcb64b`，本次只读）。
- [Q8B-ignition.md](Q8B-ignition.md)：QEMU 现象、固件探针范围、运行时服务范围（“运行时服务范围”一节）。
- 主线工作树的 `evidence/Q8B-manifest.md`（不在内核树，故用文字路径）：启动 nonce 请求与返回值的原始记录。
- 主线 QEMU 原始报告：`D:\GitHub\UniXNU-Q8B\out\dev\20261229T075201.604715Z\system.json`（另有 `20261229T071620.277221Z` 同值）。
- 参考仓库：`out/references/UniXNU-sheng`（`package/QcomScm.h`、`package/ShengScm.c`）、`out/references/UniXNU-sheng-core`（`docs/devices/{nezha,baldur,sheng}.md` 中 SoftwareAES 0x8a4 的社区记录，仅作“非受信任服务”的对照）。
- 上游 SoftwareAES 源码副本：`D:\GitHub\UniXNU-Q8B\out\v09\beta5\SoftwareAES\NativeAES.cpp`（`UniXNU/SoftwareAES@f0a748968973a1eb865d431e358cf1be902dbb11`）。

### 8.2 固定提交的公开源码（缓存于 `out/dev/research-runtime/`）

`radxa/kernel@7c93d2312baa996dc147885b0053b8853fa64056`（`https://github.com/radxa/kernel/blob/<sha>/<path>`），与 `strongtz/linux-radxa-qcom@d0f5deb35f581653130cb379ce594798941cd289` 在上述文件逐字节一致：

| 文件 | 关键行 |
|---|---|
| `drivers/firmware/qcom/qcom_scm.c` | 96–139（QSEECOM 常量）、1509–1817（ICE SCM）、2117–2149（TPM type）、2151–2365（QSEECOM 调用）、2371–2468（allowlist/probe）、2479–2562（QTEE SMCINVOKE）、2614–2643（qcomtee 探测）、2724–2780（SCM storage allowlist）、3024–3186（probe 主体）、3195–3223（match/initcall） |
| `drivers/firmware/qcom/qcom_scm.h`、`include/linux/firmware/qcom/qcom_scm.h` | SVC/CMD 常量；导出函数声明（含 `qcom_scm_*`、`qcom_scm_qseecom_*`、`qcom_scm_qtee_*`） |
| `drivers/firmware/qcom/qcom_qseecom.c` | 38–104（客户端表与 probe）、106–121（平台驱动） |
| `include/linux/firmware/qcom/qcom_qseecom.h` | 23–52（client 结构、app_send 契约） |
| `drivers/firmware/qcom/qcom_qseecom_uefisecapp.c` | 25–34（4 个 UEFI 变量命令）、794–865（efivar ops 与 probe） |
| `drivers/firmware/qcom/Kconfig`、`drivers/firmware/qcom/Makefile` | QCOM_SCM/QCOM_TZMEM/QCOM_QSEECOM/QCOM_QSEECOM_UEFISECAPP |
| `drivers/tee/qcomtee/{Kconfig,Makefile,call.c,core.c,qcomtee.h,qcomtee_msg.h,qcomtee_object.h}` | `call.c` 359–447、683–823（对象调用、授权检查、probe/注册）；`core.c` 694–698（SMC 调用）；`qcomtee_msg.h` 58–103（根对象/操作/服务常量） |
| `drivers/tee/tee_core.c`、`drivers/tee/Kconfig`、`include/uapi/linux/tee.h` | `tee_open`（114–129）、`TEE_IOC_OBJECT_INVOKE`（984、uapi 478） |
| `drivers/char/tpm/tpm_qcom_qsee.c`、`drivers/char/tpm/Kconfig` | 29–34、106–112、136、312–402；Kconfig 246–253 |
| `drivers/soc/qcom/ice.c`、`drivers/soc/qcom/Kconfig` | ICE 160–192、388–457、460–483、565–580、772–790；Kconfig 297–299 |
| `drivers/crypto/qce/{core.c,skcipher.c,common.c}` | 仅确认存在且为通用硬件加密卸载（未在 DTS 声明） |
| `arch/arm64/boot/dts/qcom/sc8280xp.dtsi` | 363–369（SCM 节点）、2529–2534（PRNG + RPMH_HWKM_CLK）、3163–3210（UFS，无 ICE）、无 `inline-crypto-engine` / `qce` 节点 |
| `arch/arm64/boot/dts/qcom/sc8280xp-radxa-dragon-q8b.dts` | 21（compatible）、1619–1635（启用 UFS）、1803（`/* SPI (TPM) */` 注释） |
| `arch/arm64/configs/defconfig` | 275–277（QSEECOM 组）、607–612（TCG_TPM 与 TIS）、1857–1859（TEE/OPTEE/QCOMTEE=m）；无 `TCG_QCOM_TPM_QSEE`、无 `QCOM_INLINE_CRYPTO_ENGINE` |

`radxa-pkg/linux-qcom@8a5dd3eae17a5b366f722f3d2da37b2476da99fc`：`.gitmodules`、`debian/patches/series`、两份配置补丁、`debian/changelog`、`debian/rules`、`Makefile`、`pkg.conf.template`、`README.md`（缓存 `out/dev/research-runtime/radxa-pkg-*`）。

### 8.3 在线来源（抓取日期 2026-12-29）

- [QTEE — The Linux Kernel documentation](https://docs.kernel.org/tee/qtee.html)（页面标注 7.4.0；仅传输/对象模型，无服务清单）。
- [quic/quic-teec](https://github.com/quic/quic-teec/tree/736419e25a2036aac3292a10a93e394a90750ca3)：Linux TEE 客户端库，无启动 nonce 相关内容。
- [Radxa Dragon Q8B 文档](https://docs.radxa.com/en/dragon/q8b)、[BIOS Description](https://docs.radxa.com/en/dragon/q8b/low-level-dev/bios)、[Resource Downloads](https://docs.radxa.com/en/dragon/q8b/download)、[Kernel Development](https://docs.radxa.com/en/dragon/q8b/low-level-dev/build-system/kernel)、[BIOS changelog](https://dl.radxa.com/dragon/q8b/images/dragon-q8b-bios-changelog.md)（本地缓存 `radxa-dragon-q8b-bios-changelog.md`）。
- UEFI 头文件：`tianocore/edk2` `MdePkg/Include/Protocol/Kms.h`（路径最后改动 `6f73fbea977818342dd3992aa443f867957ad1c4`）；`edk2-porting/edk2-msm` `Silicon/Qualcomm/QcomPkg/QcomPkg.dec`（`95b766ace5cfc23bfdc66e90cecfd9fa7b693e5e`）；`Android-Boot-Manager/droidboot_generic_uefi` `Abm.dec`（`7b434cecf4d89266982b7393b644a5e654ebaeda`）。缓存：`out/dev/research-runtime/uefi/`。

### 8.4 事实 / 推断 / 未确认 标记汇总

- **事实**：§1 的实机探针读数与 QEMU 报告字段；§2.1/§2.2 的提交号、逐字节比对、补丁与 defconfig 内容；§3 各驱动/Kconfig/DTS 的行号内容；§5 的项目 grep 结果。
- **推断（有源码支撑的语义判断）**：QSEECOM 两个公开客户端、QTEE 框架、ICE、KMS、TPM 在语义上均不提供 0x8a4 所需操作（§3、§4.2）。
- **未确认**：SC8280XP 固件是否存在未公开的私有 SCM 服务或预加载 SEE 应用/TA 能提供等价操作；Q8B 发行内核的实际配置；`0x60260825` 与 Radxa 下载页 BIOS 版本 `6.0.260821…` 的对应关系；任何 Qualcomm/厂商私有接口文档。
