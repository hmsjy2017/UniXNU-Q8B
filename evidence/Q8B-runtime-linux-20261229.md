# Q8B Linux 运行时内核只读观测（2026-12-29）

**性质**：用户从实板 Q8B 采集并回传的**原始文本转录**，不是主机模拟或静态推断。采集环境为 Ubuntu 26.04.1 LTS + Radxa 7.0.11-5-qcom 内核；采集脚本只读取 `/proc`、`/sys`、`/dev` 目录名、`dmesg`/`journalctl` 和内核配置，**未写 NVRAM/固件，未加载模块，未打开 `/dev/tpm*`、`/dev/tee*` 设备节点，未发送任何 SCM/QSEECOM/QTEE 请求**。

- 原始文件：`C:\Users\Tony\Downloads\q8b-runtime-obs-20261229-194115.txt`（41,750 字节，SHA-256 `8e98467c276a03be738900667c16b89d1606203242381d7b4c7545acc8ed43c7`，LF 行尾，无 BOM）。
- 仓库内逐字节副本：[Q8B-runtime-linux-20261229.txt](Q8B-runtime-linux-20261229.txt)（复制后 SHA-256 同上）。下文行号均指该副本。
- 文本头时间 `2026-12-29T11:41:15Z`（即北京时间 19:41:15），与回传文件修改时间 `2026-12-29 19:41:16` 一致。

## 1. 结论摘要

1. **运行时框架与两个公开 QSEECOM 客户端已真实绑定**：`qcom_scm` 正常初始化，QSEECOM 版本查询成功（`0x1402000`），`qcom.tz.tpm` 与 `qcom.tz.uefisecapp` 两个客户端 app_id 查询成功并创建了辅助设备；fTPM 驱动注册了 TPM2 芯片（`/dev/tpm0`、`tpm_version_major=2`）。这把此前仅由 UEFI 探针知道的“协议 present”推进到 Linux 内核层的“驱动/客户端已绑定”。
2. **QTEE 平台设备存在且驱动已绑定，但版本查询只返回 `0.0.0`**：`/sys/bus/platform/drivers/qcomtee/` 有绑定链接，`/sys/class/tee/tee0` 与 `/dev/tee0` 已注册；`qcomtee: QTEE version 0.0.0` 来自驱动 probe 中的 FeatureVersions 查询，**版本号全零不足以证明任何对象调用服务可用**。
3. **ICE（内联加密引擎）在此板此内核上未实例化**：内核配置 `CONFIG_QCOM_INLINE_CRYPTO_ENGINE=y` 且 `qcom-ice` 驱动已注册，但设备树没有 `inline-crypto` 节点，`/sys/bus/platform/devices/` 无匹配设备。
4. **仍没有任何证据表明存在可承接 Image4 selector `0x8a4` 的受信任硬件服务**：所有输出中没有 `0x8a4`/`2212`/`nonce`/`performAES`/`IOAESAccelerator` 或设备密钥服务名称，QSEECOM 只有 fTPM 与 EFI 变量两个客户端。新增证据把 [运行时服务调研](Q8B-runtime-services.md) 的“协议存在”推进到“框架与公开客户端在 Linux 下真实绑定”，但**操作语义层（D 层）仍无依据**。这是公开资料与硬件观测的边界，不证明小米完整开源 SoftwareAES 与 Q8B 不兼容，也不是继续裁剪任务或停做软件兼容性测试的依据。当前以 [AGENTS.md](../AGENTS.md) 恢复并验证固定上游完整实现，保留原始启动认证检查。

## 2. 采集环境（事实，原文第 3–21 行）

| 项 | 值 |
| --- | --- |
| 内核 | `Linux radxa-dragon-q8b 7.0.11-5-qcom #5 SMP PREEMPT_DYNAMIC Thu Aug 20 08:46:10 UTC 2026 aarch64 GNU/Linux` |
| 发行版 | Ubuntu 26.04.1 LTS（Resolute Raccoon） |
| 型号/兼容 | `Radxa Dragon Q8B`；`radxa,dragon-q8b qcom,sc8280xp` |
| `bios_version` | `6.0.260825.BOOT.MXF.1.1.c1-00167-MAKENA-1`（`bios_date` 08/25/2026） |
| 启动命令行 | `root=UUID=… console=ttyMSM0,115200n8 … rw earlycon … coherent_pool=2M irqchip.gicv3_pseudo_nmi=0 … kasan=off plymouth.enable=0` |

**与固件探针 v1 的版本对应（重要边界）**：UEFI 探针转录的 `FirmwareRevision` 为 `0x60260825`（见 [Q8B-firmware-v1.txt](Q8B-firmware-v1.txt)），本次 Linux `dmi/id/bios_version` 是字符串 `6.0.260825.BOOT.MXF.1.1.c1-00167-MAKENA-1`。两者格式不同，**无法据此证明是同一固件修订/同一组件**（`0x60260825` 可能是 SCM 等固件报告值，而 DMI 字符串是 BIOS 包版本）；本次观测没有重新采集 UEFI `FirmwareRevision`。因此下文只能表述为“本次 Ubuntu 26.04.1 + 7.0.11-5-qcom 运行环境所对应的实板状态”。另外，观测内核 `7.0.11-5-qcom` 比之前调研的 `radxa/kernel@7c93d231`（`linux-7.3.6` 分支）旧，驱动行号可能不同，但日志字符串完全对应。

**关于 `journalctl -k -b` 的时间**：第 172–317 行的 journal 行首日期为 `12月 28 13:34`，而采集时刻与 dmesg 时间戳（`[5.529547]`）对应同一次启动内容；这更可能是启动早期系统时钟/RTC 未同步造成的显示偏差，**未验证**，不影响按内容逐行比对（与 dmesg 各关键行一致）。

## 3. 逐项观测（事实均附原文行号）

### 3.1 SCM 与 QSEECOM（第 34–38、158–159、331–354、373–377、379–387 行）

```text
[    0.158132] qcom_scm: convention: smc arm 64
[    0.159287] qcom_scm firmware:scm: qseecom: found qseecom with version 0x1402000
[    0.159515] qcom_qseecom qcom_qseecom: setting up client for qcom.tz.tpm
[    0.161640] qcom_qseecom qcom_qseecom: setting up client for qcom.tz.uefisecapp
[    0.162025] qcom_scm firmware:scm: scm storage size 33554432 bytes
...
[    5.529547] qcomtee: QTEE version 0.0.0
[    5.549996] qcom_scm_storage qcom_scm_storage: scm storage 0x0 registered with size 33554432 bytes
```

| 观测 | 能证明 | 不能证明 |
| --- | --- | --- |
| `qcom_scm: convention: smc arm 64` | SCM 驱动在运行内核中完成初始化，使用 SMCCC SMC64 | 任何私有 SVC/CMD 存在或受支持 |
| `qseecom: found qseecom with version 0x1402000` | QSEECOM 版本查询成功（TZ 返回非错误版本） | 版本对应的 TA/服务清单 |
| `setting up client for qcom.tz.tpm` / `qcom.tz.uefisecapp` | 两个预加载 SEE 应用的 app_id 查询成功（源码：`app_get_id` 返回非 `-ENOENT` 才打印），`/sys/bus/auxiliary/devices/qcom_qseecom.tpm.0`、`qcom_qseecom.uefisecapp.0` 存在（第 331–332、339–340 行） | 这两个应用能处理 TPM2/EFI 变量以外的请求 |
| `/sys/bus/platform/devices/` 有 `qcom_qseecom`（第 353 行） | QSEECOM 平台设备存在 | 其它 QSEE 应用存在 |
| `scm storage size 33554432 bytes` 与 `qcom_scm_storage … scm storage 0x0 registered with size 33554432 bytes` | 32 MiB SCM 存储（SPI NOR 用途）已注册 | 与启动 nonce 或 AES 有任何关系 |

对照 `radxa/kernel@7c93d231` 源码（缓存于 `out/dev/research-runtime/strongtz-d0f5deb/`）：`drivers__firmware__qcom__qcom_qseecom.c` 第 86–89 行的静态客户端表只有 `qcom.tz.tpm` 与 `qcom.tz.uefisecapp`；第 46–50 行在 `qcom_scm_qseecom_app_get_id` 返回非 `-ENOENT` 时打印 `setting up client for %s`。本次日志与该逻辑完全吻合。

### 3.2 fTPM（第 35–37、364–370 行）

```text
crw------- 1 root root  10,   224 Dec 28 13:34 /dev/tpm0
crw------- 1 root root 251, 65536 Dec 28 13:34 /dev/tpmrm0
lrwxrwxrwx 1 root root      0 Jan  1  1970 /sys/class/tpm/tpm0 -> ../../devices/platform/firmware:scm/qcom_qseecom/qcom_qseecom.tpm.0/tpm/tpm0
/sys/class/tpm/tpm0: tpm_version_major=2
```

- **事实**：`tpm_qcom_qsee` 传输成功注册 TPM2 芯片（`/sys/class/tpm/tpm0` 位于 `qcom_qseecom.tpm.0` 之下，主版本 2），`/dev/tpm0`、`/dev/tpmrm0` 存在；`lsmod` 中无 `tpm_qcom_qsee` 但 `/sys/module/tpm_qcom_qsee` 存在，与 `CONFIG_TCG_QCOM_TPM_QSEE=y`（内建）一致。
- **边界**：这只证明 **fTPM/TPM2 命令通路**可用；未发送任何 TPM 命令。日志中的 `systemd-tpm2-setup… skipped, unmet condition ConditionSecurity=measured-uki` 等是 systemd 单元条件（未从 UKI 启动）未满足，**不是 TPM 故障**。TPM2 是测量/密封/随机数，不提供 `IOAESAccelerator` selector `0x8a4` 的 16 字节带 IV AES 操作。

### 3.3 QTEE / qcomtee（第 158、344–354、366、374、376、403、415 行）

```text
[    5.529547] qcomtee: QTEE version 0.0.0
lrwxrwxrwx 1 root root 0 Dec 29 19:41 tee0 -> ../../devices/virtual/tee/tee0        (/sys/class/tee/tee0)
lrwxrwxrwx 1 root root 0 Dec 29 19:41 qcomtee -> ../../../../devices/platform/firmware:scm/qcomtee   (/sys/bus/platform/drivers/qcomtee/)
crw------- 1 root root 241, 0 Dec 28 13:34 /dev/tee0
qcomtee  36864  0    (lsmod；CONFIG_QCOMTEE=m 已加载)
```

- **事实**：`qcom_scm_qtee_init()` 的探测调用（`qcom_scm_qtee_invoke_smc(0,0,0,0,…)`）没有返回 `-EIO`，因此注册了 `qcomtee` 平台设备；`qcomtee` 模块已加载并绑定（驱动目录中有设备链接），通用 TEE 设备 `tee0` 已注册。
- **`QTEE version 0.0.0` 的含义**：`qcomtee_probe()`（`drivers__tee__qcomtee__call.c` 第 699–762 行）先 `tee_device_register`，再调用 `qcomtee_get_qtee_feature_list(ctx, QCOMTEE_FEATURE_VER_OP_GET_QTEE_ID, &qcomtee->qtee_version)`，随后无条件打印 `QTEE version %u.%u.%u`。`qcomtee_get_qtee_feature_list()`（第 643–677 行）是 `void` 函数：分配 invoke 上下文、获取 client_env 与 FeatureVersions 服务（UID 2033）任一步失败即直接返回，版本输出保持 `kzalloc_obj` 的零值；成功时版本也是 QTEE 返回的 32 位编码。因此 `0.0.0` 至少说明**特征版本查询没有返回非零版本**（可能查询失败或版本未实现），不能证明 QTEE 对象调用服务可用，更不能证明存在任何 TA。
- **边界**：`/dev/tee0` 在本次转录中被列出存在（脚本的 `ls -l /dev/tee*` 未打开设备），未打开、未发 ioctl。公开源码与文档没有列出任何预加载 TA、服务 UUID 或启动 nonce 契约。

### 3.4 ICE（第 355–361、389–415 行）

```text
--- 4c. /sys/bus/platform/drivers/qcom-ice and inline-crypto ---
total 0
--w------- 1 root root 4096 Dec 29 19:41 bind
--w------- 1 root root 4096 Jan  1  1970 uevent
--w------- 1 root root 4096 Dec 29 19:41 unbind
(none)                          # /sys/bus/platform/devices/ 中无 inline-crypto / qcom-ice 设备
(no inline-crypto node in DT)   # /proc/device-tree 中无 inline-crypto 节点
CONFIG_QCOM_INLINE_CRYPTO_ENGINE=y
```

- **事实**：`qcom-ice` 驱动已注册（平台驱动目录存在 `bind`/`unbind`/`uevent`），内核配置为 `=y`，但设备树没有 `qcom,inline-crypto-engine` 节点，平台设备列表无匹配项，故**没有 ICE 实例被探测**。
- **边界**：ICE 即使实例化也只是存储块 I/O 内联加密（AES-256-XTS keyslot），不提供对 16 字节内存缓冲 + IV 的 AES 操作，与 `0x8a4` 语义无关。

### 3.5 内核配置（第 390–415 行，两处来源一致）

`/boot/config-7.0.11-5-qcom` 与 `/proc/config.gz` 给出的值完全相同：

| 选项 | 值 | 说明 |
| --- | --- | --- |
| `CONFIG_QCOM_SCM` | `y` | 内建 |
| `CONFIG_QCOM_TZMEM` / `CONFIG_QCOM_TZMEM_MODE_SHMBRIDGE` | `y` / `y` | TZ 共享内存 SHM bridge |
| `CONFIG_QCOM_QSEECOM` | `y` | 内建，运行日志已证实绑定 |
| `CONFIG_QCOM_QSEECOM_UEFISECAPP` | `y` | EFI 变量客户端已绑定 |
| `CONFIG_TCG_TPM` / `CONFIG_TCG_QCOM_TPM_QSEE` | `y` / `y` | 内建，TPM2 芯片已注册 |
| `CONFIG_QCOM_INLINE_CRYPTO_ENGINE` | `y` | 已编译但 DTS 无节点，未实例化 |
| `CONFIG_TEE` / `CONFIG_OPTEE` / `CONFIG_QCOMTEE` | `y` / `m` / `m` | `qcomtee` 模块已加载并绑定 |

- **边界**：这是 Radxa 发行内核 `7.0.11-5-qcom` 的实际配置，**不是**之前调研的 `radxa/kernel@7c93d231`（7.3.6）的 defconfig；两者选项已不同（此前 defconfig 里没有 `TCG_QCOM_TPM_QSEE` 与 `QCOM_INLINE_CRYPTO_ENGINE`，而这里发行内核把两者都编为 `y`）。这正说明“仓库 defconfig ≠ 发行配置”，需以实机 `/boot/config-*` 为准。

### 3.6 其他核查（第 24–33、39–170、319–328 行等）

- `TPMEventLog=0xfffbc018`、`RNG=0xfffbb018` 是内核启动时记录的 UEFI 表物理地址，`TPM Final Events table not present` 表示没有 Final Events 表（或固件未提供），**不能证明 TPM 不可用**；随后 fTPM 正常注册。
- `dmesg` 过滤命中的 `ice` 字样多数来自其他词（`Device`、`devices`、`slice`、`service` 等）以及 `EDAC … qcom_llcc_edac`，与 ICE 驱动无关；`qcom-ice` 的唯一相关输出是驱动目录存在。
- `journalctl -k -b` 与 dmesg 的关键行逐条对应（qseecom 版本、两个客户端、`QTEE version 0.0.0`、SCM storage），可排除只读一次的偶然性。
- 未见 `qseecom: untested machine, skipping`、未见 `QTEE returned with` 错误、未见 `failed to query TPM type` / `unsupported TPM type`、未见 ICE 设备探测。

## 4. 四层能力对照（更新 [Q8B-runtime-services.md](Q8B-runtime-services.md) 的 A/B/C/D 判定）

| 层 | 此前状态（仅公开资料 + UEFI 探针） | 本次实机 Linux 运行时观测 |
| --- | --- | --- |
| A. 协议/传输存在 | SCM、TCG2 UEFI present（探针 v1） | SCM 驱动初始化成功；QSEECOM 版本查询成功；qcomtee 平台设备注册 |
| B. 驱动/框架绑定 | 仅静态源码推断 | **已观测**：`qcom_scm`、`qcom_qseecom`（两个 aux client）、`qcomtee`（tee0）、`tpm_qcom_qsee`（tpm0）、`qcom-ice` 驱动已注册但无设备 |
| C. 具体应用/TA 加载 | 未知 | **部分观测**：`qcom.tz.tpm` 与 `qcom.tz.uefisecapp` 的 app_id 查询成功并建客户端；fTPM 注册 TPM2 芯片。**没有任何其它 TA/服务名称**；QTEE FeatureVersions 查询未返回非零版本 |
| D. 支持 `0x8a4` 所需语义 | 无公开依据 | **仍无依据**。公开来源的两个 QSEECOM 客户端只处理 TPM2 命令帧与 EFI Get/Set/GetNext/QueryVariableInfo；QTEE 无服务契约；ICE 无实例且仅块加密；无任何 selector/AES/nonce 相关输出 |

**总体结论**：本次观测**确认了此前只能静态推断的运行时框架与两个公开 QSEECOM 客户端在 Q8B 上真实绑定**，但依然**没有证明任何受信任硬件服务承接 Image4 selector `0x8a4` 或等价操作**。该事实只限定硬件服务调研；不能用来断言上游 SoftwareAES 软件兼容层与 Q8B 不兼容，也不能据此宣称 Image4 nonce 问题已解决。旧“SoftwareAES 只接受 selector 0”的裁剪范围限制已撤销，当前首要任务是按 [AGENTS.md](../AGENTS.md) 恢复并实测完整固定上游（含设备标识、派生密钥和 `0x8a4` / 2212），实际报告 nonce 返回值、Image4 完成、`ignition_blob` 返回和 launchd，不伪造身份、摘要或启动认证结果。固件文档是硬件研究的后续资料，不作为恢复软件兼容实现的前置条件。

## 5. 下一步（基于本次新信息）

1. **可选硬件服务研究**：若要确认固件是否提供受信任 AES 服务，可向 Radxa/Qualcomm 核对——Q8B 固件（BIOS `6.0.260825.BOOT…`，UEFI 上报 `0x60260825`）已确认预加载并由 Linux 绑定 `qcom.tz.tpm` 与 `qcom.tz.uefisecapp`，是否还有其它预加载 QSEECOM 应用/QTEE 服务或受保护 AES 契约。没有该答复不意味着上游软件实现不可用，也不得成为继续裁剪或等待才恢复完整 SoftwareAES 的理由；禁止以伪造身份、签名、摘要、`boot-manifest-hash` 或关闭认证检查替代实测。
2. **后续可选硬件资料**：本次未采集固件中的 SEE 应用/TA 清单，公开接口也无法枚举。若将来拿到发行内核源码包（含补丁），可静态核对 qcomtee/qseecom 是否有本地新增客户端。此研究独立于 SoftwareAES 恢复任务，当前先按 AGENTS.md 做固定上游完整驱动的编译、链接和 QEMU 实测。
3. **不需要重复**：本次观测已覆盖 dmesg、journal、sysfs、模块、DTS、内核配置；除非更换固件/内核，无需重采同一组信息。
4. **与 P0-1/P0-3 的关系**：本次是 Linux 运行期信息，不改变 Q8B XNU 对实际重链接内核/ADT/启动卷的授权缺失（仍不发布 `boot-manifest-hash`）和同版已安装系统卷缺失的判断。
