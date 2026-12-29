# Q8B 实机启动路线决定：采用 OnePlus Pad 2 Pro 方案作为参考

决定时间：2026-12-30（用户指示：使用 OnePlus Pad 2 Pro 方案）

## 1. 参考仓库

- 本地路径：`out/references/onepluspad-2pro-macos`
- 来源：`https://github.com/yzddmr6/onepluspad-2pro-macos`
- 当前检出：`8ed68e3`
- 目标设备：OnePlus Pad 2 Pro / OPPO Pad 4 Pro / OnePlus Pad 3（同 `erhai` 平台，SM8750）

该仓库为完整可运行 macOS 27.3.1 的社区移植，包含 board 配置、DarwinBoot、XNU 补丁、驱动、userland 与镜像构建工具。

## 2. Pad 2 Pro 启动信任模型摘要

从仓库实际代码与 `SECURITY.md` 核对：

- 开发启动策略：`lp-sip0 = 2`、`lp-sip1 = 1`；
- `/chosen/boot-manifest-hash` 在 ADT 中为 96 个十六进制零的占位值，供 macOS 27 Image4 初始化 magazine；
- 编译开关：`-DXNU_OWNER_BOOT_MANIFEST=1`、`-DXNU_OWNER_DATA_MOUNT=1`、`-DXNU_OWNER_CACHE_MOUNT=1`（`tools/build-support/kernel.py`）；
- `kernel/patches/xnu-12377.121.6/droidvm/0032-k27-the-owner-boot-manifest-replaces-the-all-zero-bo.patch`：
  - 允许 `native_owner_publish_boot_manifest` 替换**全零占位值**（原逻辑拒绝任何已有 `boot-manifest-hash`）；
  - 仍要求 `native_verified_block_manifest_sha384` 等 owner 卷授权验证通过，发布 `owner-boot-manifest-domain` 和 `boot-manifest-hash`；
- `kernel/patches/xnu-12377.121.6/droidvm/0002-merge-our-port-diff-on-top-of-their-21-patches.patch` 包含 owner 根授权/缓存挂载/owner manifest 的主要实现；
- `0008-owner-chain-scratch-page-before-the-mounts-default-D.patch`、`0044-k27-the-OS-and-SystemOS-volume-UUIDs-come-from-the-b.patch`、`local/bsd-mount-the-Preboot-volume-before-launchd-instead-of-a-Sys.patch` 等补丁配合 owner 卷挂载；
- `boot/darwin/DarwinBoot/DarwinBoot.c` 约 672–680 行包含 `VROOTB01` 策略格式校验；
- `SECURITY.md` 明确：这是开发启动策略，解锁 bootloader、AVB NONE，不是 Apple 安全启动/密封启动；本地组装内核集合/信任缓存，支持 ad-hoc 签名的 arm64 程序。

结论：Pad 2 Pro 并非“完全关闭认证”，而是 **owner 根策略验证 + 开发启动策略 + 零占位 boot-manifest 替换**；安全边界属于 owner/开发模型，不是 Apple 原厂认证。

## 3. Q8B 当前差距

Q8B 目前只有：

- `board.toml`：`lp-sip1 = 0`（更严格，注释说明不使用上游 owner-signed root config）；没有 `boot-manifest-hash`、`owner-preboot-uuid`、`boot-uuid`；
- `patches/xnu/series`：仅 `drop-progress-context`、`q8b-cold-entry`、`q8b-native-only`、`q8b-screen`、`q8b-stack`、`q8b-software-aes`，没有 owner boot manifest / cache / data / PreBoot 补丁；
- `porting`/QEMU 仅有 62/63 文件服务卷，没有 PAD2Pro 式的 Preboot / OS / SystemOS / Data 卷组；
- 实机 ADT 缺 `boot-manifest-hash`、`owner-boot-manifest-domain`、`owner-preboot-uuid`、`boot-uuid`。

因此“采用 Pad 2 Pro 方案”不是只改一个配置位，需要移植一整套 owner 启动链。

补充核对（本地 UniXNU profile）：Q8B 使用 `os:patches/xnu/series`，其中已有部分 owner 相关补丁
`macos-owner-data-firmlinks.patch`、`macos-owner-root-authenticated-open.patch`、`macos-owner-volume-group.patch`、
`macos-union-one-volume.patch`、`owner-compat-inject.patch`；但当前 OS profile 未包含
`native_owner_publish_boot_manifest` / `XNU_OWNER_BOOT_MANIFEST` 所需补丁。可参考的现成补丁来源：

- Pad 2 Pro droidvm：`0002`（owner 链主实现）、`0008`、`0032`、`0044`、`local/bsd-mount-the-Preboot-volume-before-launchd...`；
- sheng-core：`out/references/UniXNU-sheng-core/patches/xnu-12377/offline-owner-boot-manifest.patch`、
  `offline-owner-cache-carrier.patch`、`offline-owner-root-binding-audit.patch`、`offline-owner-root-crypto-probe.patch`、
  `offline-owner-systemos-mount.patch`、`offline-owner-z-air-init.patch`。

下一步应在 Q8B `xnu-12377.121.6` 上做补丁适用性评估（16 KiB 页、`lp-sip1`、ADT/owner 卷 UUID、SoftwareAES 补丁顺序兼容），
再决定采用哪组 owner 补丁作为最小编译集。

## 6. 已准备的候选补丁包

已把上述 Pad 2 Pro 与 sheng-core 的候选补丁复制到本地评估目录（不进入 Git）：

`out/dev/aes-full/owner-port/`

包含：

- `0002-merge-our-port-diff-on-top-of-their-21-patches.patch`
- `0008-owner-chain-scratch-page-before-the-mounts-default-D.patch`
- `0032-k27-the-owner-boot-manifest-replaces-the-all-zero-bo.patch`
- `0044-k27-the-OS-and-SystemOS-volume-UUIDs-come-from-the-b.patch`
- `bsd-mount-the-Preboot-volume-before-launchd-instead-of-a-Sys.patch`
- `offline-owner-boot-manifest.patch`
- `offline-owner-cache-carrier.patch`
- `offline-owner-root-binding-audit.patch`
- `offline-owner-root-crypto-probe.patch`
- `offline-owner-systemos-mount.patch`
- `offline-owner-z-air-init.patch`
- `SHA256SUMS`

下一步：在 Q8B XNU 源上逐项 `git apply --check` / 适配，形成 Q8B 专用 owner 补丁序列；优先使用可组合的 sheng-core `offline-owner-*` 补丁并补上 Pad 2 Pro `0032` 的零占位替换逻辑，避免直接引入 Pad 2 Pro 的 235 KB 合并 `0002` 中与 Q8B 无关的驱动改动。

## 4. 需要移植/补齐的工作清单

### 4.1 内核补丁（以 Pad 2 Pro droidvm 补丁为参考）

至少评估并移植：

1. owner root policy 验证：`native_verified_block_root_authorized`、`native_verified_block_manifest_sha384` 等（主要在 `0002`）；
2. owner cache/preboot/SystemOS 挂载：`native_owner_cache_prepare`、Preboot 挂载、`XNU_OWNER_CACHE_MOUNT`、`XNU_OWNER_UNION_SYSTEMOS`（按 Q8B 卷布局取舍）；
3. owner data volume：`XNU_OWNER_DATA_MOUNT` 及 owner data 挂载/目录模板逻辑；
4. owner boot manifest 发布：`native_owner_publish_boot_manifest`，并应用 `0032` 对全零占位值的替换规则；
5. 卷 UUID 来源：`0044`（从 boot-args/卷配置取 OS/SystemOS UUID）；
6. Preboot 挂载时序：`local/bsd-mount-the-Preboot-volume-before-launchd-...`；
7. macOS 27/26C5035r 相关兼容补丁：`0031` TrustCacheInterface queryWithLength、`0037` AMFI page shift 等按需评估（Q8B 是 16 KiB 页，不能照搬 4 KiB 假设）；
8. 将 `XNU_OWNER_BOOT_MANIFEST` 等编译开关加入 Q8B 构建配置，保留 Q8B 的 SoftwareAES 完整上游补丁。

### 4.2 board / ADT / 启动策略

- 若采用 Pad 2 Pro 的开发策略：
  - `lp-sip0 = 2`、`lp-sip1 = 1`；
  - 在 `/chosen` 增加 48 字节全零 `boot-manifest-hash` 占位值；
  - 增加/生成 Q8B 的 `owner-preboot-uuid`、`boot-uuid`（必须对应实际卷）；
  - 同步 `ci_usb.py`、`apfs_probe.py`、`tests/test_ci.py` 等对 `lp-sip1=0` 的旧断言，生成新的实机测试包（保留旧 beta.6 不覆盖）。
- 上述改动会改变原有“保留原始认证/SIP”约定；这是用户选择的开发/实验室路线，必须在证据和实机说明中明确标注。

### 4.3 卷与策略

- 需要 Q8B 的 owner 卷组：至少 Preboot、OS/SystemOS（或 Q8B 对应角色）、Data，以及 owner 根策略/VROOT 策略（按 Q8B 实现选用 sheng VROOT01 或 pad2pro 兼容格式）。
- 当前最小 62/63 文件服务卷不满足 Pad 2 Pro 方案；必须准备完整系统卷镜像/卷组 builder（可参考 Pad 2 Pro `image/build_volumes.py` 与 sheng 的卷策略工具）。

### 4.4 验证顺序

1. 先主机静态/对象审计与内核构建（Actions macOS arm64e，16 KiB、26C5035r）；
2. QEMU 中用 owner 卷组 + 零占位 + owner manifest 替换验证：
   - `/chosen/boot-manifest-hash` 从零占位变为 owner 计算值；
   - `owner-boot-manifest-domain` 出现；
   - Image4 完成、ignition_blob 返回、launchd 主程序；
3. 实机：解锁 bootloader 上板，按 Q8B 实板 ADT 输出核对以上字段；不宣称 Apple 安全启动/密封启动。

## 5. 当前状态与风险

- 2026-12-30 用户已确认：Q8B 没有 bootloader 锁；接受 Pad 2 Pro 式 owner/开发启动模型（非 Apple 安全启动）；明天实板可刷写、可采集日志。实板与策略前置条件已具备。
- 本轮仅完成参考仓库克隆、方案核对与移植清单，尚未修改 Q8B kernel/board/volume；因此明天实机若直接使用旧 beta.6 包，仍会在 Image4 magazine 7 失败，需先完成 owner 内核补丁、board/ADT 策略、owner 卷组和新实机包。
- Pad 2 Pro 方案的 Q8B 移植是新一层工作，不是仅配置 `boot-manifest-hash`；需要内核补丁构建与完整卷组准备。
- 参考路径：`out/references/onepluspad-2pro-macos`；状态/TODO 更新见 `evidence/Q8B-support-status-todo.md`。

## 7. 2026-12-30 落地评估（用户已确认硬件/启动模型后）

- 固定版本 UniXNU（32f40716）已自带以下可复用资产：
  - `patches/xnu-12377/offline-owner-{boot-manifest,cache-carrier,root-binding-audit,root-crypto-probe,systemos-mount,z-air-init}.patch`；
  - `components.toml` 中的 `VerifiedRoot`、`RamBlock`、`VirtioMmioBlock` 组件定义；
  - arm64e profile 已包含 `native-4k-shared-region-slide.patch` 与 `shared-region-size.patch`，无需重复添加 shared-region-size。
- Q8B 当前差距（仍需修改）：
  - `board.toml` `[components] include` 只有 `ArmDTPlatform/ArmCpu/XnuPrelink/DarwinBoot`，未包含 `VerifiedRoot/RamBlock/VirtioMmioBlock`；
  - `configs/q8b_*_defconfig` 没有 `CONFIG_XNU_OWNER_CACHE_MOUNT` / `CONFIG_XNU_OWNER_BOOT_MANIFEST` / `CONFIG_XNU_OWNER_DATA_MOUNT` 等开关；
  - `board.toml` §ADT 仍是 `lp-sip1=0` 且无 `lp-sip0=2`、无 48 字节全零 `boot-manifest-hash`、无 `owner-preboot-uuid` / `boot-uuid`；
  - `scripts/report.py` 当前显式断言 `lp-sip0 == bytes(8)`、`lp-sip1 == 0`，`tests` 也有对应旧断言，改为 owner 开发策略时必须同步更新；
  - Q8B 没有 Pad 2 Pro 的 `NativeRamBlock` 数据种子和 Preboot/OS/SystemOS/Data owner 卷组 builder。
- 两条可执行路线：
  - **A（按用户选择，Pad 2 Pro 风格）**：移植 `0032`（零占位替换）、`0044`（卷 UUID 来自 boot-args/board）、`0008`（owner 链 scratch/UUID/开发 stub）、`0002` 中 owner root/cache/data/manifest 与 Preboot 挂载相关 hunk，启用 board/ADT 开发策略和 owner 配置；Pad 2 Pro 的 0008 在没有真实 verified block driver 时用 `native_verified_block_root_authorized()=1` / `sha384(UUID)` 的开发 stub，并在文档中明确这是开发策略，不属于 Apple 个人化/安全启动。需要同步 `report.py`/测试并准备卷组。
  - **B（sheng-core VerifiedRoot 风格）**：把六个 `offline-owner-*` patch 加入 Q8B device patch 序列，并引入 `VerifiedRoot` + 块设备驱动组件、真实 owner 签名 VROOT 策略与卷 UUID；Q8B 当前没有真实 UFS/块设备驱动，`RamBlock/VirtioMmioBlock` 只能覆盖 QEMU/内存卷，实机仍缺持久存储驱动。
- 下一步优先级：先按路线 A 形成 Q8B 最小 owner 补丁集（先不覆盖 current beta.6/旧 QEMU 输入），在 `configs/q8b_prelink_defconfig` 打开 owner 开关并更新 `board.toml`/`report.py`/相关测试；用 `scripts/check-xnu.py` 检查补丁可应用后触发 macOS arm64e 构建；同时准备 Q8B owner 卷组镜像/ADT 字段和新实机包。未完成构建与 QEMU/实板验证前，不把任何开发 stub 结果当作安全启动或实机通过。
- 额外核实（2026-12-30）：Q8B `dts/q8b.dts` 只包含 `sc8280xp.dtsi` + `measured.dtsi`，没有 UFS/PCIe/NVMe/USB 存储节点；`configs/q8b_*` 未启用原生 UFS，`[components] include` 也未包含任何块设备驱动。固定 UniXNU 可用的 `ShengUfs` 仅针对 SM8550 UFS 控制器，不能直接用于 SC8280XP Q8B；`RamBlock`/`VirtioMmioBlock` 只覆盖内存/虚拟块设备。结论：**在不新增 Q8B 持久存储驱动并建立 `/dev` 块设备之前，路线 A 的 owner root/cache/data 卷发现与只读挂载无法在实板上工作**，即使完成 owner 内核补丁和 ADT 策略也只能停留在 QEMU/开发 stub 层；实机下一步必须先补齐 Q8B 的块设备驱动或提供可用的已挂载存储路径。
- 可行的替代路径（尚未实现，需新增构建/镜像工作）：
  - Q8B 现有 `DarwinBoot` 菜单/装载路径支持 `initrd` 文件（`ci_usb.py --md0-probe` 已生成带 `initrd = "Payloads/blank-md0.img"` 的菜单，QEMU probe 也支持该字段）；
  - Pad 2 Pro 仓库已有通用的 `drivers/common/ramblock/NativeRamBlock.cpp`（约 88 KB，配套 `SeedDisk.h`/`PersistOverlay.h` 等）以及固定 UniXNU 的 `RamBlock` 组件（`NativeRamBlock.cpp`）可把一段内存暴露为 IOMedia/块设备；
  - 因此在没有 Q8B UFS 驱动的情况下，可评估“UEFI/USB 加载一个较大的 `initrd` 系统盘镜像 → RamBlock 暴露为 IOMedia/APFS 容器 → owner 链按 UUID 验证并挂载”的 QEMU/实板路径；但这需要把原厂 OS/SystemOS/Preboot/Data 组织成自包含 APFS 系统盘镜像、增加 RamBlock 组件和内存预算验证，工程量明显大于仅改 ADT/补丁，且当前尚未实现。
- 进一步核对内存窗口：Q8B `board.toml` `[payload.adt] owned_memory_size = 1073741824`（1 GiB，`report.py` 的 `WINDOW` 同值）；而完整 macOS 27.3 OS/SystemOS/Preboot/Data 系统盘是数十 GB，不可能装入该 RAMDisk 窗口。`DarwinBoot` 的 `q8b-window.patch` 明确只提供一个 fully-allocated window，`initrd` 还必须在窗口内。因此 **RamBlock/initrd 只能验证小体积诊断卷，不能替代真实 macOS owner 系统盘**；要实机启动完整 macOS，仍必须实现基于持久存储的 IOMedia/块设备路径（或在未来显式扩大并验证实板内存窗口，但该窗口扩张本身不是当前阶段可交付项）。
