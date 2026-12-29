# Q8B UFS / USB / NVMe 存储阻塞定性（2026-12-30）

## 结论

不是“底层存储已经可以访问、只是尚未注册 IOMedia”。

当前 Q8B XNU 同时存在两层缺口，且缺驱动是原因、控制器未初始化是直接结果：

1. **Q8B 设备树没有 UFS（也没有 USB/PCIe/NVMe）节点**：`dts/q8b.dts` 只 include `sc8280xp.dtsi` 与实机生成的 `measured.dtsi`；`soc/sc8280xp/dts/sc8280xp.dtsi` 只描述 cpus、psci、gic、timer。检索不到 `ufs`、`pcie`、`nvme`、`usb`、`xhci` 节点。
2. **Q8B 构建没有选择 UFS 驱动**：`board.toml` 的 `[components] include` 只有 `ArmDTPlatform/ArmCpu/XnuPrelink/DarwinBoot`；`configs/q8b_macos_defconfig` 与 `configs/q8b_prelink_defconfig` 都是 `CONFIG_XNU_NATIVE_UFS=n`；README 与 `porting.toml` 也明确写“没有套用 SM8550 的 UFS 驱动，Q8B 存储介质和外设需独立验证”。
3. **固定 UniXNU 的 `ShengUfs` 不能直接用于 Q8B**：`components.toml` 中它的 function 是“SM8550 UFS transport and sheng persistent storage”，硬件范围是 SM8550 UFS controller，不在 Q8B 的 `[components]` 中。
4. **QEMU 候选集合没有块/主机控制器驱动**：`out/v09/beta7/52534619450/software-service/build.json` 的 `members`/`closure` 只包含 kernel、AMFI、Image4、apfs、IOStorageFamily、CoreTrust 等 11 个成员，没有 UFS/USB/PCIe/NVMe 驱动。
5. **实机日志没有任何 UFS/存储枚举记录**：`evidence/Q8B-md0.md` 的实机验证全部使用 `rd=md0 offline-apfs-load=1` 合成内存盘，输出为 `BSD root: md0`、`vfs_mountroot failed/mounted`、`IOFindBSDRoot`；没有 UFS、IOBlockStorageDevice、IOMedia 或 APFS container 枚举日志。`STATUS.md` 也标注“实体存储、系统卷、Data：未验证，尚未选定 XNU 存储驱动”。

因此当前行为是“UFS 控制器从未被探测/上电初始化 → 没有 IOBlockStorageDevice → 没有 IOMedia/AppleAPFSContainer”，而不是已有可用块设备但缺 IOMedia 注册。UEFI 固件能读 U 盘只覆盖 ExitBootServices 之前的启动阶段，不能把 UEFI Block I/O 协议当 XNU 运行时块设备。

## 硬件存在性（Radxa Linux DTS 证据）

已下载 Radxa Linux 内核 `7c93d2312baa996dc147885b0053b8853fa64056` 的 `sc8280xp-radxa-dragon-q8b.dts` 到 `out/dev/aes-full/radxa-q8b.dts`：

- UFS：`&ufs_mem_hc` 与 `&ufs_mem_phy` 都设为 `status = "okay"`，含 reset-gpios（TLMM 228）与 vcc/vccq/vdda 供电（约 1619–1635 行）。
- NVMe/PCIe：DTS 有 `nvme-connector`、`nvme2-connector`，`vcc_nvme_3v3`/`vcc_nvme2_3v3` 供电，以及 `&pcie2a`/`&pcie3a`/`&pcie3b`/`&pcie4` 与对应 PHY（约 116–152、991–1040、1214–1270 行）。
- USB：`&usb_0`、`&usb_1` 为 host 模式，配 DWC3 HS、QMP PHY、HS PHY 与供电（约 1637–1680 行）。

用户补充的最新版 DTS（linux-kernel 2026-10-29 `[PATCH v4 3/4] arm64: dts: qcom: sc8280xp: add Radxa Dragon Q8B`，`Message-Id <20261029-q8b-dts-v4-3-e8e7438f5545@radxa.com>`）已抓到 `out/dev/aes-full/sc8280xp-radxa-dragon-q8b-v4.dts.patch.txt`。v4 完整描述（2053 行）确认：

- UFS 与 microSD 存储；`&ufs_mem_hc` 含 `reset-gpios = <&tlmm 228 GPIO_ACTIVE_LOW>`、vcc/vccq 供电，`&ufs_mem_phy` 设 `status = "okay"`（补丁文本约 1540–1556 行）。
- **两个 M.2 M-key NVMe 插槽**：`&pcie2a` 为 Gen3 x4（reset GPIO 143、wake GPIO 145，PHY vdda vreg_l6d/l4d）；`&pcie3b` 为 Gen3 x2（reset GPIO 153、wake GPIO 149）；另有 `&pcie3a` Gen3 x2 接 QPS615 (TC9563) PCIe switch（含 Ethernet、I-PEX/FPC 下游）和 `&pcie4` E-key Gen2 x1（WiFi）。
- USB：`&usb_0`/`&usb_1` 的 DWC3 为 host 模式，配 HS PHY、QMP combo PHY（mode-switch/orientation-switch）及供电（补丁文本约 1558–1632 行）；`&usb_2` 与多个 HS/QMP PHY、USB hub 也存在。

这进一步确认“硬件与最新 Linux DTS 均支持 UFS/NVMe/USB”，但当前 Q8B XNU 的 `dts/q8b.dts`/`soc/sc8280xp/dts/sc8280xp.dtsi` 尚未引入 v4 的这些节点；问题仍在 Q8B XNU 的 DT/driver 未 bring-up。

这些证明 Q8B 硬件/Radxa Linux 驱动具备 UFS、USB host、PCIe/NVMe 能力；但不等于当前 Q8B XNU 使用它们。

## USB / NVMe 绕过可行性

### USB

- 硬件层可行（Radxa DTS 启用 USB0/USB1 host 与 PHY），UEFI 也能从 U 盘加载内核/initrd。
- 当前 XNU 层不可直接用：Q8B 设备树无 USB/xHCI/DWC3/PHY 节点，board 未选择 USB 控制器驱动，`STATUS.md` 明确“USB、键鼠：仅固件阶段，XNU 下 xHCI/HID 未验证”。
- 若要 USB 硬盘成为 XNU 根/owner 卷，需要新增 Q8B USB DWC3/xHCI 控制器、PHY、供电与角色驱动/DTS，并补齐 IOUSBHostFamily/IOUSBMassStorageDriver 及其 IOMedia 注册；工作量不小，且 USB 热插拔/供电稳定性对根卷不如板载存储。
- 结论：当前 software-service/QEMU 候选不含 USB 栈且 XNU 无 Q8B 控制器驱动，所以不能用；完整 macOS profile 已含 USB 栈，若移植 QcomDwc3 类 Q8B DWC3 控制器驱动后，USB SSD 是比 UFS 更可能先跑通的绕过路线，但仍需 DT/PHY/时钟/电源/角色与 SMMU bring-up，稳定性和根卷语义也不如内置存储。

补充：固定 UniXNU `components.toml` 确实有一个可参考的 `QcomDwc3` 组件（rev `f5edd26d8c539a4faff2c6de151ba4a3c8796bde`，`function = Qualcomm DWC3 USB device and host controller for Apple's native stacks`）。已拉取源码到 `out/dev/aes-full/refs/QcomDwc3/`：其 README 说明在 sheng（SM8550）上 host 模式可使 USB 3 SSD 枚举并挂载到 macOS 27.3。但 `QcomDwc3.cpp` 硬编码了 SM8550 的 USB core/GCC/TCSR/QMP/SMMU 地址、SM8550 时钟/reset、PM8550B eUSB2 repeater 调参和 UCSI/charger GLINK 逻辑（源码顶部即写明 SM8550/sm8550.dtsi/phy-snps-eusb2.c 等硬件事实），不能原样用于 SC8280XP Q8B；需要按 Q8B Radxa DTS 的 USB0/USB1 DWC3 + QMP/HS PHY、供电、时钟、角色和 SMMU 重新适配后才有参考价值。

另外，完整 macOS 27.3 profile 的 77 个 prelink roots 已包含 USB 栈：`IOUSBHostFamily`、`AppleUSBXHCI`、`AppleUSBXDCI`、`AppleUSBDeviceMux`、`IOUSBDeviceFamily`、`IOUSBMassStorageDriver`、`AppleUSBHub`、`AppleUSBHostCompositeDevice`、`AppleHIDKeyboard` 等；因此 USB 路径的主要缺口是 Q8B 的 DWC3/xHCI 控制器与 PHY/时钟/电源/角色驱动和 DT，而不是 macOS 侧通用 USB/MassStorage kext。相反，77 个 roots 中没有任何 `IOPCIFamily`、`IONVMeFamily`、`UFS` 条目（当前 QEMU `software-service` 候选更是只含 11 个成员，连 USB 栈也未保留，因为该候选仅服务 md0/ignition/QEMU）。

### NVMe

- 硬件层有 M.2/NVMe connector 与 PCIe endpoint 设计；但需要确认具体板卡 SKU 是否焊接/安装了 NVMe 插槽与供电。
- 当前 XNU 层不可直接用：Q8B DTS 无 PCIe 控制器/PHY/供电/GPIO 节点，也没有 PCIe host bridge 驱动；候选集合无 IOPCIFamily/IONVMeFamily。
- 若要绕开 UFS，需先把 SC8280XP PCIe 控制器/PHY/时钟/电源域与 NVMe 的 DT/驱动接入 XNU，再让 IONVMeFamily 枚举并发布 IOMedia；这仍是从零 bring-up 存储控制器，但 NVMe 不使用 UFS ICE/时钟链，若 PCIe 控制器可复用标准驱动，可能比完整 UFS 栈简单。
- 结论：NVMe 可作为中长期替代路线，但不是现有内核直接插盘即可用的绕过。
- 固定 UniXNU 目前没有 Q8B/SC8280XP 的 PCIe host bridge 或 IONVMeFamily 集成方案；`components.toml` 中也没有 Q8B 可用的 NVMe/PCIe host 组件。因此 NVMe 路线需要新增驱动组件而不是仅配置现有组件。

## 建议顺序

1. 先确认板卡 SKU 的 UFS 与 NVMe 实际焊接/供电/连接器，以及实机是否能从 UFS 或 NVMe 启动 Linux（Radxa DTS 已表明 Linux 支持）。
2. 存储 bring-up 优先做 **只读扇区 + GPT/分区识别**：UFS 路线可参考 Linux `ufs-qcom` 和 Radxa DTS 的 clocks/PHY/供电/reset/ICE 配置，目标是 Q8B 自己的 IOBlockStorageDevice/IOMedia；NVMe 路线先做 PCIe 枚举与 PHY/电源。
3. 在 IOMedia 出现之前，不要继续把 owner manifest/cache 补丁当作可实机挂载的前提；owner 链的 `native_verified_block_*` 必须建立在真实块设备和可验证卷之上。
