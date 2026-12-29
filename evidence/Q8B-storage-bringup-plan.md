# Q8B 存储 bring-up 技术基线（2026-12-30）

本文件记录从最新 Q8B Linux DTS v4（`out/dev/aes-full/sc8280xp-radxa-dragon-q8b-v4.dts.patch.txt`，linux-kernel 2026-10-29 `[PATCH v4 3/4]`）和 mainline SC8280XP DTSI（`out/dev/aes-full/sc8280xp.dtsi`）提取的 Q8B 存储控制器事实，供 Q8B XNU UFS/USB/NVMe 驱动移植使用。当前这些节点尚未进入 `dts/q8b.dts`，也尚无对应 XNU 驱动。

## 已确认可用的控制器（Linux 参考）

### UFS（原生路线）

- `&ufs_mem_hc` 兼容 `qcom,sc8280xp-ufshc`：MMIO `0x01d84000` 长度 `0x3000`；GIC_SPI 265；PHY `&ufs_mem_phy`；2 lanes/direction；reset `<&gcc GCC_UFS_PHY_BCR>`；power-domain `UFS_PHY_GDSC`；SMMU stream `&apps_smmu 0xe0 0x0`。
- UFS 时钟：`GCC_UFS_PHY_AXI_CLK`、`GCC_AGGRE_UFS_PHY_AXI_CLK`、`GCC_UFS_PHY_AHB_CLK`、`GCC_UFS_PHY_UNIPRO_CORE_CLK`、`GCC_UFS_REF_CLKREF_CLK`、`GCC_UFS_PHY_TX_SYMBOL_0_CLK`、`GCC_UFS_PHY_RX_SYMBOL_0_CLK`、`GCC_UFS_PHY_RX_SYMBOL_1_CLK`。
- `&ufs_mem_phy` 兼容 `qcom,sc8280xp-qmp-ufs-phy`：MMIO `0x01d87000` 长度 `0x1000`；时钟 `RPMH_CXO_CLK`/`GCC_UFS_PHY_PHY_AUX_CLK`/`GCC_UFS_CARD_CLKREF_CLK`；power-domain `UFS_PHY_GDSC`。
- Radxa Q8B v4 板级：UFS reset GPIO TLMM 228；`vcc-supply=<&vcc_ufs>`、`vccq-supply=<&vreg_l3d>`；PHY `vdda-phy-supply=<&vreg_l6b>`、`vdda-pll-supply=<&vreg_l3b>`；UFS/microSD 均在板级启用。
- 结论：UFS 控制器、PHY、reset、供电、时钟和 SMMU stream 均有 Linux 参考；但 Q8B XNU 的 `CONFIG_XNU_NATIVE_UFS=n`、无 Q8B UFS 驱动，现有 UniXNU `ShengUfs` 硬编码 SM8550（GCC `0x100000`、UFS `0x1d84000`、SMMU `0x15000000` 等地址/时钟名与 SM8550 专用逻辑），需要做 SC8280XP 专用驱动，不能仅打开开关。

### USB（参考组件 QcomDwc3）

- `usb_0` DWC3 wrapper `0x0a6f8800` 长度 `0x400`；核心 `usb_0_dwc3` `0x0a600000` 长度 `0xcd00`，GIC_SPI 803；wrapper 中断 GIC_SPI 804/805 等；SMMU `&apps_smmu 0x820 0x0`。
- USB0 时钟：`GCC_CFG_NOC_USB3_PRIM_AXI_CLK`、`GCC_USB30_PRIM_MASTER_CLK`、`GCC_AGGRE_USB3_PRIM_AXI_CLK`、`GCC_USB30_PRIM_SLEEP_CLK`、`GCC_USB30_PRIM_MOCK_UTMI_CLK`、`GCC_AGGRE_USB_NOC_AXI_CLK`、`GCC_AGGRE_USB_NOC_NORTH_AXI_CLK`、`GCC_AGGRE_USB_NOC_SOUTH_AXI_CLK`、`GCC_SYS_NOC_USB_AXI_CLK`；assigned clock rate mock UTMI 19.2 MHz、master 200 MHz。
- `usb_0_hsphy` `0x088e5000`；`usb_0_qmpphy` `0x088eb000`；Radxa v4 把 USB0/USB1 的 DWC3 设为 `dr_mode = "host"`，并配置相应供电；`usb_2` 还连接 USB hub。
- 固定 UniXNU 的 `QcomDwc3`（已拉取到 `out/dev/aes-full/refs/QcomDwc3/`）已展示在 macOS/iPadOS 上用 AppleUSBXHCI/AppleUSBXDCI 实例化 DWC3 host/device 的可行架构，但源码硬编码 SM8550 GCC/TCSR/PHY/UCSI/PM8550B 细节，需要在 Q8B 上按 SC8280XP 地址、PHY 和供电重新实现。
- 完整 macOS profile 的 77 个 prelink roots 已包含 `IOUSBHostFamily`、`AppleUSBXHCI`、`IOUSBMassStorageDriver`、`IOUSBDeviceFamily` 等 USB 栈；QEMU `software-service` 候选只有 11 个成员，不含这些 roots。

### PCIe / NVMe

- `pcie2a`（M-key Gen3 x4）：MMIO `0x01c20000`（parf）、`0x3c000000`（dbi）等；中断 GIC_SPI 86/523/524/525；时钟 `GCC_PCIE_2A_AUX_CLK`、`GCC_PCIE_2A_CFG_AHB_CLK`、`GCC_PCIE_2A_MSTR_AXI_CLK`、`GCC_PCIE_2A_SLV_AXI_CLK`、`GCC_PCIE_2A_SLV_Q2A_AXI_CLK`、`GCC_DDRSS_PCIE_SF_TBU_CLK`、`GCC_AGGRE_NOC_PCIE_4_AXI_CLK`、`GCC_AGGRE_NOC_PCIE_SOUTH_SF_AXI_CLK`；reset `GCC_PCIE_2A_BCR`；power-domain `PCIE_2A_GDSC`；PHY `0x01c24000`/`0x01c26000`。Radxa v4：reset GPIO 143、wake GPIO 145，供电 `vreg_l6d`/`vreg_l4d`。
- `pcie3b`（M-key Gen3 x2）：reset GPIO 153/wake 149，NVMe connector `nvme2_pcie_ep`；`pcie3a`（Gen3 x2）接 QPS615 PCIe switch，另有 `pcie4` E-key WiFi。
- 当前 macOS profile 的 77 roots 没有 `IOPCIFamily`/`IONVMeFamily`；固定 UniXNU `components.toml` 无 Q8B PCIe host bridge 组件。NVMe 路线需要同时移植 PCIe host bridge/PHY/时钟/电源/GPIO + 加入 IOPCIFamily/IONVMeFamily，并验证 Q8B M.2 插槽供电与设备存在。

## 分阶段落地顺序

1. **DT/寄存器表**：把上述控制器节点、供电/reset/时钟/中断/SMMU 信息落入 Q8B XNU 的 DT/ADT 生成或驱动硬编码表；先不改默认启动路径，放独立 bring-up 配置。
2. **只读寄存器探针**：在受控 Q8B 实机任务中先验证 GCC 时钟/power-domain、UFS HC 或 USB0 wrapper 的只读版本寄存器、PHY 上电/reset 时序；每一步保存实板屏幕/串口日志。
3. **最小块设备**：实现只读 sector 0/GPT 读取，经 `IOBlockStorageDevice` 注册 `IOMedia`，确认 `diskXsY` 和 BSD 设备号；再进行 APFS 探测与 owner 卷挂载。
4. **USB 备选**：可先以 USB0 host（DWC3 + HS/QMP PHY）作为实机调试入口，验证枚举 USB SSD 与 `IOUSBMassStorageDriver`；若 UFS 时序阻塞，作为中长期替代，但需额外适配供电/PHY/UCSI。

## 仍未解决

- Q8B XNU 当前没有上述任一控制器驱动；`software-service` QEMU 候选不含 USB/PCIe/NVMe/UFS 驱动。
- 需要实机确认：Q8B 板卡具体 SKU 的 UFS 芯片型号/容量、M.2 NVMe 插槽是否焊接/带卡、USB0/USB1 端口接线、可用供电/UART 日志条件。
- 在真实 IOMedia 可用之前，owner manifest/cache 卷链无法在实机完成真实挂载。
