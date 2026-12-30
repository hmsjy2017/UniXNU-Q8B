# gaokun3/macos 参考分析（2026-12-30）

- 仓库：https://github.com/gaokun3/macos （默认分支 `rework`；浅克隆于本地 `out/references/gaokun3-macos`，仅作参考，不进 Git）。
- 目标设备：Huawei MateBook E Go（`gaokun3`），SoC **SC8280XP** / Adreno 690 / WCN6855，macOS 27.3（`26C62`），基于 UniXNU + NativeMetal。
- 与 Q8B 的关系：Q8B = **Radxa Dragon Q8B**，SoC 同为 **SC8280XP**；Q8B `board.toml` 已使用 `soc_source = "sc8280xp"`，双方 XNU 源提交同为 `ac9718fb1af618d5ce8678d0dc6e8a58f252216f`（gaokun3 `board/gaokun3/unixnu.lock`）。gaokun3 已是 SC8280XP 上跑通的完整 macOS 27.3 移植（8 核、NVMe/APFS 四卷共享容器、A690 GPU、显示/旋转、触摸、键盘盖、Wi-Fi、USB、视频、音频），对 Q8B 实机与构建管线参考价值很高。

## 关键工程参考

1. **构建管线**：`tools/build_kernel.py` → `tools/_lib/device.py` → `tools/_lib/rebuild.py`。
   - 内核通过 `unixnu kernel -D <board> --out <cache> --kernelcache <decompressed kernelcache>` 构建（由 `unixnu` 内部完成 prelink/merge；不是 Q8B 现有 `unixnu build kernel --skip-prelink` 的两段式）。
   - `board/gaokun3/configs/gaokun3_macos_defconfig`：`CONFIG_XNU_KERNEL_CHAINED_FIXUPS=y`、`CONFIG_XNU_CRYPTO_BOOTSTRAP="source"`、`CONFIG_XNU_DT_PANIC_REGION=y`、`CONFIG_XNU_ARMVIRT_PLATFORM=n`、`CONFIG_XNU_NATIVE_AES=n`、`CONFIG_XNU_NATIVE_RAM_BLOCK=n`（可由 `device.py` 替换为 `y`）、`CONFIG_XNU_NATIVE_LEGACY_DISPLAY=y`、`CONFIG_XNU_NATIVE_ADRENO=n`、`CONFIG_XNU_EXTRA_LD_ARCHIVES="-Wl,-force_load,{tree}/build/gaokun3/libGaokunEntry.a ..."`。
   - `board/gaokun3/board.toml`：components = `ArmDTPlatform`, `ArmCpu`, `SoftwareAES`, `RamBlock`, `AppleKeyStoreState`, `GopFramebuffer`, `XnuPrelink`, `DarwinBoot`；`config_fragments = ["arch:configs/common.config","soc:configs/sc8280xp.config","os:configs/macos.config"]`；`patch_series` 含 `soc:patches/xnu/soc.series` 与 `device:patches/xnu/series`；archives 含 `build-gop-legacy-display-27.py`、`build-gaokun3.py`、`build-libpthread-kernel.py` 等。
2. **owner-root 内核配置**（`tools/_lib/device.py` 的 `configure()`，通过环境变量传入 `unixnu` 构建）：
   - `XNU_OWNER_ROOT_AUDIT=1`、`XNU_OWNER_ROOT_TRUST=1`、`XNU_OWNER_BOOT_MANIFEST=1`、`XNU_OWNER_CACHE_MOUNT=1`、`XNU_OWNER_CACHE_STARTUP=1`、`XNU_OWNER_DATA_MOUNT=1`、`XNU_OWNER_UNION_SYSTEMOS=1`；
   - `XNU_OWNER_ROOT_VOLUME_UUID=root["os_volume_uuid"]`、`XNU_OWNER_CACHE_VOLUME_UUID=root["systemos_volume_uuid"]`、`XNU_OWNER_APP_VOLUME_UUID=root["app_volume_uuid"]`、`XNU_OWNER_DATA_VOLUME_UUID=native_volumes.data_uuid()`；
   - `XNU_SOURCE_STORAGE=1`。Q8B 的 `q8b_root_defconfig` 草案缺少 APP 卷 UUID / `XNU_SOURCE_STORAGE`，且宿主/预链接模式与 gaokun3 不同，后续应对齐新版 UniXNU 后再定稿。
3. **共享 APFS 容器**：`tools/make_shared_apfs.py` + `tools/SHARED_APFS.md`（macOS、无需 sudo）：
   - 从 IPSW 解包并 AEA 解密（OS/SystemOS/AppOS/trustcaches/kernelcache）；
   - 用 `/System/Library/Templates/Data` 创建 Data 卷（跳过 Setup Assistant、创建 UID 501 管理员账号、键盘预设），并用 `fsck_apfs -n` 验证；
   - 克隆 OS 到 `Shared.raw` 并扩容，`apfs-add-volumes.py` 将 Data（role D）与 System role S 成组；
   - `diskutil` + `apfs_invert` 添加并倒置 AppOS/SystemOS，排空 APFS reaper；
   - `fsck_apfs -n`、`apfs_checkseal`、`tools/_lib/shared_apfs.py` 验证；输出 `.build/<build>/Shared.raw` 与 `layout.json`（os/data/app/systemos/container UUID、bytes、store_guid）。
4. **启动期挂载**：
   - `board/gaokun3/storage/apfs_boot_util.c`：GK3Mount shim（替代 Apple `apfs_boot_util`），检查 `/System/Volumes/Data` 为可写 APFS，且 `/private`、`/System/Volumes/VM`、`/System/Volumes/Hardware`、`/System/Volumes/Preboot/Cryptexes/OS/System` 存在；可选键盘预设。
   - `board/gaokun3/patches/xnu/shared-apfs-firmlinks.patch`（允许已存在且指向同一 Data 目录的 firmlink）与 `shared-apfs-bootshim.patch`。
   - `board/gaokun3/native/GaokunData.cpp`：实现 `native_ram_block_volume_seed` hook，按 UUID 在 NVMe provider 的 IOMedia 中找到 Data 卷并绑定给 RamBlock。
5. **存储驱动**：`board/gaokun3/native/GaokunNvme.cpp`（73 KB NVMe 块设备）、`GaokunUsbStore.h`、`GaokunBootMedia.cpp`、`GaokunNvmeBlock/Gpt/Smmu`；Q8B 需先确认板卡存储接口（NVMe/UFS/USB）再决定复用程度。
6. **板级 XNU 补丁**（`board/gaokun3/patches/xnu/`，40+ 项）：`native-16k.patch`、`boot-media.patch`、`shared-apfs-*.patch`、`cpu8.patch`、`native-isa.patch`、`pmap-slice.patch`、`platform-serial-string.patch`、`dev-no-assertions.patch` 等。
7. **pins**：`pins/sources.lock.toml` 固定 `UniXNU/UniXNU` `733ec93c4b6e41e9b08eef71c7062a9f4758418f`（比 Q8B 当前 pin `32f40716…` 新），并引用 `UniXNU-sheng`、`UniXNU-pipa`、`DevEslam1/UniXNU-pipa-macos27`、`Gaokun3-UniXNU`、`onepluspad-2pro-macos`、`Ath12kWifi`、`QcomIris` 等。`make fetch` 可按 pin 拉取。

## 对 Q8B 的启示（待办）

- **A. 对齐更新的 UniXNU 管线**：评估将 Q8B 的 pin 从 `32f40716` 升级到 `733ec93c` 族，采用 `unixnu kernel --kernelcache` + `CONFIG_XNU_KERNEL_CHAINED_FIXUPS=y` + `CRYPTO_BOOTSTRAP="source"`，并把 `OWNER_*`（含 APP 卷 UUID）与 `XNU_SOURCE_STORAGE=1` 纳入 `q8b_root_defconfig`；QEMU 的 VerifiedRoot probe / 自研 driver archive 可作为 QEMU 变体保留（gaokun3 不使用 VerifiedRoot，走的是 shared APFS + GK3Mount 路线）。
- **B. 生成真实 Data/共享容器**：在 macOS 上参考 `make_shared_apfs.py` 为 Q8B 构建带 `/System/Library/Templates/Data` 的 Data 卷/四卷容器（当前 QEMU 用的 `owner-data-q8b.raw` 只是 mkapfs 空卷）；需要可用的 OS 镜像/IPSW 输入。
- **C. 复用 SC8280XP 驱动与补丁**：评估 `GaokunNvme`、`GaokunUsbStore`、`apfs_boot_util` shim、`shared-apfs-*` 补丁在 Radxa Dragon Q8B 上的适配（同 SoC；存储介质/DT 需确认）。
- **D. 继续 QEMU owner-root 路线**：本轮 CI 已成功产出 `libVirtioMmioBlock.a` 与 `libRamBlock.a`（见 `Q8B-qemu-root-route.md`），下一步按 gaokun3 的配置经验修正 Q8B root 配置/链接并启动 QEMU。

> 说明：以上均为公开参考源码的工程分析；不将 gaokun3 的签名、设备身份、固件或镜像作为 Q8B 的输入或可信产物。
