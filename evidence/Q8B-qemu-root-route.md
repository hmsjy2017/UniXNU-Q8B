# Q8B QEMU root route（参考 UniXNU-qemu / UniXNU-sheng）

目标：用现有项目已经跑通的 QEMU owner-root + VirtIO block 路线，替代当前在
`full1700d.apfs` 单卷 BaseSystem 镜像上依赖 `apfs_boot_util` 发现 APFS 卷组的做法。

## 参考项目

- `out/references/UniXNU-qemu`：
  - `configs/qemu_root_defconfig`：`CONFIG_XNU_NATIVE_VIRTIO_BLOCK`、`CONFIG_XNU_VERIFIED_ROOT_PROBE`、
    `CONFIG_XNU_OWNER_ROOT_AUDIT/TRUST`、`CONFIG_XNU_OWNER_CACHE_MOUNT/STARTUP`、
    `CONFIG_XNU_OWNER_BOOT_MANIFEST`、`CONFIG_XNU_OWNER_UNION_SYSTEMOS`、
    `CONFIG_XNU_NATIVE_RAM_BLOCK`、`CONFIG_XNU_OWNER_DATA_MOUNT`、`CONFIG_XNU_NATIVE_LEGACY_DISPLAY`。
  - `scripts/build-os-root.py`：从 IPSW 提取 OS/SystemOS 镜像 → owner key → 逐块签名/校验策略 →
    VerifiedRoot archive → VirtioMmioBlock/RamBlock（verified 模式）→ Data seed → payload。
  - `scripts/make-qemu-adt.py`、`scripts/run-qemu.py`：QEMU virt 的 device tree、VirtIO MMIO 窗口、
    ESP/UEFI 启动与显示。
  - 内核在 launchd 前自己挂载 owner-verified 的 OS 根卷、SystemOS union 和 Data seed，
    不依赖 `apfs_boot_util` 去找 APFS 卷组。
- `out/references/UniXNU-sheng`：
  - `configs/sheng_macos_defconfig`：macOS 27.3 同版 owner root / cache / SystemOS / Data 配置。
  - `scripts/policies/macos-27.3-26C5035r/{OS,SystemOS,App}`：同版策略头、trusted-key、verification.json。
  - `scripts/prepare-macos-install.py`、`restore-macos-images.py`、`make-nosetup-seed27.py`：
    macOS 27.3 Data seed / 镜像恢复流程。

## 本地已具备的材料

- macOS 27.3 26C5035r IPSW 原始镜像（`out/v09/beta4/ipsw/26C5035r/`）：
  - `141-22233-021.dmg.aea`（OS，约 10.88 GB）
  - `141-22145-021.dmg.aea`（Cryptex1,SystemOS，约 2.37 GB）
  - `022-22253-021.dmg.aea`（BaseSystem，约 1.25 GB）
  - `141-22079-021.dmg`（RestoreRamDisk，约 368 MB）
  - `141-22106-021.dmg`（App cryptex，约 52 MB）
- sheng 的 macOS 27.3 策略验证信息：
  - OS：`image_bytes=14493417472`、`blocks_verified=3538432`、`image_sha256=40d8282e...`、
    `volume_uuid=84581E99-85BE-4957-AC53-2947E887B3E4`
  - SystemOS：`image_bytes=2917138432`、`blocks_verified=712192`、`image_sha256=14330ed9...`、
    `volume_uuid=6678E466-2F88-4C56-9408-DC7361BAA0BA`
  - 注意：`84581E99-85BE-4957-AC53-2947E887B3E4` 正是当前 Q8B QEMU ADT `/chosen/boot-uuid` 的值。

## 计划步骤

1. 在 macOS 主机/CI 上把 `.dmg.aea` 的 OS/SystemOS 解密并导出为 raw APFS 镜像
   （对应 `UniXNU-qemu/scripts/extract-target-volume.py`；Windows 本机无 `hdiutil`/AEA 工具）。
2. 生成 Q8B 自己的 owner key pair，并用 `VerifiedRoot` 的 host verifier 对 OS/SystemOS 镜像
   逐块签名/校验，生成 `verified-root-os` / `verified-root-systemos` 策略与
   `libVerifiedRootProbe.a`（参考 `build-owner-os-policy.py`、`build-owner-systemos-policy.py`）。
3. 构建 `VirtioMmioBlock`（verified 模式）与 `NativeRamBlock` archive，并准备 1 GiB Data seed；
   在 `q8b_root_defconfig` 中设置 `CONFIG_XNU_OWNER_DATA_VOLUME_UUID`。
4. 为 Q8B QEMU ADT/启动命令加入 VirtIO MMIO 窗口（参考 `make-qemu-adt.py` / `run-qemu.py`），
   或使用 UEFI ESP 启动 OS/SystemOS 两块只读盘。
5. 启动后验证：OS/SystemOS owner 校验、SystemOS union 挂载、Data 挂载、launchd main 与服务进程。

## 当前结论

- 之前 `full1700d.apfs` + `apfs_boot_util` 的阻塞（等待 `AppleAPFSRecovery` 节点，因单卷
  `Q8BBase` 的 `apfs_role=0`、缺 VM/Preboot/Data/Recovery 卷）是“单卷 BaseSystem 镜像走
  真实挂载链”的路径限制。
- 参考 UniXNU-qemu 的成功路线，应优先做 owner-root + VirtIO OS/SystemOS + RamBlock Data 的
  QEMU 启动，而不是继续在单卷 BaseSystem 上补 `apfs_boot_util` 的卷组。
