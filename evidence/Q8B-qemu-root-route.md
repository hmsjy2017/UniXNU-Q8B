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

## Owner 策略产物（2026-12-30，WSL 生成并核验）

- owner key：`out/dev/aes-full/verified-root-host-q8b/keys/owner.pem` + `owner-public.pem`
  （RSA-3072，仅本地/不进 git）。
- `out/dev/aes-full/verified-root-os-q8b/`：
  - `manifest.bin` 113,230,368 字节（160 header + 384 RSA 签名 + 3,538,432×32 块哈希表）
  - `trusted-key.bin` 395 字节，sha256 `32ab4d565ff922e13a6b7ccd868fc99ca1a23bf3f8053308cfff11ebfdafeb4b`
  - `image_sha256=40d8282eb8650da9b4d7437a981764c48d47ee4bdc5b8b362248f25ecbce0e70`、
    `volume_uuid=84581E99-85BE-4957-AC53-2947E887B3E4`、`hash_table_sha256=f10b77a0b2f0475c296a66c69ec3c1d26598dbca3e6b09751a0b1cc31af533b0`
  - 逐块重算 3,538,432 个 4 KiB 块哈希与 `hashes.bin` 全部一致；`signature_verified_by_openssl: true`；已写 `verification.json` 与 `original-samples.bin`。
- `out/dev/aes-full/verified-root-systemos-q8b/`：
  - `manifest.bin` 22,790,688 字节（544 + 712,192×32）
  - 同 anchor `32ab4d56...`，`image_sha256=14330ed990fe7022114b10718f4defe3049d49b6e5d52fd3ac71a487541cd1f3`、
    `volume_uuid=6678E466-2F88-4C56-9408-DC7361BAA0BA`、`hash_table_sha256=48402d8eccea26cd5e226830f97a08fe3c1d8d2265bdd38977c39b761a79d608`
  - 712,192 块哈希全部一致。
- 真实 C host verifier 已运行（2026-12-30）：在 WSL 安装 libssl-dev 3.5.10，用 `clang -std=c11 -Wall -Wextra -Werror -shared -fPIC -I include src/verified_root.c tests/openssl_provider.c -lcrypto` 编译出 `out/dev/aes-full/verified-root-host.so`（x86-64 Linux 主机库），再用 pinned VerifiedRoot `tools/verify_image.py` 对两份原始镜像逐块调用 C `vr_host_block`：
  - OS：`PASS: real RSA signature and all 3538432 original blocks verified by C; host only`（约 3m58s）
  - SystemOS：`PASS: real RSA signature and all 712192 original blocks verified by C; host only`（约 39.6s）
  - 两个策略目录的 `verification.json` 已合并 C 报告（`real_c_signature_and_block_verification: true`、`host_only: true`、`boot_root_authenticated: false`、`qemu_tested: false`、`hardware_tested: false`），另保留 `verification.c.json` 原始输出；`scripts/q8b_build_verified_root_probe.py` 现在也要求该标志为 true。
  - 说明：这是 Linux 主机上的真实 C 签名+块校验，不等同于 arm64e XNU 内核内探针或实机启动认证。

### probe 脚本 macOS 构建细节修正

- 对齐上游 `build-os-root.py`：编译前创建 `build/xnu/ios-obj/EXPORT_HDRS/libsa`（kernel build 只在 `build/xnu/obj` 下生成，bsd 编译记录引用 `ios-obj` 下的路径，`-Werror` 下缺目录会失败）。
- 目标 triple 改为从 `bsd_init.o.json` 的 `-target` 参数提取（`kernel_target.py` 在未导出 `UNIXNU_IOS_VERSION` 时默认 `arm64-apple-ios17.0`，对 Q8B 的 iOS 27.0 / arm64e 不合适），仅在提取不到时回退到 `Q8B_TARGET_TRIPLE` / `arm64e-apple-ios27.0`。

## CI 构建里程碑：macOS 上产出 `libVerifiedRootProbe.a`（2026-12-30）

- owner 策略打包为 prerelease `q8b-owner-policies-26C5035r`（`verified-root-os-q8b.tar` 113 MB、`verified-root-systemos-q8b.tar` 22.8 MB），仅含公钥 anchor、签名 manifest、采样块与校验报告，不含私钥。
- `q8b.yml` 新增手动输入 `root_probe`（需配合 `mode=kernel`）：编译 `q8b_macos_defconfig` host 树 → `gh release download` 策略 tar 并解包到 `out/dev/aes-full` → 运行 `scripts/q8b_build_verified_root_probe.py` → 上传 `Q8B-VerifiedRootProbe` artifact。
- 调试过程中在真实 macOS 26.6 / Xcode 26.6 环境发现并修复两处适配问题：
  1. `bsd_init.o.json` 的 `-I` 含 Xcode 26.6 SDK 中不存在的 `usr/local/include/iBoot` 与 `Kernel.framework/.../AppleFeatures`，在 `-Werror` 下触发 `-Wmissing-include-dirs`；probe 编译追加 `-Wno-missing-include-dirs`（提交 `95bb328`）。
  2. macOS 27.3 XNU 的 `osfmk/vm/vm_kern.h` 只在 `!XNU_KERNEL_PRIVATE` 时声明 3 参数 `kmem_alloc`；5 参数 `kmem_alloc(..., KMA_KOBJECT | KMA_DATA, VM_KERN_MEMORY_SECURITY)` 与 `KMA_*` 已移到 `osfmk/vm/vm_kern_xnu.h`（`#ifdef XNU_KERNEL_PRIVATE`）。`verified-root-probe.c` 编译时追加 `-include vm/vm_kern_xnu.h`（提交 `85b1268`）。
- **run `52693451053`（head `85b1268`，`mode=kernel` + `root_probe=true`）success**：
  - `Compile and link native XNU`、`Download Q8B owner policies for the VerifiedRoot probe`、`Build Q8B VerifiedRoot probe archive` 全部通过；
  - 日志确认输出 `device/out/q8b-root/verified-root-os-xnu-bundle/libVerifiedRootProbe.a`；
  - artifacts：`Q8B-VerifiedRootProbe`（id 18217695261，262,056,592 字节 zip）、`Q8B-root-probe-logs`（id 18217770126，262,057,894 字节），保留 5 天；
  - 归档体积大是因为 `inputs.o` 通过 `.incbin` 嵌入了 113 MB OS manifest + 22.8 MB SystemOS manifest。
- 注：本地 `gh run download` 262 MB artifact 长时间无进展已取消；artifact 在 Actions 端可复用，下一步 root 构建可直接在同一 CI job 内产生并消费该归档，无需本地下载。
- 下一步：在 host 树上构建 `VirtioMmioBlock` verified bundle（含 original storage bindings）与 `RamBlock` archive → 用 `q8b_root_defconfig` 链接 root 内核 → QEMU ADT/命令加两块只读 VirtIO block（OS/SystemOS）与 Data seed → 启动验证 owner 校验、SystemOS union、Data 挂载与 launchd 服务。

## CI 里程碑：root 块设备驱动归档（2026-12-30，run 52700580678）

- `q8b.yml` 新增 `root_drivers` 输入；新脚本 `scripts/q8b_build_root_drivers.py` 在 host 树（`out/host/q8b/macos-27.3-26C5035r/q8b_macos/tree`）编译：
  - `NativeVirtioBlock`（verified multi-policy bundle）：`NativeVirtioBlock.cpp:406` 调用 `vm_map_protect`。macOS 27.3 XNU 的声明在 kernel-private 的 `vm_map_internal.h`（`MACH_KERNEL_PRIVATE`）且参数顺序改为 `(map, start, end, set_max, new_prot)`（上游为 `(map, start, end, new_prot, set_max)`）。因此新增 Q8B 适配副本 `ci/Q8BNativeVirtioBlock.cpp`（仅此一处调整），并生成 C++ prelude：包含 `<vm/vm_kern_xnu.h>`（KMA/KMA 5 参数 `kmem_alloc`）与 `<mach/vm_prot.h>`，以 `extern "C"` 只声明 `vm_map_protect(vm_map_t, vm_map_offset_t, vm_map_offset_t, boolean_t, vm_prot_t)`；不能预包含 `vm/vm_map.h`（其 `vm/vm_protos.h` 与 IOKit 的 `thread.h` 在 C++ 下 linkage 冲突），也不能把整个内核头文件包进 `extern "C"`（`kern/startup.h` 模板会报 "templates must have C++ linkage"）。
  - `NativeRamBlock`：继续用 sheng 的 IOStorageFamily 头文件、`TARGET_OS_OSX=1` 与 `ci/Q8BRamBlockBindings.S`/`Q8BRamBlockStubs.S`。
- 结果（run `52700580678`，head `693d516`，`mode=kernel` + `root_drivers=true`，**success**）：
  - `NativeVirtioBlock`：376 个 undefined，其中 39 个 `IOBlockStorageDevice` 导入，全部被现有 60 个 mac17j 绑定覆盖（`missing_storage_bindings: []`）→ `libVirtioMmioBlock.a`。
  - `NativeRamBlock`：398 个 undefined，其中 43 个 `IOBlockStorageDevice` 导入，全部覆盖 → `libRamBlock.a`。
  - artifacts：`Q8B-root-drivers` id 18220715340（491,022 字节 zip）、`Q8B-root-driver-logs` id 18220237536（492,119 字节）；本地保留副本在 `out/q8b-root/ci-52700580678/`。
- 相关提交：`e96ac7b`（脚本+CI）、`e4b8604`（首次 `vm_map_internal.h` 尝试）、`3d341b5`（适配副本+prelude）、`f3a5335`、`693d516`（prelude 修正，成功 run）。
- 下一步：用 `q8b_root_defconfig` 或按 gaokun3 新管线（见 `Q8B-gaokun3-reference.md`）链接 root 内核，并加入 QEMU VirtIO MMIO 设备。

## CI 里程碑：q8b_root_defconfig prelink 输入构建成功（2026-12-30，run 52704541698）

- `configs/q8b_root_defconfig` 已从 host 草案改为 **prelink 输入** 配置：`KERNEL_CHAINED_FIXUPS=y`、`CRYPTO_BOOTSTRAP="prelinked"`、`TRUST_CACHE_RUNTIME=y`、`VERIFIED_ROOT_PROBE=y`、`OWNER_ROOT_AUDIT/ROOT_TRUST/CACHE_MOUNT/CACHE_STARTUP/BOOT_MANIFEST/UNION_SYSTEMOS=y`；首个候选暂不启用 `OWNER_DATA_MOUNT`/`NATIVE_RAM_BLOCK` 与 display（Data seed 接入后再开）。
- 新增 `scripts/q8b_build_root_input.py`（`q8b.yml` 新增 `root_build` 输入，需与 `mode=kernel`、`root_probe=true`、`root_drivers=true` 同用）：
  1. 用 host 树 recipe 编译 `Q8BSoftwareAES.cpp`（`-I variants['software']`）、编译并 `audit()` `NativeAES.o`，用 `llvm-objcopy` 去掉 `__DATA,__mod_init_func` 生成 `late.o`，再用 `q8b_aes_link.adapters()` 生成/编译 `methods.o`、`addresses.o`；编译 `ci/Q8BRamBlockStubs.S`（新增 `_native_ufs_block_authenticates` 返回 -1，供 NativeVirtioBlock 弱引用解析）。
  2. `unixnu defconfig q8b_root_defconfig` → `unixnu build kernel --skip-prelink --out out/root-prelink-host`，环境：`XNU_EXTRA_CFLAGS=默认flags -DQ8B_SOFTWARE_AES=1 -DXNU_NATIVE_VIRTIO_BLOCK=1`；`XNU_EXTRA_LD_ARCHIVES="-Wl,-force_load,<libVirtioMmioBlock.a> Q8BSoftwareAES.o late.o methods.o addresses.o Q8BRamBlockStubs.o"`；`XNU_VERIFIED_ROOT_ARCHIVE=<libVerifiedRootProbe.a>`；`XNU_SOURCE_STORAGE=1`（仅用于满足 pinned build-xnu 的 OWNER_ROOT_TRUST 门控；补丁中无 `XNU_SOURCE_STORAGE` 编译宏，实际存储为 NativeVirtioBlock 的 verified 读取）；`XNU_NATIVE_AES=0`、`XNU_NATIVE_VIRTIO_BLOCK=0`、`XNU_NATIVE_RAM_BLOCK=0`。
  - 为何如此：pinned `build-xnu-4k-baseline.sh` 规定 `XNU_NATIVE_VIRTIO_BLOCK=1` 需要 `XNU_NATIVE_AES=1`，但 Q8B 用 Q8BSoftwareAES（`install_provider` 要求 `lookup("NativeAES") == null`，若开启 generic NativeAES personality 会冲突），因此 NativeVirtioBlock personality 通过 `XNU_EXTRA_CFLAGS` 的 `-DXNU_NATIVE_VIRTIO_BLOCK=1` 注入（`native-aes-personality.patch` 在 KernelConfigTables.cpo 中生成 `IOClass=NativeVirtioBlock`）。
  3. 修改 `scripts/prelink.py::export(output, variant, work=None)` 支持传入新 work 目录；调用 `export(out/input-root, {variant:'software', source_sha256: PREPARED, object_sha256}, work=ROOT_WORK)`。
- 调试：run `52703127877`（head `c23dcda`）最终链接只缺 `_native_ufs_block_authenticates`（NativeVirtioBlock 弱引用在 arm64e authenticated pointer 下仍需定义）；提交 `8ccf323` 加桩后 **run `52704541698`（head `8ccf323`）success**。
- 产物：
  - `Q8B-root-input` artifact id 18221293153，139,015,311 字节 zip；
  - 日志：`Q8B-root-build-logs` id 18222401045；`root-build.log` 显示 `native.noctf` sha256 `f0b3964f64bce4eb409c161f12537332ae31595747dd23ba09e99f5f71148bdd`，`provider={variant:'software', source_sha256:'7bf55cb0d8913a83941b05ea776defe5eb194cb1c29be805fbc7e3d2c8755479', object_sha256:'0f9e4d9baf678d9544c076d46f7a92df79c6fb53fefd5c7dd1c395b8ab3a103c'}`，revision `8ccf323...`；
  - 本地保留 `out/q8b-root/ci-52704541698/root-build.log`。
- 相关提交：`c23dcda`（root 配置/脚本/CI）、`8ccf323`（stub 修复，成功 run）。
- 下一步：下载 `Q8B-root-input`，用 `scripts/prelink.py assemble <input.zip> --cache <mac17j kernelcache> --kit <XnuPrelink> --provider software --image4-service --output <新目录>` 生成最终 collection；再在 Q8B QEMU 命令/ADT 中加入两块只读 VirtIO block（OS/SystemOS）并启动验证 owner root/SystemOS union/launchd。

### 本地组装前置与 QEMU 接线调查（2026-12-30）

- 本地已核验 `scripts/prelink.py check` 通过：mac17j kernelcache `D:\GitHub\UniXNU-Q8B\out\v07\ipsw\26C5035r\kernelcache.decompressed` sha256 `d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9`；kit `D:\GitHub\UniXNU-Q8B\out\XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30`；运行 `prelink.py` 需设置 `UNIXNU=D:\GitHub\UniXNU-Q8B\out\UniXNU`（默认 `ROOT.parent/UniXNU` 在本机不存在）与 `PYTHONPATH=D:\GitHub\UniXNU-Q8B\out\tools;D:\GitHub\UniXNU-Q8B\out\dev\inspect-lib`。
- `Q8B-root-input` artifact 本地下载通过 GitHub API artifact zip 直连（约 60 KB/s），后台 job `pwsh-afb91a8609b14854` 续传中（`out/q8b-root/Q8B-root-input.zip`）。
- QEMU 接线调查：
  - Q8B 现有 QEMU 探针 `tests/qemu_system.py` 通过 `tests/qemu_md0.vm_command()`（`qemu-system-aarch64 -machine virt,gic-version=3 -cpu max,cntfrq=19200000 -icount shift=0,align=off,sleep=off -accel tcg -m 4160 -nodefaults ...`）和 `qemu_md0.prepare()` 构造 `start.bin`/`img`（`img` 含 kernel 段、boot_args、ADT blob、md0 disk、trustcache）；ADT 取自 `out/strict/usb/EFI/UniXNU/Payloads/kernel.macho.adt`（13,604 字节，当前 **无任何 virtio 节点**，`virtio_count=0`）。
  - 要测试 owner-root 候选，需要：①由 `Q8B-root-input` 组装含 `NativeVirtioBlock`（verified bundle）与 VerifiedRoot probe 的最终 collection；②生成带 `virtio_mmio` platform device 节点的 ADT（参考 `out/references/UniXNU-qemu/scripts/make-qemu-adt.py --virtio-mmio-fdt ...` 与 `UniXNU/scripts/qemu-entry/make-dt.py`）；③QEMU 命令追加两份只读 VirtIO block 设备（`-global virtio-mmio.force-legacy=false`、`-drive if=none,id=os,file=<OS raw>,readonly=on,format=raw -device virtio-blk-device,drive=os`，SystemOS 同理），并保证 MMIO 地址窗口与 ADT 中节点一致。

## 组装布局问题与 GitHub Actions 计费阻塞（2026-12-30，round 63）

### 加速下载与本地组装

- 按用户提示使用 `https://proxy.picx.top/<absolute-url>` 代理：先本地用 GitHub token 取 artifact 的签名重定向（Azure blob SAS URL，不把 token 发给代理），再经代理下载 `Q8B-root-input`（139,015,311 字节）约 35 秒完成（~4 MB/s）。artifact zip 根即 `input.json` + `native.noctf`；`native.noctf` sha256 `f0b3964f...` 与 CI 日志一致，本地解压到 `out/q8b-root/input-root-52704541698/`。
- 本地用 `scripts/prelink.py assemble out/q8b-root/Q8B-root-input-proxy.zip --cache <mac17j kernelcache> --kit <XnuPrelink-0ac4483f...> --provider software --image4-service --md0-probe --output out/root-candidate/52704541698/root-owner`（需 `UNIXNU=D:\GitHub\UniXNU-Q8B\out\UniXNU`、`PYTHONPATH=D:\GitHub\UniXNU-Q8B\out\tools;D:\GitHub\UniXNU-Q8B\out\dev\inspect-lib`；并把构建提交 `8ccf323...` 加入 `KNOWN_PROVIDER_REVISIONS`）。
- 组装在 XnuPrelink 布局阶段失败：
  `ValueError: Native __DATA_CONST (0xfffffff007dc4000..0xfffffff0100d4000) overlaps a retained segment`
  用 XnuPrelink `Layout` 实测：root `__DATA_CONST` 仅 `0xd08000`（约 13 MB），首个 retained kext 段在 `0xfffffe000804ee70`（距 const 起点仅 ~2.6 MB）；而 run 52704541698 的 native 输入把 OS/SystemOS 两份 manifest（`__DATA_CONST,__const` 0x82a5b28 = 136.99 MB）全放在 native `__DATA_CONST`（0x8310000），必然重叠。旧 native 输入 `__DATA_CONST` 去掉 manifest 部分后约 0x6a4d8，本可通过。

### 布局修复演进

1. 提交 `7615a45`：把 manifest 放到 `__TEXT,__vroot`，试图让 XnuPrelink `place_text_split()` 把它移到 `__NATIVE_RODATA` 根段。CI run `52707991531` 在 kernel 链接阶段失败：`ld: Found illegal text-relocations`（`__const` 指针表/重定位在 `__TEXT` 中非法）。
2. 提交 `1bbd4ba`：raw blobs 放 `__TEXT,__vroot`，指针/长度表放 `__DATA_CONST,__const`（本地用 WSL clang 19 `-target arm64e-apple-ios27.0 -c inputs.S` 验证：`__vroot` 0x81bc5d0、`__const` 0x70、仅 `__DATA_CONST,__const` 有 2 个重定位、`__vroot` 无重定位）。但进一步检查 native 旧输入发现 `__TEXT` 已有 `__eh_frame`（flags 0x6800000b，含可执行属性），XnuPrelink `place_text_split()` 会因 “Refusing to move executable __TEXT section” 拒绝；且 `__DWARF` 属于未分类 segment，也会触发 “Unclassified native segment”。此方案未通过 CI（计费阻塞），已弃用。
3. 提交 `8c5727a`（最终本地修复，**待 CI 验证**）：raw manifest blobs 改放 `__DATA,__vroot`（136 MB，无重定位），指针/长度表仍放 `__DATA_CONST,__const`（112 字节、2 个重定位）。XnuPrelink 的 `Layout.place_data()` 在 native `__DATA` 放不进 root `__DATA` hole 时会把它延迟到专用 `__NATIVE_DATA` 根段（`self.allocate` 在 retained kexts/元数据之后），从而不占用 2.6 MB 的 native `__DATA_CONST` 间隙。WSL clang 验证：`__vroot` 属于 `__DATA` 段（size 0x81bc5d0），`__const` 属于 `__DATA_CONST`；重定位仅在 `__DATA_CONST,__const`。代价：`__NATIVE_DATA` 段为 RW（manifest 嵌入源可写），但探针和 NativeVirtioBlock 在验证前都会把 manifest 复制到只读/受保护内存，QEMU 实验用可接受。

### 阻塞：GitHub Actions 账号计费

- 触发 run `52709430169`（commit `1bbd4ba`，`mode=kernel` + `root_probe=true` + `root_drivers=true` + `root_build=true`）及重跑均立即失败，job steps 数为 0；check-run 注解原文：
  `The job was not started because recent account payments have failed or your spending limit needs to be increased. Please check the 'Billing & plans' section in your settings`
- 同一提交的 Linux/firmware 任务（run `52709429385` 的 `host`、`firmware`）同样 0 steps 失败，注解相同：**整个账号 hmsjy2017 的 GitHub Actions 被计费/支出上限阻塞，不只是 macOS runner**。
- 因此 `8c5727a` 的 `__DATA,__vroot` 修复无法通过 macOS CI 重新生成 root input 验证。用户需要在 GitHub 账号 Billing & plans 处理付款/提高 spending limit（或提供其他 macOS 构建环境）后，重新 dispatch `q8b.yml`（`mode=kernel`，`root_probe`/`root_drivers`/`root_build` 全 true），经 proxy 下载新 `Q8B-root-input` 并本地 assemble；若 assemble 通过，下一步即生成带 `virtio_mmio` 节点的 ADT 并接入两块 VirtIO block 启动 QEMU。

### QEMU ADT virtio-mmio 注入工具（2026-12-30，本地可运行）

- 新增 `scripts/q8b_make_qemu_adt.py`：解析 Q8B 硬件 ADT（`out/strict/usb/EFI/UniXNU/Payloads/kernel.macho.adt`），保持其余节点/属性不变，仅修改 `arm-io`：
  - 原 `ranges` 解码为 `(child 0x0 -> parent 0x17000000, size 0x1000000)`（GIC 窗口）；追加 `(child 0x1000000 -> parent 0x0a000000, size 0x4000)` 映射 QEMU virt 的 32 个 virtio-mmio 传输窗口。
  - 在 `arm-io` 下追加 32 个 `virtio-mmio-0..31` 节点：`compatible="virtio,mmio\0"`、`reg=<child 0x1000000+slot*0x200, 0x200>`、`dma-coherent` 空属性（与 `UniXNU-qemu/scripts/make-qemu-adt.py`/`qemu-entry/make-dt.py` 相同编码）。
- 本地运行结果（`out/q8b-root/qemu/kernel.macho.adt`，19,900 字节）：ADT 解析/序列化往返一致；`arm-io` 子节点 34 个（原 intc/timer + 32 virtio）；`ranges` 2 项；`virtio-mmio-0` reg `[0x1000000, 0x200]`、`virtio-mmio-31` reg `[0x1003e00, 0x200]`；`compatible=b'virtio,mmio\0'` 且全部含 `dma-coherent`。
- 下一步（待 root input 重新构建/组装成功）：本地 QEMU wrapper 用该 ADT 替换 `usb/.../kernel.macho.adt`，在 `qemu_md0.vm_command()` 基础上追加：
  `-global virtio-mmio.force-legacy=false`、
  `-blockdev '{"driver":"raw","node-name":"os","read-only":true,"file":{"driver":"file","filename":"<OS raw>","read-only":true,"locking":"off"}}' -device virtio-blk-device,drive=os`、
  SystemOS 同理（node-name=systemos），并测试 owner root/SystemOS union。
- 注：最新推送（commit `3e978be`）的 Linux/firmware host checks（run `52710638510`）仍为 0 steps failure，GitHub Actions 计费阻塞仍未解除。

## 仓库公开后：owner-root collection 首次组装并 QEMU 实测（2026-12-30，round 65）

- 用户将仓库设为公开后 GitHub Actions 恢复：
  - run `52714224851`（commit `baf5b68`，`mode=kernel` + `root_probe` + `root_drivers` + `root_build`）**success**；`Q8B-root-input` artifact id 18226996090（139,016,628 字节），经 `proxy.picx.top` 下载；`native.noctf` sha256 `f62b2071cac999c2ef7d4855fc05142f70cedbe3d0e012f682fd75da1c42fa0b`，revision `baf5b68...`。这说明 `8c5727a` 的 `__DATA,__vroot` 布局修复在 macOS CI 上链接成功。
  - 本地 XnuPrelink 组装（`out/dev/aes-full/assemble_root_candidate.py`，QEMU-only 放宽 `collection.header` 的 254MiB DarwinBoot 窗口检查；`scripts/collection.py` 集合大小上限提升到 512MiB 并已提交）：**成功**，`kernel.macho` 280,117,248 字节，0 unresolved closure references、0 stubbed functions；candidate `out/root-candidate/52714224851/root-owner/` sha256 `fbea15b04cafc632fd41d019d636d9eb368ffa4b8b662d8156f96173e241e4be`，provider software、image4_service true、11 个 members。
- QEMU 接入链路本地验证：
  - `out/dev/aes-full/run_root_probe.py`：在 `qemu_system_probe.run` 上 monkeypatch pin 和 `vm_command`，追加 `-global virtio-mmio.force-legacy=false` 与两块只读 VirtIO block（OS raw 14.5GB、SystemOS raw 2.9GB）；`handoff_virtio()` 兼容 QEMU 用 arm-io ranges。
  - 新 ADT 注入（单 ranges 窗口，size 0x02004000，32 个 virtio-mmio 节点，reg child 0x02000000+slot*0x200）经 QEMU 冒烟测试：原始 ADT（无 virtio）、新 ADT（无 virtio 设备）、新 ADT + 两块 VirtIO block 三次运行结果一致（`dyld_el0=true`、`image4_complete=true`、`stop=abort`，旧候选软件服务），说明 ADT/VirtIO 接线本身不破坏启动。
- 真实 owner-root candidate 的首次 QEMU 启动（candidate `fbea15b0...`、新 ADT、两块 VirtIO block）在存储初始化阶段出现早期 panic：
  - `PAC failure from kernel with IA key while branching to x8`，pc `0xfffffff00c1d0570`，x8 `0xfffffff00aeb9808`；
  - 诊断：`NativeVirtioBlock.cpp` 编译时未加 `TARGET_OS_OSX=1` 覆盖，导致 `IOBlockStorageDevice` vtable 缺少 4 个 macOS-only 虚函数、槽位错位（与之前 NativeRamBlock 的 PAC 失败同类）；`q8b_build_root_drivers.py` 的 `vextra` 只有 `-I headers` 和 prelude，漏了 `-include macos-target.h`。
  - 修复提交 `a661a9f`：NativeVirtioBlock 编译追加 `-include macos-target.h`；同时提交 `collection.py` 512MiB 集合上限。CI run `52718054078`（head `a661a9f`）已触发；因 macOS runner 容量不足先排队约 10 分钟后进入运行（当前步骤 `Select Xcode and host tools`）。
- 下一步：等 run `52718054078` 完成 → proxy 下载新 `Q8B-root-input` → 本地 `assemble_root_candidate.py` 组装 → 再跑 `run_root_probe.py`，观察 owner root/SystemOS union 是否启动到 launchd，以及后续是否还需要修正 IOStorageFamily 绑定或 ADT 节点属性。

## owner-root QEMU 首次越过 PAC 并定位 SystemOS 挂载 panic（2026-12-30，round 66-67）

- **TARGET_OS_OSX 修复生效**：run `52718054078`（head `a661a9f`）success，artifact `Q8B-root-input` id 18228916290（139,016,722 字节），经 `proxy.picx.top` 下载，本地 `assemble_root_candidate.py` 组装成功：candidate `out/root-candidate/52718054078/root-owner/`，sha256 `db52d72a...`，`kernel.macho` 280,117,248 字节。
- 用该 candidate + 新 ADT + OS/SystemOS 两块只读 VirtIO block 启动 QEMU：
  - 修复后的 `NativeVirtioBlock` 不再 PAC 失败，且内核计数器证明两块盘均已被 verified 路径接管：`_native_virtio_ready=1`、`_native_virtio_manifest_ready=1`、`_native_virtio_verified_devices=2`、`_native_virtio_verified_blocks=179`、`_native_virtio_mmio_physical=0x0a003c00`（对应 ADT virtio-mmio-30 窗口，见下注）；`_native_virtio_ambiguous_policies=0`、`_native_virtio_read_failures=0`、`_q8b_aes_state=6`。
  - 随后在 `_load_init_program_at_path` 处 panic：`offline owner SystemOS mount failed: %d @kern_exec.c`。
  - 通过 GDB 导出内核变量定位根因：panic 时 `_native_owner_cache_stage=0`、`_native_owner_cache_status=-1`、`_native_owner_cache_authorized=0`、`_native_verified_block_root_media_matches=0`，即 `native_owner_cache_prepare` 的 `root_authorized` 检查在第一步就失败——因为 Q8B QEMU 控制包 `unixnu.toml` 的 kernel args 仍是 `rd=md0 offline-apfs-load=1 -v serial=3`，根卷来自服务 RAMDisk md0，而不是 root-matching 选中的 owner-verified OS VirtIO 卷。
- 启动参数修正实验：仅移除 `rd=md0`、保留 `offline-apfs-load=1`（`out/q8b-root/qemu/usb/EFI/UniXNU/unixnu.toml` 改为 `args = "offline-apfs-load=1 -v serial=3"`，本地脚本 `run_root_probe.py`/`qemu_trace_boot.py`/`qemu_hang_debug.py` 同步）：
  - 不再出现 `offline owner SystemOS mount failed` panic；
  - GDB 断点跟踪（`out/dev/aes-full/qemu_trace_boot.py`）显示约 4.8s 命中 `IOService::waitForService`（LR `0xfffffff00983ed38`，位于 AppleMobileFileIntegrity kext 区域），随后 75s 内未再命中其他断点（`_vfs_mountroot`/`_IOFindBSDRoot`/`_panic`/`_thread_setentrypoint` 均未到达）；
  - 无 GDB 启动 60s 后 HMP 采样 PC 在 `_processor_idle+0x128`（经 `_ml_get_timebase+0x28`），且 `_rootvnode`、`_native_virtio_*`、`_native_verified_block_*` 在该次采样中均为 0，说明该配置下启动仍停在很早的等待阶段（尚未进入 IOKitBSDInit 的 root 匹配），需进一步用 `-v serial=3` 串口日志或更早的 IOKit 断点定位它在等哪个服务。
- 核对 pinned UniXNU 原件（commit `32f40716`）`patches/xnu-12377/offline-owner-systemos-mount.patch` 第 153 行：**已经**使用 `XNU_OWNER_ROOT_VOLUME_UUID` 调用 `native_owner_publish_boot_manifest`（本地 `out/UniXNU/patches/xnu/offline-owner-systemos-mount.patch` 是旧副本，硬编码 `04769D26...`，构建不读取它）。因此无需为该处新增补丁；Q8B 构建时 `XNU_OWNER_ROOT_VOLUME_UUID` 由 `build-xnu` 生成的 `build/xnu/owner-data-volume.h` 提供（值为 `84581E99-85BE-4957-AC53-2947E887B3E4`）。
- 新增本地调试工具（未进 Git，均在 `out/dev/aes-full/`）：`qemu_trace_boot.py`（GDB 关键断点跟踪）、`qemu_hang_debug.py`（无 GDB 启动 + HMP 寄存器/全局变量采样）、`assemble_root_candidate.py`（QEMU-only 组装封装）。
- 下一步：定位去 `rd=md0` 后 `IOService::waitForService` 等待的具体服务（读 `x0` 指向的 matching 字典内容，识别是 IOBSD resource、Image4 还是别的）；确认该等待是正常异步超时（几十秒后继续）还是死等；若为死等，比较带 `rd=md0` 时为何相同等待能被满足，并据此修正 Q8B root 路径（可能需要保留 md0 但让 owner 挂载路径不依赖 md0，或调整 IOKitBSDInit/root-matching 顺序）。

## 里程碑：owner root + SystemOS union 真实挂载成功（2026-12-30，round 68-69）

### 断点跟踪与等待点识别

- 更早断点的 GDB 跟踪（`qemu_trace_boot.py`，no-md0）显示：启动约 4.8s 命中 `IOService::serviceMatching(const char*)`，x0 指向字符串 `"IOPMPowerSource"`，返回地址 `0xfffffff00c171604` = `IOPMrootDomain::start+0x15e8` —— 这是 IOPM root domain 启动时对电源/电池服务的正常后台等待，并非 root 挂载路径上的致命等待。延长到 175s 未再命中 `_vfs_mountroot`/`_IOFindBSDRoot`/`_panic`/`_thread_setentrypoint`，说明 no-md0 + no-manifest 配置下内核在此之前就因为别的原因没有继续（见下）。
- 串口：Q8B ADT 没有 PL011 串口节点（arm-io 只有 intc/timer），`-v serial=3` 无输出；Q8B 的阶段日志通过 `q8b-screen.patch` 写入 0xc6200000 的 1920x1080 框架缓冲（`q8b_log` 只在 `q8b_mapped()` 为真时绘制，QEMU 的 video_console 映射不同故框架缓冲只有 UEFI 残余像素，不能用它看阶段）。

### 关键实验：跳过本地 magazine 测量钩子 + 注入 manifest 后 owner 挂载链全通

- 本地 `run_root_probe.py` 新增 `--skip-storage-init`：跳过旧 `qemu_manifest.storage_init`（它会在 `_storageInit` 处暂停并测量 Image4 magazine 的旧路径）；不改任何内核代码。
- 以 `candidate out/root-candidate/52718054078/root-owner` + `--usb out/q8b-root/qemu/usb`（no-md0、`offline-apfs-load=1 -v serial=3`）+ `--manifest D:\GitHub\UniXNU-Q8B\out\dev\p0` + `--skip-storage-init` 运行，内核状态变量（panic 现场导出，`out/q8b-root/qemu/run-root-nomd0-skipstorage.json` 的 stdout 日志）显示 owner 挂载链全部成功：
  - `_native_owner_cache_stage = 6`（最后阶段）
  - `_native_owner_cache_authorized = 1`
  - `_native_owner_cache_readonly = 1`
  - `_native_owner_cache_native_union = 1`
  - `_native_owner_cache_root_recheck = 1`
  - `_native_owner_cache_mount_status = 0`，`_native_owner_cache_mounted_device = 0x01000005`（major 1 minor 5）
  - `_native_owner_cache_device_path = "/dev/disk3s1"`
  - `_native_owner_cache_original_root = 0xfffffff511be29b0`，`_native_owner_cache_current_root = 0xfffffff511be11f0`（rootvnode 被 union 挂载替换为新的根）
  - `_native_virtio_verified_devices = 2`、`_native_virtio_verified_blocks = 365`、`_native_virtio_read_failures = 0`、`_native_virtio_ambiguous_policies = 0`、`_q8b_aes_state = 6`。
  - 结论：**NativeVirtioBlock 的 owner-verified OS 与 SystemOS 两块盘均通过校验并真实挂上了 OS 根与 SystemOS union**（`MNT_UNION` + 只读 + 挂载设备匹配）。
- 随后在 `_load_init_program_at_path` 处 panic `offline owner SystemOS mount failed: 80`（EAUTH），变量 `_native_owner_cache_status = 80`：
  - 原因：`native_owner_cache_prepare` 的正常路径成功挂载并校验了 root/cache 之后，调用 `native_owner_publish_boot_manifest(root_device, "84581E99-...", selected, "6678E466-...")`；但旧 QEMU 探针的 `--manifest` 参数通过 `qemu_manifest.add_manifest()` 已预先往 ADT `/chosen` 注入了 `boot-manifest-hash`（为满足旧 Image4 magazine 测量），而 `native_owner_publish_boot_manifest` 设计上**拒绝覆盖已存在的 boot-manifest-hash / owner-boot-manifest-domain**（`offline-owner-boot-manifest.patch`：`chosen->getProperty("boot-manifest-hash")` 存在时 `native_owner_boot_manifest_status = 3` 返回 0），因此返回 EAUTH → panic。
- 对照：不传 `--manifest`（ADT 无 boot-manifest-hash）时，Image4 自己的 magazineInit 在早期就 panic `"Image4: unable to initialize magazine: %u"`（`IOKit.cpp`，x2 指向 hex 字节串），说明当前候选的 Image4 service 流程需要 boot-manifest-hash 在早期就存在，而这又与 owner 发布路径要求的“尚无 firmware identity”冲突。

### 下一步（发布冲突的解决方向）

1. 需要让 QEMU 的 Image4 magazine 测量不再依赖 ADT 预置 boot-manifest-hash，或让 owner-root 路径的 boot-manifest 发布发生在 Image4 magazineInit 之前。先查看 `qemu_manifest.py` 的 `manifest_hash`/`add_manifest` 与 `tests/qemu_system.py` 里 `storage_init` 对 `boot_manifest_hash` 的期望：旧探针要求 ADT 预置的 hash 与 `manifest_hash(manifest, cache)` 一致。可选做法（仅 QEMU 实验，不改认证语义）：
   - 方案 A：保留预置 boot-manifest-hash 的旧探针路径不用于 owner-root；为 owner-root 单独写一个不预置 boot-manifest-hash 的 ADT，并在 Image4 测量时改用 owner 发布后的 hash（需要理解 Image4 magazineInit 的读取时机/来源，可能要在 owner publish 之后才启动 Image4 service）。
   - 方案 B：在 QEMU-only 的 ADT 里不预置 `boot-manifest-hash`，但预置 `owner-boot-manifest-domain` 以外的机制让 Image4 通过 `amfi-only-platform-code` 等旧探针用的选项跳过 magazine（需先确认该 panic 的触发条件与 boot arg）。
2. 验证 owner 发布成功且没有冲突后，继续到 `thread_setentrypoint` / dyld / launchd；之后再接 `NativeRamBlock` Data seed 与 `OWNER_DATA_MOUNT`。

### 证据文件

- stdout 日志（panic 现场变量）：由 run_root_probe 打印，已保存在 `out/q8b-root/qemu/`（未进 Git）；关键变量见上。
- 相关提交：`d15083d`（上一轮记录）、本轮新增 `--skip-storage-init` 与调试脚本均为本地 `out/dev/aes-full/` 未进 Git。

## 突破 EAUTH：owner boot manifest 发布成功，launchd exec 进入新阶段（2026-12-30，round 70）

- 用 `scripts/q8b_build_root_input.py` 生成的 root input 重新组装了一个 **不带 `--image4-service`** 的 candidate（`out/root-candidate/52718054078/root-owner-noservice/`，sha256 `5b8d61697b1a6091b4290ba8e576dc312b14253301946fb9d7e48a301d3e1c37`，同样的 11 members，但不保留 Image4 旧服务 personality）：
  - 本地 `assemble_root_candidate.py ... --provider software --md0-probe`（无 `--image4-service`）组装成功；`run_root_probe.py` 放宽为接受任意 `provider=software` candidate，并把 `qemu_manifest.SERVICE` 在不匹配时设为 `'0'*64`，让旧探针跳过需要 image4-service 的 magazine 方法采集与 `--manifest` 预置 hash 路径。
  - 用 `--usb out/q8b-root/qemu/usb`（no-md0，`offline-apfs-load=1 -v serial=3`）启动后，panic 现场导出：
    - `_native_owner_cache_stage=6`、`_native_owner_cache_status=0`（**无 EAUTH**）、`_native_owner_cache_authorized=1`、`_native_owner_cache_readonly=1`、`_native_owner_cache_native_union=1`、`_native_owner_cache_root_recheck=1`、`_native_owner_cache_mount_status=0`、`_native_owner_cache_device_path="/dev/disk3s1"`；
    - `_native_owner_cache_dyld_flags=8`（owner 启动路径已设置 dyld no-ignition 位）；
    - `_native_virtio_verified_devices=2`、`_native_virtio_verified_blocks=365`、`read_failures=0`；
    - `native_owner_publish_boot_manifest` 通过 GDB 断点探针确认返回成功（函数返回时 `x0=0`）。
  - 结论：**owner root、SystemOS union 和 owner boot-manifest 发布全部成功**，内核推进到 `load_init_program_at_path("/sbin/launchd")`，在 `execve` 返回 **errno 45 (ENOTSUP)** 后 panic：`Process 1 exec of /sbin/launchd failed, errno 45 @kern_exec.c`（panic 栈帧 qword `0x2d`=45）。
- 对照：若用 image4-service candidate 且 ADT 预置 `boot-manifest-hash`，`native_owner_publish_boot_manifest` 因“已存在 identity”返回 0 导致 EAUTH；若用 noservice candidate 且不预置 hash，Image4 自己的 magazineInit 会 panic（旧服务 personality 缺失下的既有行为）。当前路线（noservice + 不预置 hash）绕开了两者的冲突，但 launchd exec 返回 ENOTSUP。
- 下一步（round 71）：用 GDB 断点跟踪 `___mac_execve`/`execve` 的返回路径定位 ENOTSUP 来源。候选怀疑点：新 root 配置里 `CONFIG_XNU_NATIVE_CS_HASH_CACHE=y` 与 16K 页下的 `cs_native4k_prepare`/launchd code directory page size 组合、或 owner-root 下 launchd 的 AMFI/launch constraint 检查；需要用断点/返回值确认后再决定调整配置或补丁。

## round 71：ENOTSUP 断点跟踪

- 已核验 launchd 代码签名：`com.apple.xpc.launchd`，LC_CODE_SIGNATURE superblob 23888 字节，CodeDirectory version 0x20400、flags 0、nCode 39、codeLimit 623744、hashSize 32、hashType SHA256、pageSizeLog2=14（16 KiB）、nSpecial 9、scatterOffset 0、identifierOffset 等正常——不在 `cs_native4k_prepare` 的显式 ENOTSUP 分支（pageSizeLog2=14、scatter=0）。
- 启动参数加入 `no-lc=1`（`zzyc-owner-skip-launch-constraints.patch` 在 `mac_proc_check_launch_constraints` 中解析）后重新运行：仍为 `Process 1 exec of /sbin/launchd failed, errno 45 @kern_exec.c`（panic 栈帧 qword 0x2d），说明不是 launch constraint 拒绝。
- GDB 断点跟踪（`out/dev/aes-full/qemu_exec_chain_trace.py`、`qemu_retval_trace.py`）：
  - `load_init_program_at_path` 第一次调用（x2 → `launchd.debug`/`launchd.development`）→ `___mac_execve` 返回 `0x2`(ENOENT)，符合预期；
  - 第二次调用（x2 = `/sbin/launchd`）→ `___mac_execve` 返回 `0x2d`(ENOTSUP=45)；
  - 过程中 `vnode_authorize` 返回 0、`mac_vnode_check_exec` 返回 0，随后到达 `_panic`；`exec_mach_imgact`/`load_machfile`/`parse_machfile`/`cs_*`/`mac_vnode_check_signature` 在本次跟踪中未命中（本地 tracer 的返回地址断点存在重复触发/未回放问题，需要修正后继续）。
- 结论：ENOTSUP 出在 exec 激活/加载阶段或 exec 后半段（签名/blob 检查、AMFI 或 image activation 的 errno 45），不是 launch constraint；`load_return_to_errno` 映射表本身不产生 45，需继续定位具体返回函数（可能为 exec_mach_imgact 内部或 process_signature 后的路径）。
- 仍保持 owner root/SystemOS union/boot manifest 发布成功，仅 launchd exec 差最后一步。

## round 72：ENOTSUP(45) 根因定位——decmpfs 压缩文件解压 kext 未预链接

- 修正 GDB 返回值跟踪器后（`out/dev/aes-full/qemu_retval_trace_v2.py`），在 noservice candidate + no-md0 启动中捕获到完整 `exec_activate_image` 内部调用序列（第 2 次 `/sbin/launchd`）：
  - `vnode_authorize` → 0；
  - `vnode_getattr` → 0；
  - `mac_vnode_check_exec` → 0；
  - `vn_rdwr`/`vn_rdwr_64`（读取第一页 `PAGE_SIZE`）→ **0x2d（ENOTSUP）**；
  - `exec_activate_image` 把该错误原样返回 → `___mac_execve` 返回 45 → panic。
- `vn_rdwr_64` 内部调用栈返回地址 `0xfffffff00bc13c9c` 解析为 `_decmpfs_file_is_compressed + 0x19c`（位于 `_vn_rdwr_64` 的 vnode_getattr 分支），即：`/sbin/launchd` 在真实 macOS OS 卷上是 **decmpfs 压缩文件**，`vnode_getattr` 触发 decmpfs 检查，但 **解压器 kext 未注册**，`decmpfs.c` 返回 `ENOTSUP`（`KTRIAGE_DECMPFS_COMPRESSOR_NOT_REGISTERED` → `err = ENOTSUP`）。
- 原因：Q8B prelink 闭包（`scripts/prelink.py` `ROOTS = (com.apple.security.AppleImage4, AMFI, com.apple.kec.corecrypto)` 加上 md0-probe 的 APFS/IOStorageFamily）只保留了 11 个 members；原厂 mac17j kernelcache 里存在 `com.apple.AppleFSCompression.AppleFSCompressionTypeZlib`、`...TypeDataless`、`com.apple.kec.Compression` 等 kext，但不在 Q8B 当前 prelink 闭包内，导致真实 OS 卷上的压缩 launchd 无法解压。旧 md0 服务镜像里的 launchd 是解压后文件，所以旧路径未暴露该问题。
- 修复方向（下一步）：在 Q8B prelink 闭包中纳入 `com.apple.AppleFSCompression.AppleFSCompressionTypeZlib`（及必要时 Dataless / `com.apple.kec.Compression`）：
  1. 修改 `scripts/prelink.py` 的 `ROOTS` 与 `dependencies()` 的数量断言；
  2. 重新触发 CI 生成 root input（macOS 构建），本地 XnuPrelink 组装时应把该 kext 一起预链接；
  3. 验证 `vnode_getattr`/`vn_rdwr` 不再返回 ENOTSUP，继续到 dyld/launchd。
- 同时 round 72 的证据：`launchd` 签名解析、`no-lc=1` 无效、返回值跟踪日志 `out/q8b-root/qemu/exec-retval-72c.log`。

## 里程碑：owner-root QEMU 到达 `/sbin/launchd` 主程序并 spawn APFS 工具（2026-12-30，round 73）

- 修改 `scripts/collection.py` 的 `ROOTS` 加入三个原厂压缩 kext：
  `com.apple.AppleFSCompression.AppleFSCompressionTypeZlib`、`...TypeDataless`、`com.apple.kec.Compression`
  （真 OS 卷上的 `/sbin/launchd` 是 decmpfs 压缩文件）；`scripts/prelink.py` 的闭包断言更新为 closure 17 / members 10（md0 扩展后 20 / 13）。本地 `scripts/prelink.py check` 通过。
- 用旧 `Q8B-root-input-661a9f.zip` + 新闭包重新组装 **noservice candidate**（`out/root-candidate/52718054078/root-owner-compression/`，sha256 `eb61d26fdc5cd10d432814fa95c6b2c4f23b1bc41c720f2564b19e5b908c9503`，14 个 members，含 Zlib/Dataless/Compression）。
- 本地 QEMU（`out/dev/aes-full/run_root_probe.py`，放宽 `qemu_md0_probe` 的 members 超集校验；no-md0、`offline-apfs-load=1 -v serial=3`、ADT 无预置 manifest）运行 60s 结果（`out/q8b-root/qemu/run-root-compression.json`）：
  - **`launchd_main = true`，`dyld_el0 = true`**，`main_pc = 0x1028f6a90`，`launchd_base = 0x1028e0000`，`stop = sample_end`；
  - `provider_status = {state: 6, kat: 1, registered: 1, hardware_key_uses: 0}`，`aes_instances = {at_getpid: 1, at_stop: 1}`；
  - 进程列表：PID 1 `launchd`、PID 4 `apfs_boot_util`、PID 0 `kernel_task`；已成功 exec 的进程：PID 2 `fsck`、PID 3 `fsck_apfs` 均以 rv=0 退出，PID 1 launchd 在 60s 采样时仍存活（`stop=sample_end`，非 panic/exit）；
  - 另有 `at_getpid` 时 `init` 过渡进程名、`service_processes=[]`（尚未采样到 syslogd 等服务进程，符合 60s 窗口）。
- 结论：**owner-root 路线的 macOS 27.3 内核已在 QEMU 中跑通到 launchd 主程序并启动子进程**（launchd → fsck → fsck_apfs → apfs_boot_util），验证了 OS/SystemOS 双盘 owner 校验、SystemOS union、boot-manifest 发布、decmpfs 压缩 launchd 解压与 exec 全链路。
- 下一步：观察 launchd 后续服务进程（延长采样、看 syslogd/其他 daemon）、接入 NativeRamBlock Data seed 与 `OWNER_DATA_MOUNT`，并准备 CI 重建带新闭包的 root input（用于最终打包候选）。

### round 74：150 秒采样确认 launchd 存活但停在早期挂载阶段

- 用同一 candidate（`eb61d26f…`，含压缩 kext）延长采样到 150 秒（`out/q8b-root/qemu/run-root-compression-150s.json`）：
  - `launchd_main=true`、`dyld_el0=true`、`stop=sample_end`（无 panic、无 init 退出）；
  - 进程仍为 PID 1 `launchd`、PID 4 `apfs_boot_util`、PID 0 `kernel_task`；PID 2 `fsck`、PID 3 `fsck_apfs` 已以 rv=0 退出；
  - `service_processes=[]`，尚未出现 syslogd 等用户态服务。
- 判断：PID 4 是 Apple 原厂 `apfs_boot_util`（由 launchd 启动）。之前单卷 BaseSystem 路线的分析已表明它会在 `get_apfs_node` 等待 `AppleAPFSRecovery`/完整卷组；当前 root 配置有意关闭 `OWNER_DATA_MOUNT`/`NATIVE_RAM_BLOCK`，没有 Data/VM/Preboot 卷，因此 launchd 很可能正等 apfs_boot_util 完成卷组挂载。
- 下一步（round 75）：在 root 配置与 QEMU 载荷中启用 `NativeRamBlock` + `OWNER_DATA_MOUNT`（数据盘用当前 1 GiB 空 APFS `owner-data-q8b.raw`，或先在 WSL/macOS 上按 gaokun3 方案生成带 `/private/var` 的 seed），观察 apfs_boot_util 是否因 Data 存在而继续，或用 GDB 断点确认 PID 4 的阻塞点；同时触发 CI 用新闭包重建 root input 以便把压缩 kext 固化到最终 candidate。

### round 74b：新闭包 CI 重建验证

- run `52744350497`（head `2eba8f4`，`mode=kernel` + `root_probe`/`root_drivers`/`root_build`）**success**；`Q8B-root-input` artifact id 18238797184（139,016,722 字节），经 `proxy.picx.top` 下载并解压到 `out/q8b-root/input-root-52744350497/`；`native.noctf` sha256 `04e7ebb3b1ebd0e546f219125d429a3365e42599a47c5aaa91d8dd1b053b25b3`，revision `2eba8f4...`。
- 说明：CI 的输入本身仍是 host 树产出的 native 输入（不含预链接 kext）；真正的 kext 闭包在本地 XnuPrelink 组装时由 `scripts/prelink.py dependencies()`（已更新为 17 项闭包 / 10 members）带入，已验证正常。
- 下一步（round 75）：在 QEMU root 路线中启用 `NativeRamBlock` + `OWNER_DATA_MOUNT`（需要新的 root 配置/CI 构建：`CONFIG_XNU_NATIVE_RAM_BLOCK=y`、`CONFIG_XNU_OWNER_DATA_MOUNT=y`，并链接 `libRamBlock.a`；数据盘用 1 GiB 空 APFS 或生成带 `/private/var` 的 seed），观察 apfs_boot_util 是否继续；同时用 GDB 断点确认 PID 4 的阻塞点。
- 后续：Q8B 适配版 build-verified-root-probe（改 macOS 27.3 摘要/块数与 iOS 27 target；OS 末块为 4096 字节而非 iPadOS 的 1536）→ VirtioMmioBlock/RamBlock archive → Data seed → ADT 加 VirtIO MMIO → 启动验证。

## Q8B 适配版 VerifiedRoot probe 构建脚本

- 新增 `scripts/q8b_build_verified_root_probe.py`（基于 pinned UniXNU `scripts/build-verified-root-probe.py` 适配）：
  - 校验 `verified-root-os-q8b` / `verified-root-systemos-q8b` 的 macOS 27.3 摘要、块数（3,538,432 / 712,192）、卷 UUID、trusted-key sha256 与块表/签名核验标志；
  - 生成 `inputs.S`（OS/SystemOS manifest、trusted-key、4 个 4096 字节采样块、bundle 策略表）；
  - 用 pinned UniXNU 的 XNU 构建 recipe 编译 `kits/VerifiedRoot/src/verified_root.c`、`adapters/xnu_crypto.c`、`scripts/qemu-entry/verified-root-probe.c`，并生成 `libVerifiedRootProbe.a` 与 `inputs.json`；
  - 目标 triple 取 pinned UniXNU `scripts/kernel_target.py` 的 `TRIPLE`（arm64e iOS 27），不再写死 iPadOS 17 的 `-target arm64-apple-ios17.0` 和 1536 字节末块。
- 需在 macOS CI/xcode 环境运行（Windows 无 xcrun），并已把生成的 `verified-root-{os,systemos}-q8b` 放到脚本 `--policy-root`（默认 `out/dev/aes-full`）。

## Q8B Data seed（2026-12-30，WSL mkapfs 生成）

- 用 WSL 中 `out/v09/tools/usr/sbin/mkapfs` 生成 1 GiB APFS 容器 `out/dev/aes-full/owner-data-q8b.raw`：
  - 文件大小 1,073,741,824 字节（262,144 × 4096），NXSB 容器 UUID `9BFF46D9-EFD0-42E4-ACAB-2BB0CC701B7E`
  - 卷名 `Q8BData`，卷 UUID `2A1EBF29-2E49-4859-9ECC-6F39E383CE8F`（APSB block 0x3f7，role 0）
- 已把该卷 UUID 写入 `configs/q8b_root_defconfig` 的 `CONFIG_XNU_OWNER_DATA_VOLUME_UUID`。
- 注意：这是 mkapfs 新建的空 APFS 卷（尚未拷入原 OS 的 `/private/var` 内容）；后续在 macOS CI 上可参考 `prepare-owner-data-fixture.py` 用 OS 镜像的 `/private/var` 生成正式 Data seed，UUID 可保持或重新生成并同步配置。

### round 75：launchd 启动序列与当前用户态阻塞点

- 开启 `Q8B_TRACE_SPAWN=1` 重跑 candidate `eb61d26f...`（`out/q8b-root/qemu/run-root-spawn-trace.json`），捕获 launchd 的真实启动序列：
  1. `posix_spawn /sbin/fsck` → `execve /sbin/fsck_apfs ['fsck_apfs','-ql','/dev/rdisk3s1']` → 退出（PID 3，rv=0）；
  2. `posix_spawn /sbin/mount` → `execve .../apfs.fs/Contents/Resources/apfs_boot_util ['apfs_boot_util','1']`（PID 4，仍存活）。
- 与之前单卷 BaseSystem 分析一致：原厂 `apfs_boot_util` 阶段 1 等待 `AppleAPFSRecovery`/完整 APFS 卷组，而当前 OS/SystemOS 是单卷角色 0 镜像且 root 配置关闭了 `NativeRamBlock`/`OWNER_DATA_MOUNT`，因此 launchd 停在用户态早期（等待 PID 4 `apfs_boot_util` 完成）。
- 下一步方向：
  1. 在 QEMU 载荷中提供 Data seed：启用 `CONFIG_XNU_NATIVE_RAM_BLOCK=y`、`CONFIG_XNU_OWNER_DATA_MOUNT=y` 并在 root 输入链接 `libRamBlock.a`；但 NativeRamBlock 需要 ADT `/chosen/memory-map` 的 `RAMDisk` 或 `PackedRAMDisk` 指向一个真实种子（当前 Q8B QEMU 探针直接以 `start.bin` 跳内核，memory-map 为空），需扩展 QEMU 启动脚本在内存镜像/ADT 中放置堆叠的 seed 并填 `RAMDisk` 区间；同时 `owner-data-q8b.raw` 目前是 `mkapfs` 空卷（无 `/private/var` 模板内容）。
  2. 参照 gaokun3 的 `tools/make_shared_apfs.py`（macOS 主机）用 `/System/Library/Templates/Data` 生成正式 Data 卷，并把 OS/Data/SystemOS 组织成同一卷组；或其 `apfs_boot_util.c` shim + `shared-apfs-*` 补丁路线，在 QEMU 以外/以内替代原厂 `apfs_boot_util` 的卷组要求。

### round 76：最新 CI root input 组装与 shim 门控确认

- `scripts/prelink.py` 的 `KNOWN_PROVIDER_REVISIONS` 加入构建提交 `2eba8f4f6cdd9d323101a8ff712e2e606a5ae4ab`；用新闭包 CI 产物 `Q8B-root-input-2eba8f4.zip`（run 52744350497，artifact 18238797184）本地组装出最终 candidate `out/root-candidate/52744350497/root-owner-compression/`（sha256 `c2ed90ccb06bc2f420365452bc36774927d2c0d543e52d5917109a0b822c2944`，14 members）。
- QEMU 50s 运行复验（`out/q8b-root/qemu/run-root-c2ed90cc.json`）：`launchd_main=true`、`dyld_el0=true`、`stop=sample_end`，`provider_status={state:6,kat:1,registered:1}`，PID 2 `fsck`、PID 3 `fsck_apfs` rv=0 退出；与旧 input 组装的 `eb61d26f...` 结果一致，说明 CI 新构建的 root input 端到端可用。
- 关于 `apfs-boot-shim=1` 路线：核查 pinned 补丁 `macos-apfs-boot-shim.patch` 只挂在 `native_owner_macos_data_prepare` 尾部，而当前 candidate 的 root 配置关闭 `OWNER_DATA_MOUNT`，该函数整体未编入（符号表中无 `native_owner_macos_data_prepare` / `native_gpu_addon_*` / `apfs-boot-shim` 字符串），所以当前内核对 `apfs-boot-shim=1` 不响应；要走 shim 路线必须在 root 配置启用 `CONFIG_XNU_OWNER_DATA_MOUNT=y`（连带 NativeRamBlock、Data seed/ramdisk 与 GPU-addon/owner trust cache）并重新 CI 构建 root input。
- 因此下一步明确为：在 `q8b_root_defconfig` 与 root 输入构建脚本中加入 `OWNER_DATA_MOUNT`/`NATIVE_RAM_BLOCK` 与 `libRamBlock.a` 链接，准备 QEMU 载荷中的 `RAMDisk`/`PackedRAMDisk` Data seed（可先用 1 GiB DB 格式或 raw seed 试探），并生成带 `/private/var` 模板内容的正式 Data seed（参考 gaokun3 `make_shared_apfs.py` / sheng `prepare-owner-data-fixture.py`）；随后可测试 `apfs-boot-shim=1` + 替代 `apfs_boot_util` shim 让 launchd 越过 mount-phase-1。

### round 77-78：启用 OWNER_DATA_MOUNT/NATIVE_RAM_BLOCK 并调研 Data seed 与 boot shim

- 提交 `39fb176`：`configs/q8b_root_defconfig` 打开 `CONFIG_XNU_NATIVE_RAM_BLOCK=y`、`CONFIG_XNU_OWNER_DATA_MOUNT=y`；`scripts/q8b_build_root_input.py` 增加 `--ramblock-archive`（默认 `out/q8b-root/drivers/ram-block/libRamBlock.a`）、链接 `libRamBlock.a` 并把 `-DXNU_NATIVE_RAM_BLOCK=1` 加入 `XNU_EXTRA_CFLAGS`，`XNU_NATIVE_RAM_BLOCK=1` 供 pinned build-xnu 识别；已触发 CI run `52751178097` 重建 root input。该 run 首次因 macOS runner 容量被 cancelled（注解 `The job was not acquired by Runner of type hosted even after multiple attempts`），已 `gh run rerun --failed` 重新排队（仍是 queued），非代码失败。
- 从 pinned UniXNU 下载并阅读了 Data/shim 相关组件：
  - `scripts/make-gpu-addon.py`：GPU addon 文件布局 `NGPUADD2`，文件都放在 Data 的 `/private/var/ngpu` 下（`--prefix addons|GPUBundles`），由 loader 作为 `/chosen/memory-map/GpuAddon` 交给内核，内核在 Data 挂载后把每个文件写入 Data（`gpu-addon=1`）；文件格式为每文件 path/mode/size/compressed size/zlib 流。
  - `scripts/macos-boot-shims/apfs_boot_util.c`：owner 替代 shim，仅打印一行并返回 0（所有 phase 都“没有要挂载的卷”），只在 `apfs-boot-shim=1` 时由内核通过 bindfs 只读 union 覆盖原厂 `apfs_boot_util`（同时覆盖 `apfs_checkseal`）。
  - pinned 补丁 `macos-apfs-boot-shim.patch` 调用 `native_gpu_addon_install` 从 `/chosen/memory-map/GpuAddon` 读 addon 并写入 Data 的 `/private/var/ngpu/bootshim`，随后 `native_gpu_addon_mount` 把 `/private/var/ngpu/bootshim` 只读 union 覆盖到 `/System/Library/Filesystems/apfs.fs/Contents/Resources`，并只替换 `apfs_checkseal` 与 `apfs_boot_util`。
- 结论：要越过 `apfs_boot_util` phase-1（当前 launchd 的等待点），QEMU 载荷需同时具备：① `NativeRamBlock` 的 Data seed（由 `/chosen/memory-map` 的 `RAMDisk` 或 `PackedRAMDisk` 提供；内存物理区间需在 QEMU `img` 里放置、大小 ≤2 GiB 对应 `logical<=0x80000000` 且 4096 对齐），UUID 与 `CONFIG_XNU_OWNER_DATA_VOLUME_UUID=2A1EBF29-2E49-4859-9ECC-6F39E383CE8F` 一致；② 在 Data 种子里含 `/private/var/ngpu/bootshim/apfs_boot_util`（编译自 pinned shim 源码并用 owner trust cache 认可；或由 `GpuAddon` 在启动时写入）；③ 启动参数加 `apfs-boot-shim=1`（以及需要时的 `gpu-addon=1`），内核才显示该 shim。
- 另外本地可选 Data 种子素材：`out/q8b-root/qemu/service-62mount.apfs`（128 MiB，卷名 `Q8BRestore`，UUID `BB0CE89F-BF9C-4E60-962F-8BE836A8F08B`，含少量服务文件但无 `/private/var`）；现有 `out/dev/aes-full/owner-data-q8b.raw`（1 GiB，空卷 `Q8BData`，UUID 与配置一致但无模板内容）。正式 Data seed 需在 macOS 上用 sheng `prepare-owner-data-fixture.py` / gaokun3 `make_shared_apfs.py` 从 OS `/System/Library/Templates/Data` 生成。

### round 78b：OWNER_DATA_MOUNT 启用后的真实 QEMU 实测（Data 卷挂载成功）
 
- run `52751178097`（head `39fb176`）经历 runner 容量取消并重跑后 **success**；新 `Q8B-root-input` artifact id 18242939086（139,043,454 字节），经 proxy 下载到 `out/q8b-root/input-root-52751178097/`，`native.noctf` sha256 `305b15b5da80ae9a9a9f6483b2ffeb0f784a8c7d4889730818855258804d35fc`。检查符号确认新 native 输入与本地组装 candidate 已编入 `native_owner_macos_boot_shims`、`native_gpu_addon_install`、`native_owner_boot_shim_stage`、`native_owner_rosv_state`、`native_owner_data_stage`、`native_owner_firmlink_*` 等（即 `apfs-boot-shim=1` 路径已编译）。
- 本地组装（`scripts/prelink.py` KNOWN_PROVIDER_REVISIONS 加入 `39fb176...`）：新 candidate `out/root-candidate/52751178097/root-owner-data/`，sha256 `fa950ddc8ced4f195a7d96ff21752f81b11133a05722b9752e22ad62cbabc200`，14 members。
- 不带 Data seed 运行（`--service-image service-62mount.apfs`）：NativeRamBlock 发现旧 md0 种子（卷 UUID `BB0CE89F-...` `Q8BRestore`），但 owner Data UUID 配置为 `2A1EBF29...`，`native_ram_block_volume_seed` 不匹配 → `native_owner_data_stage=0`，panic `offline scratch Data mount failed`，panic 栈帧读出错误码 2（ENOENT）。
- 本地 QEMU 试验：把 candidate `kernel.macho` 里的 Data 卷 UUID 字符串（`2A1EBF29-...`，全文件仅 1 处）临时替换成 service 镜像的 `BB0CE89F-BF9C-4E60-962F-8BE836A8F08B`（`out/root-candidate/52751178097/root-owner-data-svcseed/`，sha256 `9976bc44...`），重新运行 50s：
  - `launchd_main=true`、`dyld_el0=true`、`stop=sample_end`，`provider_status={state:6,kat:1,registered:1}`；PID 0/1/4 等进程正常；
  - 内核变量实测：`_native_ram_block_ready=1`、`bytes=134217728`、`reads=57→58`、`writes=10`、`failures=0`；`_native_owner_data_stage=5`、`_native_owner_firmlink_count=18`、`_native_owner_firmlink_skipped=1`、`_native_owner_firmlink_status=0`、`_native_owner_data_status=0`、`_native_owner_data_device=0x01000003`、`_native_owner_data_readonly=1`、`_native_owner_rosv_state=2`、`_native_owner_boot_shim_stage=0`（`apfs-boot-shim` 参数尚未开启，故未运行）。
  - 结论：**NativeRamBlock Data seed 已被内核挂载为 `/System/Volumes/Data`、firmlinks 设置成功（18 个）、read-only 状态正确、rosp=2**；此前的 `offline scratch Data mount failed` 仅由 Data UUID 与种子不匹配导致，挂载链本身已验证可用。
- 注意：本次 Data seed 复用的是 128 MiB `service-62mount.apfs`（vol UUID `BB0CE89F-BF9C-4E60-962F-8BE836A8F08B`，Q8BRestore），它缺少 `/private/var` 模板目录；日志显示 `launchd_main` 与 apfs_boot_util 仍在（本轮仍未开 `apfs-boot-shim=1`）。下一步：
  1. 若要继续走 `apfs-boot-shim=1`：给 QEMU 启动参数加 `apfs-boot-shim=1`（可选 `gpu-addon=1`），并让 Data 的 `/private/var/ngpu/bootshim/apfs_boot_util` 存在（编辑 Data seed 或用 `GpuAddon` 载荷写入）+ owner trust cache 接受该 shim；
  2. 生成正式 Data seed（UUID 与配置一致，带 `/private/var` 模板），放回 `CONFIG_XNU_OWNER_DATA_VOLUME_UUID=2A1EBF29-...` 的 1 GiB 空/模板卷或服务镜像卷；
  3. 重新观察 launchd 是否越过 mount-phase-1/2，继而出现 syslogd 等服务。

### round 79：apfs-boot-shim=1 已进内核；shim 文件本身缺失导致 stage 停在 1
- 新 candidate（`root-owner-data-svcseed`，含 `native_owner_macos_boot_shims` 等符号）开启 `apfs-boot-shim=1 gpu-addon=1` 启动参数后 QEMU 运行 70s：
  - `launchd_main=true`、`dyld_el0=true`、`stop=sample_end`；PID 2 `fsck`/PID 3 `fsck_apfs` rv=0；PID 4 `apfs_boot_util` 仍存活（仍是原厂程序）。
  - HMP 变量（25s）：`_native_owner_data_stage=5`、`_native_owner_firmlink_count=18`、`_native_owner_firmlink_skipped=1`、`_native_owner_firmlink_status=0`、`_native_owner_data_status=0`、`_native_owner_data_device=0x01000003`、`_native_owner_data_readonly=1`、`_native_owner_rosv_state=2`、`_native_owner_boot_shim_stage=1`、`_native_owner_boot_shim_status=2`。
  - 解析 `native_gpu_addon_mount`：stage 1 表示 `vnode_lookup(source=/private/var/ngpu/bootshim)` 失败，status=2（ENOENT）——即 Data seed（借用的 `service-62mount.apfs`）里还没有 `/private/var/ngpu/bootshim` 目录与 shim 文件，因此 bindfs union 未挂上，launchd 还是执行原厂 `apfs_boot_util`。
- 需要准备：编译 pinned `scripts/macos-boot-shims/apfs_boot_util.c` 为 arm64e 可执行文件并放进 Data seed 的 `/private/var/ngpu/bootshim/apfs_boot_util`（并加 owner trust cache）；或者利用 `GpuAddon`（/chosen/memory-map 的 NGPUADD2 压缩 addon）在启动时由内核写入 Data 的 `/private/var/ngpu/bootshim`（当前 QEMU 直接 start.bin 启动无 GpuAddon 载荷）。之后验证 `native_owner_boot_shim_stage=5`、`native_owner_boot_shim_status=0`。

## round 80：GpuAddon 注入 + 可执行 apfs_boot_util shim，launchd 越过 mount-phase-1/2（2026-12-30）

- 之前 round 79 停在 `_native_owner_boot_shim_stage=1/status=2`：Data seed 无 `/private/var/ngpu/bootshim/apfs_boot_util`。本轮在 QEMU-only 探针中新增 `/chosen/memory-map/GpuAddon` 注入（`Q8B_GPU_ADDON` 环境变量），按 `NGPUADD2` 格式将压缩 shim 放入探针物理内存尾部并写入 `/private/var/ngpu/bootshim/apfs_boot_util`。
- 本地编译 shim 曾遇到三个真实错误，逐一修复后验证：
  1. 手工缩签名导致 Mach-O `__LINKEDIT` 段越界（`llvm-objdump` malformed object）：保留完整段长度并补零。
  2. 自写 `_start` 缺 `LC_LOAD_DYLIB`：`execve` 返回 0 但 dyld abort `missing LC_LOAD_DYLIB (must link with at least libSystem.dylib)`。
  3. `-lSystem.B` 生成相对 `libSystem.B.dylib`：改为用 Zig 自带 `libSystem.tbd` 链接出绝对 `/usr/lib/libSystem.B.dylib`。
- 最终 shim（`out/dev/aes-full/shim-work/apfs_boot_util`，16864 字节，绝对 libSystem 路径，16 KiB CodeDirectory，CDHash `f03b409c8494a9ecc8c9b002df0b883428ee8ab2`）放入 GpuAddon（CDHash 加入 QEMU trust bundle 第三模块）后，QEMU 80s 采样结果（`out/q8b-root/qemu/run-root-shim-abs-spawn.json`）：
  - `launchd_main=true`、`dyld_el0=true`、`stop=sample_end`（无 panic/abort）；
  - `bootshim`: `_native_owner_data_stage=5, _native_owner_data_status=0, _native_owner_boot_shim_stage=5, _native_owner_boot_shim_status=0, _native_gpu_addon_files=1, _native_gpu_addon_written=1, _native_gpu_addon_failed=0`;
  - `spawn_calls`：`/sbin/fsck` → `fsck_apfs` → `/sbin/mount` → `apfs_boot_util 1`（返回 rv=0）→ `init_data_protection` → `rc.temporaryDataVolume` → `/sbin/mount` → `apfs_boot_util 2`（返回 rv=0）→ `deferred_install`、`MobileAssetEarlyBootTask`、`cc_fips_test`、`applekeystored`；
  - 采样停止时存活 PID 1 `launchd`、PID 11 `applekeystored`；`provider_status={state:6,kat:1,registered:1}`。
- 这一结果首次证明 owner shim 可被执行、launchd 越过 phase-1 与 phase-2，并推进到 launchd 早期用户态任务；仍未观察到 syslogd/WindowServer/登录会话，部分 launchd/non-zero 退出（如 PID 6/8 launchd rv=1）和 `service_processes=[]` 待继续定位。长时 180s 采样运行中（`out/q8b-root/qemu/run-root-shim-abs-180s.json`）。

## round 81：applekeystored SIGABRT 定位与 KeyStore 接入准备（2026-12-30）

- 180s 长采样（`out/q8b-root/qemu/run-root-shim-abs-180s.json`）与 70s msgbuf 采样（`run-root-shim-klog.json`）确认：PID 11 `applekeystored` 以 namespace 2、subcode 0x6（SIGABRT）退出，随后打印 `MACH Reboot`；`aks=1 offline-key-events=1 gpu-addon=1` 参数对照仍复现，因为当前候选没有 `native_keyevents`/AppleKeyStore 服务。此前 `service_processes=[]` 是该退出导致的启动中断，而非单纯采样窗口太短。
- 参考 `UniXNU-sheng-core` 中 `AppleKeyStoreState` 是固定提交 `f08daaacce161c5eb462c5fc29fc3aded248e1a9` 的子模块；已检出并冻结源码至 `ci/AppleKeyStoreState/`（上游 git blob 规范 LF 字节 `NativeKeyStoreEvents.cpp` SHA-256 `b639d5c0b1c3469bfb748d57074eb8d2b9eb4f4882a7586d9b9ab4ebf0ce43de`；Windows CRLF 检出字节为 `06ece18a…`）。参考组件说明其提供 AppleKeyStore 状态/selector 处理与软件包装层，不是硬件 SEP 密钥服务。
- 在 Q8B 内核树加入 `ci/Q8BKeyStoreProbe.cpp`（参考 QEMU KeyStoreProbe 的 Q8B 适配，提供 `native_aks_*` 适配函数和诊断存储，不再依赖 sheng 的 `boot_progress_ext` 外部定义）与 `ci/AksDiagExport.h`；在 `scripts/q8b_build_root_input.py` 增加固定组件编译、移除 `__DATA,__mod_init_func` 的 late-init 对象、加入 `XNU_EXTRA_LD_ARCHIVES`，并以 `-DQ8B_KEYSTORE_STATE=1` 控制调用；新增独立 `patches/xnu/q8b-keystore.patch`，在 `bsd_autoconf` 的 `IOKitBSDInit` 返回后调用 `native_keystore_probe()`；原 `q8b-software-aes.patch` 保持字节不变。
- 验证：`patches/xnu/q8b-keystore.patch` 已在原始 XNU 源码上顺序 `git apply --check` 通过；新增 `tests/test_q8b_keystore.py` 4 项通过，内核树完整单元测试 `Ran 156 tests ... OK (skipped=11)`；固定组件主机边界测试与 crypto/keybag 向量通过（Linux 下仅放宽 macOS 专用弱符号编译/链接选项，未改固定源码语义）。
- 尚未完成：本机无 macOS XNU 构建树与完整 UniXNU XNU 工具链，无法在本机生成新的 arm64e KeyStore 对象、重链 prelink 输入或复跑新 QEMU 样本；因此不能把本接入写成已编译/已运行结果。下一台 macOS 构建机需用 `q8b_build_root_input.py` 重建根输入，再以 `apfs-boot-shim=1 gpu-addon=1 aks=1 offline-key-events=1`（及当前 QEMU 探针）验证 `native_keyevents_stage/status`、AppleKeyStore 打开/selector 计数、`applekeystored` 是否存活、`syslogd`/WindowServer/登录会话是否出现。
