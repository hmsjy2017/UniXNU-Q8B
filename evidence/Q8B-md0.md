# Q8B 单核内存盘与 APFS 测试

2026-12-28 在 QEMU virt 上使用 v0.7 的原生输入（提交 `22fa07b`）和 [v0.8 设备树配置](Q8B-v08.md) 做对照。固定 mac17j 26C5035r 缓存和原版 XnuPrelink。把 4 MiB 全零盘放在设备树之后，按 16 KiB 对齐，计入内核保留区。没有接入真实磁盘。

| 对照 | 观察 |
| --- | --- |
| 默认包，无内存盘 | 进入根设备等待 |
| 原集合，添加内存盘和 `rd=md0` | 选中 md0 后，异常 PC `0xfffffff00c279220` 落在 `IOService::publishHiddenMedia` 的断言分支。源码要求 IOMedia 类已注册 |
| 再预链接 IOStorageFamily | 同一断言仍出现 |
| 预链接 APFS 及其依赖，并启用 `offline-apfs-load=1` | 进入挂载、内存盘读取和重试，无上述断言 |

最后一组比默认包多出 APFS、AppleEffaceableStorage、IOStorageFamily，依赖共 17 项，含内核共 11 个文件集成员。零未解析引用、零占位实现，两份代码完整性字段复核通过。本次集合 SHA-256 为 `67404494f9171359471de66d09ae75e37dbef7bc6fa8eccab97bd901b493fd1b`。

## 回归判据

[复现命令](../README.md#可选的-md0-空白盘测试) 使用与当前提交匹配的输入。[模拟脚本](../tests/qemu_md0.py) 从集合中解析符号和调用返回点。它读取菜单、内核、设备树和空白盘，模拟直接 EL1 交接。仅在临时副本中适配 virt GIC 和内存布局，不执行 UEFI。

两轮均观察到以下顺序。寄存器值只用于解释本次构建。

1. 到达上游 APFS 加载探针返回后的检查点，进入 `IOFindBSDRoot` 和 `mdevadd`。
2. `mdevlookup(0)` 返回设备号 `0x03000000`。进入 `vfs_mountroot`，`mdevopen` 使用相同设备号。
3. `mdevstrategy` 中 `buf_flags` 返回 `0x101`，包含 `B_READ`。随后 `buf_biodone` 返回。
4. `vfs_mountroot` 返回 `ENODEV`（19），再次进入 `IOFindBSDRoot`。观察期间未见 panic。

空白盘无法挂载。上游加载探针的初次采样显示加载返回值为 0、当时的注册标记为 0。仅凭检查点不能确认 APFS 注册成功或具体由哪个文件系统发起读取。这组早期模拟只验证空白盘路径。

## v0.8.0-md0 实机结果

2026-12-28 20:28:32 的实机照片中，首行显示 Q8B v0.8，底部参数为 `rd=md0 offline-apfs-load=1 -v serial=3`。七个方块均可见，Image4 和 AMFI 均已注册，信任缓存初始化返回。未见红色 panic。最后三行如下。

```text
BSD root: md0
vfs_mountroot failed errno=19
IOFindBSDRoot enter
```

这确认了实机已选中 md0，挂载未格式化的 4 MiB 空白盘返回 ENODEV，随后开始重试。画面无法单独证明底层读写完成。对应 `1d6dea4` 集合的 SHA-256 为 `ca77819ed9c3f6fe5a58ee4c3d929e810817b2d1ac4ed94af0fbb9d097879f64`。

## v0.9.0-beta.1 空 APFS 卷对照

保留上述集合、实机 ADT、启动参数和 EFI 二进制。用 Debian apfsprogs 0.2.0 的 mkapfs 生成一个 64 MiB 单卷镜像，apfsck 检查通过。测试包内镜像 SHA-256 为 `1f9009492c6b676a56d8991f50204af4ccde5515c97afaea0a15cdf9c055bb40`。重新创建卷时标识和摘要会变化。

QEMU 中 `mdevlookup(0)` 返回的设备号与打开的设备相同。观察到 B_READ 和 buf_biodone，随后 `vfs_mountroot` 返回 0，进入 IOSecureBSDRoot 和 bsd_utaskbootstrap。内核尝试加载 `/sbin/launchd`，得到 ENOENT（2），最终发生 Process 1 exec panic。早期对照日志也出现 devfs_kernel_mount 失败。空卷没有系统目录或可执行文件。

### 实机验证

2026-12-28 20:39:01 的 Q8B 照片中，绿色首行显示 Q8B v0.8，与此包复用的内核一致。启动参数为 `rd=md0 offline-apfs-load=1 -v serial=3`。七个方块、两项注册和信任缓存初始化返回均可见。

```text
BSD root: md0
vfs_mountroot mounted; authentication pending
vfs_mountroot enter
PANIC
Process 1 exec of /sbin/launchd failed, errno 2 @kern_exec.c:10889
```

绿色结果行在 `vfs_mountroot()` 返回 0 后绘制。琥珀色阶段行保留的是调用之前的提示。结合后续 PID 1 错误，可以确认实机挂载了这份 APFS 内存盘并尝试执行启动程序。应用补丁后的 `bsd/kern/kern_exec.c:10889` 在最后一个候选路径执行失败时报告该 panic。空卷缺少 `/sbin/launchd`，与 ENOENT（2）一致。

这个结果没有证明系统卷认证、用户态代码执行、持久写入或物理存储控制器可用。没有修改 XNU 认证逻辑。

## v0.9.0-beta.2 APFS 文件读取对照

保留 beta.1 的内核集合、设备树、EFI 二进制和启动参数。菜单为 `Q8B v0.9.0-beta.2 | APFS lookup | 1d6dea4`，绿色首行仍为 `Q8B v0.8`。镜像路径为 `EFI/UniXNU/Payloads/lookup-md0.apfs`，本次镜像 SHA-256 为 `cc10f4fe9fecda38567d6feb31ec1857bc002bfae703b333c9e4234caba7293f`。

### 镜像制作与复核

在隔离的 x86_64 QEMU 客户机中使用 Debian Linux 6.12.117 和 linux-apfs-rw 0.3.13。仅将 beta.1 空镜像的新副本作为 virtio 临时盘连接给客户机，不接入宿主机磁盘。将副本以 APFS 的 `readwrite,rw` 选项挂载到客户机的 `/mnt` 后，以 root 执行以下操作。

```sh
mkdir /mnt/sbin /mnt/dev
printf '%s\n' 'Q8B APFS lookup probe v0.9.0-beta.2 - plain text, no executable code' > /marker
cp /marker /mnt/sbin/launchd
chmod 0755 /mnt/sbin/launchd
sync
umount /mnt
```

将同一镜像只读重挂到 `/mnt`，用 `cmp /marker /mnt/sbin/launchd` 核对 69 字节内容。卸载、关闭客户机后，打包脚本用 apfsck 检查临时副本。完整命令见 [README](../README.md#v090-beta2-apfs-文件读取测试)。纯文本标记没有脚本解释器声明或可执行代码。

### ARM64 QEMU 验证

在 virt 上直接交接 XNU，三种镜像使用同一集合。空白盘挂载返回 19 后重试，空 APFS 卷挂载返回 0，执行 `/sbin/launchd` 返回 2。带标记的卷通过了下列检查。

1. `vfs_mountroot` 返回 0，进入 `IOSecureBSDRoot` 和 `bsd_utaskbootstrap`。
2. `load_init_program_at_path` 收到 `/sbin/launchd`。只检查这个路径之后的读取和执行返回值，前一个候选路径返回的 2 不计入结果。
3. `exec_activate_image` 调用的 `vn_rdwr` 返回 0，随后 `load_init_program_at_path` 返回 ENOEXEC（8），触发预期的 Process 1 exec panic。对应本次构建的 `bsd/kern/kern_exec.c` 第 3114、3191、10889 行。

模拟跟踪能验证文件读取调用成功，未逐字节检查 XNU 读取缓冲区。

### beta.2 实机验证

2026-12-28 21:04:35 的照片 `WIN_20261228_21_04_35_Pro.jpg` 显示绿色首行 Q8B v0.8，启动参数与 beta.1 相同。关键输出如下。

```text
BSD root: md0
vfs_mountroot mounted; authentication pending
vfs_mountroot enter
PANIC
Process 1 exec of /sbin/launchd failed, errno 8 @kern_exec.c:10889
```

实机从空卷的 ENOENT（2）变为文本标记的 ENOEXEC（8），与 QEMU 对照一致，符合[测试说明](../ci/APFS-lookup.txt)。照片能确认执行格式错误，未直接记录读取函数的返回值。尚未验证系统卷认证或用户态程序运行。

## v0.9.0-beta.3 Mach-O 加载测试

使用 Debian LLVM 19.1.7 编译[测试程序](../tests/probe.c)，以 macOS 13 为最低目标版本。该程序只返回 0，不使用 SDK 头文件。链接器生成 ARM64 PIE、LC_MAIN、指向 `/usr/lib/dyld` 的 LC_LOAD_DYLINKER 和 ad hoc 签名。没有修改内核认证配置。

```sh
clang -target arm64-apple-macos13 -ffreestanding -Os -c tests/probe.c -o out/probe.o
ld64.lld-19 -arch arm64 -platform_version macos 13.0 13.0 -adhoc_codesign -o out/probe out/probe.o
llvm-objdump --macho --private-headers out/probe
```

沿用 beta.2 的隔离客户机步骤，从 beta.1 新复制一份空卷。将编译出的 `probe` 作为客户机的 `/marker` 传入，跳过写入纯文本的 printf 步骤。将它复制到卷内的 `/sbin/launchd`，权限为 0755。未放入 dyld 或系统库。只读重挂后 cmp 一致，apfsck 通过。打包命令见 [README](../README.md#v090-beta3-mach-o-加载测试)。

- 16864 字节的 probe SHA-256 为 `0b791a4f97264b329e44a3c01b02b41bdc050a03e2ef4c924625851249ac613b`，从仓库源码重新构建后相同。
- 64 MiB 的 APFS 镜像 SHA-256 为 `e4fc548ba2b6a43b8994c3c415c80dacb77f88819393cb53422f172c6207e1ce`。

### QEMU 对照结果

沿用 `1d6dea4` 的 md0 内核。挂载成功后，内核尝试执行 `/sbin/launchd`，读取返回 0。实际跟踪到的后续调用如下。

```text
_load_machfile
_os_reason_create namespace=3 code=0x1
_load_code_signature returned x0=0x4
_load_dylinker
_namei returned x0=0x2
_load_dylinker returned x0=0x8
_load_machfile returned x0=0x8
_load_return_to_errno returned x0=0x2
_os_reason_create namespace=9 code=0x1
PID 1 SIGKILL panic
```

在本次构建中，`get_macho_vnode` 被内联到 `load_dylinker`。根据 `bsd/kern/mach_loader.c:4150` 的错误处理和 `mach_loader.h:144` 的定义，查找返回 ENOENT（2），转换为加载器内部的 LOAD_ENOENT（8），再转回 BSD ENOENT（2）。beta.2 的数字 8 来自 BSD ENOEXEC，两者含义不同。结合加载命令和镜像内容，判断缺少的是 `/usr/lib/dyld`。

增加退出原因跟踪后，QEMU 还记录了更早的签名错误。`bsd/sys/reason.h:147,313` 将 3/0x1 定义为 OS_REASON_CODESIGNING 和 CODESIGNING_EXIT_REASON_TASKGATED_INVALID_SIG。`load_code_signature` 返回 LOAD_FAILURE（4）。本次模拟随后仍进入动态加载器查找。测试程序的 ad hoc 签名没有通过这次验证，不能据此预计补齐 dyld 就能运行。

### beta.3 实机验证

2026-12-28 21:38:57 的照片 `WIN_20261228_21_38_57_Pro.jpg` 显示绿色首行 Q8B v0.8，参数为 `rd=md0 offline-apfs-load=1 -v serial=3`。关键输出如下。

```text
BSD root: md0
vfs_mountroot mounted; authentication pending
vfs_mountroot enter
PANIC
unexpected SIGKILL of init  with reason -- namespace 9 code 0x1 description none
```

这与[测试说明](../ci/APFS-macho.txt)的预期和 QEMU 最后一次创建的退出原因一致。`bsd/sys/reason.h:153,320` 将 9/0x1 定义为 OS_REASON_EXEC 和 EXEC_EXIT_REASON_BAD_MACHO。`bsd/kern/kern_exec.c:2106–2118` 在多种 Mach-O 加载失败时使用这一通用原因。`bsd/kern/kern_sig.c:2088` 在 initproc 收到 SIGKILL 时输出了上述 panic。

实机已通过本轮预期失败对照。照片能确认挂载和最终退出原因，无法单独确认较早的签名错误或 dyld 路径查找结果。没有证据显示已执行用户态指令或完成系统卷认证。下一步需要验证匹配版本的原始签名程序与系统依赖。

## v0.9.0-beta.4 恢复环境程序加载测试

本轮复用 Actions 52292076664 的 v0.8 md0 集合、EFI、实机 ADT 和启动参数。只更换菜单和内存盘，未执行恢复或安装流程。Q8B 实机待测。

### 输入与离线核验

使用固定 UniXNU 配置中的 Apple 26C5035r UniversalMac IPSW，按 k114cap 的 BuildManifest 提取两个组件。两份 IM4P 的 SHA-384 都与清单 Digest 一致。原始 SHA-256 如下。

| 组件 | 文件 | SHA-256 |
| --- | --- | --- |
| RestoreRamDisk | 141-22079-021.dmg | c1a9ff0be65d2ed6f272ee5a285b97be0a6d5413906a997a6a784fab29f8b897 |
| RestoreTrustCache | Firmware/141-22079-021.dmg.trustcache | a4f40c7897ae30aefdcce74a0444bd27918dbe79eea0c5e244ce7c46d22634f0 |

原盘 SystemVersion.plist 显示 macOS 27.3、26C5035r、Restore。7-Zip 按 APFS 打开，起点在 IM4P 头后 27 字节处。[提取脚本](../scripts/restore_probe.py)根据[文件清单](restore-26C5035r.sha256)核验 60 个原始文件，共 59,843,392 字节。从 /sbin/launchd 递归检查两个 ARM64 切片的加载命令，包含 /usr/lib/dyld。缺少的 /usr/lib/libobjc-env.dylib 仅为弱引用。该检查不覆盖运行期按需打开的文件、服务配置和数据目录。

配套 RestoreTrustCache 是版本 1 的 rtsc 模块，共 1,058 条记录。120 个切片的主 CodeDirectory 哈希和哈希类型均在原始缓存中。这里只检查离线对应关系。当前上游 bundle-ipsw-trust.py 和本次 DarwinBoot 的 ValidTrustCaches 要求版本 2。本包没有加载或转换此缓存，未修改代码签名、AMFI 和系统卷认证逻辑。缺少这份缓存是否足以解释本次拒绝，尚未验证。

### 制作与回读

用 mkapfs 在独立的 128 MiB 新镜像中创建 Q8BRestore 卷。沿用 beta.2 的隔离 Linux 客户机，仅连接这份文件作为 /dev/vda。把提取目录作为 /payload、文件清单作为 /files.sha256 放入临时 initramfs，文件权限设为 0755。在客户机内执行下列步骤。

```sh
mount -t apfs -o readwrite,rw /dev/vda /mnt
mkdir -p /mnt/dev /mnt/private/var /mnt/private/tmp
cp -R /payload/. /mnt/
sync
umount /mnt
mount -t apfs -o ro /dev/vda /mnt
(cd /mnt && sha256sum -c /files.sha256)
umount /mnt
```

只读重挂后 60 项全部通过。关机后 apfsck 通过，打包和模拟前分别用 7z 检查卷内路径、权限和 SHA-256。镜像摘要为 `18c7611b13f77c410dc9ffd42f1ced637fecadacfadd0b870c96d3ce4e886ab1`。新卷的标识和时间会变化。见[打包命令](../README.md#v090-beta4-恢复环境程序加载测试)。

### ARM64 QEMU 结果

使用 tests/qemu_md0.py 的 --restore-probe 模式，直接交接内核。挂载返回 0。以下省略内存盘 I/O 及地址。

```text
/sbin/launchd
_vn_rdwr returned 0
_load_machfile
_os_reason_create 3/0x1
_mac_vnode_check_signature returned 1
_ubc_cs_blob_add returned 1
_load_code_signature returned 4
_load_dylinker
_namei returned 0
_os_reason_create 3/0x1
_mac_vnode_check_signature returned 1
_ubc_cs_blob_add returned 1
_load_code_signature returned 4
_load_dylinker returned 0
_load_machfile returned 0
_exec_resettextvp
_process_signature
_os_reason_create 9/0x8
PID 1 SIGKILL panic
```

两次 mac_vnode_check_signature 都返回 EPERM（1），ubc_cs_blob_add 将错误传回，load_code_signature 返回 LOAD_FAILURE（4）。见本次 XNU 的 bsd/kern/ubc_subr.c:4893 和 bsd/kern/mach_loader.c:3896。与 beta.3 相比，dyld 查找和两个加载函数均已返回成功。随后 process_signature 创建 OS_REASON_EXEC / EXEC_EXIT_REASON_SECURITY_POLICY（9/0x8）。没有观察到 mac_proc_check_launch_constraints 入口，与 bsd/kern/kern_exec.c:11357 的 ip_mac_return 分支一致。尚未证明用户态指令开始运行或根卷已完成认证。

### 诊断增强与复测边界

本轮没有更换内核、EFI、恢复卷或任何认证材料，增加了三项独立核验。

- `restore_probe.py` 在整文件 SHA-256、依赖闭包和原始缓存 CDHash 匹配之外，逐项校验两个切片的主 CodeDirectory 中连续 16 KiB SHA-256 代码槽。`--audit-existing` 可只读检查已有提取目录，省去重复解压。有意修改代码页首尾、末页及目录结构的合成负对照均被拒绝。
- `qemu_md0.py` 跟踪信任缓存查询、MAC 凭证更新及 `process_signature` 前后的退出原因。新增低 48 位地址范围内的 CPU 轨迹，不过低地址本身不代表 EL0，必须由 PSTATE 确认异常级别。
- 独立 ARM64 QEMU 小型正对照先在 EL1 执行启动代码，再经 ERET 进入 EL0，写入寄存器测试值。检测器识别了首次 EL0 PC，并正确拒绝不完整或异常级别不一致的合成轨迹。

2026-12-28 复测通过 22 项单元测试。只读核对 60 个文件、120 个主 CodeDirectory 和 3,482 个代码槽，全部匹配。完整 beta.4 模拟中，两个文件的查询类型均依次为 1、2、3，长度均为 20 字节。通过 AMFI 导入桩和集合重定位表定位调用返回点，六次均返回 KERN_NOT_FOUND（56）。mac_cred_check_label_update_execve 返回 1 是请求更新的布尔值。实际更新时 mac_error_select 返回 EPERM（1），exec_handle_sugid 返回 0，随后 process_signature 创建 9/0x8。低地址范围内只见 EL1，未观察到 EL0。

官方信任材料仍保持原样。现有上游 `bundle-ipsw-trust.py` 要求精确的 v2 模块；XNU `load_static_trust_cache` 从 `chosen/memory-map/TrustCache` 读取启动缓存，并将首个模块作为静态类型传给 `amfi->TrustCache.loadModule`。这仅确认调用链，尚不能证明该 AMFI 运行库支持本次 v1 恢复模块，也未证明缺少它是唯一拒绝原因。

### beta.5 用户态入口

2026-12-28，ARM64 QEMU 直接交接内核。实机尚未验证本包。beta.4 与 beta.5 使用相同的 v0.8 内核集合、EFI 二进制、启动参数、设备树种子和 128 MiB APFS 镜像。beta.5 新增同一份 26C5035r IPSW 的 k114cap 静态信任缓存及 ADT 占位。未修改签名、AMFI 或系统卷认证检查。

**输入核对**

- `StaticTrustCache` 为 `Firmware/141-22233-021.dmg.aea.trustcache`，原始 IM4P 长 445,681 字节，SHA-384 与 BuildManifest 一致。原始 v2 模块含 18,568 条记录。去掉固定封装，添加模块数 1、首偏移 8 的小端头。模块本身保持逐字节一致，结果与上游 `bundle-ipsw-trust.py` 输出一致，SHA-256 为 `e2bf2eefdb07257df40fea944201080a69503aa940f67713339555a3b605afe6`。
- 离线按 CDHash 和哈希类型匹配，静态缓存覆盖 120 个切片中的 10 个，包括 launchd 和 dyld 的两个 ARM64 切片各一对。其余切片的运行期验证结果未知。没有加载或转换 v1 恢复缓存。
- 在原有 RAMDisk 占位之后添加 16 字节全零 TrustCache 属性。QEMU 按 DarwinBoot 的布局将缓存放到内存盘之后，按 16 KiB 对齐，向内存副本的 `chosen/memory-map/TrustCache` 写入物理地址和真实字节数。保留 USB 上的实机 GIC 地址和空占位。

**对照结果**

| 观察点 | beta.4 | beta.5 |
| --- | --- | --- |
| 两个文件各自的缓存查询（类型 → 返回值） | 1 → 56、2 → 56、3 → 56 | 1 → 0、3 → 56、1 → 0 |
| 两次 mac_vnode_check_signature | 均为 EPERM | 均为 0 |
| 两次 ubc_cs_blob_add 和 load_code_signature | 分别为 1 和 4 | 均为 0 |
| mac_cred_check_label_update_execve / mac_error_select | 1 / 1 | 1 / 0 |
| process_signature 后 | 9/0x8，PID 1 被终止 | 进入 mac_proc_check_launch_constraints，类型 0 查询返回 0 |
| /sbin/launchd 的 load_init_program_at_path | 未成功返回 | 返回 0 |
| EL0 | 未观察到 | dyld 入口与首个分支匹配 |

**用户态证据**

两个执行块的 PSTATE 均为 EL0t。解压包回归的首个 PC 为 `0x1009f0bf0`，减去固定 arm64e dyld 的 LC_UNIXTHREAD 入口偏移 `0x4bf0`，得到 16 KiB 对齐的装载基址 `0x1009ec000`。第二个 PC 为 `0x100a1c594`，对应首个分支目标偏移 `0x30594`。自动测试允许基址变化。随后 shared_region_check_np、getpid、open、write 的处理函数收到与 process_signature 一致的进程指针。回归在首批 write 后停止，不据此推断调用返回值、launchd 主程序启动或服务持续运行。

ZIP 共 20 个文件，含 19 项文件摘要和清单。解压后逐项核对并再次执行 `--static-probe`，结果一致。ZIP SHA-256 为 `dc9ed388378855b5da5ae28ec88fc8913f3802489140f08f73d7e573eeb62c90`。[实机测试方法](../ci/APFS-static.txt)。
