# QEMU 到达 launchd 主程序入口（完整上游 SoftwareAES + 原厂 RestoreTrustCache 条目）

2026-12-29 · QEMU-only · 26C5035r / arm64e / 16 KiB · 62 文件 syslogd 服务卷 · 新完整上游 `software-service`（集合 `f6bb5324…`）

## 1. 前置结果

上一轮已确认 ignition 之后停在 `_abort_with_payload`，dyld 原因为：

```text
Library not loaded: /usr/lib/libSystem.B.dylib.
  Referenced from: /sbin/launchd.
  Reason: tried: '/usr/lib/libSystem.B.dylib' (code signature invalid in
  <E595A290-D6DF-3C11-9424-D6BA5E9FD6D1> ... (errno=1))
```

离线核对：该 arm64e 切片的主 CodeDirectory CDHash（`4ac59b88…a173`）不在 StaticTrustCache，但在原厂 RestoreTrustCache v1（`141-22079-021.dmg.trustcache`）中。详见 `evidence/Q8B-dyld-abort-libsystem.md`。

## 2. QEMU-only 信任缓存 bundle

为验证缺少原厂 v1 RestoreTrustCache 是否就是该 abort 的唯一原因，在**不改内核、不改 AMFI、不改代码签名、不伪造条目**的前提下，构造仅用于 QEMU 的 bundle：

- 模块 0：`out/strict/usb/EFI/UniXNU/Payloads/kernel.macho.trustcache` 的原始 StaticTrustCache 模块字节（445,656 字节）**原样保留**；
- 模块 1：原厂 RestoreTrustCache `141-22079-021.dmg.trustcache` 去掉 23 字节 IM4P 包装后的内容：
  - 保留 16 字节 UUID 与 1,058 条记录；
  - 仅将模块版本字段从 1 改为 2（v2 容器格式），每条 22 字节记录保持原 20 字节 CDHash / 类型不变，追加 2 字节零字段（v2 的 24 字节记录布局）；
  - 未添加、修改或删除任何 CDHash，未修改任何代码签名或 AMFI 检查。

生成文件：

```text
out/v09/beta7/52534619450/manifest/trustcache-probe/restore_v2_bundle.bin
size=471084  sha256=14a6ba0962adbcc482b1180f6e73c82be0d4160acbba99e200e81dda3655d2ea
bundle header: num_caches=2, offsets=[12, 445668]
```

该 bundle 仅由 `out/dev/aes-full/qemu_md0_probe.py`（QEMU probe 副本，不进入实机包）使用；原 `tests/qemu_md0.py`、`tests/qemu_system.py` 与主线树均未改动。`qemu_md0_probe.prepare` 仅接受“模块 0 与原始 StaticTrustCache 完全一致、bundle header 为 2 个模块”的探针输入，并且 IM4M 验证仍对原 StaticTrustCache 执行 `qemu_manifest.manifest_hash`；原始 IM4M 签名链、Image4 和 AMFI 检查均未关闭。

## 3. 运行结果

命令核心：

```powershell
$env:Q8B_TC_BUNDLE = '<...>\restore_v2_bundle.bin'
python -B out/dev/aes-full/run_abort_probe.py `
  --candidate out\v09\beta7\52534619450\software-service `
  --service-image D:\GitHub\UniXNU-Q8B\out\dev\p0\syslogd.apfs `
  --manifest D:\GitHub\UniXNU-Q8B\out\dev\p0 `
  --usb out\strict\usb --tree D:\GitHub\UniXNU-Q8B\out\v09\beta4\verified `
  --seconds 60 --out out\v09\beta7\52534619450\manifest\trustcache-probe.json
```

结果（`manifest/trustcache-probe/result.json`，完整日志 `manifest/trustcache-probe/probe.log`）：

| 字段 | 值 |
| --- | --- |
| `launchd_main` | **true** |
| `launchd_base` / `main_offset` / `main_pc` | `0x10242c000` / `0x16a90` / `0x102442a90` |
| 主程序首条指令执行 | 单步触发 demand-page fault 进入内核异常向量后继续，在 `main+4 = 0x102442a94`、EL0（pstate `0x60001000`）命中；确认首条 `PACIBSP` 已执行 |
| `dyld_el0` | true |
| `nonce_request` | selector 2212 (0x8a4)，bits 128，bytes 16，op 0，IV present，**`ioreturn=0x0`** |
| `aes_at_stop` | `unsupported_key=0`、`last_unsupported_selector=0`、`last_unsupported_bits=0`、`bad_requests=0`、`nonce_key_uses=10`、`local_hw_key_uses=0`、`key_queries=0`、`refused_queries=0`、`last_refused_query=0` |
| `provider_status` | `state=6`、`kat=1`、`registered=1`、`hardware_key_uses=0` |
| `image4_complete_entered` | true |
| `image4_events` | `wait, provider, returned, uncork, signature` |
| `ignition_handler_entered` / `returned` | true / true |
| `ignition_result` | 0 |
| `ignition_sysctl` | `{returned:true, result:0, bytes:132}` |
| `processes`（停止时） | PID 1 `launchd`（observed_init=true）、PID 2 `launchd`（observed_init=false）、PID 0 `kernel_task` |
| `service_processes` | `[]` |
| `stop` | **`exit`**（命中 `_exit1`） |

## 4. 结论

- 将原厂 RestoreTrustCache 条目以合法 QEMU-only v2 bundle 提供给内核后，`_abort_with_payload` 消失，**QEMU 已到达并执行 `/sbin/launchd` 主程序入口**，完整链路为：

```text
完整上游 SoftwareAES KAT/注册
 → 启动 nonce performAES(0x8a4) 返回 0x0，nonce_key_uses=10
 → Image4 完成回调
 → ignition_blob 返回 0，ignition sysctl 返回 132 字节
 → dyld 进入 EL0
 → launchd 主程序入口执行（launchd_main=true）
 → 命中 _exit1（stop=exit）
```

- `confirm_main` 的原始内存读在本环境返回 QEMU gdb `E14`（主程序页尚未 fault-in）；probe 通过“单步进入异常向量 → 继续到 `main+4` 断点”验证了首条指令实际执行，未放宽该入口检查的语义。仓库原有 `qemu_system.py::confirm_main` 仍未改，后续如需在正式测试中接受 demand-paged main，需要同步修正该辅助函数。
- **剩余 QEMU 卡点**：`stop=exit` 且 `service_processes=[]`；launchd 在主程序执行后退出，尚未观察到 syslogd 等服务进程。需要进一步区分 launchd 正常退出、配置/卷不完整、缺少服务依赖或新的认证/策略拒绝。
- 本结果全部为 **QEMU 模拟**；未运行于 Q8B 实板，未修改实机包、主线文件或认证策略。

## 5. 后续：忽略非 init 退出后的观测

首次到达 `launchd_main` 时，probe 在第一个 `_exit1` 断点停止。扩展 probe 读取退出参数后确认：

- 退出进程为 **PID 2 `launchd`**（`observed_init=false`，非 PID 1；读取 `struct proc.p_ppid` 得 **ppid=1**，即 PID 1 launchd 的子进程），退出参数 `x1=1`（exit status 1）；
- PID 1 `launchd`（`observed_init=true`）仍在进程表中，内核状态未 panic。

随后将 probe 调整为：仅忽略并记录非 init 退出，不把首个非 init `_exit1` 当作停止条件（仓库原有 `qemu_system.py` 未改）。首次实现时未在 `continue` 前正确越过当前 `_exit1` 断点，QEMU 反复在同一 PC 报告同一 PID 2（12,875 次），属于 probe 断点步进问题而非真实 spawn 循环；在 `continue` 前禁用该断点、单步越过并重新启用后，30 秒采样结果：

- `stop=sample_end`、`launchd_main=true`，`dyld_el0=true`，授权/nonce/Image4/ignition 结果保持不变；
- 进程表最终仍有 PID 1 `launchd`（observed_init=true）、PID 2 `launchd`（observed_init=false）、PID 0 `kernel_task`；
- `non_init_exits` 只记录到 **1 次**：PID 2 `launchd`（ppid=1）退出（`rv=1`），之后进程表仅剩 PID 1 `launchd` 与 `kernel_task`；不存在持续 spawn/exit 循环；
- **`service_processes=[]`**，仍未观察到 syslogd 等服务进程；
- 将 guest serial 输出改写到文件（`-serial file:...`）后日志为 0 字节，该配置下无法用串口捕获 launchd 控制台消息。

因此当前卡点已从“未到达 launchd main”变为：**launchd PID 1 已执行主程序并保持存活，PID 2 `launchd` 子进程以状态 1 退出一次，服务进程未出现**。下一步应定位 PID 2 的创建者/退出来源与启动配置（服务卷内容、`/dev/console`、bootstrap/Mach 服务或 launchd 子进程职责），继续在保持认证检查不变的前提下推进 services/syslogd。

## 6. PID 2 launchd 退出原因：launchd 尝试启动 `/usr/libexec/rc.temporaryDataVolume`

在 QEMU probe 中增加对 `_posix_spawn` / `_execve` 的只读跟踪（`Q8B_TRACE_SPAWN=1`，结果 `manifest/trustcache-probe/spawn-trace.json`）后，捕获到 launchd PID 1 的 spawn 调用：

```text
kind=posix_spawn
proc=0xfffffff535580f90 (PID 1)
path=/usr/libexec/rc.temporaryDataVolume
```

同时确认该子进程：

- `pid=2`、`ppid=1`、`name=launchd`（fork 后 exec 未完成，comm 仍为 launchd）
- 退出 `rv=1`（一次）

因此 PID 2 不是第二个常驻 launchd，而是 PID 1 launchd 为执行 `/usr/libexec/rc.temporaryDataVolume` 创建的子进程；该路径在 62 文件服务卷中不存在，`posix_spawn` 失败后子进程退出 1，launchd PID 1 保持存活但未继续拉起服务。

补充对照：

- 已检查原厂 Restore DMG（`141-22079-021.dmg`）目录；其中没有 `usr/libexec/rc.temporaryDataVolume`（该 helper 属于完整 macOS 系统卷，而不是 Restore 60 文件集）。
- 本地资产核对：`out/v09/beta4/verified` 的 `sbin` 只有 `launchd`（无 `mount`/`shutdown` 等）；在 `D:\GitHub\UniXNU-Q8B` 与内核树的 `out` 目录递归搜索 `rc.temporaryDataVolume` 均未找到；本地可用的 macOS 镜像只有 Restore DMG `141-22079-021.dmg`（385,875,995 字节），没有完整 macOS 27.3 26C5035r IPSW/系统卷。
- 原始 IPSW 已确认（`out/UniXNU/profiles/os/macos-27.3-26C5035r/profile.toml`）：`https://updates.cdn-apple.com/2026FallSeed/53df7654-4865-4259-8dae-30177b76f104/UniversalMac_27.3_26C5035r_Restore.ipsw`，HTTP HEAD 200，`Content-Length=27,206,093,542` 字节。远程读取其 BuildManifest（26C5035r / k114cap）确认大组件包括：`OS = 141-22233-021.dmg.aea`（11,408,506,880 字节，AEA）、`Cryptex1,SystemOS = 141-22145-021.dmg.aea`（2,483,027,968 字节）、`BaseSystem = 022-22253-021.dmg.aea`（1,308,622,848 字节）、`RestoreRamDisk = 141-22079-021.dmg`（385,875,995 字节，即本地已有）。完整系统卷在 `OS`（AEA 加密镜像）中，本地没有下载/解密；仓库工具 `unixnu.ipsw` 支持 HTTP Range 读取，但 11.4 GB AEA 需要 macOS `aea` 工具与密钥，不能在当前阶段直接快速取得 `rc.temporaryDataVolume`。
- 额外用远程 Range 读取并解出较小的 `Cryptex1,AppOS = 141-22106-021.dmg`（54,525,952 字节，2,918 个文件），用 7z 检查其 `usr/libexec`：只有 Safari/浏览器相关组件，没有 `rc.temporaryDataVolume`。这说明 helper 不在 AppOS cryptex；仍需 `OS` 或 `Cryptex1,SystemOS` 的 AEA 解密内容（或用户提供原始提取文件）。
- 已通过 `proxy.picx.top` 取得跨平台 blacktop `ipsw` v3.1.764（Windows），`ipsw fw aea <file> -k` 可取 AEA key（纯 Go 解密）。用它提取原始 `Cryptex1,SystemOS=141-22145-021.dmg.aea`（2,483,027,968 字节）到 `out/v09/beta4/ipsw/26C5035r/141-22145-021.dmg`（2,917,138,432 字节，解密后磁盘镜像）；7z 列表显示其内容为 `System/Library/...` 系统框架（6,783 个文件），**不包含 `usr/libexec/rc.temporaryDataVolume`**。因此 helper 也不在 SystemOS cryptex，最可能在 `OS` 基础系统卷中；已启动后台远程 Range 下载 `OS=141-22233-021.dmg.aea`（11,408,506,880 字节），完成后将解密并在其中搜索 helper。
- 已通过 HTTP Range 下载并解密 `OS=141-22233-021.dmg.aea`（11,408,506,880 字节 → `out/dev/aes-full/os-aea/141-22233-021.dmg`，14,493,417,472 字节），7z 列表显示 `usr/libexec` 本身也**没有** `rc.temporaryDataVolume`；随后下载并解密 `BaseSystem=022-22253-021.dmg.aea`（1,308,622,848 字节 → `out/dev/aes-full/basesystem-aea/022-22253-021.dmg`，1,811,589,120 字节），确认其中存在：
  - `usr/libexec/rc.temporaryDataVolume`：31 字节内容为 `/usr/libexec/rc_script_wrapper`（symlink/目标字符串）；
  - `usr/libexec/rc_script_wrapper`：52,368 字节 arm64e 可执行文件；
  - `usr/libexec/rc.temporaryDataVolume.sh`：4,238 字节 shell 脚本（检查 `/System/Library/Templates/Data`，调用 `bs-data-tasks`、`umount`、`mount_tmpfs`、`ditto`、`setlanguage`、`prebootensurer` 等 BaseSystem 用户态工具）。
  因此 helper 位于 **BaseSystem**（不是 Restore/OS/SystemOS/AppOS）；仅把三个 helper 文件加入 62 文件服务卷还不够，脚本需要完整 BaseSystem 用户态与目录模板。下一步需要构造 QEMU-only 的 BaseSystem 级服务卷（或包含其依赖闭包的较大 APFS 卷；现有 `qemu_md0.prepare` 的 128 MiB 服务卷限制也需要在 QEMU probe 中扩展）。
- 已取得并解析 `Ap,BaseSystemTrustCache`（`Firmware/022-22253-021.dmg.aea.trustcache`，26,639 字节 IM4P；payload 为 v2 `trst`，1,108 条 24 字节记录）。核对确认此前不在 StaticTrustCache/RestoreTrustCache 的 BaseSystem 二进制已被它覆盖：
  - `rc_script_wrapper` CDHash `2f94e5d8…`：在 BaseSystemTrustCache 中；
  - `bs-data-tasks` `b6186e68…`、`prebootensurer` `4d6e808b…`、`setlanguage` `4c5b28f1…`、`ditto` `f8c7b46c…`、`bin/sh` `e91b2370…` 均在 BaseSystemTrustCache 中。
  - 另外 `Cryptex1,SystemTrustCache`（3,503 字节，144 条 v2）与 `Cryptex1,AppTrustCache`（2,135 字节，87 条 v2）也可取得。
  - 这些 BaseSystem 二进制约需额外依赖：CoreFoundation、IOKit、APFS、Foundation、Bom、libz/lzma/bz2 等，现有 62 文件卷只有其中一部分（60 文件清单中的库）；构造服务卷时需从 BaseSystem 按 Mach-O 依赖闭包提取，并把 BaseSystemTrustCache 条目合入 QEMU-only 信任缓存束（作为第二静态模块，保持原始 CDHash 条目不变）。
- 已生成合并信任缓存束 `out/dev/aes-full/trustcache-probe/restore_basesystem_v2_bundle.bin`：模块 0 为原 StaticTrustCache（18568 条），模块 1 合并 RestoreTrustCache（1058 条，v1→v2）、BaseSystemTrustCache（1108 条）、SystemTrustCache（144 条）、AppTrustCache（87 条）原始条目，按 CDHash 排序去重后共 2194 条；bundle SHA-256 `881fe3953f744fbb8b87caae7d7a7d7ae2d5c236b72973a4f4aae60c26254cfe`。其中 `libSystem` 与 `rc_script_wrapper` 条目均在。
- 依赖闭包核对：helper 二进制/脚本 + `System/Library/Templates/Data`（1117 文件）直接文件约 5.4 MiB；CoreFoundation/IOKit/APFS/Foundation/Bom 及 libz/lzma/bz2 的 Mach-O 二进制位于 BaseSystem 的 dyld shared cache。BaseSystem `System/Library/dyld` 合计 **1,528,387,439 字节（约 1.53 GB）**，超过当前 QEMU 探针 `WINDOW = 1 GiB` 的 RAMDisk 窗口；要跑完整 BaseSystem 用户态，QEMU-only 探针需增大窗口/内存（并验证内核 boot_args 窗口兼容）或裁剪出所需 shared cache 子集。
- 已实际构造一次 QEMU-only 大三卷实验：从 62 文件 `syslogd.apfs` 提取底座，加入 BaseSystem helper 二进制/脚本、`Templates/Data`（1117 文件）和完整 `System/Library/dyld` shared cache，生成 `out/dev/aes-full/basevol/extra.apfs`（1,992,294,400 字节，SHA-256 `005c46236dac6f0b4aefa4f2d344cb3e846e7b2c40cbc8539e29fce0a8eb5184`）；在 x86_64 Linux 客户机中挂载、写入、只读复核成功（`Q8B_BASE_VERIFIED`，`rc_script_wrapper` 与 `rc.temporaryDataVolume` 均为原厂副本）。QEMU probe 采用 `WINDOW=2 GiB`、`-m 6200` 时，该大卷在内核进入 Image4 storage 之前触发早期 `_panic`（无串口输出）；同样 `WINDOW=2 GiB`/`-m 6200` 配小卷仍能正常到 `launchd_main=true`，说明早期 panic 与大卷（md0/APFS/shared cache）相关，而非窗口参数本身。下一步需裁剪 shared cache 或定位大 md0 的早期 panic。
- shared cache 子缓存映射（通过 `ipsw dsc info` 与 UUID）：CoreFoundation/Foundation/IOKit/libSystem/libobjc/libc++ 主要在 `.01`（131,104,768 字节），APFS 在 `.09`（131,121,152 字节），Bom 在 `.13`（130,318,336 字节），libSystem.B/libz 也在 `.15`（130,662,400 字节），还有 `.17.dylddata`、`.18.dyldreadonly`、`.19.dyldlinkedit`（331,? 字节）等；可尝试只包含所需子缓存以减小大卷并避开早期 panic。
- 已构造并验证裁剪版 shared cache 卷 `out/dev/aes-full/basevol/extra-trim.apfs`（700 MiB 容器，SHA-256 `d11f02e3676d46f305b4ca4f59680eb6cc444c539a5a4c62058146f453661e3f`）：包含 base 62 文件 + helper + Templates/Data + shared cache 主文件及 `.01`/`.09`/`.13`/`.15`；Linux 客户机写入/回读成功（`Q8B_BASE_VERIFIED`）。但在 QEMU probe（`WINDOW=2 GiB`、`-m 6200`）中同样在 Image4 storage 之前触发 `_panic`（`unexpected execution at 0xfffffff00c1cae88`），说明早期 panic 并非仅由完整 1.53 GB shared cache 引起；仍需定位大 md0/APFS/启动参数限制或改用正确的 BaseSystem/Preboot 卷布局。
- 进一步对照：用同一个 700 MiB APFS 容器只放 base 62 文件（`payload-base.tar`）时，QEMU probe 不再早期 panic，而是进入 launchd 后 abort，原因为 `failed to reserve stdin descriptor: /dev/null: 2`（7z 提取丢失空目录 `/dev` 等）；补上空目录（`dev`、`private/tmp`、`private/var`、`System/Volumes/Data`、`Volumes` 等）后的 `out/dev/aes-full/basevol/base700b.apfs`（SHA-256 `ea3357ae2100c7130e588244cc45dfef476e1a00be14479939ea360eea74d295`）可正常到达 `launchd_main=true`，`nonce_request.ioreturn=0x0`，`stop=sample_end`。因此 700 MiB 容器/APFS 大小本身可行；`extra-trim.apfs` 的早期 panic 由追加内容（helper/模板/shared cache）或其缺少目录/路径处理引起。下一步在带空目录的 700 MiB 卷上逐步加入 helper/shared cache，定位触发点。
- 在 QEMU-only 服务卷中额外加入原厂 `sbin/mount`（从 Restore DMG 提取，SHA-256 `0d6429c5…`）后，`/usr/libexec/rc.temporaryDataVolume` 仍缺失，PID 2 仍以 rv=1 退出一次，`service_processes=[]`；`sbin/mount` 本身还依赖 CoreFoundation/APFS/IOKit/Foundation，这些也不在 62 文件卷内。该对照排除“仅缺 mount”作为当前唯一原因，进一步支持 rc helper 缺失是当前直接阻塞。

下一步需要从**原始 26C5035r 完整 macOS 系统卷/IPSW**取得 `/usr/libexec/rc.temporaryDataVolume` 及其运行期依赖（以及对应的原厂信任缓存条目），以 QEMU-only 附加文件的方式加入测试卷；不得用不同版本/伪造文件替代，不得修改 AMFI/代码签名检查。

## 追加实验（2026-12-30，helper / marker / shared cache）

- `base700b`（700 MiB，62 文件 + 空目录）在加入 helper 文件、`Templates/Data`（不加入 shared cache，且不加 `SystemVersion.plist`/BaseSystem marker）后得到 `out/dev/aes-full/basevol/helper700.apfs`（SHA-256 `074db6634c455b99b4b5964d0edca43445814f169ed9cf2df3c3087471b0e02b`）：
  - `launchd_main=true`、nonce `0x0`、`stop=sample_end`；
  - 捕获到 launchd spawn `/usr/libexec/rc.temporaryDataVolume`，PID 2 名为 `rc.temporaryData`，退出 `rv=19712`（约 `77<<8`），之后没有其它服务。
- 在 helper 卷基础上加入 `System/Library/CoreServices/SystemVersion.plist` 与 `System/Library/BaseSystem/com.apple.xpc.extensions.cache`（BaseSystem marker），得到 `out/dev/aes-full/basevol/helper700b.apfs`（SHA-256 `c9ff1c5dbab5bedeff396ed0acdcf7cdb9f3f4012e763321c777d1cd73085cb5`）：
  - launchd 不再 spawn `rc.temporaryDataVolume`，而是 spawn `/sbin/mount`；PID 2 名为 `mount`；
  - 随后 abort，原因：`Library not loaded: /System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation. Referenced from: <146C7F7D-5560-3BCF-99EF-B901E6AB274A> /sbin/mount. Reason: tried: '...' (no such file, no dyld cache)`。
  - 说明 BaseSystem marker + SystemVersion 已让 helper 阶段越过，直接阻塞变为 `/sbin/mount` 所需的 CoreFoundation/Foundation/IOKit/APFS/FSKit/LiveFS（这些二进制在 BaseSystem dyld shared cache 中）。
- 尝试把 BaseSystem shared cache 加入服务卷：
  - `full700.apfs`（700 MiB，仅 shared cache 主文件 + `.01/.09/.13/.15`，含空目录/marker/helper，SHA-256 `15d0f550c317d9878125dfde05e1bdac4b02384a521534cdfe4e494cfbcd60f0`）与 `med.apfs`（1400 MiB，含除 `.03/.05/.07/.11` 外全部子缓存，SHA-256 `80c47f32bdaf56f159873efe59ff772763f70f63fdcc914dc439b39a625d6678`）结果相同：仍 abort 于 `CoreFoundation ... (no such file, no dyld cache)`。
  - `extra.apfs`（1900 MiB，无空目录/无 marker）与 `fullbig.apfs`（1900 MiB，完整 shared cache + 空目录/marker/helper，SHA-256 `b7b2a2f6fbc497010a14c70225d70df46b482ae225db6e1124671bf358447214`）在 Image4 storage 前早期 panic；将完整 shared cache 卷缩小为 `full1700.apfs`（1700 MiB，SHA-256 `204ae93ffbede412977861a17a1629be620e77852fda137e2d71670359ef0006`）后不再早期 panic，说明与 QEMU RAMDisk 窗口/内存余量相关（`WINDOW=2 GiB`、`-m 6200`）。
  - `full1700.apfs` 用 7z 复核确认包含全部 20 个 `dyld_shared_cache_arm64e` 子缓存文件及 `dyld` 主文件，Hash 与 `basesystem-tree` 原文件一致；`ipsw dsc info` 显示为 macOS arm64e 缓存、831 个 dylib，20 个 code_directory cdhash 均在合并信任缓存束中。
  - 把 `usr/lib/dyld` 从 base-tree 的 universal 版替换为 BaseSystem 的 arm64e thin 版后生成 `dyldb.apfs`（1700 MiB，SHA-256 `55f53d7ce6ada2590608023c8d729b8c1205601a117a30dc95674f3bdf38f8fd`），结果仍为同样的 `CoreFoundation ... (no such file, no dyld cache)` abort。
  - **已定位 dyld cache 未被采用的原因（2026-12-30）**：`full1700.apfs` 中 dyld cache 文件、hash、trust cache 条目都存在，但文件通过 mkapfs/busybox tar 创建，APFS inode 的 `bsd_flags=0`，没有 `SF_RESTRICTED`（0x00080000）。在 CSR 生效（`csr_check(CSR_ALLOW_UNRESTRICTED_FS) != 0`）时，`shared_region_map_file_np` 对 dyld cache 的映射要求 `va_flags & SF_RESTRICTED`，否则返回 `EPERM`，dyld 于是回退到逐个文件查找并报 `, no dyld cache`。注意：Q8B `xnu-12377` 的 arm64e profile 已包含上游 `shared-region-size.patch`（8 GiB shared region），不需要在 device patch 序列中重复添加；早先本地重复加过该补丁导致 CI `git apply` 冲突，已通过提交 `b5c6b46` 撤回，不是当前问题。
  - 已在 QEMU-only 卷 `full1700.apfs` 的离线副本上用 APFS 目录树解析（按 inode 1567–1588 定位 22 个 cache 文件的 `apfs_inode_val.bsd_flags` 偏移 0x44，置位 `0x00080000`）并重算 4096 字节节点 Fletcher-64 校验，得到 `out/dev/aes-full/basevol/full1700c.apfs`（SHA-256 `49b0c6784393fc35cd50452c0aa41b8c0356b978f0e3a0edb138717fa9393b90`）。
  - `full1700c.apfs` 的 QEMU probe 结果：nonce/Image4/ignition 仍全部通过，`launchd_main=true`；launchd 现在成功 spawn `/sbin/mount`，并观察到 mount `execve` `/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util`。由于该文件尚未加入卷，mount 以 `rv=16896` 退出。
  - 在 `full1700d.apfs`（SHA-256 `502803d2f28c77b2579ad31062175c6205920172e4333f317fcd1646e6e8cc59`）中通过 x86_64 Linux guest 追加原厂 `apfs_boot_util`（112,288 字节，inode 1685；原 dyld cache inode 1567–1588 不变、`SF_RESTRICTED` 保留）后，QEMU probe 中 PID 2 进程名变为 `apfs_boot_util`，随后以 `abort reason = "Boot device lookup"` 中止。
  - `apfs_boot_util` 的 `mount_phase_one` 通过 IOKit 查找 `AppleAPFSContainer`/`IOMedia` 等 boot device（strings 可见 `lookup_boot_device`、`IOServiceGetMatchingService`、`AppleAPFSContainer`）；QEMU 的合成 `md0` 根没有对应 IOKit APFS 容器节点，故失败。当前 QEMU 推进到了真实 BaseSystem 的 `launchd -> /sbin/mount -> apfs_boot_util` 阶段；后续若继续 QEMU，需要模拟最小 IOKit APFS 容器节点，或使用 QEMU-only 的 mount 阶段替身仅用于观察后续 launchd 服务（不能把替身结果当真实 mount/系统卷结论）。
- **QEMU-only 替身观察（非真实挂载结论）**：构造 `full1700e.apfs`（SHA-256 `9d240425ade271e50f48fd15af2307b16c30d3fd908ea6b5ff4e03a14fb09c65`），仅把 `apfs_boot_util` 替换为原厂且受信任缓存覆盖的 `/usr/bin/true`（用于跳过 boot device lookup 以观察后续 launchd 行为）。probe 结果：`launchd_main=true`、无 abort、`stop=sample_end`；launchd 在 `/sbin/mount` 之后继续 spawn `/usr/libexec/init_data_protection`、`/usr/libexec/rc.temporaryDataVolume`，并观察到 `rc.temporaryDataVolume.sh -> /bin/bash -> /usr/bin/sysctl -> /usr/bin/grep -> /usr/libexec/bs-data-tasks -> /sbin/umount -> /sbin/mount_tmpfs -> /sbin/kextload` 的 execve 链。退出记录包括 sysctl rv=0、bs-data-tasks rv=0、umount rv=0、grep rv=256、bash rv=256/512、mount_tmpfs rv=512（两次），`service_processes=[]`（未到 syslogd 等服务）。这说明真实 `/sbin/mount` 是当前 QEMU 进入完整 BaseSystem 服务启动的最后阻塞；替身结果不能用于实机或真实卷挂载验收。
- 进一步 QEMU-only 替身对照 `full1700f.apfs`（SHA-256 `10f9ca14e81dc28b900c8a3e1147b0163ee9750410d2e497f77b002f21afcb38`）：加入原厂 `/sbin/kextload` 并把 `/sbin/mount_tmpfs` 暂换为受信任 `/usr/bin/true` 后，`mount_tmpfs` rv=0，但 `ditto` 退出 rv=256，rc 脚本仍在模板复制阶段失败，`service_processes=[]`。原因是 BaseSystem `tmpfs.kext` 只有 plist/无 Mach-O 二进制且 Q8B prelinked kernel 未包含 tmpfs kext（`mount_tmpfs` 原本会经 `/sbin/kextload` 加载 `/System/Library/Extensions/tmpfs.kext`，失败返回 2）；继续用替身没有真实意义，已停止该支线，真实 mount/boot device lookup 仍是 QEMU 拦截点。

## RamBlock IOMedia 实验（2026-12-30，QEMU-only）

- 在 `scripts/q8b_aes_link.py` 中从 pinned UniXNU `drivers/RamBlock/NativeRamBlock.cpp` 编译 `NativeRamBlock`，并生成 `ci/Q8BRamBlockBindings.S`（绑定原始 mac17j IOStorageFamily 的 60 个 `IOBlockStorageDevice` 符号，函数用 movz/movk+br trampoline，数据用 `.set`）与 `ci/Q8BRamBlockStubs.S`（`native_ufs_store_*` 弱缺省实现）；通过 `XNU_EXTRA_CFLAGS=... -DXNU_NATIVE_RAM_BLOCK=1` 启用 profile 自带的 `native-aes-personality.patch` 中 `NativeRamBlock` IOKit personality。
- 成功构建 run `52600792604`（`Q8B XNU`，提交 `b5de6ba`），产物 `out/v09/beta7/52600792604/software-service/kernel.macho` 含 `NativeRamBlock` 全部符号与 IOKit personality 字符串（`'IOClass' = NativeRamBlock` 1 处）。
- QEMU probe（`full1700d.apfs` + merge trustcache）证明 personality 已生效：`NativeRamBlock::start()` 成功读取 `/chosen/memory-map/RAMDisk`，运行时变量：
  - `_native_ram_block_ready=1`
  - `_native_ram_block_bytes=1782579200`
  - `_native_ram_block_reads=0`、`writes=0`、`failures=0`
  - 之后仍由 `/sbin/mount -> apfs_boot_util` abort `Boot device lookup`。
- 进一步把 `com.apple.iokit.IOStorageFamily` 作为 prelink root 以保留其 `IOBlockStorageDriver` personality 后（`software-service-io`，collection SHA `61f753ee...`），probe 在 Image4 前发生 PAC failure：调用栈在 `IOBlockStorageDriver::handleStart`（`0xfffffff00aeb978c`），报 `PAC failure from kernel with IA key while branching to x8`（x8=`0xfffffff00aeb9808`）。说明原厂 IOStorageFamily `IOBlockStorageDriver` 已开始匹配 NativeRamBlock，但通过原始 kext 代码/认证指针调用时触发 PAC/绑定问题；需要改用 source-storage 方式编译 `IOBlockStorageDevice` 实现或修复原厂 kext 的 PAC/vtable 绑定。
- 最新仍可稳定到 `launchd_main=true` 的基线候选仍是 `out/v09/beta7/52534619450/software-service`（software-service collection `f6bb5324...`）；新增 RamBlock 实验未破坏旧证据。

## RamBlock source-storage ABI 修复与 boot-uuid 对齐（2026-12-30，QEMU-only）

- 复用 sheng `scripts/build-sheng-source-storage.py` 的做法：CI 中 checkout `apple-oss-distributions/IOStorageFamily` 的 `7edb88fbae296fb7c8ce2f64e115e116e566d51c`（IOStorageFamily-337.100.1），由 `scripts/prepare-storage-headers.py` 生成 macOS 头文件；`scripts/q8b_aes_link.py` 编译 `NativeRamBlock.cpp` 时前置 `-I <tree>/build/storage-abi/include -include macos-target.h`（其中 `#undef TARGET_OS_OSX` / `#define TARGET_OS_OSX 1`）。
- 构建 run `52667889022`（提交 `230d691`）成功；`software-service-io`（collection `5dd9f81d...`）的 `NativeRamBlock` vtable 与原厂 mac17j `IOBlockStorageDevice` 逐槽 PAC diversity 一致（如 `+0x8f8` `0xa1c8`、`+0x900` `0xdec3`、`+0x908` `0x6b07`、`+0x910` `0xb5c4`），`IOBlockStorageDriver::handleStart` 的 PAC failure 消失。
- QEMU probe：`NativeRamBlock` 读取从 0 增至 43（后续 77），随后仍 abort `Boot device lookup`。
- 根因：ADT `/chosen` 的 `boot-uuid`/`apfs-preboot-uuid`/`root-matching` 为 `84581E99-85BE-4957-AC53-2947E887B3E4`，而 `full1700d.apfs` 的 APFS 卷 UUID（`APSB+0xf0`）为 `614CE7EA-9026-43A9-BEAD-BA306439835E`。在 QEMU-only 的 `out/dev/aes-full/qemu_md0_probe.py` 中新增 `apfs_volume_uuid()` / `retarget_boot_uuid()`，仅对内存 ADT 做 3 处 UUID 替换；不修改真实设备树/实机包。
- 重跑结果：`ok=True`、`stop=sample_end`、无 abort/panic、`launchd_main=true`；PID2 `apfs_boot_util` 存活，argv 为 `[".../apfs_boot_util","1"]`（phase 1）；`NativeRamBlock` `reads=77, writes=0, failures=0`。
- 进一步解析 PID2 阻塞点：`proc+0x90`（`p_uthlist`）→ `uthread`（`thread+0x690`）→ `thread+0x108` 得到 `arm_saved_state64`（flavor 0x15）：用户 `PC=0x193354c20`、`LR=0x193367964`、`SP=0x16f044b20`。由 task 结构 `task+0x800` 处 cache UUID 反推 `task_shared_region_slide=0x12e0c000`；解出 unslid `PC=0x180548c20` = `libsystem_kernel._mach_msg2_trap+8`，`LR=0x18055b964` = `_mach_msg2_internal+76`。
- 在 QEMU 中对 `_mach_msg2_trap` 下断点并展开用户帧链：`_mach_msg_overwrite` → `_mach_msg` → `__CFRunLoopServiceMachPort` → `__CFRunLoopRun` → `__CFRunLoopRunSpecificWithOptions` → `apfs_boot_util.get_apfs_node`（主程序基址 `0x100db8000`，调用点偏移 `0xc48`）→ `abm_get_device_path`（`0x7d0`）→ `perform_mount_phase`（`0x1e24`）→ main（`0x1b10`）。
- `get_apfs_node` 在等 UUID `52637672-7900-11AA-AA11-00306543ECAC`（`AppleAPFSRecovery` personality 的 Content Hint，`AppleAPFSContainerScheme`/`IOMedia`）；它在 `mount_vm` 找不到 VM 卷（role 8）后调用，用于判断是否 recovery container。`get_apfs_node` 以 3 秒 `CFRunLoopRunInMode` 重试最多 10 次。
- 镜像卷 `Q8BBase` 实际属性：`apfs_vol_uuid=614CE7EA-9026-43A9-BEAD-BA306439835E`、`apfs_role=0`（`APSB+0x3C4`）、`apfs_volume_group_id` 全零；缺少 VM(role 8)/Preboot(0x10)/Data(0x40)/Recovery 等多卷。当前 QEMU 阻塞在 phase 1 的 `get_apfs_node` 等待 `AppleAPFSRecovery` 节点；不是内核 panic/认证失败。
- 结论：`software-service-io` + QEMU-only boot-uuid 对齐已把 QEMU 推进到真实 `apfs_boot_util` phase 1 的卷组依赖边界。下一步需要多卷 APFS 容器（或 QEMU-only 角色/卷实验）才能继续到 launchd 服务；实机仍需 Q8B 持久存储驱动。
