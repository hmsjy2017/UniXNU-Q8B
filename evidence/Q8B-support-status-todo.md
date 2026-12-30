# Q8B 支持状态与 TODO（SoftwareAES / macOS 27.3 26C5035r）

最后更新：2026-12-30 00:30 +08（Asia/Shanghai）
工作树：`D:\GitHub\UniXNU-Q8B-kernel`（`port/q8b-kernel`，HEAD `f764f75`）
目标配置：macOS 27.3 / 26C5035r / arm64e / 16 KiB；设备 SC8280XP Q8B。

## 1. 总览

| 项目 | 当前判断 |
| --- | --- |
| SoftwareAES 完整上游恢复 | **已完成**，已提交推送（`5d0c485`、`9a336f8`、`f764f75`） |
| 源码/对象审计 | **已通过**（真实 Actions macOS arm64e 对象：285 槽、11 重载、11 家族导入） |
| 主机测试 | **已通过**（Windows `dev.py test` 152 项；WSL 完整源向量 8 项） |
| 四组预链接 | **已完成**（software / software-service / bad-kat / bad-kat-service） |
| QEMU 四组 provider 对照 | **已通过**（无清单；software-service 按预期停在 magazine 7） |
| QEMU 原厂 IM4M 独立清单实验 | **核心路径已通过到 ignition**：nonce 返回 `0x0`、nonce_key_uses=10、Image4 完成、ignition_blob 返回 0、ignition sysctl 132 字节 |
| QEMU `launchd` 主程序 | **已到达**：QEMU-only 原厂 RestoreTrustCache v2 bundle 后 `launchd_main=true`，主程序首条指令执行到 `main+4`；随后 `stop=exit` |
| QEMU 服务进程 | **未到达**：`service_processes=[]`；根因已定位：PID 1 launchd 执行 `posix_spawn("/usr/libexec/rc.temporaryDataVolume")`，该 helper 不在 62/63 文件服务卷中，子进程（PID 2，comm 仍 launchd）exec 失败后 exit 1；launchd 保持存活但未拉起服务 |
| 实机新构建验证 | **未进行**；目前全部为 QEMU/主机结论 |
| 实机早期启动认证 | **仍阻塞**：现有 beta.6 证据缺 `/chosen/boot-manifest-hash`、NVRAM `krn.zine`，Image4 首次 magazine 读返回 7；不得伪造清单/摘要绕过 |

## 2. 支持状态矩阵

| 层级 | 能力 | 状态 | 证据/位置 | 说明 |
| --- | --- | --- | --- | --- |
| L0 源码 | 固定上游 `f0a7489` 完整源码 | 完成 | `scripts/q8b_aes.py`；`NativeAES.cpp` `7bf55cb0…`；`OriginalAESABI.h` `2b3f65a6…` | 无裁剪；weak hooks、派生函数、全部 selector 保留 |
| L0 负对照 | 独立 bad-kat 源码 | 完成 | `BAD_KAT=85addf17…`；输入记录 `object_sha256=3616562a…` | 只改 KAT 首字节；CI 编译审计并预链接 |
| L1 对象 | arm64e `NativeAES.o` | 已通过 | Actions run 52534619450；`out/v09/beta7/52534619450/object/report.json`；`audit.json` | 285 槽；11 重载位置 `[0,1,7,190,215,221,272,273,274,275,276]`；11 家族导入 |
| L1 主机 | 完整源码 C++ harness / KAT / selector / 派生密钥 / 计数器 | 已通过 | `tests/test_q8b_aes_vectors.py`；WSL clang++ 19：8/8 OK | 仅 host harness；不是内核/QEMU 集成测试 |
| L1 主机 | 全仓单元测试 | 已通过 | Windows `dev.py test`：152 tests PASS；报告 `out/dev/20261229T142107.596913Z/summary.json` | zig 已改 `zig c++` 链接 C++ 运行时 |
| L1 CI | Actions 主机流水线 | 已通过 | run 52534601111（`5d0c485`）、52540303727（`9a336f8`） | host + firmware 均 success |
| L2 预链接 | software / bad-kat / *-service 四组 | 已完成 | `out/v09/beta7/52534619450/*/build.json`、`audit.json` | 集合摘要见下；`unresolved=0`、`stubbed=0` |
| L3 QEMU | 四组 provider 对照（无清单） | 已通过 | `out/v09/beta7/52534619450/provider/provider.json` | software state=6 KAT=1 registered=1；bad-kat state=-9 KAT=2；software-service 按预期 magazine 7 |
| L3 QEMU | 原厂 IM4M 独立清单实验（QEMU-only） | 已到 ignition | `out/v09/beta7/52534619450/manifest/with-im4m.json` | 见下方关键观测；不是实机，也不是认证结论 |
| L3 QEMU | 无清单对照 | 符合预期 | `manifest/without-im4m.json` | panic `Image4: unable to initialize magazine: 7`；dyld/Image4 完成/nonce 均未进入 |
| L4 用户态 | `launchd_main` | **已通过（QEMU）** | `manifest/trustcache-probe/result.json`；`evidence/Q8B-launchd-main-qemu.md` | 原厂 RestoreTrustCache 条目转换为 QEMU-only v2 bundle（条目未改）后：`launchd_main=true`，base `0x10242c000`、`main_pc=0x102442a90`、执行到 `main+4=0x102442a94` EL0；`stop=exit` |
| L4 服务 | syslogd 等服务进程 | **未到达/根因已定位，需 BaseSystem 卷** | `manifest/trustcache-probe/result.json`、`spawn-trace.json` | `_posix_spawn` 路径为 `/usr/libexec/rc.temporaryDataVolume`；已发现该文件在 BaseSystem，是 `/usr/libexec/rc_script_wrapper` 的 31 字节目标，配套 `.sh` 需要完整 BaseSystem 用户态；62 文件卷不含它，子进程 PID 2 launchd（ppid=1）exit 1 一次；未观察到 services |
| L5 实机 | 新完整上游实板运行 | **未进行** | 无实板新日志 | 需先解决可信启动前提并制作实机包 |
| L5 实机认证 | Image4/AMFI/代码签名/StaticTrustCache/CSR/APFS | 保留未改 | 本轮未改认证层 | QEMU 原厂 IM4M 不为重建集合/测试卷签名；不能宣称认证通过 |

### 2.1 本次预链接集合摘要

| 集合 | 集合 SHA-256 |
| --- | --- |
| `software` | `aac6d67d94709d0cfdab76949c87969148666cf5bb3c92ae1142c4bcea6fd8c9` |
| `software-service` | `f6bb5324d1805560e8ba1bc241e75212e7e0b92b7ea13388aa2e2f3e9b274a22` |
| `bad-kat` | `171815318c727af09457ed23dcac20b5ac6e07a95268429485875c79389253cb` |
| `bad-kat-service` | `550e35b5ed2249b366211037fd160b7e2ea44cfa843651267a7ce7c20721436b` |

### 2.2 QEMU 清单实验关键实测

| 字段 | 旧裁剪版（历史） | 新完整上游（本次） |
| --- | --- | --- |
| `nonce_request.selector` / bits / op | 2212 / 128 / 0 | 2212 / 128 / 0 |
| `nonce_request.ioreturn` | `0xe00002c7` | **`0x0`** |
| `unsupported_key` / `last_unsupported_selector` | 1 / 2212 | **0 / 0** |
| `nonce_key_uses`（停止时） | 0 | **10** |
| `local_hw_key_uses` / `bad_requests` | 0 / 0 | 0 / 0 |
| `provider_status` | state 6, kat 1, registered 1 | state 6, kat 1, registered 1 |
| `image4_complete_entered` | false | **true** |
| `ignition_handler_entered` / `returned` | true / false | **true / true** |
| `ignition_result` | 未返回 | **0** |
| `ignition_sysctl` | 未返回 | **`{returned:true, result:0, bytes:132}`** |
| `launchd_main` | false | **false** |
| `stop` | panic `_darwin_el2_entangle_nonce` | **`abort`（`_abort_with_payload`）** |

注：`aes_at_blob.nonce_key_uses=0`、`aes_at_stop.nonce_key_uses=10`；前者是在 `ignition_blob` 入口采样，后者是停止时采样。

## 3. TODO 清单

状态：`[x]` 完成，`[~]` 进行中/下一项，`[ ]` 未开始，`[!]` 外部阻塞。

### P0 — 推进到 `launchd` 主程序（当前主线）

- [x] **P0-1 解码 `_abort_with_payload` 原因**
  - 目标：从 `_abort_with_payload` 调用点获取调用者/调用栈、payload 结构、abort code 与消息，确认是 dyld 加载失败、动态库缺失、AMFI/代码签名拒绝还是 service/root 卷不完整。
  - 结果：`manifest/abort-probe.json` 记录 x1 指向 `struct abort_with_payload_args`：`reason_namespace=6`、`reason_code=1`、`payload=0x16d6a25f0`（61 字节）、`reason_string=0x16d6a21f0`、`reason_flags=0`。完整 reason 字符串为：`Library not loaded: /usr/lib/libSystem.B.dylib.  Referenced from: <96360FC3-2FDE-3EEE-A403-7DFCA7B44AC3> /sbin/launchd.  Reason: tried: '/usr/lib/libSystem.B.dylib' (code signature invalid in <E595A290-D6DF-3C11-9424-D6BA5E9FD6D1> '/usr/lib/libSystem.B.dylib' (errno=1) sliceOffset=0x00004000, codeBlobOffset=0x00012090, codeBlobSize=0x00004800)`。
  - 结论：不是 nonce/ignition 失败，而是 dyld 在加载 `libSystem.B.dylib` 时遇到代码签名校验失败；尚未判断是 QEMU 测试卷/共享缓存不完整、StaticTrustCache 未覆盖，还是 AMFI/代码签名策略在模拟环境中的真实限制。
- [x] **P0-2 诊断 `libSystem.B.dylib` code signature invalid**
  - 检查 62/63 文件服务卷中 `/usr/lib/libSystem.B.dylib` 与 dyld shared cache 的来源、摘要、UUID、CodeDirectory/签名结构是否与原始同版文件一致。
  - 检查 QEMU 的 StaticTrustCache / AMFI 配置是否覆盖 dyld shared cache 或该 dylib；区分“测试卷/缓存缺失”与“需要改变认证策略”。
  - 保持 AMFI/代码签名/StaticTrustCache 检查不关闭、不伪造；如属于 harness 缺少合法信任输入，只提供原始合法输入或明确记录为实机/后续工作项。
  - 结果：原始 `libSystem.B.dylib`（SHA-256 `ef006f67…`，FAT 两切片，arm64e UUID `E595A290…`）主 CodeDirectory CDHash 为 `4ac59b88…a173`；该 20 字节 key 在 `out/strict/usb/.../kernel.macho.trustcache`（StaticTrustCache payload）与 `141-22233-021.dmg.aea.trustcache` 中均不存在，但在原厂 `141-22079-021.dmg.trustcache`（RestoreTrustCache v1，1,058 条记录，120 切片匹配）中存在。根因：服务卷里的 55 个原始库（含 libSystem）依赖原厂 RestoreTrustCache，而当前 QEMU 仅加载 StaticTrustCache，未加载/转换 v1 RestoreTrustCache，导致 dyld/AMFI 拒绝 libSystem 代码签名。详见 `evidence/Q8B-dyld-abort-libsystem.md`。
- [x] **P0-3 合法加载原厂 RestoreTrustCache / 推进 `launchd_main`**
  - 在 QEMU-only 路径中研究如何合法提供原厂 v1 `rtsc` 缓存（加载原厂 v1，或在条目不变的前提下提供其 v2 表示）；不得修改代码签名、AMFI 检查或伪造 trust cache 条目。
  - 验收：`abort_with_payload` 不再因 libSystem 代码签名触发，观测到 `launchd_main=true` 或明确记录新的真实阻塞。
  - 结果：构造 QEMU-only bundle：模块 0 为原始 StaticTrustCache（原样 445,656 字节），模块 1 为原厂 RestoreTrustCache v1 条目转 v2 容器（1,058 条 CDHash/类型不变，仅版本字段 1→2 与每条追加 2 字节零；bundle SHA-256 `14a6ba09…`），由 `out/dev/aes-full/qemu_md0_probe.py` 使用，不改仓库认证检查/实机包。结果 `stop=exit`、**`launchd_main=true`**、`launchd_base=0x10242c000`、`main_offset=0x16a90`、`main_pc=0x102442a90`；单步触发 demand-page fault 后继续，在 `main+4=0x102442a94` EL0 命中。nonce 返回 `0x0`、`nonce_key_uses=10`、`local_hw=0`、KAT=1/registered=1、Image4 完成、ignition_blob 返回 0、ignition sysctl 成功（132 字节）。详见 `evidence/Q8B-launchd-main-qemu.md`。
- [x] **P0-4 诊断 launchd `stop=exit`**
  - 结果：首个 `_exit1` 为 PID 2 `launchd`（ppid=1，rv=1）；正确越过该非 init 退出断点后 `stop=sample_end`，`service_processes=[]`，PID 2 launchd 仅退出一次（早先 12,875 次为 probe 未越过断点导致的重复命中），PID 1 launchd 存活，进程表只剩 launchd(PID 1) 与 kernel_task。串口日志 0 字节。
  - 通过 `_posix_spawn`/`_execve` 跟踪确认：launchd PID 1 调用 `posix_spawn(path="/usr/libexec/rc.temporaryDataVolume")`；该 helper 不在 62 文件卷、63 文件 xpcproxy 卷或 Restore DMG 中，属于完整 macOS 系统卷；子进程 exec 失败后 exit 1，comm 仍为 launchd。额外加入原厂 `sbin/mount` 不能解决。
- [x] **P0-5 获取原始 26C5035r 的 `rc.temporaryDataVolume` 及依赖定位**
  - 已从原始 IPSW 下载并解密 `OS`、`Cryptex1,SystemOS`、`BaseSystem`、`Cryptex1,AppOS`；确认 helper 在 BaseSystem：`rc.temporaryDataVolume` 为 `/usr/libexec/rc_script_wrapper` 的 31 字节目标，配套 `rc.temporaryDataVolume.sh` 需要 BaseSystem 用户态工具与目录模板。
  - 本地资产核对：`out/v09/beta4/verified/sbin` 只有 `launchd`；`out` 全树搜索无 `rc.temporaryDataVolume`；本地仅有 Restore DMG `141-22079-021.dmg`（385,875,995 字节），没有完整 macOS IPSW/系统卷。
  - 原始 IPSW（profile）：`https://updates.cdn-apple.com/2026FallSeed/53df7654-4865-4259-8dae-30177b76f104/UniversalMac_27.3_26C5035r_Restore.ipsw`，总大小 27,206,093,542 字节（HEAD 200）；其中完整系统 `OS` 组件为 11,408,506,880 字节的 `141-22233-021.dmg.aea`（AEA 加密），`Cryptex1,SystemOS` 2,483,027,968 字节，`BaseSystem` 1,308,622,848 字节；本地只有 `RestoreRamDisk` 385,875,995 字节。
  - 已远程解出并检查较小的 `Cryptex1,AppOS`（`141-22106-021.dmg`，54,525,952 字节）：`usr/libexec` 只有 Safari/浏览器组件，无 `rc.temporaryDataVolume`；该 helper 不在 AppOS cryptex。
  - 已取得跨平台 blacktop `ipsw`（经 `proxy.picx.top`），可纯 Go 解密 AEA；解出 `Cryptex1,SystemOS`（2.48 GB AEA → 2.92 GB DMG），其仅含 `System/Library/...` 框架，无 `usr/libexec/rc.temporaryDataVolume`；当前正在后台下载 `OS`（11.4 GB AEA）以在基础系统卷中查找 helper。
  - 已下载/解密 `OS`（14.49 GB DMG）与 `BaseSystem`（1.81 GB DMG）；helper 在 BaseSystem：`rc.temporaryDataVolume` 是指向 `/usr/libexec/rc_script_wrapper` 的 symlink，配套 `rc.temporaryDataVolume.sh` 需要 BaseSystem 用户态。`Ap,BaseSystemTrustCache`（v2，1,108 条）已覆盖 `rc_script_wrapper`、`bs-data-tasks`、`prebootensurer`、`setlanguage`、`ditto`、`bin/sh` 等 BaseSystem 二进制；其额外依赖（CoreFoundation、IOKit、APFS、Foundation、Bom 等）需从 BaseSystem 提取。下一步构造 QEMU-only 增强服务卷并合入该信任缓存模块。
  - 已生成合并信任缓存束（2194 条，SHA-256 `881fe395…`）；helper + Templates/Data 直接文件约 5.4 MiB，BaseSystem shared cache 约 1.53 GB。
  - helper 卷（无 marker）`helper700.apfs`：`launchd_main=true`，launchd spawn `/usr/libexec/rc.temporaryDataVolume`，PID 2 `rc.temporaryData` 以 `rv=19712` 退出；加入 BaseSystem marker + SystemVersion 的 `helper700b.apfs`（SHA-256 `c9ff1c5d…`）越过 helper，launchd spawn `/sbin/mount`，随后因缺 `CoreFoundation.framework` abort（`no such file, no dyld cache`）。
  - 已尝试在服务卷加入 BaseSystem shared cache：`full700.apfs`（700 MiB，裁剪子缓存）、`med.apfs`（1400 MiB，除 4 个大子缓存外全部）、`full1700.apfs`（1700 MiB，完整 20 个子缓存，SHA-256 `204ae93f…`）以及把 dyld 换成 BaseSystem 版的 `dyldb.apfs`（SHA-256 `55f53d7c…`）；四者均仍停在同一 `CoreFoundation ... (no dyld cache)` abort。`full1700` 已确认 APFS 内全部 cache 文件 hash 正确、`ipsw dsc info` 为 macOS arm64e、20 个 cache code-directory cdhash 均在信任缓存束中。`extra.apfs`/`fullbig.apfs` 的 1900 MiB 卷在 Image4 前早期 panic，缩到 1700 MiB 避免，说明是 RAMDisk 窗口/内存余量问题而非 cache 内容。
  - **已定位 dyld cache 未加载原因**：mkapfs/tar 生成的 APFS inode `bsd_flags=0`，缺 `SF_RESTRICTED`；CSR 生效时 `shared_region_map_file_np` 拒绝映射 dyld cache（EPERM），dyld 退回报 `, no dyld cache`。已离线在 QEMU-only 卷上给 inode 1567–1588（主缓存+全部子缓存+atlas/map）置 `SF_RESTRICTED` 并重算 APFS Fletcher-64 校验，得到 `full1700c.apfs`（SHA-256 `49b0c678…`），probe 中 launchd 成功 spawn `/sbin/mount` 并 `execve` `apfs_boot_util`。
  - 加入原厂 `apfs_boot_util` 得到 `full1700d.apfs`（SHA-256 `502803d2…`）；probe 中 PID 2 为 `apfs_boot_util`，随后 `abort reason = "Boot device lookup"`。原因是该工具通过 IOKit 查 `AppleAPFSContainer`/`IOMedia` boot device，而 QEMU 合成 md0 根没有对应 IOKit APFS 容器节点。QEMU 侧已到达 `launchd -> /sbin/mount -> apfs_boot_util` 边界；继续需要模拟最小 IOKit APFS 容器节点，或仅用 QEMU-only mount 阶段替身观察后续 launchd 服务（不能替代真实挂载结论）。
  - QEMU-only 替身对照 `full1700e.apfs`（SHA-256 `9d240425…`，把 `apfs_boot_util` 暂换为受信任的 `/usr/bin/true`，非真实挂载）可越过 boot device lookup：launchd 继续 spawn `init_data_protection`、`rc.temporaryDataVolume`，其脚本链进入 `bash/sysctl/grep/bs-data-tasks/umount/mount_tmpfs/kextload`；其中 grep rv=256、bash rv=256/512、mount_tmpfs rv=512，服务进程仍为空。该结果证明真实 mount 是当前 QEMU 拦截点，且后续脚本/工具链仍有缺口（如 mount_tmpfs/kextload 等），不能当作真实挂载或服务启动成功。
  - 再以 `full1700f.apfs`（SHA-256 `10f9ca14…`）加入 `kextload` 并把 `mount_tmpfs` 暂换为 true 替身：`mount_tmpfs` rv=0，但 `ditto` rv=256，rc 脚本停在模板复制，`service_processes=[]`；BaseSystem 的 `tmpfs.kext` 无 Mach-O 二进制且 Q8B prelinked kernel 未含 tmpfs kext，继续替身已无真实意义，停止该支线。
  - 已接入 QEMU-only RamBlock（`scripts/q8b_aes_link.py` + `ci/Q8BRamBlockBindings.S`/`ci/Q8BRamBlockStubs.S`，提交 `b5de6ba`），run `52600792604` 成功；`NativeRamBlock::start()` 已读到内存盘（ready=1、bytes=1782579200）但 APFS 未读取（reads=0），`apfs_boot_util` 仍 `Boot device lookup`。把 IOStorageFamily 加为 prelink root 后触发 `IOBlockStorageDriver::handleStart` 的 PAC failure（IA key, x8=0xaeb9808）；下一步需改用 source-storage 编译 IOBlockStorageDevice 或修复原厂 IOBlockStorageDriver PAC/vtable 绑定。
  - 另：Q8B kernel arm64e profile 已带 `shared-region-size.patch`（8 GiB shared region），无需重复添加。
  - 不得用不同版本/伪造 helper 替代；不得关闭 AMFI/代码签名。取得后以 QEMU-only 附加文件方式加入服务卷并重新跟踪 launchd 的下一步 spawn。
- [~] **P0-6 构造 QEMU-only BaseSystem 级服务卷并推进 `launchd` 后启动（下一项）**
  - 以原始 BaseSystem 用户态与目录模板为基础构建可启动的测试卷（或在 QEMU probe 中扩展 128 MiB 服务卷限制并使用较大 APFS 卷），保持原厂文件、AMFI/代码签名/信任缓存检查不变。
  - 验收：`rc.temporaryDataVolume` 正常执行，launchd 推进到服务启动；记录新的 `spawn_calls`/退出原因/服务进程。
  - 当前 Q8B QEMU 侧已有合并信任缓存束（2194 条）；直接文件闭包约 5.4 MiB，但 BaseSystem shared cache 约 1.53 GB，需扩展 QEMU 窗口/内存后再继续该支线。
- [ ] **P0-7 最小变量 QEMU 对照**
  - 在 QEMU-only 清单路径下比较：62 文件 syslogd 卷 vs 63 文件 xpcproxy 卷；必要时加服务/动态库；保持 Image4/AMFI/卷认证不变。
  - 验收：日志与 `system.json` 保存到新的 `out/dev/<ts>/`，不覆盖旧基线。
- [ ] **P0-8 观测服务进程并验证持续运行**
  - 验收：`goal=services/syslogd` 下 `service_processes` 出现目标进程；区分进程出现、服务可用与稳定运行。

### P1 — 工具与可复核性

- [ ] **P1-1 更新 QEMU 计数器断言策略**
  - 当前 `tests/qemu_provider.py::state()` 对四组无清单对照强制非零即失败（本次全部为 0，符合）；进入 nonce 路径的用例应记录实测值而不是要求 `nonce_key_uses` 为 0。
  - 同步 `tests/test_q8b_aes.py::test_provider_rejects_unexpected_key_counters`。
- [ ] **P1-2 独立清单探针纳入可复现脚本/文档**
  - 当前通过 `out/dev/aes-full/run_manifest.py` 内存覆盖主线 `qemu_system.py`/`qemu_manifest.py` 的旧集合 pin 调用；主线和内核树尚未内置新 pin。
  - 验收：保留原厂 IM4M 校验与 QEMU-only 注入语义，不把临时清单写入实机包；明确记录所用集合摘要与 IM4M 摘要。
- [ ] **P1-3 每次状态变化更新本文件与 `out/dev/progress.log`**
  - 阶段完成后更新“最后更新”、状态矩阵与 TODO 勾选；重要失败保存原始日志。

### P2 — 实机验证准备

- [~] **P2-1 可信启动前置条件**
  - 现状：Q8B 实板 ADT 缺 `boot-manifest-hash`、`/chosen/gid-aes-key`、`/chosen/entangle-nonce`、`manifest-properties` 为空；无 NVRAM `krn.zine`；旧 beta.6 实机/QEMU 在 Image4 magazine 首次读取返回 7。
  - **用户确认（2026-12-30）**：Q8B 没有 bootloader 锁；接受 OnePlus Pad 2 Pro 式 owner/开发启动模型（非 Apple 安全启动）；实板可刷写、可采集日志。当前剩余工作是把 owner 内核补丁、board/ADT 开发策略（`lp-sip0=2`、`lp-sip1=1`、全零 `boot-manifest-hash`、owner UUID）和 owner 卷组实际落到 Q8B 并完成构建/QEMU 验证。
  - 需要：合法可信的启动清单/策略/NVRAM 路径（原厂签名清单或 owner 密钥策略），不得伪造身份、签名、摘要或 `boot-manifest-hash`。
  - 参考 1（sheng）：owner 私钥签名 VROOT01 策略（OS/SystemOS），内核 owner 公钥锚点验证后发布 `/chosen/boot-manifest-hash` 与 `/chosen/owner-boot-manifest-domain`。
  - 参考 2（OnePlus Pad 2 Pro，已克隆到 `out/references/onepluspad-2pro-macos`，commit `8ed68e3`）：
    - `boards/erhai/board.toml`：`lp-sip0=2`、`lp-sip1=1`，`boot-manifest-hash` 为 96 个十六进制零的占位值，另有 `owner-preboot-uuid` / `boot-uuid`；
    - `kernel/patches/xnu-12377.121.6/droidvm/0032-k27-the-owner-boot-manifest-replaces-the-all-zero-bo.patch`：`native_owner_publish_boot_manifest` 在挂载 owner 卷后用真实 owner manifest 替换全零占位；
    - `tools/build-support/kernel.py`：编译开关 `-DXNU_OWNER_BOOT_MANIFEST=1`、`-DXNU_OWNER_DATA_MOUNT=1`、`-DXNU_OWNER_CACHE_MOUNT=1`；
    - `SECURITY.md` 明确：这是开发启动策略（unlocked bootloader / AVB NONE、`lp-sip1=1` 根卷不认证、占位 boot manifest），不是 Apple 安全启动/完整 SIP/密封启动；本地组装内核集合/信任缓存并支持 ad-hoc 签名的 arm64 程序，保留 AMFI 参数并不等于恢复 Apple 信任链；
    - `boot/darwin/DarwinBoot/DarwinBoot.c` 约 672–680 行还有 `VROOTB01` 策略格式校验代码，可作为 owner policy 格式参考。
  - 评估：Q8B 可优先参考 OnePlus Pad 2 Pro 的开发启动策略 + owner manifest 补丁路线（与 sheng owner 策略同属 owner 信任模型，但不是 Apple 签名）；需将对应 owner 卷挂载/manifest 发布/预启动卷逻辑移植到 Q8B 内核与 DarwinBoot，并在实机前完成 QEMU 对照；不得把占位值/测试注入值当作用户实机授权。
- [ ] **P2-2 制作新实机测试包**
  - 当前 `q8b.yml` 的 `mode=prelink` 只产出 QEMU 输入，不产出实机 USB；需要 `mode=kernel` 或本地 `ci_usb.py`。
  - 验收：包内含完整上游 SoftwareAES；不包含 QEMU 临时清单；保留认证检查；保存包摘要。
- [!] **P2-3 新构建上实板**
  - 验收（按层）：实机 KAT/注册 → 真实 ADT 身份下 selector `0x8a4` 返回值与 `nonce_key_uses` → Image4 完成 → `ignition_blob` 返回 → `launchd` 主程序 → 服务进程。
  - 前置：用户提供实板/启动介质/日志采集条件，并确认可进行实机试验。
- [ ] **P2-4 实机通过后更新 STATUS/README/porting 证据**
  - 与主会话协调其他未提交文档，避免覆盖他人改动；同步 `SHA256SUMS` 与最终提交。

### P3 — 文档与遗留项

- [ ] 其他会话未提交文档（`AGENTS.md`、`README.md`、`STATUS.md`、`evidence/Q8B-*.md`、`porting.toml` 等）由主会话统一整合。
- [ ] 旧 `out/v09/beta6/*`、`out/strict/usb`、`out/dev/p0` 保持只读基线；新产物只放 `out/v09/beta7/52534619450/`。
- [x] `scripts/prelink.py` 已保留历史 #8 旧摘要兼容，并记录完整上游构建修订 `5d0c485`；`scripts/q8b_aes_link.py` 已校验旧对象来源。
- [x] `scripts/image4_nonce_contract.py::prepared_driver_note` 已更新为完整上游口径；`tests/test_image4_nonce_contract.py` 通过。

## 4. 用户现在需要做什么

1. **已确认并解决**：Q8B 无 bootloader 锁；实板可刷写、可采集日志；接受 Pad 2 Pro 式 owner/开发启动模型（非 Apple 安全启动）。
2. **仍需你提供（如已有）**：Q8B 实机可用的 **Preboot / OS / SystemOS / Data 卷镜像或安装好的系统卷**，以及其卷 UUID/数据种子路径；否则我只能用已解密 Apple 组件构造 QEMU-only owner 卷组，无法替代实机卷。
3. **仍需核实**：Q8B 实机是否有可用的持久存储块设备驱动/IOMedia 路径，能让 owner 链按 UUID 找到并只读挂载 Preboot/OS/SystemOS/Data；当前 Q8B kernel 只验证了合成 md0 卷，Pad 2 Pro 的 `NativeRamBlock`/IOKit boot device 模型尚未在 Q8B 落地。
   - 已核实：`dts/q8b.dts` 无 UFS/PCIe/NVMe/USB 存储节点，`CONFIG_XNU_NATIVE_UFS=n`，board 未选择任何块设备组件；固定 UniXNU 的 `ShengUfs` 仅支持 SM8550 UFS，不能直接用于 SC8280XP。因此实机 owner 卷挂载当前缺少持久存储驱动这一硬前置条件。
   - 可评估替代：利用 `DarwinBoot` 已支持的 `initrd` 字段 + `RamBlock`/Pad 2 Pro `NativeRamBlock` 把内存盘暴露为 IOMedia/APFS 容器；需要新增组件、构建自包含系统盘镜像并核对实板内存预算，当前未实现。
   - 已核对限制：`owned_memory_size = 1 GiB`（`report.py` 的 `WINDOW`），完整 macOS 系统盘为数十 GB，RamBlock/initrd 仅能验证小诊断卷，不能替代真实持久存储驱动。
4. **保留现有证据**：不要覆盖 `out/v09/beta6/*`、`out/strict/usb`、`out/dev/p0`；新的构建/QEMU 产物统一放到 `out/v09/beta7/52534619450/` 或新的时间戳目录。
5. **继续推进**：当前由我继续 QEMU 真实挂载边界与 owner 卷组/补丁准备；阶段结果会更新到本文件，并在本会话汇报。

### 4.1 用户已决定：实机路线采用 OnePlus Pad 2 Pro 方案

- 用户指示（2026-12-30）：**用 OnePlus Pad 2 Pro 方案**。
- 参考仓库已克隆：`out/references/onepluspad-2pro-macos`（commit `8ed68e3`）；详细对照、Q8B 差距、内核补丁/board/卷组移植清单见 `evidence/Q8B-owner-route-pad2pro.md`。
- 候选 owner 补丁已暂存到 `out/dev/aes-full/owner-port/`（含 SHA256SUMS）；下一步在 Q8B XNU 源上做适用性检查并形成 Q8B 专用补丁序列。
- 路线性质：owner 根策略验证 + 开发启动策略（`lp-sip0=2`、`lp-sip1=1`）+ 全零 `boot-manifest-hash` 占位 + `XNU_OWNER_BOOT_MANIFEST` 在卷授权后替换；不是 Apple 安全启动/密封启动。
- 对实机时间的影响：该方案需要新增 Q8B owner 内核补丁、ADT 开发策略、owner 卷组（Preboot/OS/SystemOS/Data 或 Q8B 对应角色）和根策略；本轮只完成参考分析与移植清单，尚未完成这些改动。旧 beta.6 包直接上实机仍会在 Image4 magazine 7 失败。

## 5. 相关产物

- 总证据：`evidence/Q8B-software-aes-full-restore.md`
- dyld abort 根因证据：`evidence/Q8B-dyld-abort-libsystem.md`
- QEMU launchd 主程序入口证据：`evidence/Q8B-launchd-main-qemu.md`
- UFS/USB/NVMe 存储阻塞定性：`evidence/Q8B-storage-path-analysis.md`
- Q8B 存储 bring-up 技术基线：`evidence/Q8B-storage-bringup-plan.md`
- 运行索引：`out/v09/beta7/52534619450/audit.json`
- 带原厂 IM4M 的 QEMU 结果：`out/v09/beta7/52534619450/manifest/with-im4m.json`
- 无清单对照：`out/v09/beta7/52534619450/manifest/without-im4m.json`
- provider 四组报告：`out/v09/beta7/52534619450/provider/provider.json`
- Actions 原生构建：https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52534619450
- Actions 主机检查：https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52540303727

### 4.2 QEMU 最新进展（2026-12-30，QEMU-only）

- 复用 sheng `prepare-storage-headers.py` + `TARGET_OS_OSX=1` 修复 NativeRamBlock vtable/PAC；Actions run `52667889022`（提交 `230d691`）成功，`NativeRamBlock` vtable 与原厂 mac17j 逐槽一致。
- 在 QEMU-only 的 `qemu_md0_probe.py` 中把内存 ADT 的 `boot-uuid`/`root-matching` 对齐到 `full1700d.apfs` 实际卷 UUID `614CE7EA-9026-43A9-BEAD-BA306439835E` 后，`apfs_boot_util` 不再 abort `Boot device lookup`；当前 `stop=sample_end`、无 panic，PID2 `apfs_boot_util 1` 存活，`NativeRamBlock` reads=77/writes=0。
- 已解析 PID2 用户态调用链：阻塞在 `apfs_boot_util.get_apfs_node` 的 `CFRunLoopRunInMode`，等待 `AppleAPFSRecovery`（Content Hint `52637672-7900-11AA-AA11-00306543ECAC`）IOKit 节点；原因是单卷 BaseSystem 镜像 `Q8BBase` 的 `apfs_role=0`，缺 VM/Preboot/Data/Recovery 等多卷。
- 下一步：构造多卷 APFS 容器（或复用 sheng 镜像准备脚本）满足 `apfs_boot_util` 卷角色；以上均为 QEMU-only 结论，不代表实机挂载通过。

### 4.3 QEMU 路线修正（参考 UniXNU-qemu）

- 现有 `out/references/UniXNU-qemu` 已用 `qemu_root_defconfig` 跑通 QEMU 用户态：两块只读 VirtIO block（OS/SystemOS）+ owner root 策略链（`CONFIG_XNU_VERIFIED_ROOT_PROBE`、`OWNER_ROOT_AUDIT/TRUST`、`OWNER_CACHE_MOUNT/STARTUP`、`OWNER_UNION_SYSTEMOS`、`OWNER_BOOT_MANIFEST`）+ `NativeRamBlock` Data seed（`OWNER_DATA_MOUNT`）+ `NativeLegacyDisplay`。内核在 launchd 前完成根/SystemOS/Data 挂载，不依赖 `apfs_boot_util` 的卷组发现。
- 本仓库已有 macOS 27.3 26C5035r 原始 IPSW 镜像（OS `141-22233-021.dmg.aea` 10.88GB、SystemOS `141-22145-021.dmg.aea` 2.37GB、BaseSystem `022-22253-021.dmg.aea` 1.2GB）以及 sheng `scripts/policies/macos-27.3-26C5035r/{OS,SystemOS,App}` 策略头/信任根。
- 下一步：按 `UniXNU-qemu/scripts/build-os-root.py` + `qemu_root_defconfig` 的流程，为 Q8B 增加 `q8b_root_defconfig`（VirtIO block ×2、owner root/SystemOS union、Data mount、legacy display），在 macOS CI 上构建 owner 策略、验证块表与镜像、组装 QEMU payload；这是比继续补 `apfs_boot_util` 卷组更接近现有成功项目的路线。
