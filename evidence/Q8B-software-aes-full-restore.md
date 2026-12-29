# SoftwareAES 完整上游恢复与 QEMU 复测（2026-12-29）

本轮按 `AGENTS.md` 恢复固定上游 `UniXNU/SoftwareAES@f0a748968973a1eb865d431e358cf1be902dbb11` 的完整驱动功能，保持 macOS 27.3 / 26C5035r / arm64e / 16 KiB 配置。恢复的是驱动兼容层，未关闭或绕过 Image4、AMFI、代码签名、StaticTrustCache、CSR、APFS 卷认证或失败自检。

## 1. 代码改动

- `5d0c485` **Restore complete upstream SoftwareAES compatibility layer**
  - `scripts/q8b_aes.py::prepare`：`PREPARED = SOURCE = 7bf55cb0d8913a83941b05ea776defe5eb194cb1c29be805fbc7e3d2c8755479`，普通软件组直接原样写出固定上游的 `NativeAES.cpp` 与 `OriginalAESABI.h`，不做任何裁剪。完整性 marker 检查保留，覆盖 weak board/AKS hooks、`derivedDeviceKey`、`deriveLocalHardwareKey`、`gInKnownAnswerTest`、`0x8a4`/`0x899`/`0x89c` 与 KAT→注册顺序。`bad-kat` 独立负对照只把 KAT expected 首字节 `0x76` 改为 `0x77`，SHA-256 为 `85addf1778c411c6ee6c4fc68538b085da87cebe920e860f0731541891d227ca`。
  - `tests/test_q8b_aes_vectors.py`：重写主机 harness，直接编译完整 `NativeAES.cpp`（仅把三个可选 weak hook 默认定义改成声明以便强符号注入，并附加 ctypes 入口）。覆盖 KAT 正负对照、selector `0x8a4`/`0x899`/`0x89c`、`derivedDeviceKey`/`deriveLocalHardwareKey`、`/chosen/unique-chip-id` 与 AKS 优先级、本地硬件 selector 开关与 KAT 守卫、计数器、两种 `performAES` 重载、分块/原地/CBC/ECB/CTR/IV/回调/错误码。
  - `scripts/image4_nonce_contract.py` 的 `prepared_driver_note` 更新为当前口径。
- `9a336f8` **Keep provider archives reproducible and detect stale AES objects**
  - `scripts/prelink.py`：历史 #8 的旧源摘要只在历史构建修订下放行；已记录完整上游原生构建修订 `5d0c4857c7ce832295019dce9c17577697fa76fe`，分支后续提交后仍可重新组装本次输入。
  - `scripts/q8b_aes_link.py`：复用 `out/aes-object/NativeAES.o` 前校验 `report.json.source_sha256 == PREPARED` 且对象摘要匹配，防止把旧裁剪版对象当作软件组链接。
  - `tests/test_collection.py`、`tests/test_q8b_aes_vectors.py`（`zig c++` 链接 C++ 运行时）补齐回归。
- 其余文档（`AGENTS.md`、`README.md`、`STATUS.md`、`SHA256SUMS`、`evidence/Q8B-nonce-contract.md` 等）仍是其他会话的未提交工作；本轮只更新了 `evidence/Q8B-nonce-contract.md` 中与新 `prepare` 直接相关的旧“准备版本”段落和 `SHA256SUMS` 中自己文件的条目，未提交它们。

## 2. 源码与真实对象审计

固定源文件位于 `out/v09/beta5/SoftwareAES/`：

| 文件 | 字节 | SHA-256 |
| --- | ---: | --- |
| `NativeAES.cpp`（= `PREPARED` = `SOURCE`） | 24897 | `7bf55cb0d8913a83941b05ea776defe5eb194cb1c29be805fbc7e3d2c8755479` |
| `OriginalAESABI.h`（`HEADER`） | 2696 | `2b3f65a6244a20b23429725d16cdff87e36331602b893e863ebc44578a74dcf7` |
| `bad-kat/NativeAES.cpp` | 24897 | `85addf1778c411c6ee6c4fc68538b085da87cebe920e860f0731541891d227ca` |

GitHub Actions `Q8B XNU` run **52534619450**（`https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52534619450`，head `5d0c4857c7ce832295019dce9c17577697fa76fe`，结论 `success`）在 macOS 26 真实编译 arm64e 对象并成功预链接 software 与 bad-kat 两组输入：

- `out/v09/beta7/52534619450/object/report.json`：`revision=f0a7489…`，`source_sha256=7bf55cb0…`，`compiled=true`，`linked=false`，`object_sha256=488461cf50bfe4577b90c8935db088319a5f8230e91d7bd82c24ac1152a2a2c2`，`slots=285`，`imports=325`。
- 本机对同一 `NativeAES.o` 再跑 `q8b_aes.audit`：285 个 vtable 槽、11 个 `NativeAES` 重载位置 `[0, 1, 7, 190, 215, 221, 272, 273, 274, 275, 276]`、继承方法 8 个；家族导入 11 个（8 个继承方法 + `gMetaClass` + 构造 + 析构），全部匹配。
- `bad-kat` 由 CI 用独立对象编译、审计并预链接；其输入记录 `provider.source_sha256=85addf17…`，`object_sha256=3616562a20a321385455290ae60a14fbe771eb8831acd9ba961ae2254a748c68`。旧裁剪版与新完整版的 ABI/vtable 审计字段相同，因此独立的对象源摘要来自 `input.json` 与 CI 链接步骤，不以 vtable 相同代替源码同一性。
- 本机通过 `scripts/prelink.py assemble` 从本次 Actions 输入生成四组预链接集合（输出目录 `out/v09/beta7/52534619450/`）：

| 集合 | provider | image4_service | 集合 SHA-256 |
| --- | --- | --- | --- |
| `software` | software | false | `aac6d67d94709d0cfdab76949c87969148666cf5bb3c92ae1142c4bcea6fd8c9` |
| `software-service` | software | true | `f6bb5324d1805560e8ba1bc241e75212e7e0b92b7ea13388aa2e2f3e9b274a22` |
| `bad-kat` | bad-kat | false | `171815318c727af09457ed23dcac20b5ac6e07a95268429485875c79389253cb` |
| `bad-kat-service` | bad-kat | true | `550e35b5ed2249b366211037fd160b7e2ea44cfa843651267a7ce7c20721436b` |

四组 `unresolved closure references: 0; stubbed functions: 0`。完整记录见 `out/v09/beta7/52534619450/audit.json`。说明：GitHub artifact 由 `gh run download` 解出到 `out/dev/aes-full/download-52534619450`，本目录中的 ZIP 是从解出的文件重新打包（`input.json` 与 `native.noctf` 摘要、`report.json` 与对象摘要均已核对）；`build.json.input_zip_sha256` 指这些重打包 ZIP。

## 3. 主机测试

- WSL Debian clang++ 19.1.7：`Q8B_AES_SOURCE=/mnt/d/GitHub/UniXNU-Q8B-kernel/out/v09/beta5/SoftwareAES python3 -B -m unittest tests.test_q8b_aes_vectors -v` → **8 tests OK（1.861s）**。测试真实编译完整源并加载两套独立共享库；非内核集成、非 QEMU。
- Windows PowerShell 7.7.1 + Python 3.13.2 + zig 0.14.1：在 PATH 中加入 `out/dev/aes-tools/ziglang` 与 `out/ucrt64/bin` 后运行 `python scripts/dev.py test` → **PASS，152 tests（26.56s）**，报告 `out/dev/20261229T142107.596913Z/summary.json`。环境修复：`zig.exe` 与 `dtc.exe` 原先带 Low 完整性标签导致子进程写缓存/输出被拒；仅用 `icacls` 设置为 Medium 后，`zig cc/c++` 与 `dtc -o` 均恢复正常，未改 `ci_usb.py` 或降低测试阈值。
- GitHub Actions `Q8B kernel host checks`：run **52534601111**（`5d0c485`）`success`；后续 `9a336f8` 的 run **52540303727** 也已 `success`（host 与 firmware 两个 job 均通过）。

## 4. 四组 QEMU provider 对照

命令（内核树）：

```powershell
python -B scripts/dev.py provider out/v09/beta7/52534619450 --usb out/strict/usb --kit out/XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30 --json
```

结果 `ok: true`，四组全部 `PASS  expected provider outcome`；报告目录 `out/dev/20261229T141044.046968Z/`，已归档为 `out/v09/beta7/52534619450/provider/`：

| 对照 | 返回值 | KAT / registered | `completed` | `unsupported_key` / `nonce_key_uses` / `local_hw_key_uses` / `bad_requests` |
| --- | --- | --- | --- | --- |
| `bad-kat` | 失败预期（`q8b_aes_state=-9`） | KAT=2 / 0 | — | 全 0 |
| `software` | `q8b_aes_state=6` | 1 / 1 | 3 | 全 0 |
| `bad-kat-service` | 失败预期（`-9`） | 2 / 0 | — | 全 0 |
| `software-service` | 正常注册后按预期停在 Image4 magazine 7（`IOKit.cpp:45`） | 1 / 1 | 3 | 全 0 |

这四组对照均没有带 `boot-manifest-hash`，因此四组都尚未走到启动 nonce 的 `performAES`；这里的 PASS 不表示启动成功。与旧 #9 provider 日志（`out/dev/20261229T094900.619382Z`）比较，行为字段一致，仅内核入口摘要因 SoftwareAES 源码变化而改变（`diff-software-vs-old.json`、`diff-bad-kat-vs-old.json`、`diff-software-service-vs-old.json`）。

## 5. 独立清单实验（QEMU-only）

使用主线树既有 `tests/qemu_manifest.py` 的原厂 26C5035r macOS Customer IM4M 校验与临时 ADT 注入路径（只在 QEMU 临时内存写 `/chosen/boot-manifest-hash`，不修改 USB、主线文件或实机包），通过本目录忽略目录中的 `out/dev/aes-full/run_manifest.py` 在内存覆盖三个旧集合 pin 后调用主线 `tests/qemu_system.py`。参数：

- 候选：`out/v09/beta7/52534619450/software-service`（`f6bb5324…`）
- 服务卷：主线 `out/dev/p0/syslogd.apfs`（62 文件，SHA-256 `a7296d71…`）
- 清单输入：主线 `out/dev/p0`（IM4M SHA-256 `7b745559…`，票据 SHA-384 = `6700c102…`）
- USB：`out/strict/usb`；可信树：主线 `out/v09/beta4/verified`；kit：`XnuPrelink-0ac4483…`；采样 120 秒。

### 5.1 带原厂 IM4M（`out/v09/beta7/52534619450/manifest/with-im4m.json`）

| 观测 | 旧裁剪版（主线 `out/dev/20261229T062100.989089Z/system.json`） | 新完整上游（本次） |
| --- | --- | --- |
| `nonce_entered` | true | true |
| 请求（IOMemoryDescriptor 重载） | selector 2212 (0x8a4)，128 位，16 字节，op 0，提供 IV | selector 2212，128 位，16 字节，op 0，提供 IV |
| **`nonce_request.ioreturn`** | `0xe00002c7` | **`0x0`** |
| `aes_at_stop.unsupported_key` / `last_unsupported_selector` / `last_unsupported_bits` | 1 / 2212 / 128 | **0 / 0 / 0** |
| `aes_at_stop.nonce_key_uses` | 0 | **10** |
| `aes_at_stop.local_hw_key_uses` | 0 | **0** |
| `bad_requests` / `key_queries` / `refused_queries` / `last_refused_query` | 全 0 | 全 0 |
| `provider_status` | state 6, kat 1, registered 1, hardware 0 | state 6, kat 1, registered 1, hardware 0 |
| `image4_storage` | krn.zine_read 7, manifest_query 0, digest_readback true, krn.zine_write 0 | 同左 |
| `image4_complete_entered` | false | **true** |
| `ignition_handler_entered` / `ignition_handler_returned` | true / false | **true / true** |
| `ignition_result` | 未返回（panic） | **0** |
| `ignition_sysctl` | `{returned:false}` | **`{returned:true, result:0, bytes:132}`** |
| `ignition_sleep_ms` | 未观测到 | 1 |
| `dyld_el0` / `launchd_main` | true / false | true / **false** |
| `stop` / panic | panic `panic: encryption failed: 0xffffffffe00002c7` @ `_darwin_el2_entangle_nonce` | **`abort`**（`_abort_with_payload`，未进入 `launchd_main` 陷阱） |
| `service_processes` | 无 | 无 |

完整 `result` 见 `out/v09/beta7/52534619450/manifest/with-im4m.json`。其中 `aes_at_blob.nonce_key_uses=0`（`ignition_blob` 入口采样）、`aes_at_stop.nonce_key_uses=10`、`unsupported_key=0`、`local_hw_key_uses=0`；这些是 QEMU 中实际执行到的计数器值，不是静态推断。`at_getpid` 显示 PID 1 `launchd` 进程存在且 `observed_init=true`，但 `launchd_main=false`，随后停在 `_abort_with_payload`；附加探测（`manifest/abort-probe.json`）只记录到 `_abort_with_payload` 的寄存器/内存指针，未将其解释为特定用户态原因，也未修改任何启动认证检查。`service_processes` 为空，尚未观察到 syslogd 等服务进程。

### 5.2 无清单对照（`out/v09/beta7/52534619450/manifest/without-im4m.json`）

同一新 `software-service` 不传 `--manifest`：`stop=panic`，`panic="Image4: unable to initialize magazine: 7"`，`dyld_el0=false`，`image4_complete_entered=false`，`nonce_request` 缺失，`aes_at_stop` 全部计数为 0。说明首次 NVRAM 读取仍返回 7，进入 nonce 与后续路径仍需要 QEMU 临时注入的原厂清单；没有修改 Image4 或读盘逻辑。

### 5.3 结论边界

- **新完整上游在 QEMU 中把启动 nonce 请求从 `0xe00002c7` 变为 `0x0`，KAT/注册通过，`nonce_key_uses` 增加而 `local_hw_key_uses` 为 0；Image4 完成回调进入，`ignition_blob` 处理函数返回 0，dyld 的 ignition sysctl 返回成功且非空（132 字节）。**
- **尚未达到 `launchd` 主程序入口**：在 ignition 成功之后停在 `_abort_with_payload`（不是此前的 nonce 加密 panic）。这属于下一步要定位的后续用户态/动态库路径；本轮不将其改写成通过，也没有以修改认证、阈值、摘要或服务卷为手段推进它。
- 以上全部是 **QEMU 模拟与主机测试**；未在 Q8B 实板上运行新构建。不能据此宣称实机启动、实机 Image4/AMFI 认证、APFS/System 卷认证、syslogd 服务或持久化已完成。原厂 Customer IM4M 不重新签名重建的 Q8B 集合与测试卷，QEMU 清单实验也不构成实机授权结论。
- 后续跟进项：`tests/qemu_provider.py::state()` 当前对四组无清单对照仍强制 `unsupported_key/nonce_key_uses/local_hw_key_uses/bad_requests == 0`（本组全部成立）；一旦某用例真正到达 nonce 请求，应改为记录实测值而不是无条件清零期望。主线树 `tests/qemu_system.py` 的集合 pin 仍是旧集合，本实验通过内存覆盖 pin 调用，未改主线文件；实机包 `out/v09/beta6/*`、`out/strict/usb`、`out/dev/p0` 均未覆盖。
