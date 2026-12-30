# Q8B Image4 EL2 nonce 契约静态证据（26C5035r）

本文记录只读静态分析工具 [`scripts/image4_nonce_contract.py`](../scripts/image4_nonce_contract.py) 对固定内核缓存中 `com.apple.security.AppleImage4` / `com.apple.security.Image4` 的反汇编结论。全部结论来自镜像字节，未修改内核缓存、驱动或任何策略；静态事实不包含实机运行结果。

> **当前口径**：文中旧 `scripts/q8b_aes.py::prepare` 的“仅 selector 0”是被当前 [AGENTS.md](../AGENTS.md) 撤销的历史裁剪行为；本记录是固定 Image4 侧接口的只读事实，不构成继续拒绝 `0x8a4` / 2212、等待硬件受信任服务或停做完整上游 SoftwareAES 恢复/验证的依据。完整恢复软件兼容分支的同时继续保留原始 Image4、AMFI、签名、CSR、卷认证和失败自检。

## 1. 输入与运行命令

工作目录：`D:\GitHub\UniXNU-Q8B-kernel`（powershell 7.7.1）。

```powershell
$env:PYTHONUTF8='1'
$env:PYTHONPATH="$PWD\out\tools;$PWD\out\XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30"
python scripts/image4_nonce_contract.py              # 可读摘要
python scripts/image4_nonce_contract.py --json       # 完整确定性 JSON
python -m unittest tests.test_image4_nonce_contract -v
python scripts/dev.py test
```

- 内核缓存：`out/v07/ipsw/26C5035r/kernelcache.decompressed`，大小 124518400，SHA-256 `d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9`，基址 `0xfffffe0007004000`。
- `com.apple.security.AppleImage4` fileset entry `va=0xfffffe00074dd3a0 off=0x4d93a0`；`com.apple.security.Image4` `va=0xfffffe0007c83550 off=0xc7f550`。
- 工具先校验整文件 SHA-256/长度，再校验每个 kext 的 fileset entry 和 33 个固定符号地址（AppleImage4 15 个、Image4 16 个、kernel vtable 1 个、IOCryptoAcceleratorFamily vtable 1 个）；任一项不符即抛 `ContractError` 并以退出码 2 结束，不输出分析结果。
- 线性反汇编范围固定为“符号起点到下一个符号前”；`__auth_stubs` 通过内核 chained fixups 解析到 `com.apple.kernel` 符号；vtable 槽按 vptr 偏移（`vtable 符号+0x10+偏移`）解析。任何未匹配的指令/参数/字符串在 JSON 中标 `unknown` 并列入 `unknowns`。

## 2. `_darwin_el2_entangle_nonce`（`0xfffffe00095922e4..0xfffffe0009592728`，0x444 字节，273 条指令，线性解码完整）

### 2.1 栈上的 `IOAESKeyData`（栈偏移 `0x3c`：bits +0，bytes +4，selector +36；与 beta.5 `OriginalAESABI.h` 的 `offsetof(IOAESKeyData, selector) == 36` 一致）

| 地址 | 指令 | 含义 |
|---|---|---|
| `0xfffffe0009592330` | `stur xzr, [sp, #0x60]` | key+36 selector 清零 |
| `0xfffffe0009592334` | `movi v0.2d, #0` | 清零向量 |
| `0xfffffe0009592338` | `stp q0, q0, [sp, #0x40]` | key+4..+35（32 字节密钥材料）清零 |
| `0xfffffe000959233c` | `mov w8, #0x80` | bits = 128 |
| `0xfffffe0009592340` | `str w8, [sp, #0x3c]` | 写入 key+0 |
| `0xfffffe0009592344` | `mov w8, #0x8a4` | selector = 2212 |
| `0xfffffe0009592348` | `str w8, [sp, #0x60]` | 写入 key+36 |

调用前（`0xfffffe0009592348` 之后至 `0xfffffe00095925dc`）对 `sp+0x40..sp+0x5f` 无任何写入，工具输出的 `key_material_source` 明确标为 `unknown`：kext 只提供全零密钥字节与 selector `0x8a4`，真正的密钥解析责任在接收该 selector 的 AES 服务。

### 2.2 IV

`0xfffffe000959234c: stp xzr, xzr, [sp, #0x28]` 把栈上 16 字节 IV 缓冲区清零；`0xfffffe00095925b4: add x4, sp, #0x28` 作为 `IOAESIV *` 传入。调用前 `sp+0x28..sp+0x37` 无写入，工具据此标 `initial_value = 16 zero bytes`、`derived_from_input_nonce = false`；驱动是否回写 IV 标 `runtime_mutation_by_provider = unknown`。

### 2.3 `performAES(IOMemoryDescriptor ...)` 调用点与寄存器/栈参数

调用前的 `0xfffffe0009592594..0xfffffe00095925a8` 从 `[x21+0x890]` 取出方法指针（`mov x17, #0x890; add x16, x16, x17; ldr x8, [x16]`）。参数准备与调用按地址排列如下：

| 地址 | 指令 | 含义 |
|---|---|---|
| `0xfffffe00095924d0` | `bl IOBufferMemoryDescriptor::withCapacity` | 创建 input descriptor；`0xfffffe0009592508 bl _memcpy` 把输入 nonce 拷入 |
| `0xfffffe000959255c` | `bl IOBufferMemoryDescriptor::withCapacity` | 创建 output descriptor |
| `0xfffffe00095925b0` | `stp xzr, xzr, [sp]` | 栈参数 outputOffset = 0（`[sp+8]` completion = NULL） |
| `0xfffffe00095925b4` | `add x4, sp, #0x28` | x4 = `IOAESIV *`（栈上 16 字节 IV） |
| `0xfffffe00095925b8` | `add x6, sp, #0x3c` | x6 = `IOAESKeyData *`（栈上 key 描述符） |
| `0xfffffe00095925bc` | `str xzr, [sp, #0x10]` | 栈参数 refcon = NULL |
| `0xfffffe00095925c0` | `mov x0, x21` | x0 = 由 `safeMetaCast` 得到的 IOAESAccelerator 服务对象（`this`） |
| `0xfffffe00095925c4` | `mov x1, x23` | x1 = input `IOMemoryDescriptor` |
| `0xfffffe00095925c8` | `mov x2, x24` | x2 = output `IOMemoryDescriptor` |
| `0xfffffe00095925cc` | `mov x3, x22` | x3 = 输入 nonce 长度（`0xfffffe000959232c: ldr x22, [x3, #0x10]`；`0xfffffe00095923f8: tst x22, #0xf` 非 16 字节对齐即失败） |
| `0xfffffe00095925d0` | `mov w5, #0` | w5 = op 0（`IOAESEncrypt`） |
| `0xfffffe00095925d4` | `mov x7, #0` | x7 = inputOffset 0 |
| `0xfffffe00095925d8` | `movk x16, #0x17dc, lsl #48` | PAC 修饰，`x8` 已为方法指针 |
| `0xfffffe00095925dc` | `blraa x8, x16` | 调用 `IOAESAccelerator::performAES(IOMemoryDescriptor, IOMemoryDescriptor, y, IOAESIV*, IOAESOperation, IOAESKeyData*, yy, PFvPvi, x)` |

- 按 `OriginalAESABI.h`，该重载参数为 `(input, output, bytes, iv, operation, key, inputOffset, outputOffset, completion, refcon)`；AAPCS64 下 x0..x7 覆盖前 8 个参数，`outputOffset` 位于 `[sp]`、`completion` 位于 `[sp+8]`、`refcon` 位于 `[sp+16]`。
- 在 `com.apple.iokit.IOCryptoAcceleratorFamily` 的 `__ZTV16IOAESAccelerator` 中槽 `vptr+0x890`（vtable 符号 +0x8a0）解析为 `__ZN16IOAESAccelerator10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_`。
- 加速器对象获取路径：`0xfffffe00095923cc serviceMatching` → `0xfffffe00095923d8 waitForMatchingService` → `0xfffffe00095923ec safeMetaCast`（三个均为 `__auth_stubs`，经 fixup 指向 `IOService::serviceMatching`、`IOService::waitForMatchingService`、`OSMetaClassBase::safeMetaCast`）。`0xfffffe00095923f0 cbz x0, 0xfffffe00095926d8` 进入 cold.1（`0xfffffe00095a565c`，`0xfffffe00095a5674 bl __panic_npx`，格式串 `"panic: IOAESAccelerator"`）；`0xfffffe00095924d4 cbz x0, 0xfffffe00095926dc` 走 `"panic: failed to allocate memory descriptor: len = %lu"`（`0xfffffe00095926e8 bl __panic_npx`）。
- 与测试记录吻合：`blraa` 的下一条指令地址 `0xfffffe00095925e0` = ENTANGLE 起点 + 0x2fc，即 `tests/qemu_manifest.py` 的返回地址偏移。它不是调用本身；调用本身在 +0x2f8。

### 2.4 返回值检查与 panic 路径

- `0xfffffe00095925e0: cbnz w0, 0xfffffe0009592714`：`w0 != 0` 进入 panic 块，`== 0` 继续准备后续 descriptor。entangle 内**没有** `0xe00002c7` / `0xe00002c2` 立即数，也不与它们做比较；工具扫描得到 `error_code_immediates = {'0xe00002c7': [], '0xe00002c2': []}`。
- 失败块 `0xfffffe0009592714`：`sxtw x8, w0; str x8, [sp]`；`0xfffffe000959271c: adrp x0, 0xfffffe00074f0000; add x0, x0, #0x540`（字符串 `0xfffffe00074f0540`）；`0xfffffe0009592724: bl 0xfffffe00095a4870 (__ZL11__panic_npxPKcz)`，格式串 `"panic: encryption failed: 0x%lx"`。
- 因此对 `tests/qemu_manifest.py` 中偏移的准确理解是：**`+0x2fc` 是 `blraa` 的下一条指令（`cbnz`），也就是 `blraa` 写入 LR 的返回地址；调用本身在 `+0x2f8`。`+0x444` 是 `bl __panic_npx`（位于 `0xfffffe0009592724`，即 ENTANGLE+0x440）的下一条指令/返回地址，也是函数终点**。`__panic_npx` 把调用者的 LR 保存在 `[x29+8]`，所以 `/`tests/qemu_manifest.py` 里 `lr == ENTANGLE+0x444` 的判定与 `+0x440` 处的 panic 调用自洽，并非偏差；`0xfffffe0009592710`（ENTANGLE+0x42c）对应 `"panic: failed to complete memory descriptor: 0x%lx"`。主线测试未改动。
- 其他 panic 调用：`+0x404 (0x...26e8)` `"panic: failed to allocate memory descriptor: len = %lu"`；`+0x418 (0x...26fc)` `"panic: failed to prepare memory descriptor: 0x%lx"`；`+0x42c (0x...2710)` `"panic: failed to complete memory descriptor: 0x%lx"`；cold.1 `0xfffffe00095a5674` `"panic: IOAESAccelerator"`。
- 非 panic 早返回路径：`0xfffffe00095923a8..0xfffffe00095923bc` 当 nonce slot 不存在且 gate 位 `[state+0x10e]` 为 0 时，`_nonce_init_copy` 直接返回 0，不调用 AES；gate 位来自 `/chosen` 的 `"entangle-nonce"`（`_darwin_el2_boot` `0xfffffe0009591800..0xfffffe0009591820`）。
- 对 `0xe00002c7`/`0xe00002c2` 的立即数只出现在 kext 其他函数（AppleImage4 `0xfffffe000958a300`/`0xfffffe000958a100`；Image4 `0xfffffe000b4ff12c`、`0xfffffe000b4ffc70`、`0xfffffe000b4fffd4`）。这两个 IOKit 返回值由 AES provider 产生；beta.5 `out/v09/beta5/SoftwareAES/NativeAES.cpp`（未修改源，仅阅读）中 `performAES(IOMemoryDescriptor...)` 先做参数校验，`badRequest()` 返回 `kIOReturnBadArgument`（0xe00002c2）；随后若 `(key->selector & 0x7fffffff) != 0 || op > 5` 且无派生密钥分支命中则返回 `kIOReturnUnsupported`（0xe00002c7）。**旧准备版本**（历史裁剪）曾把 `isKeySupported` 与 `performAES` 收紧为仅接受 selector 0，故该版本对 selector 0x8a4、op 0、bits 128 返回 0xe00002c7；该裁剪已按当前 AGENTS.md 撤销，现行 `scripts/q8b_aes.py::prepare` 原样保留 `derivedDeviceKey` 等完整上游分支，在有 `/chosen/unique-chip-id` 或 AKS 设备标识时由派生软件密钥处理 0x8a4。上述旧返回值为历史源码结论，新构建的实际请求结果以对象/QEMU 日志为准。
- 工具同时确认 Image4 侧不先调用 `isKeySupported`：entangle 只通过 vtable +0x890 调用 `performAES`，没有 +0x8a8 的 `isKeySupported` 分派。

## 3. `_darwin_el2_query_nonce` 与 `_darwin_el2_get_magazine` / `storageRead`

- `_darwin_el2_query_nonce`（`0xfffffe00095921e4..0xfffffe00095922e4`，0x100 字节）完全不含 `0x8a4` / `0x80` 立即数，也没有 `blraa`：它通过 `_expert_get_magazine`、`_nonce_magazine_find_slot`、`_nonce_slot_get_nonce` 读取已有 slot，不调用 `performAES`，也不调用 `isKeySupported`。`query_nonce` 里没有 `0xe00002c7`/`0xe00002c2` 立即数；`0x6b` 比较（`0xfffffe00095922a4: cmp w19, #0x6b`）是错误码上界检查，不是密钥选择器。
- `_darwin_el2_get_magazine`（4 条指令）：`ldr x8, [x0, #0x10]; ldr x0, [x8, #0x38]; ret`。
- `_darwin_el2_read_storage`（4 条指令）：`ldr x8, [x0, #0x10]; ldr x0, [x8, #0x10]; b 0xfffffe0009589b08`（`darwin_read_iokit_node`）。`_darwin_el2_write_storage` 尾调用 `darwin_write_nvram`。这些函数本身不生成 boot-manifest-hash。
- `_expert_entangle_nonce` / `_expert_query_nonce` / `_expert_get_magazine` 是跳板：分别加载 `[x0+0x98]`、`[x0+0x90]`、`[x0+0xf0]` 后 `braa`，目标由运行时 expert 结构决定，静态标 `resolves_at_runtime_only = true`。

## 4. `_magazineEntangleSlots` 调用链与 `encryptData` 再次使用 0x8a4

`com.apple.security.Image4`：

1. `Image4::start`（`0xfffffe000b4ff20c`）依次 `bl _encryptInit`、`_storageInit`、`_magazineInit`、`_magazineInitSlots`、`_magazineEntangleSlots`（`0xfffffe000b4ff2c0`）；`_magazineEntangleSlots` 返回非零时 `0xfffffe000b4ff3f0 -> cold.4` panic `"Image4: unable to entangle magazine slots: %u"`（`0xfffffe000b50e1c8`）。
2. `_magazineEntangleSlots`（`0xfffffe000b50c014..0xfffffe000b50c0bc`，0xa8 字节）遍历 slot（计数 `[mag+0x50]`、数组 `[mag+0x48]`、步长 0x78），对每个 slot 调用 `_slotEntangle(slot, NULL)`（`0xfffffe000b50c04c`），错误即返回。
3. `_slotEntangle`（`0xfffffe000b50c5a0`）在 `0xfffffe000b50c638` 调用 `_slotEntangleWithPlainText(signingAuthority, slot+0x1d, out)`；`slot+0x1d` 为 16 字节明文（`ldur q1, [x0, #0x1d]`，长度 `mov w8, #0x10`）。
4. `_slotEntangleWithPlainText`（`0xfffffe000b50c1e8`）在 `0xfffffe000b50c244` 调用 `_encryptData(plain, sp+0x10)`；返回非零记录 `"Image4: unable to encrypt plain-text: %u"`（`0xfffffe0007c865a5`）。
5. `_encryptData`（`0xfffffe000b50d75c`）再构造一份 `IOAESKeyData`：bits = 128（`0xfffffe000b50d7a4 mov w8,#0x80`）、selector = 0x8a4（`0xfffffe000b50d7ac mov w8,#0x8a4`），op = 0（`0xfffffe000b50d900 mov w5,#0`），IV 为栈上 16 字节全零（`sp+0x48`，`0xfffffe000b50d794 stp xzr, xzr, [sp, #0x48]`）。若 `_cryptoService`（`0xfffffe000cc7dfd0`）为 NULL，`0xfffffe000b50d7bc cbz` 跳过 AES 仅做拷贝；否则 `0xfffffe000b50d8fc..0xfffffe000b50d90c` 经 vtable +0x890 调用 `performAES`，`0xfffffe000b50d910 cbnz w0` 失败时经 `_encryptData.cold.1`（`0xfffffe000b50ff10`）panic `"Image4: unable to encrypt plain-text using the AES service"`（`0xfffffe000b50ff3c`）。
6. `_encryptInit`（`0xfffffe000b50d5bc`）的栈上标志被硬编码为 1（`0xfffffe000b50d5d4 mov w8,#1; strb w8,[sp,#0xf]; ldrb; 0xfffffe000b50d5e0 tbnz`）直接跳过 `"entangle-nonce"` 属性检查，读取 `/chosen` 的 `"gid-aes-key"`（`0xfffffe000b50d658 _darwinExpertGetChosen`）；为 0 时 `0xfffffe000b50d6c4 cbz` 走 `"platform does not enable slot encryption [GID]"`，否则 `serviceMatching("IOAESAccelerator")`（`0xfffffe000b50d6d8`）→ `waitForMatchingService`（`0xfffffe000b50d6ec`）→ `safeMetaCast`（`0xfffffe000b50d700`）→ 把 null 检查后的服务存入 `_cryptoService`（`0xfffffe000b50d708 str x0,[x8,#0xfd0]`）。即：**encryptData 使用哪个服务取决于 `/chosen/gid-aes-key` 能否匹配到 IOAESAccelerator；是否需要 AES 取决于该值非零**。

## 5. boot-manifest-hash 的关系

- `Image4._magazineInit`（`0xfffffe000b50bbd8`）先用键 `"40A0DDD2-77F8-4392-B4A3-1E7304206516:krn.zine"` 调 `_storageRead`（`0xfffffe000b50bc80`），再两次调用 `_image4DeviceGetBootManifestHash`（`0xfffffe000b50bd1c`、`0xfffffe000b50bde0`），经 `_propertyMatchData`（`0xfffffe000b50bea0`）与杂志头比较，必要时 `_storageWrite`（`0xfffffe000b50be34`）回写。`tests/qemu_manifest.py` 中 `add_manifest` 只改 ADT 的 `chosen.boot-manifest-hash`，影响的是这里读到的摘要和后续 expert 查询，不改变 entangle 的密钥/IV。
- `_image4DeviceGetBootManifestHash`（`0xfffffe000b508580`）检查 `[expert+0x110]`（`ldr x8,[x0,#0x110]`）：为 NULL 返回 8；否则以 `w0=1, x1=output` 尾调用该运行时函数指针（`0xfffffe000b5085d4 braa x16,x17`）。槽 +0x110 由运行时安装，静态标 `resolved_implementation = unknown`。
- AppleImage4 `_darwin_el2_query_property_digest`（`0xfffffe0009592cc8`）对属性 id 10（`cmp x8,#0xa`）装载字符串 `"boot-manifest-hash"`（`0xfffffe00074f0762`，`0xfffffe0009592e1c/2e20`），调用 `darwin_read_iokit_node`（`0xfffffe0009592f94`）读 IORegistry 属性。
- `Image4._darwinGetPreviousStageDigest`（`0xfffffe000b50163c`）在 case 1 用 `"boot-manifest-hash"`（`0xfffffe0007c84513`，`0xfffffe000b501704/1708`）调用 `_darwinExpertGetChosen`（`0xfffffe000b501714`）。这是"加入原始 IM4M 的 SHA-384 后 `_darwin_el2_get_magazine`/boot-manifest-hash 路径被满足"的静态对应点；不存在 entangle 直接读取 boot-manifest-hash 的指令。

## 6. 结论边界（unknown 清单）

工具在真实缓存上输出的 `unknowns`：
- AES selector `0x8a4` 在运行时选出的真实密钥值（不在 kext 镜像内，由 provider 决定）；
- 运行时是否存在 IOAESAccelerator 服务、匹配到哪个 provider；
- expert 槽 +0x110 安装的具体实现（运行时函数指针）；
- 运行时 nonce 内容、长度、chip 指针与 nonce slot 是否存在；
- `performAES` 在运行时返回的具体数值 IOReturn。

补充边界：
- 静态分析 ≠ 实机运行；本文不证明 Q8B 固件/`/chosen/gid-aes-key` 在实机或 QEMU 中提供何种值、何种服务，也不证明修改 `boot-manifest-hash` 能否越过 magazine 初始化（主线独立 QEMU 实验的运行时观察不在本次只读分析范围内）。
- 只描述 Image4 侧契约；未修改 `out/v09/beta5/SoftwareAES/NativeAES.cpp`、`scripts/q8b_aes.py`、`SHA256SUMS` 或内核缓存，未执行任何驱动策略变更。

## 7. 测试结果

- `python -m unittest tests.test_image4_nonce_contract -v`：`Ran 26 tests ... OK`。
- 覆盖：真实内核缓存的确定性 JSON/摘要、全部关键地址与立即数；拒绝路径（错误 SHA-256、错误长度、错误符号地址、错误 kext entry、内存/磁盘截断镜像、缺失文件、CLI 退出码 2、完整长度但改动指令字节的篡改副本仍被摘要门拒绝）。真实缓存不存在时整个测试类 skip。
- `python scripts/dev.py test`：`unit PASS 128 tests`（本任务开始前基线为 97；新增 26 项后为 123，当前 128 含并行任务改动）。
- 首轮推送（提交 `02349dd`，Actions 52502852824）在 Ubuntu 宿主 CI 失败：宿主任务没有 `out/tools` 和固定 `XnuPrelink-0ac4483…`，`tests/test_image4_nonce_contract.py` 顶层导入工具时立即 `import kc_image` 抛出 `ModuleNotFoundError`。修复：工具改为首次使用时才延迟导入 `kc_image` 与 `capstone`（`_load_dependencies`），测试 `setUpClass` 在缺少依赖时 `skipTest`（缺少内核缓存同样 skip；缓存存在但畸形仍报错）。本机使用 `out/tools` 的 capstone 与内核树 `out/XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30`，真实缓存上 26 项仍全部执行通过；无依赖的宿主 CI 上该模块整体 skip 而其余单测继续执行。
- 工具对缓存只 `read_bytes()`；测试结束校验缓存 SHA-256 未变。
