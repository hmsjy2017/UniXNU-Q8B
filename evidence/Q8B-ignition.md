# beta.5 · PID 1 与 Image4 等待（历史裁剪版观测）

> 当前任务以 [AGENTS.md](../AGENTS.md) 为准：恢复并验证固定上游完整 SoftwareAES，保留原始 Image4、AMFI、签名、StaticTrustCache、CSR、卷认证和失败自检。本页的“仅 selector 0”、KAT/注册、magazine 7、`0xe00002c7` 和不支持密钥计数是旧 `6a5ae19` 裁剪版的历史观测，不是 Q8B 硬件或上游完整实现不兼容的证明，也不是继续裁剪的限制。

2026-12-29 在本机 ARM64 QEMU virt、单核 TCG、16 KiB 页上复测。使用 [beta.5](Q8B-md0.md#beta5-用户态入口) 的原包、v0.8 内核和未修改的 26C5035r 静态信任缓存。未重编内核，未测试 UEFI 或物理板。

```powershell
python scripts/dev.py doctor --case ignition
python scripts/dev.py boot ignition
python scripts/dev.py diff --case ignition
python scripts/dev.py regress
```

## 观测

1. 早期 CPU 日志显示 AppleImage4 调用 `IOService::serviceMatching("IOAESAccelerator")`。调用返回的非空字典随后传给 `waitForMatchingService`，超时参数为 `UINT64_MAX`。在 md0 首次 I/O 之前已进入等待，至采样结束未见该调用返回。
2. `_process_signature` 的进程指针与所有跟踪到的 `_unix_syscall` 进程参数一致。读取 ARM_SAVED_STATE64，在保存的 EL0 返回 PC 检查 PSTATE.C 与 x0。第一个错误为调用 38 返回 45，此后仍继续执行。`shared_region_check_np` 返回 12，`getpid` 成功返回 1。前者不足以确定共享缓存故障原因。
3. `/dev/null` 打开三次，依次得到 0、1、2。`/dev/console` 返回 3。12 次写入共 292 字节，均完整返回，输出包含 `Darwin Ignition Sequence Version` 和 `libignition: 1:`。
4. 名称查询 `security.mac.img4.ignition_blob` 成功。读取本次查询返回的四个 MIB 分量，核对下一次 sysctl 的请求。随后进入来自 AppleImage4 的 `_lck_mtx_gate_wait`，同一个 gate 传入 `_gate_wait`。此处停止采样。未确认 blob 返回、launchd 主程序或子进程。

两处等待在同次启动中出现。还需有真实可用的服务作对照，才能判断二者的因果关系。没有修改 Image4、AMFI、签名判定、信任材料或客户机寄存器。QEMU 调试通道使用本地子进程管道，无监听端口。返回地址、保存状态与调用点均针对当前构建。

## 回归边界

`ignition` 是预期等待对照。等待返回或调用序列变化需要重新分析。静态负例覆盖错误的状态类型、异常级别、PC、返回进程、匹配字典、调用来源、超时参数、已返回的等待、缺失的 md0 以及短写。两次独立日志的 `diff` 为 `unchanged`。完整回归 `out/dev/20261228T163123.545300Z/summary.json` 的七组 QEMU 均与各自上次结果一致。实机记录仍为 beta.3。

beta.4 可跳过。beta.5 保留为实机对照，待新内核或新的可观察启动里程碑再集中测试。停屏本身不能确认具体的用户态 PC。

## 加速器实例

在同次启动的 `_gate_wait` 入口暂停 CPU。先将内核的 `getSuperClass`、`getClassSize`、`getInstanceCount` 和 `getKext` 访问器与预期指令核对，再从各自的 gMetaClass 读取字段。只读快照确认以下结果。

- IOService 实例计数大于零，作为正对照。IOService 与 IOCryptoAccelerator 的对象大小均为 `0x88`，IOAESAccelerator 为 `0x120`。
- IOAESAccelerator 的父类指向 IOCryptoAccelerator，后者指向 IOService。两个加速器类关联同一个非空内核扩展指针。
- IOAESAccelerator 的实例计数为 0。XNU 的 `libkern/c++/OSMetaClass.cpp` 在首个子类实例构造时递增父类计数。此快照没有发现存活的加速器实例，无法推断采样窗口外的行为。

26C5035r 原始集合的 AppleS8000AES 匹配 AppleARMIODevice 和 `aes,s8000`，Q8B 无此硬件。未添加虚构设备节点。用例新增实例读数后首次 diff 只新增 `aes_instances=0`。完整回归 `out/dev/20261228T163941.308571Z/summary.json` 通过 45 项单测和七组模拟，七组差异均为 `unchanged`。未修改 USB 包。

## 独立驱动对象

2026-12-29 完成旧裁剪版主机准备与负对照。使用 UniXNU 固定的 [SoftwareAES 修订](https://github.com/UniXNU/SoftwareAES/tree/f0a748968973a1eb865d431e358cf1be902dbb11)。旧记录中的源码目录应含该提交的 NativeAES.cpp 和 OriginalAESABI.h。旧 `scripts/q8b_aes.py::prepare` 第一条命令会移除设备标识与派生密钥分支并只在临时目录生成裁剪副本，不能用于验收当前完整上游实现；第二条另需已有的 Q8B prelink 构建树和对应编译工具链。当前应按 [AGENTS.md](../AGENTS.md) 从固定上游完整恢复并实测。

```powershell
python scripts/q8b_aes.py --source out/v09/beta5/SoftwareAES
python scripts/q8b_aes.py --source out/v09/beta5/SoftwareAES --compile
```

- **旧裁剪版源码检查通过（历史）。** 当时对照两个上游文件的 SHA-256，在副本移除设备身份及派生密钥路径，查询与实际请求都只接受选择器 0；这是主动裁剪而不是上游要求或硬件限制。上游密钥长度、缓冲区和操作码检查、knownAnswerTest 及其失败时禁止注册的检查仍需保留。当时生成的源文件 SHA-256 为 `bc7c2207d4037388cbbdeadbe1ad4a56b7f196ad355fa8f43f93c3e343afd54e`；当前应验收完整上游 `f0a748968973a1eb865d431e358cf1be902dbb11`，不能再把该裁剪摘要视为完成条件。
- **主机检查通过。** 用 Debian clang++ 19 单独编译查询和请求中的判断表达式，覆盖 10 个选择器和 7 个操作码，共 80 项常量断言。未执行 XNU 或 AES 自检。单测使用合成对象验证编译命令隔离、错误目标、截断、重定位、槽位认证信息和重载缺失的拒绝路径。
- **静态接口基线。** 读取 26C5035r 原始集合及 beta.5 中 IOCryptoAcceleratorFamily 的 `__ZTV16IOAESAccelerator`，从符号后 16 字节起逐槽检查链式指针。两侧均为 285 个使用 IA 密钥并含地址区分的认证指针。按顺序连接每槽的小端 uint16 区分值，SHA-256 均为 `74f381c33f51aec05b898c4149f45043f975cfcf171c8ae818f56b8206e1bb47`。另见[同版接口对照](Q8B-references.md)。
- **目标编译通过。** [Actions #7](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52342789423) 使用 6a5ae19 的 prelink 与 aes_object。产物 ZIP SHA-256 为 `7fbfbb1055462015b595629b48fddddce6824f44b07302a5595a75571b0d03c6`，NativeAES.o 为 `d9eed1f279578364ca8cd3f1e61b194a1302decda27c3f95efa76e9657d392ab`。本地复核 arm64e、iOS 27.0 内核目标及全部 285 个认证槽。11 个重载槽含 190 的 start、273 和 274 的 performAES、275 的 isKeySupported。
- 317 个未定义符号中，306 个能在 beta.5 的内核符号表找到。使用原始 mac17j 集合独立提取其余 11 个家族符号相对集合基址的偏移，再与 beta.5 逐项核对。包含元类、构造、析构与 277 至 284 的八个继承方法。两份集合均通过 check_family，继承方法顺序与真实对象一致。
- 可选 aes_link 延迟构造子类，限 IOBSD 已发布、父类已加载且层级和大小符合预期的情况。负对照仅将已知答案首字节 76 改为 77（十六进制），预期 KAT 为 2 且未注册。旧组需观测 KAT 为 1、注册和真实等待返回；当时两组都仍用裁剪版拒绝硬件 selector，该限制是 `6a5ae19` 造成的，不继续保留。当前须恢复并实测完整上游的查询、请求和派生分支，同时保留原始系统认证和独立 bad-kat 负对照。
- **原包回归通过。** `out/dev/20261228T164915.543937Z/summary.json` 记录 50 项单测、七组 QEMU 对照，所有同组比较均为 `unchanged`。另一次 120 秒系统采样在 getpid、Image4 gate 和窗口结束时均读到 0 个实例。未观察到 launchd 主程序。

## 同版服务与 Image4 对照

2026-12-29 · [Actions #8](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52345175600) · `965cdd9575c3420f4a4f9c9c6826a81316272ba7` · 仅 ARM64 QEMU

184 个补丁通过检查。复用同一原生构建树，生成软件密钥正常组和错误已知答案组。各自另做一次本地预链接，将已在依赖集合中的 `com.apple.security.Image4` 列为根，以保留它原来的 IOKit 匹配配置。四组均保留 `com.apple.security.AppleImage4`、AMFI 和 corecrypto。依赖闭包含 17 项，集合含 11 个成员。未解析引用和占位实现均为零。分别验证内核及 corecrypto 的完整性摘要、10 条家族方法跳转、父类绝对地址、285 项虚表认证信息与 8 个继承槽。

| 输入 | 保留 Image4 匹配 | 自检 / 注册 / 实例 | QEMU 终点 |
| --- | --- | --- | --- |
| bad-kat | 否 | 2 / 0 / 0 | 服务等待未返回，PID 1 进入 gate |
| software | 否 | 1 / 1 / 1 | 返回非空服务，PID 1 连续三次进入就绪轮询 |
| bad-kat-service | 是 | 2 / 0 / 0 | 与 bad-kat 相同 |
| software-service | 是 | 1 / 1 / 1 | 服务等待返回，Image4::start 触发 magazine 初始化 panic，错误值 7 |

四组硬件密钥使用计数均为 0。自检组只改预期密文一位。正常组与错误组的服务等待差异支持 SoftwareAES 注册解除了第一处等待。仅有服务返回仍不足以让 `ignition_blob` 读取返回。

### 第二处等待

在未保留 Image4 匹配的正常组，PID 1 写出 292 字节，随后在 `__darwin_trap_ignition_get_blob` 读取就绪字节，值仍为 0。连续三次到达同一休眠调用，参数均为 1。原始 Image4::start 存在对 `_image4_kernel_v2_complete` 的调用，该回调会发布就绪状态。保持原始调用顺序，未直接调用回调或改写就绪字段。

保留原始匹配后，跟踪到 Image4::start 及 `_magazineInit`。其中 `_storageRead` 返回 7，随后 `_image4DeviceGetBootManifestHash` 返回 7。当前 beta.5 ADT 的 chosen 节点没有 `boot-manifest-hash`。在 `_process_signature` 前命中 `_panic`，核对格式串和参数得到 `Image4: unable to initialize magazine: 7`。未命中完成回调。没有证据说明仅补充这一属性便能完成初始化。下一步需核实启动清单的认证来源、与实际启动集合的对应关系及存储后端。禁止以任意摘要或其他设备身份代替。

### 复测

已保存的输入目录可直接运行最后一行。首次组装需将 Actions 的两个 ZIP 存入同一目录。脚本只接受当前修订的配对输入，或摘要及构建修订均匹配第 8 次构建的归档。拒绝覆盖输出目录。此处不生成 EFI 测试包。

```powershell
$dir = 'out/v09/beta6/52345175600'
$env:UNIXNU = (Resolve-Path out/UniXNU).Path
$kit = 'out/XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30'
$cache = 'out/v07/ipsw/26C5035r/kernelcache.decompressed'
foreach ($variant in 'software','bad-kat') {
    $common = @('scripts/prelink.py','assemble',"$dir/Q8B-$variant.zip",'--kit',$kit,'--cache',$cache,'--md0-probe','--provider',$variant)
    python @common --output "$dir/$variant"
    python @common --image4-service --output "$dir/$variant-service"
}
python scripts/dev.py provider $dir --json
```

本地报告 `out/dev/20261228T174255.983823Z/provider.json` 和 `out/dev/20261228T174641.414368Z/provider.json` 均符合四组预期。对照结果依次为 advanced、changed、unchanged。第二项出现更早的 panic。此处的 PASS 只表示复现预期终点。没有实机结论。

### 逐次核对输入

2026-12-29 · 复用 Actions #8 的四份集合和 beta.5 的 60 文件盘。执行上面的 provider 命令。报告见本地内核 worktree 的 `out/dev/20261228T180709.998749Z/provider.json`。

仅在 software-service 对照中增加只读断点。核对同版调用点指令、返回地址、对象和参数指针，仅读取键名，不采集 NVRAM 数据。若提前命中写入、完成回调、签名检查或 panic，测试失败。

1. `_storageInit` 得到非空 IODTNVRAM 对象。`/chosen/boot-command` 查询返回 7。Image4 记录的允许修改标志为 0。此结果仅适用于该次启动。
2. `_legacyBlobPresent` 也调用相同的读取函数。首次探针错误地捕获了更早的调用，已改为先停在 `_magazineInit` 的直接调用点。确认同一个 IODTNVRAM 对象查询 `krn.zine` 返回空指针，`_storageRead` 返回 7。未证明底层变量不存在，也未验证实机持久化。
3. 控制流继续。启动清单读取进入 `_darwinExpertGetChosen`，内核节点对象非空，`boot-manifest-hash` 属性查询返回空指针。清单调用和 magazine 均返回 7，随后触发既有 panic。两个 7 来自不同查询。此处没有证据表明添加 NVRAM 变量即可解除阻塞。

59 项单测通过。与 `20261228T174641.414368Z/software-service.log` 的 dev.py diff 仅新增九个输入观测字段。原有 panic、服务事件和硬件密钥计数均未变。没有发布实机包。

### 同版原厂票据

2026-12-29 · 仅主机检查。通过固定 UniXNU 配置读取 Apple 26C5035r UniversalMac IPSW 的目录和指定成员。最初只取票据及小组件，之后另取[完整逻辑卷](#三卷回读与封印核对)。核对的是 k114cap 的 macOS Customer 身份。恢复盘提取所用的 Customer Erase Install 是另一个条目。

| 记录 | SHA-256 | 原始文件核对 |
| --- | --- | --- |
| BuildManifest.plist | `58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a` | 固定版本及身份 |
| AP 票据 | `7b7455593e90d029dff3c4ea25533cc58adc693b3a3f1e07f74cfac32c883928` | csys、dtre、isys、krnl、trst |
| Cryptex1 票据 | `6ee8bbefcd324cef22dc6ff11f3dbba56e8e08cdb40b0eaeae4b179451b53a09` | casy、cssy、trcs |

在固定原始内核中分别取 Apple X86 Secure Boot Root CA - G1、Apple Extra Content Global Root CA - G1，复核证书摘要和签发关系，再用叶证书公钥核对两份 IM4M 的 SET 签名。逐项比对已签名 DGST、BuildManifest Digest 和原始 IM4P 文件的 SHA-384。只接受固定文件的已知布局。没有执行证书时效判定、完整 Image4 策略、设备个性化或启动授权。AP 签名证书的时间字段为 2023-04-20 至 2023-04-21，不能从数学签名匹配推断当前有效性。

原始解压集合 SHA-256 为 `d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9`，software-service 集合为 `98cfb85f6d65a62c35f3d8caf015f9dad32f6e32fdee25511ddf02c25eba71d7`。QEMU 还使用 Q8B 自建 ADT 和 60 文件恢复子集。原始票据没有证明这组启动输入获授权。未向 ADT、内核或 NVRAM 写入任何票据或摘要。

复测需保留 v07 的 mac17j 原始内核及解压文件、beta.4 的两份原始 v2 缓存、beta.5 USB 和 Actions #8 候选。使用 Python 3.13 和 cryptography 51.0.1。首次加 `--fetch` 获取票据、组件及约 79 MB 的规范元数据到本工作树的 `out/ipsw/26C5035r/`，后续离线运行。

```powershell
python -m pip install --target out/tools --only-binary=:all: cryptography==51.0.1
$env:PYTHONPATH = (Resolve-Path out/tools).Path
$dir = 'out/v09/beta6/52345175600/software-service'
python scripts/dev.py image4 $dir --fetch --json
python scripts/dev.py image4 $dir --json
```

从空缓存另取八个输入，与现有副本逐字节摘要相符。主机报告 `out/image4.json` 中 ok 表示完成原厂对照，original_collection_match、image4_policy_evaluated、boot_authenticated、handoff_written 均为 false。完整回归 `out/dev/20261228T181211.030603Z/summary.json` 通过 62 项单测，七组 QEMU 与本工作树前轮基线对比均为 unchanged。

### 根卷策略复测

2026-12-29 · 本地六份封存包（v0.8 md0 至 beta.5）的 `/chosen/asmb/lp-sip0` 为 0，`lp-sip1` 为 1。上游 26C5035r 配置说明依赖独立的所有者签名根卷策略，Q8B 当前没有接入该验证链。固定 XNU 的 [csr_bootstrap](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_csr.c#L222-L228) 将后一属性转成 CSR_ALLOW_UNAUTHENTICATED_ROOT。原始 beta.5 ADT 搭配 software-service 在 QEMU 的 Image4 存储初始化点实测 `_csr_config=0x800`。

- Q8B 板级配置改为 `lp-sip1=0`，生成时检查两个属性的类型、长度与零值。用原版 md0 包派生新卷时，在核对源文件校验值后只收紧临时副本，结果记录 ADT 摘要。保留旧档案，不再推荐上板。
- 直接交接 QEMU 在内存中收紧旧 ADT，未知值拒绝启动。beta.5 归档摘要为 `2fc5bd986ddecb8147caae2c4331a0e10542b8eaa36afc578b9c21cd9101fe04`。收紧后、虚拟地址及设备重定位前为 `a84f2e0951009fda2e4622eaeceed0d9137d2254f774b33351807749d9641f61`。
- 原始 ADT 的 NVRAM 属性与固定 UniXNU 的 empty_nvram_proxy 输出逐项相符，包含一个 8192 字节的空易失 CHRP 区。该观察只覆盖初始输入。固定 [DarwinBoot gitlink](https://github.com/UniXNU/DarwinBoot/blob/e27fa7b0708023282b7bc9850e2b913efe96b51c/DarwinBootPkg/Driver/DarwinBoot.c) 的 Q8B 窗口补丁通过 apply 检查。未在该加载器发现能为当前集合认证并发布启动清单哈希的交接路径。QEMU 直接交接未执行 UEFI。
- 四组提供者报告 `out/dev/20261228T182054.413430Z/provider.json` 均观测到 CSR 为 0，与 `20261228T181501.071074Z` 对比仅增加该字段。software-service 仍止于 magazine 7。完整回归 `out/dev/20261228T182121.217361Z/summary.json` 通过 62 项单测，七个 QEMU 终点均 unchanged。未证明系统卷已获认证。

[首次主机 CI](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52355794227) 校验和通过，缺少 dtc 导致七项测试出错。补齐 dtc、固定 ADT 生成器和 QEMU 后，[87e083e 复测](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52356128377) 通过 62 项。主机 CI 不执行 Apple 启动集合。

### 内核分支交接

[560dbb8 的主机 CI](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52357506916) 在 Ubuntu 通过 129 项文件摘要和 62 项单测。QEMU 10.2.1 执行了独立 EL0 测试。没有重复编译 XNU。

本地 `out/strict/usb` 由封存的 v0.8 空盘包、beta.5 的同一恢复盘和原始静态缓存经 apfs_probe.stage 生成，仅用于 QEMU。归档和输出各自的 SHA256SUMS 均通过。二者之间仅 ADT、build.json 与 SHA256SUMS 不同。build.json 中 revision 和 board_sha256 仍标识原始构建，收紧策略的打包代码为 560dbb8。输出的 ADT 摘要为上文的 `a84f2e09…`，静态缓存摘要为 `e2bf2eefdb07257df40fea944201080a69503aa940f67713339555a3b605afe6`。

```powershell
python scripts/dev.py provider out/v09/beta6/52345175600 --usb out/strict/usb --json
python scripts/dev.py regress --usb static=out/strict/usb --usb ignition=out/strict/usb
```

比较 `out/dev/20261228T182442.464468Z/provider.json` 和 `out/dev/20261228T182456.439706Z/summary.json` 与收紧内存副本的前轮日志。四组提供者和七组启动对照逐组均 unchanged。对照基于第 8 次构建，未发布 beta.6。跨工作树复测时需核对 ADT 的实际策略与部署摘要，不能只用归档版本号判断。未对另一工作树的 62 文件盘做新结论。

下一步需由实际启动链验证本次内核、设备树和根卷，再核实其是否有受支持的 Image4 交接机制。尚无这种验证结果。原厂票据、单个文件摘要和其他设备的启动身份均不能替代这一步。

### beta.6 实机诊断包

2026-12-29 · 本地生成并在 QEMU 复现，后续见[实机验证](#beta6-实机验证)。只在专用测试盘上按[操作说明](../ci/APFS-image4.txt)测试。不要分发生成的包。

```powershell
python scripts/dev.py board-probe out/v09/beta6/52345175600/software-service --json
```

复用 Actions #8 正常自检的内核集合及原始 Image4 匹配。包内菜单为 `Q8B v0.9.0-beta.6 | Image4 probe | 965cdd9`。内核中的绿色 v0.8 字样未变。未重编 XNU，未复用旧包的设备树，未更改启动认证、手动确认或默认菜单项。

| 本次产物 | SHA-256 |
| --- | --- |
| 本地 ZIP | `cca649be767ec71b3f987881038e1efd5a347e532d215375752f833a0a16307c` |
| software-service 集合 | `98cfb85f6d65a62c35f3d8caf015f9dad32f6e32fdee25511ddf02c25eba71d7` |
| Q8B ADT | `762ce5f7b078c1d48a0b96c6a777c992cd42d583f3ad038f6e09371ef7d2dfd9` |
| 60 文件 APFS | `18c7611b13f77c410dc9ffd42f1ced637fecadacfadd0b870c96d3ce4e886ab1` |
| 静态信任缓存 | `e2bf2eefdb07257df40fea944201080a69503aa940f67713339555a3b605afe6` |

- **静态检查**　`out/dev/20261229T043446.474125Z/board.json` 记录 ZIP 位置与摘要。核对 EFI、板级地址、根卷策略、载荷和镜像内容，回读 ZIP 逐项匹配 SHA256SUMS。每次重新生成 ADT 都使用新的临时测试标识，复测请以对应包内的摘要为准。
- **ARM64 QEMU**　直接从新目录读取载荷。不替换内核或 APFS 镜像。仅在模拟器内调整内存、GIC 和载荷地址，不执行 UEFI。CSR 为 0，SoftwareAES 自检成功，注册一个实例，硬件密钥使用次数为 0。IODTNVRAM 存在，krn.zine 和启动清单哈希查询均返回空。进程签名检查前命中 magazine panic 7。dev.py diff 与 `20261228T182442.464468Z/software-service.log` 对照为 unchanged。这是诊断终点，尚未完成 Image4 初始化。
- **回归**　`out/dev/20261229T043528.446126Z/provider.json` 的四组驱动日志与上一轮同名日志比较均为 unchanged。`out/dev/20261229T043622.498442Z/summary.json` 通过 65 项单测和 7 组 QEMU 对照，七组终点均为 unchanged。原 beta.5 对照仍在 dyld 写出 Ignition 日志后等待。
- **实机验收范围**　记录菜单、首条 panic 和最后一屏。相同数字只能支持失败阶段一致，不能单独证明实机 NVRAM 输入、签名检查或系统卷认证结果。未观察到 panic 时记录最后的可见阶段和停留时长。

### beta.6 实机验证

2026-12-29 · 用户提供 `WIN_20261229_12_37_25_Pro.jpg`。本地照片 SHA-256 为 `c2866d2f72c9e188b03119843f0413224447536543b07bd66af3b3f2a0cb97d7`，原图保留在本机。以下为屏幕可读字段节选，按显示位置排列。

```text
trust_cache_runtime_init returned
Image4 registered
AMFI registered
BSD root: md0
vfs_mountroot mounted; authentication pending
vfs_mountroot enter
PANIC
"Image4: unable to initialize magazine: 7" @IOKit.cpp:45
```

**实机观测**　1080p 画面显示七个方块及 Q8B v0.8 内核标识。命令行是 `rd=md0 offline-apfs-load=1 -v serial=3`。卷挂载时认证仍待完成。屏幕上的注册信息不表示 Image4 初始化已完成，固定位置的两条挂载标记也不足以证明挂载了两次。没有实机 PID 1、EL0、SoftwareAES 自检结果或 NVRAM 查询轨迹。

**包版本判断**　按本次测试上下文归入 beta.6。照片没有启动菜单。使用本地 DarwinBoot 源码对照 e27fa7b 的 DarwinBoot.c 第 678、1286 行核算屏幕地址，物理基址为 `0x101004000`。内核跨度 142606336 字节，末端按 16 KiB 对齐得到 `args=0x109804000`。物理入口由基址加入口偏移得到 `entry=0x105b57490`。两项均与照片相符。旧 beta.5 同基址的参数地址应为 `0x109800000`。该对照可以区别两种布局，无法从屏幕证明加载文件的摘要或排除具有相同布局的其他集合。

**QEMU 对照**　对已交付的同一 USB 目录重新执行 qemu_provider.py --board。只读检查 panic 格式串、错误码、源文件名与行号。与最初的 software-service.log 做 dev.py diff，仅增加 `image4_panic_site = IOKit.cpp:45`。直接启动内核的轨迹还确认两次独立查询为空，随后在进程签名检查之前 panic。这些内部状态仅由 QEMU 观测。报告保存在 `out/dev/20261229T044103.156534Z/`。四组复测见 `out/dev/20261229T044329.020414Z/provider.json`，其余三组无变化。

**启动集合静态检查**　使用上文的 cryptography 依赖和已缓存的原始输入。以下命令读取实际诊断包，保留旧的候选集合查询接口。

```powershell
$env:PYTHONPATH = (Resolve-Path out/tools).Path
python scripts/dev.py image4 out/dev/20261229T043446.474125Z/usb --json
```

包内 EFI 摘要、启动项、内核集合布局及 60 文件 APFS 镜像摘要符合预期。静态缓存与从原始 trst 生成的单模块包逐字节相符。重定位前的 ADT 使用 8192 字节空 CHRP 代理区、lp-sip1 为 0，未提供 boot-manifest-hash。当前只预留 RAMDisk 和 TrustCache。DarwinBoot 对照源码还会查找 .vroot 和 .gpuaddon，核对时拒绝混入这些额外文件。加载器的输入检查和根卷策略文件的交接均不足以证明内核、设备树及启动卷一起获得授权。

原厂票据的八项原始摘要再次匹配。实际集合不同，`image4_policy_evaluated`、`boot_authenticated`、`handoff_written` 均为 false。仍需验证能覆盖实际启动集合且受当前 Image4 支持的信任来源及交接。保持现有认证要求，不从屏幕错误或离线摘要推导授权。

**实测后回归**　`out/dev/20261229T044547.336523Z/summary.json` 通过 69 项单测，七组 ARM64 QEMU 与上一轮同名用例比较均为 unchanged。新增测试覆盖 panic 文件名、行号与错误码、错误启动项、额外载荷和 USB 目录旁的其他内核。

### 小米同版清单交接时序

2026-12-29 · 参考来源为 [sheng 68e4e53 的 macOS 配置](https://github.com/UniXNU/UniXNU-sheng/blob/68e4e530477c6629341bcb4603cd3306bd337d9f/configs/sheng_macos_defconfig)及其 [companion-pins.toml](https://github.com/UniXNU/UniXNU-sheng/blob/68e4e530477c6629341bcb4603cd3306bd337d9f/configs/companion-pins.toml) 指定的 UniXNU 45d3308。仅阅读源码，未执行参考仓库脚本。

- [SystemOS 挂载代码](https://github.com/UniXNU/UniXNU/blob/45d3308c932cc32ee3b604900ed4e347a4ba59d1/patches/xnu-12377/offline-owner-systemos-mount.patch)在 load_init_program 内调用 native_owner_cache_prepare。先检查只读根卷、缓存卷挂载与授权，再复查根卷。
- [所有者清单代码](https://github.com/UniXNU/UniXNU/blob/45d3308c932cc32ee3b604900ed4e347a4ba59d1/patches/xnu-12377/offline-owner-boot-manifest.patch)要求两个不同的已验证设备以及各自匹配的卷身份。此接口没有单独证明 Q8B 重链接内核与 ADT 的授权。上游所有者策略与 Apple 原厂签名是不同信任来源。没有引入替代原有认证结果的逻辑。
- QEMU 在 _vfs_mountroot 的真实返回点核实 x0 为 0，关联 IOSecureBSDRoot、bsd_utaskbootstrap、Image4::start、启动清单查询及 load_init_program 两个入口。进入 IOSecureBSDRoot 不证明认证通过。在正常软件密钥且保留原始匹配的组中，从冷启动到 panic 的每次调试器继续执行均同时监视两个 init 入口，提前命中即拒绝本次基线。

| QEMU 组 | bsd_utaskbootstrap 后的观测 |
| --- | --- |
| software-service、beta.6 原包 | 进入 Image4::start，查询启动清单，随后 magazine 7，未到达 load_init_program |
| software、bad-kat、bad-kat-service | 进入 load_init_program，观察到两次 load_init_program_at_path。未据此认定 launchd 主程序执行。 |

初次验收把两次路径尝试误作一次。原 static 日志确认首次返回 2，第二次为 /sbin/launchd。校正后复测四组，报告 `out/dev/20261229T045524.760767Z/provider.json`。逐组对比 `20261229T044329.020414Z` 只新增 image4_handoff_order。对 beta.6 原包独立复测 `out/dev/20261229T045609.919768Z/software-service.log` 与 software-service 比较为 unchanged。

**结论**　按当前 Q8B 的实测模拟时序，在小米的 load_init_program 位置开始准备清单已晚。此为 Q8B 模拟结论，未在小米设备或 Q8B 实机跟踪内部调用。需要在第一次消费前完成受支持的验证与交接，同时保持验证失败时停止启动。仅调整调用先后无法产生缺失的授权。

### 小米卷策略与实际介质

2026-12-29 · 主机只读核验。对照 [sheng 策略头](https://github.com/UniXNU/UniXNU-sheng/tree/68e4e530477c6629341bcb4603cd3306bd337d9f/scripts/policies/macos-27.3-26C5035r)、[组合镜像布局](https://github.com/UniXNU/UniXNU/blob/45d3308c932cc32ee3b604900ed4e347a4ba59d1/scripts/unixnu/userdata.py) 和 [VerifiedRoot](https://github.com/UniXNU/VerifiedRoot/blob/974f043d0c71ba2e60331483a41c6c6d35274ee3/src/verified_root.c)。使用固定提交的本地参考库，按独立固定的公钥摘要、同版 profile、卷 UUID、镜像摘要、块数与代数核验 544 字节 VROOT01 签名头。三份头的代数均为 1。未验证设备上的防回滚状态。

| 卷 | 签名头声明的字节数 | 4096 字节块数 | 签名 | 实际介质 |
| --- | ---: | ---: | --- | --- |
| OS | 14493417472 | 3538432 | 通过 | 整卷及块表通过 |
| SystemOS | 2917138432 | 712192 | 通过 | 整卷及块表通过 |
| App | 54525952 | 13312 | 通过 | 整卷及块表通过 |

本地使用含 cryptography 的 Python 环境，Actions 固定为 51.0.1。下列命令分别检查签名头、原始逻辑卷和组合文件。仅在已有对应输入时运行后两条。

```powershell
python scripts/dev.py volumes --json
python scripts/dev.py volumes --os OS.raw --systemos SystemOS.raw --app App.raw --json
python scripts/dev.py volumes --userdata userdata-root.img --json
```

- 不挂载、不刷写。单卷检查连续的逻辑字节，重算整卷 SHA-256 和逐块摘要表的 SHA-256。组合文件只接受参考工具生成的规范 SHNGROOT v1 卷布局或 v2 卷加 .vroot 表布局，拒绝未知对象和无所属卷的表。App 可选。
- `os_systemos_verified` 表示两份卷内容均符合参考头。`os_systemos_tables_verified` 还要求在组合文件内读到两份匹配的独立表。只有头时两项均为 false。即使两项均通过，也无法证明运行中的设备、重链接内核、ADT 和 Image4 启动授权。工具始终不发布交接数据。
- 实际记录见 `out/dev/20261229T050629.126599Z/volumes.json`。以 beta.6 的 restore-md0.apfs 作 OS 输入返回 wrong logical image size。v1/v2 的正向及损坏测试使用合成数据。同目录 summary.json 通过 75 项单测和七组 QEMU，逐组 diff 均为 unchanged。未新增实机结论。

### 恢复盘卷标识与挂载后的认证分支

2026-12-29 · **仅主机和 QEMU。** 固定 beta.6 恢复盘的 SHA-256 未变。对 4096 字节 APFS 块核验 NXSB 和 APSB 校验和。两份 Q8BRestore 超级块的对象号均为 1026，事务号为 4 和 5，最大值与容器一致。只对已固定整盘摘要的单卷测试镜像使用该检查，不用于通用 APFS 挂载或封印验证。

| 输入 | ADT 中三处卷标识 | 与实际 md0 相符 | QEMU |
| --- | --- | --- | --- |
| 原包 | 84581E99-85BE-4957-AC53-2947E887B3E4 | 否，来自完整 OS 配置 | magazine 7 |
| 原包仅内存中修正 | BB0CE89F-BF9C-4E60-962F-8BE836A8F08B | 是 | magazine 7 |
| 新打包 | BB0CE89F-BF9C-4E60-962F-8BE836A8F08B | 是 | magazine 7 |

沿用同版 profile 的单卷命名约定，修正 /chosen 的 boot-uuid、apfs-preboot-uuid 及 root-matching 中的 IOMedia UUID。未建立 Preboot 卷。没有修改 APFS、内核、CSR、清单或信任缓存。重新解析 ADT 后要求除此之外每个字段与输入相同。实机照片对应旧诊断阶段，不能用于验证修正包。

```powershell
$kit = (Get-Item out/XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30).FullName
$usb = 'out/dev/20261229T043446.474125Z/usb'
python tests/qemu_provider.py --board --usb $usb --kit $kit > original.log
python tests/qemu_provider.py --board --usb $usb --kit $kit --bind-md0 > bound.log
python scripts/dev.py diff original.log bound.log
```

- `out/dev/20261229T051330.075406Z/` 的 original 与 bound 使用同一原包，diff 仅改变 image4_adt_volume_uuid。bound 和 restaged 日志一致。独立重新打包会刷新随机输入，因此保留同一原包的内存对照。
- 在 [IOSecureBSDRoot](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/bsddev/IOKitBSDInit.cpp#L1042-L1065) 内，平台调用 SecureRootName 返回 [kIOReturnUnsupported](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/IOKit/IOReturn.h#L154)（0xe00002c7）。IOSecureBSDRoot 自身没有返回值。核对当前指令和调用目标后，QEMU 记录 [bsd_init](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L934-L954) 的 bsd_rooted_ramdisk 返回 1，直接到分支汇合处。未进入此处的系统卷封印检查。没有观测到 FSIOC_KERNEL_ROOTAUTH 成功或失败。此结果限于 md0，不能外推到真实系统盘。
- 四组驱动对照 `out/dev/20261229T051306.203581Z/provider.json` 与 045524 轮逐组 diff 只增加 image4_root_path。完成缓冲区类型修复后，`out/dev/20261229T051508.599473Z/summary.json` 通过 78 项单测及 7 组 QEMU，组内比较均为 unchanged。
- 最终本地包及离线报告在 `out/dev/20261229T051511.683869Z/`，ZIP SHA-256 为 `3a0c3c738254879dd853a3705cb46f2c4f71e45bb153987aa0552f39aad420cb`。已回读 ZIP 和复核载荷。与 bound 对比 unchanged，boot_authenticated、handoff_written、hardware_verified 均为 false。无需再测同一终点。

**剩余阻塞**　实际启动集合需要受支持的验证方，在首次查询前对本机内核、ADT 及启动介质给出可验证的授权结果。后续三卷核对已完成，仍缺少上述授权。保留原始认证路径和失败行为。

### 三卷回读与封印核对

2026-12-29 · **主机离线检查。** 按 [26C5035r profile](https://github.com/UniXNU/UniXNU/blob/32f40716dffe7b051b6412dc8330e80bb00a63ca/profiles/os/macos-27.3-26C5035r/profile.toml) 从 Apple CDN 分段获取所需成员。用 [ipsw 3.1.764](https://github.com/blacktop/ipsw/releases/tag/v3.1.764) 提取 OS 和 SystemOS，App 直接使用原始逻辑镜像。没有下载整个归档。镜像、票据和工具均留在本机。

| 卷 | 文件 | APSB 事务 | 封印元数据检查 |
| --- | --- | ---: | --- |
| OS | 141-22233-021.dmg | 690 | 未设置 sealed，完整性对象号和文件区段树对象号都为 0。存在普通根树，无法与 isys 核对封印。 |
| SystemOS | 141-22145-021.dmg | 23 | cssy 匹配，7,765 个节点、500,175 条叶记录 |
| App | 141-22106-021.dmg | 18 | casy 匹配，321 个节点、15,274 条叶记录 |

- 三卷的 SHA-384 均匹配固定 BuildManifest，整卷及逐块摘要表的 SHA-256 均匹配小米签名头。OS 的 UUID 为 `84581E99-85BE-4957-AC53-2947E887B3E4`。对 OS 启用封印检查时，另核验 AP 票据的 msys 与 Ap,SystemVolumeCanonicalMetadata 原件，连同常规的八项共九项。规范元数据不构成已安装卷的封印。
- 按 [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) 的对象映射及哈希树结构，从块零 NXSB 经容器 OMAP 定位 APSB，再经卷 OMAP 读取完整性对象和元数据节点。只处理本次固定的单卷布局。未选择其他快照、逐文件验证数据区段或执行系统 Image4 策略。封印检查报告保留三卷结果并对 OS 返回退出码 1。该结论限于恢复介质，不能解释为已确认本次 md0 panic 的原因。
- 临时 SHNGROOT v2 文件共 17,603,493,888 字节，首块 SHA-256 为 `d93a00b589d64b7e0757aa40288aaa927a5364382ec5a0dd08faa3629d9a7d8b`。写入后重新打开，复核三份逻辑卷及三份独立 .vroot 表，成功后确认临时目录已清理。未挂载、刷写或将组合文件交给 QEMU。
- 原厂 dtre IM4P 的 SHA-256 为 `7810505c5da4894725aed79b21ba673d651fc9fddaf04aafce58ab6f8cd65797`。本次本地解码其 LZFSE 数据区间 [55, 106593)，输出 897,420 字节，与末尾声明相符，SHA-256 为 `b9a50b3f7699d8d8718b844cda246b3e3232aeee812f2216367502f48b6e644d`。日常 image4 命令在核对原件后复用该解压摘要。修正 UUID 的 beta.6 重定位前 ADT 为 13,604 字节，SHA-256 为 `bc141dfffe22a56b64c358d1b6502e75ef3eb0091a768eb267902275a35accfc`。原厂票据中的内核及设备树均与当前启动输入不一致。
- 主机记录位于 `out/dev/20261229T054017.322114Z/`，包括 apfs-seals.json、roundtrip.json、image4-adt.json。保留所有原有认证检查，未向设备树或 NVRAM 发布摘要。

复测时将下列文件名替换为已提取逻辑镜像的路径。封印检查需要上文的原厂票据及组件。组合回读需要已存在的普通临时目录及约 19 GB 可用空间。进度按数据流分别计数，100% 表示该流已读完，最终判定见 JSON。

```powershell
$media = @('--os','141-22233-021.dmg','--systemos','141-22145-021.dmg','--app','141-22106-021.dmg')
python scripts/dev.py volumes @media --seals --progress --json
python scripts/dev.py volumes @media --roundtrip $env:TEMP --progress --json
```

**模拟复测。** 同目录 board-final.log 与 051511 轮的 software-service.log 对比 unchanged，仍在首次清单查询后触发 magazine 7。完整回归 `out/dev/20261229T055811.103061Z/summary.json` 通过 84 项单测及七组 ARM64 QEMU，逐组对比 unchanged。没有新增实机结果。下一步需要可核验的已安装系统卷和覆盖实际启动集合的受支持交接机制。

### 清单实验与诊断包隔离

2026-12-29 · 内核分支只读复核主工作树的两轮 QEMU 对照。实验记录后来归入主工作树本地提交 `05b3d4a` 的 evidence/Q8B-manifest.md。运行时为 `603f31b` 加未提交改动。没有在内核分支执行实验脚本或引入清单写入逻辑。

| 主工作树 out/dev/ 下的运行 | 无清单 | 带原厂参考清单 |
| --- | --- | --- |
| 首轮 | 20261229T060427.556916Z | 20261229T060427.555154Z |
| 复测 | 20261229T060601.527903Z | 20261229T060601.562953Z |
| 两轮一致的观测 | 清单查询 7，magazine 7，未进入 dyld | 查询与写入返回 0，进入 dyld 及 ignition_blob，未见读取返回，随后启动 nonce 加密报错 |

- 分别读取四份 system.log 的末行和同目录 system.json，日志观测与报告相符。相同组两轮共同字段无变化。复测才增加 image4_complete_entered，两组均为 false。无清单组另增 ignition_handler_entered=false。首轮缺失字段不作否定证据。两组均提前 panic，120 秒是采样上限，四次均未达到 syslogd 目标。
- 重新核对两工作树的 software-service 内核和原始 beta.5 ADT，重验 62 文件卷内容及摘要、原厂票据签名关系和八项原始摘要。两轮报告的内核及卷摘要与本机输入一致。实验组记录的清单摘要与原厂票据的 SHA-384 一致。未独立捕获运行中整棵 ADT，也未证明 Q8B 内核、ADT 和启动卷获得授权。
- 两轮实验组均报告 `_darwin_el2_entangle_nonce` 处 `encryption failed`。从读取入口到 panic，unsupported_key 从 0 增至 1，bad_requests、nonce_key_uses、local_hw_key_uses 仍为 0。该结果只说明当时运行的是移除派生分支的裁剪版，无法确定 Q8B 实际设备是否具有兼容的受信任硬件服务，也不能证明上游完整软件实现不兼容。未改动当时驱动。
- 内核分支的 doctor 对照 build.json 核验设备树，打包和启动前检查共享诊断策略。拒绝预置清单、所有者域、非空 manifest-properties 和与已固定空 CHRP 区不符的 NVRAM 代理。仅在旧包内存副本收紧 CSR。此限制适用于当前固定诊断包。
- 独立运行 `python scripts/dev.py provider out/v09/beta6/52345175600 --usb out/strict/usb`。四组日志 `out/dev/20261229T061354.958337Z/` 对比 051306 轮，仅新增 nonce_key_uses 和 bad_requests，两项均为 0。诊断对照中不支持的密钥请求、异常请求、nonce 或本地硬件密钥使用计数任一非零均会使测试失败。
- 内核分支 `out/dev/20261229T061659.219151Z/` 保存 pairs.json、board-audit.json 和 board.log。直接复测修正 UUID 的 60 文件 beta.6 诊断包，未见清单，CSR 为 0，仍为 magazine 7。与 054017 轮相比仅新增上述两项计数。完整回归 `out/dev/20261229T061718.251786Z/summary.json` 通过 87 项单测和七组 QEMU，对照终点均未变化。没有新增实机结论。

**后续时序复核。** 主工作树新增记录中，从 `20261229T061621.771807Z` 到 `20261229T062100.989089Z` 有六份含 nonce_request 的报告。逐份核对 system.log 与 system.json，六次的内核、服务卷、参考清单摘要相同。六次均记录 nonce 操作返回 0xe00002c7、不支持的密钥请求计数为 1，均未见 Image4 完成或 launchd main。其中 `061753.015420Z` 和 `061826.625822Z` 在 panic 前未观察到 Ignition 处理函数入口，其余四次观察到入口。采样方式有变化，无法从先后顺序认定 Ignition 读取触发了加密错误。该差异不影响前述两轮对照。核对当前板级配置、固件探针和内核组件后，尚未找到能提供此受信任操作的已接入服务。未探测设备内部能力。

内核分支 [Actions 52463541361](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52463541361) 已通过提交 `9094a48` 的主机检查。该工作流不执行实机或带原厂镜像的启动测试。

### 只读固件检查

2026-12-29 · 内核工作树。复用原内核、驱动、ADT 和恢复盘，仅新增 [Q8bTrust.c](../Q8bPkg/Q8bTrust.c) 生成的独立 EFI。[操作说明](../ci/FirmwareProbe.txt)要求保持原有安全设置，不覆盖原诊断盘。

**为什么需要新的观测**

- 重新运行 `dev.py image4` 核对本地 051511 轮 beta.6 的 usb 目录。md0 和 ADT 卷 UUID 一致，静态信任缓存匹配，lp-sip1 为 0，NVRAM 代理为空，未预装 boot-manifest-hash。重链接集合与原厂不同，报告的 image4_policy_evaluated、boot_authenticated、handoff_written 均为 false。
- 只读复核主工作树提交 e1f96ed 对应的四份 system.json。两种服务卷分别为 62 文件和多出 xpcproxy 的 63 文件。无清单组 062829、062854 轮均未进入 dyld，未见 nonce 请求。独立清单组 062840、062903 轮进入 dyld，两份 nonce_request 完全一致，选择器 2212、128 位、16 字节，返回 0xe00002c7。两轮从 Ignition 入口到 panic 的 unsupported_key 均从 0 增至 1，密钥查询、硬件密钥使用、nonce 密钥使用和非法请求均为 0。没有观察到 Image4 完成。该拒绝是旧裁剪版主动移除上游兼容逻辑的结果，不继续保留；按 AGENTS.md 恢复固定上游完整实现后重新验收。
- 现有实机照片只覆盖更早的 magazine 7。尚未找到与启动 nonce 操作对应的 Q8B 厂商接口或覆盖实际重链接集合的授权证据。[瑞莎资源页](https://docs.radxa.com/en/dragon/q8b/download)未提供这项接口说明。不能从模拟器上的驱动拒绝推断板载固件的能力。

**检查范围**

调用 GetVariable 读取四个[标准状态变量](https://uefi.org/sites/default/files/resources/UEFI%20Spec%202.8B%20May%202020.pdf#page=154)，只有长度为 1、属性为 BS 和 RT 且取值为 0 或 1 时才显示数值。未找到为 missing，异常为 unknown。用 LocateProtocol 检查 [SCM](https://github.com/edk2-porting/edk2-msm/blob/master/Silicon/Qualcomm/QcomPkg/QcomPkg.dec)、[QSEECom](https://github.com/Android-Boot-Manager/droidboot_generic_uefi/blob/master/Abm.dec)、Mu 头文件中的 KMS 和 TCG2 标识，不解引用接口，不请求密钥或 nonce，不写磁盘或变量，不退出启动服务。屏幕只显示 FirmwareRevision 和以上八项观测。

**验证结果**

| 环境 | 结果 |
| --- | --- |
| 静态和主机模拟 | LLVM 确认为 ARM64 PE32+ EFI 应用，4096 字节，导入和证书目录为空。模拟接口覆盖 0、1、缺失、错误、短值、非法值、错误属性和空协议指针。 |
| Windows QEMU 11.0.50，EDK2 202408 | 063457 和 064132 轮的串口输出完全一致。四个变量均 missing，四项协议均 absent。两包内三个文件内容逐字节相同，ZIP 条目时间不同。 |
| 同一 QEMU，Debian AAVMF 2025.02 | 064740 轮使用 AAVMF_CODE.secboot.fd 和临时 AAVMF_VARS.fd 副本，SecureBoot 为 0，SetupMode 为 1，另两项 missing，协议均 absent。 |
| 同一 AAVMF，预装信任数据库 | 仅替换为 AAVMF_VARS.ms.fd 的临时副本。两次同一 EFI 均在加载 Boot0001 时显示 Access Denied，未显示探针标题。两次日志对比无差异，解析器拒绝将其作为报告。 |
| [Actions 52467859790](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52467859790) | ec9d74b 上主机与固件任务均通过。Ubuntu 24.04 的 QEMU 8.2.2 与 AAVMF 2024.02 报告同 064740 轮。 |
| Q8B 实机 | 已收到完整报告，见下节。内核终点仍为 beta.6 的 magazine 7。 |

[第一次](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52466313827)和[第二次](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52467404681)使用 Ubuntu 26.04 时，QEMU 10.2.1 与 AAVMF 2025.11 只输出固件版本后超时。改用 pflash、独立变量副本和虚拟随机数设备后仍未见加载提示。尚未定位该组合的问题。仅固件任务固定到 Ubuntu 24.04，主机任务仍在 ubuntu-latest 上执行。

本地 out/dev/20261229T064852.802273Z/summary.json 通过 92 项单测及 7 组启动回归。063935 轮的 4 组驱动对照与 061354 轮逐组 diff 均为 unchanged，原始 Image4 匹配与正常软件驱动组合仍在进程签名之前触发 magazine 7。以上没有新增 XNU 实机结果。

**交付与下一步**

本地交付包为 `out/dev/20261229T064132.607101Z/Q8B-FirmwareProbe-v1-USB.zip`，由干净的 ba2b8e6 工作树生成，后续 CI 调整没有更改 EFI。ZIP 的 SHA-256 为 `fd9e6f1712ab252748dc49bd5d346e2ef55afdaae071a85b9e0ec96ed74f67c8`。EFI 的 SHA-256 为 `1e310e754c7480901e77c36e996b54ddca6bb1e0ab4368b853b515b28ef35c49`。

### 固件探针实机与内核交接

2026-12-29 · [实机屏幕转录](Q8B-firmware-v1.txt)经 firmware_probe.parse 解析，标题、九个字段、未验证声明及结束标记齐全。照片 SHA-256 为 `763e9897f3d08d55e3cf32a76fc8670ab81f410f670df4c849e9bb6a140c9a6c`。仅提交转录。屏幕未测量 EFI 文件摘要，无法据此确认 ZIP 或设备配置历史。

| 观测 | Q8B | 本地 AAVMF 064740 轮 |
| --- | --- | --- |
| FirmwareRevision | 0x60260825，与 Q8B000.TXT 一致 | 0x00010000 |
| SecureBoot / SetupMode | 0 / 1 | 0 / 1 |
| AuditMode / DeployedMode | 均 missing | 均 missing |
| SCM / TCG2 | 均 present | 均 absent |
| QSEECom / KMS | 均 absent | 均 absent |

**交接边界**

- 本次 UEFI 报告安全启动未启用，处于设置模式。missing 保留为缺失。未操作 NVRAM 或密钥，未请求 TPM 命令。TCG2 注册不能证明 TPM 状态、测量结果或 Image4 授权。
- 本地 DarwinBoot e27fa7b 的 DarwinBootPkg/Driver/DarwinBoot.c 在 ExitBootServices 成功后才进入 DarwinEnter。按 [UEFI 2.10 §7.4.6](https://uefi.org/specs/UEFI/2.10/07_Services_Boot_Services.html#efi-boot-services-exitbootservices)，交接后不能继续调用启动服务。当前没有已验证的运行时协议交接。ci/Q8BSoftwareAES.cpp 在 IOBSD 发布后初始化，不能直接依赖探针查到的 UEFI 接口指针。
- [瑞莎提交的 Q8B 补丁讨论](https://lore-kernel.gnuweeb.org/linux-gpio/p3kffrgkkxa2gzszqa73rro6vcxtc3aho4srjvinq4cxfbierh@xm3esomojnns/T/)说明了 EFI 变量的用途。linux-radxa-qcom 的 linux-7.3.6 分支 [SCM 驱动](https://github.com/strongtz/linux-radxa-qcom/blob/d0f5deb35f581653130cb379ce594798941cd289/drivers/firmware/qcom/qcom_scm.c#L2410)列出 radxa,dragon-q8b。[客户端列表](https://github.com/strongtz/linux-radxa-qcom/blob/d0f5deb35f581653130cb379ce594798941cd289/drivers/firmware/qcom/qcom_qseecom.c#L81-L89)包含 qcom.tz.tpm 和 qcom.tz.uefisecapp，能否注册还取决于固件加载和查询结果。UEFI 未查到 QSEECom 协议不排除内核通过 SCM 使用 QSEECOM。以上仅为静态对照，没有证明本机运行了这些客户端，也未找到选择器 2212 的受信任启动 nonce 操作。
- 认证与硬件服务研究仍须独立核对实际 Q8B 重链接内核、设备树和启动卷的授权；现有材料不足以证明硬件的受信任操作或启动授权。该边界不改变当前任务：按 AGENTS.md 恢复固定上游完整 SoftwareAES（含派生密钥分支），实际编译并在 QEMU 验证，保留原始 Image4 等认证检查，不以历史拒绝为继续裁剪的依据。不发布参考清单，无需再次拍摄 v1。

**QEMU 入口回验**

tests/qemu_provider.py 在直启 XNU 首条指令执行前核对 x0、boot_args、内存窗口、树指针和长度。从来宾内存回读重定位后的 ADT 与装载镜像比较，重新检查根策略、空代理、未预置清单及 RAMDisk 和 TrustCache 范围。回读 445664 字节静态信任缓存，与固定版摘要比对。仅记录摘要，未转储 ADT 或内存内容。这条路径不运行 UEFI，不代表实机的交接结果，也没有对内存盘内容做运行时回读。

| 本地对照 | 入口 ADT SHA-256 |
| --- | --- |
| out/dev/20261229T051511.683869Z/usb 的 beta.6，日志 out/trust-dev/board-entry.log | `ecc9c73aeab69cbc855bbf7e0c93104569550bfd1dba93ccaa979f1ecd07c90f` |
| out/strict/usb 配合四组驱动 | `9fc3306a6174f40aded0a2f8475cfb41850fe114915600d75e4393932fd8c054` |

静态缓存均为 `e2bf2eefdb07257df40fea944201080a69503aa940f67713339555a3b605afe6`。两种树使用不同的卷选择信息。beta.6 与 software-service 都报告 CSR 0、首次清单查询 7 和 IOKit.cpp:45，尚未发起 nonce 请求。与主工作树的实验清单路径分开验收。

out/dev/20261229T071913.557632Z/summary.json 通过 94 项单测和七组回归，全部同名启动对照 unchanged。四组驱动 071423.737611Z 与 063935.565264Z 比较仅多出两个入口摘要，072112.567204Z 复测四组均 unchanged。

### 完整载荷回读

在上轮入口检查的基础上，tests/qemu_provider.py 通过私有标准输入输出管道分块回读 QEMU 来宾内存。处理器停在 XNU 首条指令前。核对全部 1152 字节 boot_args，包含命令行、填充、标志和物理内存大小。对映射后的内核按 MH_FILESET 顶层段的虚拟地址、文件偏移和文件长度独立计算期望值，包含段间空隙和末尾补零。beta.6 覆盖 142606336 字节。这个摘要和原始 Mach-O 文件摘要的计算范围不同。128 MiB 内存盘按原始 60 文件卷的固定摘要核对。任一不一致都会中止本次对照。日志只新增三项摘要。

| QEMU 直启 | 映射后的内核 SHA-256 |
| --- | --- |
| bad-kat | `2dc5303a522e601b4660753283a79dd102f88b9aa025b24e9d689d8e3e68e494` |
| software | `165393321082cd529a4c27ff8e692ef1526c47829441df0240dca6b44116599f` |
| bad-kat-service | `d619b4763820793ab1af04d5d68266069bea29f94d338496874366427c598f56` |
| software-service | `a8bddc3676754db91b873dc73d9ad9c0c93f6d1ba1a7b09d1016649d42efeab1` |
| beta.6 | `a8bddc3676754db91b873dc73d9ad9c0c93f6d1ba1a7b09d1016649d42efeab1` |

五次启动的 boot_args 摘要同为 `13da1e42f6def5c9de5af100606e966a4ff576de983e10047484c89f5c9350f7`，md0 同为 `18c7611b13f77c410dc9ffd42f1ced637fecadacfadd0b870c96d3ce4e886ab1`。software-service 和 beta.6 的内核、参数、缓存和内存盘相同，卷选择信息不同，ADT 摘要见上表。两者的首次清单查询均返回 7，CSR 为零，未观察到 nonce 请求。该结果只覆盖直启模拟的输入一致性，未测量实机交接，也未执行 Image4 授权判定来认证这组输入。

本地 out/dev/20261229T074149.139878Z/summary.json 通过 96 项单测与 7 组启动回归。四组驱动 out/dev/20261229T074142.584829Z/provider.json 与 072112.567204Z 逐组对照，另比较 out/trust-dev 下的 board-entry.log 与 board-full-entry.log。五组解析结果仅新增上述三个字段。单测覆盖分包、截断、校验和异常、零填充、参数偏差，以及内核或内存盘末字节改变。

### 运行时服务范围

对照 linux-radxa-qcom 固定提交 d0f5deb35f581653130cb379ce594798941cd289 的 [SCM 初始化](https://github.com/strongtz/linux-radxa-qcom/blob/d0f5deb35f581653130cb379ce594798941cd289/drivers/firmware/qcom/qcom_scm.c#L3166-L3178)。QSEECOM、QTEE 和 SCM 存储分开初始化。[QSEECOM](https://github.com/strongtz/linux-radxa-qcom/blob/d0f5deb35f581653130cb379ce594798941cd289/drivers/firmware/qcom/qcom_scm.c#L2423-L2469)先查询版本再匹配板型。其客户端分别接入 [TPM 子系统](https://github.com/strongtz/linux-radxa-qcom/blob/d0f5deb35f581653130cb379ce594798941cd289/drivers/char/tpm/tpm_qcom_qsee.c#L370)和 [EFI 变量操作](https://github.com/strongtz/linux-radxa-qcom/blob/d0f5deb35f581653130cb379ce594798941cd289/drivers/firmware/qcom/qcom_qseecom_uefisecapp.c#L794)。[SCM 存储](https://github.com/strongtz/linux-radxa-qcom/blob/d0f5deb35f581653130cb379ce594798941cd289/drivers/firmware/qcom/qcom_scm.c#L2724-L2779)另有板型列表，覆盖 SPI NOR。没有在板上发起这些调用。

[QTEE 驱动说明](https://docs.kernel.org/tee/qtee.html)描述的是访问服务对象的通信机制。QSEECOM 静态客户端表无法枚举所有 QTEE 服务。上述资料没有给出固件 0x60260825 可供 XNU 使用的受信任启动 nonce 硬件服务契约，也没有建立其与选择器 2212 的对应关系。仍需可核验的操作语义、调用方授权和失败约定，以及覆盖 Q8B 实际重链接载荷的签名与验证路径。这些仅是认证与硬件服务的研究边界，不是继续裁剪或停做软件兼容性实验的理由；按当前 AGENTS.md 恢复固定上游完整实现并独立验证，保留原始认证检查。

### 第 9 次原生构建

2026-12-29 · [Actions 52473104112](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52473104112) 第一次运行成功。核对五份 GitHub 产物的提交、大小、SHA-256 和 ZIP 完整性。日志 run.txt 与三份 input.json 均指向临时提交 `7d99ae4468ab3c7286ca09ea7a4c455d14083127`。工作流跳过 USB 步骤。本地目录为内核树 `out/v09/beta6/52473104112/`，摘要汇总见 audit.json。

| 产物 | GitHub ID | ZIP SHA-256 |
| --- | --- | --- |
| Q8B-software.zip | 18127085908 | `d27e0c5416ef08ebea4f48bee3f3d38ced8a4204f48ee1ee4e57febb906ed677` |
| Q8B-bad-kat.zip | 18126716642 | `e7352870576aaf8a9c86009bc086cd86f203ab9120de49e57d93692584b875eb` |
| Q8B-logs.zip | 18126586895 | `a33469cecb109c19048408e62cfff4341038bab8e294589358950a83d69b92f5` |
| Q8B-v0.8-Input.zip | 18126447313 | `168368a554d661a27b9229c73cf99ca81a98632c568b9faa4634733564e0dc4f` |
| Q8B-SoftwareAES-object.zip | 18126367602 | `92aefbbedbd548ef711b57730845b2c0d71fd0c9686ef76dade7d827c449a1e1` |

**静态检查**。用临时提交的干净副本复核预链接输入和对象。原始输入无提供者。普通组与 bad-kat 分别满足固定源码摘要，两个对象摘要不同。普通组 input.json 的 provider.object_sha256、对象报告和 NativeAES.o 实际 SHA-256 三者一致，为 `54c287be650e8cc396abb12410986d8ff5fde9400c956c85bf9a43b6f64db68b`。q8b_aes.audit 核对了 285 个虚表槽、11 个重载位置和家族导入，报告共 317 个导入。bad-kat 仅有链接输入，未单独发布其对象。

逐组比较 #8 与 #9 的 native.noctf，__TEXT_EXEC 的 __text 相同。两组均观察到构建时间、UUID、调试路径和链接元数据差异。未沿用 #8 的产物摘要。用临时提交的 prelink.py 和原有同版工具、本地内核缓存分别生成四组集合，未解析引用与占位函数均为 0。以下为文件摘要，和入口映射摘要分开记录。

| 集合 | kernel.macho SHA-256 |
| --- | --- |
| bad-kat | `e3ab535d81783600e11587b738b75f0f9c130183e5cc1aba2471199b137c8d14` |
| software | `bccf2b15f718edfc80ccbf245a6f4418ca6f32f1bfef11afe6bc4a7cf4c3b332` |
| bad-kat-service | `17b3f83f6c64a3b58979344d16daa76e887a94d7f71495c70680537f73847768` |
| software-service | `4d62d1ebb3f6e9b7b28be22c78e7609fa53b29d1f8494dc08850566c4a4e2712` |

**QEMU 直启**。在内核树 `6efa956` 使用 `python scripts/dev.py provider out/v09/beta6/52473104112 --usb out/strict/usb --json`。报告 `out/dev/20261229T081546.328393Z/provider.json` 四组符合预期。与 #8 的 `out/dev/20261229T074142.584829Z` 逐组比较，原始日志均只变了一行映射内核摘要，dev.py diff 仅报告 image4_entry_kernel_sha256 变化，见验收目录 diff-vs-8.json。正常组自检成功、注册并解除等待。两个 bad-kat 组均拒绝注册。software-service 在 IOKit.cpp:45 复现 magazine 7。四组均保持 CSR 0，未观察到 nonce 请求。

**回归与范围**。`out/dev/20261229T081258.837421Z/summary.json` 通过 96 项单测和七组历史包回归，七组均 unchanged。仅四组 provider 使用 #9 的集合。没有复跑主线独立清单实验，没有上板，没有更换 beta.6 实机输入或放宽任何固定摘要。尚未验证 nonce 加密或实际载荷授权。
