# 启动认证架构对照：sheng / macOS-ForSheng / Q8B

2026-12-29 · 只读主机分析，配合 `scripts/boot_auth_compare.py` 与 `scripts/owner_boot_auth.py`。不修改任何 ADT、内核、包或参考检出。

## 1. 三种架构的实际差异

| 维度 | UniXNU-sheng（68e4e53 + UniXNU 45d3308） | macOS-ForSheng（ca57db7） | Q8B 当前（port/q8b-kernel） |
| --- | --- | --- | --- |
| 目标 | SM8550 平板，macOS/iPadOS 27 配置，16 KiB | 同板，macOS 26.5 / 25F71，16 KiB | SC8280XP Q8B，macOS 27.3 / 26C5035r，16 KiB |
| 信任来源 | **Owner 密钥**（带外）签名的 VROOT01 策略：OS 与 SystemOS 两个卷各一份，RSA-3072/SHA-256，覆盖整卷摘要与逐 4 KiB 块哈希表 | **Apple 原厂**组件与签名（配套 25F71 BootKC、原始 BaseSystem/ISC 恢复卷） | **Apple 原厂** Image4/AMFI/corecrypto（26C5035r） |
| 实际受保护对象 | OS 根卷、SystemOS cryptex 卷的每一次块读取；挂载后的只读介质身份与签名卷 UUID 一致 | 原版 AMFI/TrustCache 代码签名与执行策略、corecrypto POST、Image4/AMFI 接口注册 | 早期代码槽经官方 v2 StaticTrustCache（10/120 slice）；Image4 尚停在 magazine 7 |
| 交接机制 | `load_init_program` 内：先 `native_owner_cache_prepare` 验证并只读挂载 SystemOS，再 `native_owner_publish_boot_manifest` 发布 `/chosen/boot-manifest-hash` 与 `owner-boot-manifest-domain`；成功后置 dyld flag bit 3（skipIgnition） | Apple 原生路径：Image4 正常 start，dyld 继续；QEMU/开发跑可显式用带守卫的 no-ignition 参数，仅限开发根 | Apple 原生路径，无 skipIgnition；实机与 beta.6 诊断在 Image4 首次清单读取前失败（`IOKit.cpp:45` magazine 7） |
| 与 `0x8a4` nonce 的关系 | 不依赖 Apple 硬件密钥服务；dyld bit 3 跳过 ignition，但**不跳过** Image4 start、AMFI 校验或代码页签名 | 原版 Image4；没有 Q8B 的旧 SoftwareAES-only 裁剪（其组件来自真实 iPadOS 内核集合） | 旧裁剪版 QEMU 独立清单实验补入原厂 IM4M SHA-384 后通过首次读取，但在 `_darwin_el2_entangle_nonce` 调用 selector `0x8a4` 时被只接受软件密钥的 SoftwareAES 拒绝（`0xe00002c7`）。该拒绝源于移除上游兼容分支，不是 Q8B 硬件限制；当前按 AGENTS.md 恢复并验证固定上游完整 SoftwareAES，同时保留原始认证检查 |

## 2. 对 Q8B ADT 的实测字段（`out/strict/usb`，只读）

`python scripts/boot_auth_compare.py` 输出：`boot-manifest-hash`、`owner-boot-manifest-domain`、`gid-aes-key`、`entangle-nonce` 均 absent；`manifest-properties` 为空节点；`amfi-only-platform-code`、`crypto-hash-method`、`security-domain`、`board-id`、`ephemeral-storage` 存在；`lp-sip1` 为 0。

由此得到的具体缺口（脚本逐条给出）：

1. 无 `gid-aes-key`：`_encryptInit` 不会 serviceMatching `IOAESAccelerator`，magazine slot 加密路径不接入 AES 服务（与 `_encryptInit` 静态契约一致）。
2. 无 `entangle-nonce`：`_darwin_el2_entangle_nonce` 在没有 nonce slot 时走早返回，不调用 AES（与 QEMU 独立清单实验已观察到调用 0x8a4 的事实需要区分：后者是提供原厂清单后的另一分支，见下节）。
3. 无 `boot-manifest-hash`：magazine 初始化读 NVRAM 返回 7，随后 chosen 查询也返回 7。
4. Q8B 内核树没有 VerifiedRoot 策略、没有 owner manifest 发布者，也没有第二个可验证的块设备（只有 60/62/63 文件夹具的 md0 RAM 盘，无真实持久存储驱动）。

## 3. 两类错误必须分开（回应任务第 2 点）

| 观察点 | 实机 / beta.6 诊断 | 主线独立 QEMU 清单实验 |
| --- | --- | --- |
| 输入 | beta.6 诊断集合，ADT 无 `boot-manifest-hash`，只加载软件密钥 SoftwareAES，无 `gid-aes-key`/`entangle-nonce` | 同一 software-service 集合 + 62/63 文件服务卷，QEMU 临时 ADT 写入原厂 macOS Customer IM4M 的 SHA-384 |
| 发生位置 | `Image4::_magazineInit` 首次存储读取返回 7，`IOKit.cpp:45` panic | 首次清单读取成功、写入 krn.zine 成功、进入 dyld EL0、进入 Ignition 读取；随后在 `_darwin_el2_entangle_nonce` 的 `performAES` 返回 `0xe00002c7` 后 panic |
| 性质 | 冷启动输入缺失（未建立受信交接） | 旧裁剪版通过了 magazine，但驱动拒绝 selector 0x8a4；是当时移除软件兼容分支的观测，不等同于硬件不兼容 |
| 能否相互替代 | 否：修复 magazine 不会自动解决 nonce；nonce 失败也不能说明 magazine 缺失的原因 | 否 |

本次新增的 `owner_boot_auth.publish_owner_boot_manifest` 只做模型校验：若将来采用 sheng 式 owner 链，发布前必须通过两份 owner 策略验签与卷 UUID 匹配，且已有 `boot-manifest-hash` / `owner-boot-manifest-domain` 时必须拒绝（status 3）。它**不**、也不能代替 Apple Image4 个人化或 Q8B 实机 Current 阻塞。

## 4. 对“同编号 Apple AES 服务”的结论（回应第 6 点）

`owner_boot_auth.py` 与 sheng 参考证明：sheng 并不依赖 Qualcomm 提供 selector `0x8a4` 的硬件服务，而是以 owner 策略 + 软件密钥路径完成其启动；Q8B 旧 `6a5ae19` / `scripts/q8b_aes.py::prepare` 曾主动将软件提供者限制为 selector 0（私有副本固定摘要），该范围不代表用户当前要求或 Q8B 硬件限制。按 [AGENTS.md](../AGENTS.md)，当前首要任务是恢复并验证固定上游完整 SoftwareAES（含设备标识、AKS hooks 和派生密钥兼容分支），保留原始 Image4、AMFI、CSR、代码签名与卷认证检查，不借认证名义继续裁剪。继续在 Qualcomm 固件里找同编号硬件服务不是本轮主线或前置条件；认证研究若采用 sheng 式 owner 链，需要（按依赖顺序）：(a) 引入 VerifiedRoot 策略与独立 owner 锚；(b) 可验证的只读块传输（Q8B 尚无真实存储驱动）；(c) 两份 owner 策略与卷 UUID 匹配的出站发布；(d) 在受控开发配置下评估 dyld skipIgnition 与保留的 Image4/AMFI/CSR 检查的关系。以上是独立认证架构研究；本分支目前在主机参考层完成建模和单测，未改内核或打包输入。

## 5. 复现

```powershell
$env:PYTHONUTF8='1'
$env:PYTHONPATH=(Resolve-Path out/tools).Path + ';' + (Resolve-Path out/XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30).Path
python scripts/boot_auth_compare.py --check-refs --json
python -B -m unittest tests.test_owner_boot_auth tests.test_boot_auth_compare -v
```

`--check-refs` 在固定工作树 `out/references` 存在时核对 7 组参考源码标记（sheng 的 VerifiedRoot/SoftwareAES 组件、owner manifest 域、systemos mount 的 dyld flag、root binding 的 FSIOC、ForSheng 的 security 文档与 no-ignition 补丁、VerifiedRoot 的 vr_open_header/vr_verify_block），缺失任何参考检出或修订时为非零并明确列出。
