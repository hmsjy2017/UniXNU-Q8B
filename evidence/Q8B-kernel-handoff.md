# Q8B 内核会话交接

2026-12-29 快照 · 代码基线 `9b45426` · `port/q8b-kernel` · Dragon Q8B / SC8280XP · macOS 27.3 / 26C5035r / arm64e / 16 KiB

**暂不需要重复上板。** beta.6 实机停在 Image4 magazine 7。选择器 2212 的失败只见于主线独立清单实验。要推进认证，先核实实际启动集合的授权来源和受信任的运行期 nonce 服务。保留缺失输入、错误自检和不支持密钥的对照。

## 发给接手会话

> 请接手 UniXNU-Q8B 内核方向，使用已有的 UniXNU-Q8B-kernel 工作树和 port/q8b-kernel 分支。Windows 用 pwsh 7+，先确认版本，读该树 AGENTS.md 和 evidence/Q8B-kernel-handoff.md，再运行 python scripts/dev.py context --json 和本文的 doctor。先检查三个工作树的新提交与未提交改动，避免重复 AES、清单和用户态工作。负责内核、Image4、启动认证、驱动和 Actions，优先解决实际启动集合授权与 nonce 服务。保留认证与拒绝机制，复用缓存，按阶段测试、diff、回归、更新记录并提交。允许推送内核分支和按需触发 Actions。自主推进到需要新资料或新实机证据时，说明缺什么以及验证标准。不要重测同一终点。

## 开始前核对

从本机三个工作树之一启动新版 PowerShell。若目录已移动，根据 `git worktree list` 调整下面的路径。

```powershell
$PSVersionTable.PSVersion
if ($PSVersionTable.PSVersion.Major -lt 7) { throw '需要 pwsh 7+' }
git worktree list
Set-Location -LiteralPath "$HOME\Documents\GitHub\UniXNU-Q8B-kernel" -ErrorAction Stop
if ((git branch --show-current) -ne 'port/q8b-kernel') { throw '请核对内核工作树' }
Get-Content AGENTS.md
foreach ($tree in '.', '../UniXNU-Q8B', '../UniXNU-Q8B-userspace') {
    git -C $tree status -sb
    git -C $tree log -1 --oneline
}
$env:PYTHONUTF8 = '1'
if (Test-Path out/tools) { $env:PYTHONPATH = (Resolve-Path out/tools).Path }
python scripts/dev.py context --json
python scripts/dev.py doctor --usb static=out/strict/usb --usb ignition=out/strict/usb --json
```

| 工作树与快照 | 接手边界 |
| --- | --- |
| `UniXNU-Q8B-kernel` · `9b45426` | 在这里修改内核、驱动、认证、交接和构建。先看 [P0](../STATUS.md#todo) 和 [验证记录](Q8B-ignition.md)。 |
| `UniXNU-Q8B` · `main` · `e1f96ed` | 主线维护独立清单实验、Ignition、62/63 文件卷与 xpcproxy。快照时领先本地 origin/main 三个提交，另有未提交的 `scripts/q8b_aes.py`、`scripts/q8b_aes_link.py` 和向量测试。动这些文件前先只读核对主线最新差异。其本地 HANDOFF.md 仍停在 beta.5。 |
| `UniXNU-Q8B-userspace` · `port/q8b-userspace` · `5c97863` | 负责 launchd、syslogd、依赖与挂载验证。读该树 `evidence/Q8B-userspace.md`。五次采样只见只读 md0 和 devfs，后续需内核侧提供独立可写挂载候选。 |

快照只用于定位。以当前 Git 状态和各自工作树内的报告为准，其他树的本地改动不要重置、暂存或代为推送。不要让两个会话同时编辑同一工作树。

**普通 SoftwareAES 的并行工作**。主树本地 `HANDOFF-AES.md` 记录了临时分支 `7d99ae4` 和[原生构建 #9](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52473104112)。交接时仍为 queued，未见 job。接手先查询该运行，由主线会话跟进，避免重复触发。临时提交只涵盖该组改动，不能代表完整 main。下列四组驱动基线使用 #8 的 `965cdd9`，不能据此认定 #9 通过或 nonce 问题已解决。

## 证据与判断

| 环境 | 已确认 | 尚待确认 |
| --- | --- | --- |
| [实机固件 v1](Q8B-firmware-v1.txt) | 0x60260825，SecureBoot 0，SetupMode 1，AuditMode、DeployedMode 缺失。退出启动服务前 SCM、TCG2 可见，QSEECom、KMS 未找到。 | 未调用厂商服务或密钥。交接后的运行时能力未知，不能沿用启动服务指针。 |
| [实机 beta.6](Q8B-ignition.md#beta6-实机验证) | Image4、AMFI 注册，md0 已挂载且认证待完成，随后 `IOKit.cpp:45` 报 magazine 7。 | 屏幕绿色 v0.8 为内核标签。照片没有测量启动包，也没有证明触发 nonce。 |
| [QEMU 直启 beta.6](Q8B-ignition.md#完整载荷回读) | 映射内核、boot_args、ADT、128 MiB md0 和静态缓存五项回读通过。CSR 0，首次清单查询 7，nonce 使用次数 0。卷 UUID 对齐后终点相同。 | 直启未走 UEFI，回读无法认证实际启动集合。UUID 修正版只做了本地验证。 |
| [主线 QEMU 独立实验](Q8B-ignition.md#清单实验与诊断包隔离) | 62/63 文件卷有参考清单时进入 dyld EL0，`_darwin_el2_entangle_nonce` 请求 2212、128 位、16 字节、操作 0、带 IV，返回 `0xe00002c7`。一次不支持的密钥请求，未使用硬件或 nonce 密钥。 | 同一返回码也出现在 SecureRootName，须按调用点区分。未见 Image4 完成、ignition_blob 返回、launchd main 或 syslogd。 |
| [离线卷与票据](Q8B-ignition.md#三卷回读与封印核对) | OS 恢复卷缺封印，SystemOS 和 App 元数据树与原票据根摘要匹配。 | 原厂票据未证明重链接的 Q8B 内核、ADT 与启动卷获授权。尚缺同版已安装封印卷及匹配快照。 |

## 下一步与验收

1. **启动认证**。读 [小米同版时序](Q8B-ignition.md#小米同版清单交接时序)、[首次查询](Q8B-ignition.md#逐次核对输入) 和 [离线核对代码](../scripts/image4_inputs.py)。小米发布位置晚于本分支模拟中的首次查询。先确认授权方、覆盖的实际字节及允许的重定位，再验证首次读取之前的交接。保留缺失或不匹配输入应被拒绝的对照。无授权依据不发布 `boot-manifest-hash`，实验清单不进实机包。
2. **nonce**。读 [运行时服务范围](Q8B-ignition.md#运行时服务范围)、[驱动](../ci/Q8BSoftwareAES.cpp) 和 [观测点](../tests/qemu_provider.py)。需要固件 0x60260825 对应的服务文档、调用方授权、密钥用途、生命周期和错误语义，确认能否承接该操作。QTEE 通信能力和 QSEECOM 的 TPM、EFI 变量客户端都不足以证明兼容。保留 SoftwareAES 拒绝非软件密钥，不用本地密钥替代。仅改能力声明无法解决当前调用。
3. **后续交接**。保持 Image4、AMFI、CSR、签名与卷认证检查。分别记录首次查询、Image4 完成、nonce 操作结果和 ignition_blob 返回。若出现新终点，保存旧对照并复核调用顺序，再交给用户态会话验证 main 和服务。只有新包可区分新的实机假设时才请用户上板，附摘要、操作和观察点。不要分发 Apple 载荷、照片或参考源码。

## 本机复现与缓存

`out/` 不随 Git 同步。先检查路径和摘要，避免重复下载或重编。内核树 `out/UniXNU` 是指向主树缓存的目录联接，只读复用。参考源码限本地静态阅读。下列命令按需要选择。

```powershell
# 离线核对 UUID 修正版，预期 boot_authenticated 和 handoff_written 均为 false
$usb = 'out/dev/20261229T051511.683869Z/usb'
python scripts/dev.py image4 $usb --json

# 直接复测已有载荷，不生成 USB 包
$kit = 'out/XnuPrelink-0ac4483f0ae82dda136c6fb831e43ddeb7924c30'
python -B tests/qemu_provider.py --board --usb $usb --kit $kit

# 四组驱动对照与完整回归分开执行
python scripts/dev.py provider out/v09/beta6/52345175600 --usb out/strict/usb --json
python scripts/dev.py regress --usb static=out/strict/usb --usb ignition=out/strict/usb
python scripts/dev.py diff --case ignition
python out/UniXNU/scripts/porting-record.py check --device .
```

| 资料 | 相对内核树的路径或外部缓存 |
| --- | --- |
| 原实机诊断包记录 / UUID 修正版记录 | `out/dev/20261229T043446.474125Z/board.json` 和 `out/dev/20261229T051511.683869Z/board.json`。包摘要各异，重新生成的 ADT 也会变化。 |
| 离线核对所需原厂输入 | `out/ipsw/26C5035r`、`out/v07/ipsw/26C5035r`、`out/v09/beta4/ipsw/26C5035r`。三卷缓存在 `D:\UniXNU-Q8B-kernel\ipsw\26C5035r`，OS、SystemOS 解包文件在其 `extracted`，App 在上一级。已按需下载成员。 |
| 96 项单测和七组启动回归 | `out/dev/20261229T074149.139878Z/summary.json`，七组 unchanged。 |
| 四组驱动和 beta.6 | `out/dev/20261229T074142.584829Z/provider.json`、`out/trust-dev/board-full-entry.log`。与前轮比对只新增内核、参数和 md0 摘要。上述两份 JSON 报告均在提交前生成，记录的是 `5371f62` 加工作区改动。 |
| 主线清单对照 | 主树 `out/dev/20261229T*/system.json`。62 文件卷对照 `062829.313706Z`、`062840.369252Z`，63 文件卷对照 `062854.103119Z`、`062903.660339Z`。每对前者无清单，后者有参考清单。 |

**PASS 允许预期 panic。** 先看报告的 git、输入摘要和用例终点，再用 `python scripts/dev.py diff 旧日志 新日志` 比较同类记录。更新 STATUS.md、README.md、porting.toml 和 evidence。按 `git ls-files -z` 顺序对跟踪文件原始字节生成 SHA256SUMS，排除自身，使用 LF。不要提交缓存。

[9b45426 的 Actions](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52475828177) 中 host 和 firmware 通过。[内核分支检查](../.github/workflows/kernel-check.yml)按路径触发，纯文档提交不触发。[原生构建](../.github/workflows/q8b.yml)单独运行，按需选择 prelink、aes_object、aes_link。首次阅读本记录无需重建。
