# Q8B 参考实现与系统验证

2026-12-29 · Windows pwsh 7.7 · QEMU virt / TCG / CPU0 · macOS 27.3（26C5035r）· arm64e · 16 KiB

## 参考库

[references.toml](../references.toml) 记录九项对照。每项都有本地实现、三个项目的源码路径、可复用方法和适用条件。下列链接固定到实际获取的提交。上游运行结果取自其维护者记录，本次实际启动的是 Q8B 的 beta.5 包。

| 参考源 | 采用的方法 | 限制 |
| --- | --- | --- |
| [UniXNU-qemu](https://github.com/xVanTuring/UniXNU-qemu/tree/03c4080f61a362446976940f555aa921be7e2855) | 参考 [qemu-ps.py](https://github.com/xVanTuring/UniXNU-qemu/blob/03c4080f61a362446976940f555aa921be7e2855/scripts/qemu-ps.py) 采样 allproc，区分内核交接与完整 ESP 启动 | 21H461 使用 4 KiB，原脚本的页表翻译和进程名偏移不适用 |
| [macOS-ForSheng](https://github.com/CrossDarwin/macOS-ForSheng/tree/ca57db73c066162323e77156a9f0f1d72b1de4ff) | 参考 [入口验收](https://github.com/CrossDarwin/macOS-ForSheng/blob/ca57db73c066162323e77156a9f0f1d72b1de4ff/scripts/observe_macos26_kernel.py#L706-L721)，核对 dyld 栈、LC_MAIN 和第一条指令 | 25F71 的二进制、地址与开发版策略均不移入 Q8B |
| [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng/tree/68e4e530477c6629341bcb4603cd3306bd337d9f) | 同版系统组件、[接口验证](https://github.com/UniXNU/UniXNU-sheng/blob/68e4e530477c6629341bcb4603cd3306bd337d9f/scripts/build-gop-legacy-display-27.py#L1061-L1116)与[服务注册时序](https://github.com/UniXNU/UniXNU-sheng/blob/68e4e530477c6629341bcb4603cd3306bd337d9f/package/SoftwareAesProbe.cpp) | 不移植 SM8550 地址、显示栈依赖、身份数据或用户态补丁 |

源码副本位于已忽略的 `out/references/`。新检出可按索引复建。以下命令仅创建缺失的目录，不重置已有工作树。

```powershell
$index = python scripts/dev.py refs --json | ConvertFrom-Json
foreach ($item in $index.projects.PSObject.Properties.Value) {
    if (Test-Path -LiteralPath $item.path) { continue }
    git init --quiet $item.path
    git -C $item.path remote add origin "https://github.com/$($item.repo).git"
    git -C $item.path fetch --depth=1 origin $item.revision
    if ($LASTEXITCODE) { throw "Fetch failed for $($item.repo)" }
    git -C $item.path checkout --detach FETCH_HEAD
    if ($LASTEXITCODE) { throw "Checkout failed for $($item.repo)" }
}
python scripts/dev.py refs --check --json
```

## 运行证据

```powershell
python scripts/dev.py refs --topic launchd --json
python scripts/dev.py refs --collection out/v09/beta5/usb --json
python scripts/dev.py refs --restore out/v09/beta4/ipsw/26C5035r --json
python scripts/dev.py boot static
python scripts/dev.py system --goal services --seconds 120 --json
```

前两次 120 秒观测分别保存在 `out/dev/20261228T162615.288063Z/system.json` 和 `out/dev/20261228T163323.228603Z/system.json`。第一轮记录了进入等待，第二轮增加返回点观测。程序读取原始清单核验过的 arm64e 切片。虚拟机只通过本地管道接受观测，不监听网络端口。测试沿用 [原包验证](../tests/qemu_md0.py)、实际签名和静态信任缓存。未改写来宾内存、寄存器或启动介质。

1. dyld 进入 EL0，入口 16 字节与原始文件一致。栈顶主程序基址为 `0x10061c000`。页尚未调入时不能直接读取主程序头，在同一进程的 getpid 入口核对头部。由 LC_MAIN 偏移 `0x16a90` 算出本轮待观察 PC `0x100632a90`。这只是目标地址。
2. 签名阶段与 getpid 的进程指针一致。此时旧 init 和新 launchd 同为 PID 1，不能按 PID 去重。结束时只有 kernel_task 和 launchd，未发现受监视的基础服务。当前结构偏移仅用于已固定摘要的集合。更换内核后需要重核 `_proc_getpid`、`_proc_best_name`、进程状态字段和链表布局。
3. 从 getpid 后按宿主时钟采样 120 秒，均观察到来自 AppleImage4 的 gate 等待，未命中主程序入口。第二轮未命中返回点。服务目标未达到，主机命令退出码为 1。另一次 [ignition 对照](Q8B-ignition.md) 显示 AppleImage4 等待 IOAESAccelerator。还需验证提供者实际注册后的结果，才能判断因果关系。
4. 对照 sheng 同版接口记录时，两侧原始 KernelCache SHA-256 均为 `d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9`。285 个槽的指针元数据匹配，19 个属于已记录家族绑定的方法目标匹配。其余 266 个目标未作地址等价判断，内核重链接会改变它们。已包含 IOCryptoAcceleratorFamily，未在原生内核符号表发现 NativeAES 虚表。这项静态检查不能证明驱动已注册或可以直接链接。

第三轮 `out/dev/20261228T164308.077781Z/system.json` 在核验内核类访问器后，分别在 getpid、AppleImage4 的 gate 等待入口、120 秒采样结束时读取 IOAESAccelerator 实例计数，三个快照均为 0。未命中返回点或 main，仍只有 kernel_task 与 launchd。短时正对照 `out/dev/20261228T164255.242716Z/system.json` 的 `--goal observe` 通过，验证了采样流程。

### 回归对照

`out/dev/20261228T164332.402448Z/summary.json` 记录了 47 项主机单测和 7 组 QEMU 对照。原有 blank、empty、lookup、macho、restore、static 以及 ignition 均通过各自的预期检查，差异均为 `unchanged`。其中 beta.4 仍复现 9/0x8。独立的系统测试未计入回归通过数。

## 基础服务候选

使用 `refs --restore` 对照 k114cap 的 26C5035r 原始恢复盘及两份信任缓存。读取前核验三个 IM4P 的 BuildManifest 摘要。只在内存中解析任务和程序，没有执行或写入 md0。

| 恢复盘路径 | 实测结果 |
| --- | --- |
| `System/Library/LaunchDaemons/com.apple.syslogd.plist` | 任务启用 KeepAlive，参数指向 `/usr/sbin/syslogd`，声明 Mach 服务 `com.apple.system.logger` |
| `usr/sbin/syslogd` | 两个切片共 20 个代码槽通过逐页复核，两个 CodeDirectory 摘要均在原始 RestoreTrustCache 和 StaticTrustCache 中匹配 |

三项直接依赖 `usr/lib/dyld`、`usr/lib/libSystem.B.dylib` 和 `usr/lib/libbsm.0.dylib` 已列入 [60 文件清单](restore-26C5035r.sha256)。程序和任务文件本身都缺失。可优先使用此服务验证启动任务发现、子进程生命周期和日志请求。运行时访问路径、权限、其他依赖和响应仍需单独测试。保留 beta.5 原包，后续在独立的系统测试卷验证。

## 后续验收

- **先解决服务等待。** 准备独立的同版组件构建，核验接口、父类加载、驱动自测、注册及 Image4 等待返回。保留 beta.5 原包作负对照。当前 Windows 环境的 Debian WSL 缺少 UniXNU 定制 clang、xcrun 及多项构建依赖，没有新的原生内核输入。本次未触发 Actions。
- **再验证主程序和服务。** 只在引导栈定位、EL0、指令字节及单步完成均成立时报告 main。服务目标要求主程序通过，且结束采样出现至少一个指定服务的运行态进程。后续还需验证服务持续性与请求响应。现有 60 文件恢复子集没有完整服务配置。
- **独立扩展启动环境。** 依次验证 virt 的专用 UEFI 交接、只读 VirtIO 与 GPT、同版认证根卷、SystemOS 和可写 Data，再验证显示刷新与输入。以上尚未实现。实机驱动需另行验收。
