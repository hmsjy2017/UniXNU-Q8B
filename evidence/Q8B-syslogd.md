# Q8B SoftwareAES 与 syslogd 独立测试卷

2026-12-29 · macOS 27.3（26C5035r）· arm64e · 16 KiB · QEMU virt / TCG / CPU0

**SoftwareAES 注册后，AppleImage4 对 IOAESAccelerator 的等待返回非空。PID 1 随后仍在等待 Ignition 数据。** 两组各采样 120 秒，均未命中 launchd 的 LC_MAIN，结束时只见 kernel_task 和 launchd。两次 `--goal syslogd` 均按预期返回退出码 1。没有实机启动结果。

> 本页的注册成功、服务等待、magazine 7 与 nonce 拒绝属于历史裁剪版候选记录，不是 Q8B 硬件不兼容的证明。旧会话把任务缩为“仅普通软件 AES”的范围限制已按当前 [AGENTS.md](../AGENTS.md) 撤销：首要任务是恢复并验证小米同版固定上游完整 SoftwareAES，同时保留原始启动认证检查。

## 准备与复测

沿用 [同版接口审计](Q8B-references.md) 和 [独立驱动](Q8B-ignition.md)。本地已有同一源码版本 `965cdd9` 的两份预链接集合，使用相同的 beta.5 ADT、原始 StaticTrustCache 和测试卷。仅在 QEMU 交接前选用候选集合和独立内存盘。保持现有七组回归及原包不变。

```powershell
$pair = 'out/v09/beta6/52345175600'
$disk = 'out/dev/p0/syslogd.apfs'
# 仅首次创建，拒绝覆盖已有文件
python -B tests/syslogd_volume.py --output $disk --apfsck out/v09/tools/usr/sbin/apfsck
foreach ($kind in 'bad-kat', 'software') {
    python -B scripts/dev.py system --candidate "$pair/$kind" --service-image $disk --goal syslogd --seconds 120 --json
}
```

生成脚本依赖已有 beta.5 原盘、[原始恢复盘及两份缓存](../README.md#参考库与系统测试)、7z、QEMU x86_64 和 beta.2 的 Linux 客户机 `vmlinuz`、`init.cpio`。客户机摘要固定在 [syslogd_volume.py](../tests/syslogd_volume.py)，复用 [早期 APFS 写入环境](Q8B-md0.md)。Windows 下用 pwsh 启动，apfsck 由 WSL Debian 执行。复测已生成的卷只需 ARM64 QEMU、7z 和原有测试输入。

1. 先核对 128 MiB 原始镜像、60 文件清单和权限。只读验证同版原始恢复盘、缓存、syslogd 两个切片的 20 个代码槽、直接依赖、任务配置和文件摘要。
2. 在隔离的 Linux 客户机中仅连接临时副本。添加原始 `usr/sbin/syslogd`（0755）和 `System/Library/LaunchDaemons/com.apple.syslogd.plist`（0644），均为 root 所有。只读重挂后逐文件核对。宿主再用 apfsck 和 7z 复核。
3. 启动时核对原始包，再复核独立卷的几何、目录、权限、属主与全部文件摘要。本次独立卷 SHA-256 为 `a7296d71aeae3a8ac7a3edd5182f5a281cadd097d0744ac77137cb9ee617a590`。重建时时间戳可导致摘要不同。未加载 RestoreTrustCache，未改写签名或认证结果。

## 对照结果

| 同一 62 文件卷 | 自检失败组 | 正常组 |
| --- | --- | --- |
| 系统报告（相对 out/dev） | `20261228T174029.344033Z/system.json` | `20261228T174029.326443Z/system.json` |
| 驱动状态 / 自检值 / 注册值 | -9 / 2 / 0 | 6 / 1 / 1 |
| getpid 与结束时实例数 | 0 / 0 | 1 / 1 |
| 硬件密钥使用计数 | 0 | 0 |
| AppleImage4 等待 | 未见返回 | 返回非空，随后进入 kmod_expert_uncork_userspace |
| ignition_blob 读取处理函数 | 进入 gate 等待，未见返回 | 观察到 IOSleep(1)，未见处理函数返回 |
| dyld EL0 / launchd main / syslogd | 是 / 未命中 / 未见 | 是 / 未命中 / 未见 |

系统报告中 `image4_events` 对应本轮启动至首次进程签名检查的顺序。两轮 launchd 基址为 `0x104c18000`，配对入口偏移 `0x16a90`，目标 PC 为 `0x104c2ea90`。验收要求命中 EL0 入口、核验字节并完成第一条指令。syslogd 目标还要求结束时看到 PID 大于 1 的运行态 syslogd。即使进程出现，仍需独立验证持续运行和 `com.apple.system.logger` 的请求响应。

## 认证输入与下一步

另用保留原始 com.apple.security.Image4 匹配信息的 `software-service` 集合在同一服务卷复测。首次用户态系统调用前进入 `Image4::start` 相关 panic，消息为 `Image4: unable to initialize magazine: 7`。原 60 文件盘的四组对照见 `out/dev/20261228T174255.983823Z/provider.json`。该组的 storage 和 boot-manifest-hash 查询均返回 7。实际 beta.5 ADT 的 chosen 未提供 boot-manifest-hash。两份集合中 Image4 的匹配条件不同，不能据此推断补一个属性就能启动。

按 [AGENTS.md](../AGENTS.md) 优先恢复并验证固定上游完整 SoftwareAES，保留原始 Image4、AMFI、签名、StaticTrustCache、CSR 与卷认证检查。复核同版可信启动清单及其认证后交接、Image4 存储初始化与完成通知；保留缺失输入和失败自检的负对照，不伪造设备身份、签名、摘要或就绪状态，不跳过认证检查或 Ignition。旧裁剪版驱动返回 `kIOReturnUnsupported` 的观测不继续作为任务范围限制。只有原始读取返回后再核对共享缓存、服务配置发现及运行期依赖。当前测试卷只覆盖上述 62 个文件。
