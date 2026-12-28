# beta.5 · PID 1 与 Image4 等待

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
