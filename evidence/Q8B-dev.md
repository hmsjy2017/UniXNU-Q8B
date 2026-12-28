# 2026-12-28 · Q8B 本地开发工具验证

在 Windows、Python 3.13.2 和 ARM64 QEMU 下复用已暂存的 v0.8 md0 与 beta.1 至 beta.5 包。使用 `python scripts/dev.py doctor` 核对六个目录和 XnuPrelink，再用 `python scripts/dev.py regress` 执行单测及各组对照。每项启动都调用现有的 [QEMU 验证器](../tests/qemu_md0.py)。本轮未重新预链接、写盘或测试实机。

| 用例 | 第二轮耗时 | 观察与判定 |
| --- | ---: | --- |
| unit | 12.96 s | 33 项通过，含 9 项开发工具测试 |
| blank | 4.67 s | 挂载返回 19，查找根设备两次 |
| empty | 5.71 s | launchd 执行返回 2 |
| lookup | 6.59 s | 读取返回 0，执行返回 8 |
| macho | 6.47 s | dyld 查找返回 2，退出原因 9/0x1 |
| restore | 9.08 s | 两次签名检查返回 1，退出原因 9/0x8，低地址范围未观察到 EL0 |
| static | 17.16 s | 两次签名检查和 init 执行均返回 0，观察到 dyld EL0 及后续系统调用入口 |

本地运行目录为 `out/dev/20261228T154751.637108Z` 和 `out/dev/20261228T155343.802476Z`。其中原始日志和 JSON 报告未纳入版本控制。首轮使用当时工作区中的 beta.5 测试代码，第二轮所在提交为 `1c886b3`。两轮的六对同名 QEMU 日志经归一化后均为 `unchanged`。耗时仅代表该次运行。

对第二轮的 `restore.log` 和 `static.log` 运行 `diff` 得到 `advanced`，有序里程碑增加了 `init_exec` 和 `el0`。对 `restore.log` 运行 `diagnose` 定位到第 113 行的首次签名检查非零返回。用例的通过条件保留在原验证器中，日志摘要不能单独证明 launchd 主程序启动、系统调用成功或实机到达相同位置。

[单元测试](../tests/test_dev.py)另覆盖 UTF-16 旧日志、地址变化、截断或拼接的输出、缺包和错包、子进程返回码、失败后继续执行、历史隔离及 JSON 读取。详见[命令说明](../README.md#一键开发与回归)。
