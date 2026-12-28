# Q8B 单核空白内存盘测试

2026-12-28 在 QEMU virt 上使用 v0.7 的原生输入（提交 `22fa07b`）和 [v0.8 设备树配置](Q8B-v08.md) 做对照。固定 mac17j 26C5035r 缓存和原版 XnuPrelink。把 4 MiB 全零盘放在设备树之后，按 16 KiB 对齐，计入内核保留区。没有接入真实磁盘。

| 对照 | 观察 |
| --- | --- |
| 默认包，无内存盘 | 进入根设备等待 |
| 原集合，添加内存盘和 `rd=md0` | 选中 md0 后，异常 PC `0xfffffff00c279220` 落在 `IOService::publishHiddenMedia` 的断言分支。源码要求 IOMedia 类已注册 |
| 再预链接 IOStorageFamily | 同一断言仍出现 |
| 预链接 APFS 及其依赖，并启用 `offline-apfs-load=1` | 进入挂载、内存盘读取和重试，无上述断言 |

最后一组比默认包多出 APFS、AppleEffaceableStorage、IOStorageFamily，依赖共 17 项，含内核共 11 个文件集成员。零未解析引用、零占位实现，两份代码完整性字段复核通过。本次集合 SHA-256 为 `67404494f9171359471de66d09ae75e37dbef7bc6fa8eccab97bd901b493fd1b`。

## 回归判据

[复现命令](../README.md#可选的-md0-空白盘测试) 使用与当前提交匹配的输入。[模拟脚本](../tests/qemu_md0.py) 从集合中解析符号和调用返回点。它读取菜单、内核、设备树和空白盘，模拟直接 EL1 交接。仅在临时副本中适配 virt GIC 和内存布局，不执行 UEFI。

两轮均观察到以下顺序。寄存器值只用于解释本次构建。

1. 到达上游 APFS 加载探针返回后的检查点，进入 `IOFindBSDRoot` 和 `mdevadd`。
2. `mdevlookup(0)` 返回设备号 `0x03000000`。进入 `vfs_mountroot`，`mdevopen` 使用相同设备号。
3. `mdevstrategy` 中 `buf_flags` 返回 `0x101`，包含 `B_READ`。随后 `buf_biodone` 返回。
4. `vfs_mountroot` 返回 `ENODEV`（19），再次进入 `IOFindBSDRoot`。观察期间未见 panic。

空白盘无法挂载。上游加载探针的初次采样显示加载返回值为 0、当时的注册标记为 0。仅凭检查点不能确认 APFS 注册成功或具体由哪个文件系统发起读取。尚未验证有效文件系统、根卷认证、用户空间、板上存储或实机内存盘交接。

新版读屏代码会保留根设备名和最近的挂载结果。实机预期为 `BSD root: md0`、`vfs_mountroot failed errno=19`，重试时阶段行可以重新显示 `IOFindBSDRoot enter`。旧 v0.7 输入缺少这些提示。
