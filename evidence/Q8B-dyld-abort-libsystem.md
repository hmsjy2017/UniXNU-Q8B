# QEMU ignition 之后 dyld abort 定位：libSystem.B.dylib 代码签名

2026-12-29 · QEMU-only 原厂 26C5035r IM4M 清单实验 · 新完整上游 SoftwareAES 集合 `software-service`（`f6bb5324…`）

## 1. 结果

`manifest/with-im4m.json` 中启动 nonce、Image4、ignition_blob 与 ignition sysctl 均已通过，但 `launchd_main=false`、`stop=abort`（停在 `_abort_with_payload`）。通过 `out/dev/aes-full/qemu_system_probe.py` 读取停止时的寄存器与参数结构，并在 QEMU monitor 中分段读取用户态字符串，确认 abort 原因为 dyld 加载 `/usr/lib/libSystem.B.dylib` 失败：

```text
Library not loaded: /usr/lib/libSystem.B.dylib.
  Referenced from: <96360FC3-2FDE-3EEE-A403-7DFCA7B44AC3> /sbin/launchd.
  Reason: tried: '/usr/lib/libSystem.B.dylib' (code signature invalid in
  <E595A290-D6DF-3C11-9424-D6BA5E9FD6D1> '/usr/lib/libSystem.B.dylib'
  (errno=1) sliceOffset=0x00004000, codeBlobOffset=0x00012090, codeBlobSize=0x00004800)
```

`abort_with_payload` 参数（XNU `bsd/kern/kern_exit.c` 的 `abort_with_payload_args`）：

- `reason_namespace=6`
- `reason_code=1`
- `payload=0x16d6a25f0`，`payload_size=61`
- `reason_string=0x16d6a21f0`，`reason_flags=0`

payload 内容为 `01 00 00 00 01 00 00 00 14 00 00 00 2f 00 00 00 ...`，字符串部分可见 `/usr/lib/libSystem.B.dylib`、`/sbin/launchd`。完整字段见 `out/v09/beta7/52534619450/manifest/abort-probe.json`。

## 2. 离线核对

`out/v09/beta4/verified/usr/lib/libSystem.B.dylib` 为原始 26C5035r 文件（206,992 字节，SHA-256 `ef006f67762178b0eda25c699488c46b959a53516a45c16ec5a88e3f3c9ca43d`，与 `evidence/restore-26C5035r.sha256` 一致）。其 FAT 含两个 ARM64 切片，其中 arm64e 切片：

- `LC_UUID = E595A290-D6DF-3C11-9424-D6BA5E9FD6D1`（与 abort 消息中的 UUID 完全一致）
- 主 CodeDirectory（0x20400，SHA-256，16 KiB 页）CDHash：`4ac59b888e829345d63a7022496216c60bf6a1736b608f62fed98a85ddf5076e`
- 主 CodeDirectory 前 20 字节：`4ac59b888e829345d63a7022496216c60bf6a173`
- `LC_CODE_SIGNATURE`：`sliceOffset=0x4000`（切片在 FAT 中的偏移），切片内 `codeBlobOffset=0x12090`，`codeBlobSize=0x4800`（与 dyld 报错完全吻合）

在本地缓存中检索该 20 字节 CDHash：

| 缓存 | 路径 | 是否包含 libSystem arm64e 主 CDHash |
| --- | --- | --- |
| StaticTrustCache payload | `out/strict/usb/EFI/UniXNU/Payloads/kernel.macho.trustcache`（445,664 字节） | **否** |
| k114cap 原厂 StaticTrustCache trst | `out/v09/beta4/ipsw/26C5035r/141-22233-021.dmg.aea.trustcache`（445,681 字节） | **否** |
| 原厂 RestoreTrustCache rtsc v1 | `out/v09/beta4/ipsw/26C5035r/141-22079-021.dmg.trustcache`（23,323 字节） | **是（1 次）** |

这与既有记录一致：`evidence/Q8B-md0.md` 第 167–171 行说明原厂 RestoreTrustCache 是版本 1 `rtsc` 模块，共 1,058 条记录，120 个切片的主 CodeDirectory 哈希都在原始缓存中；但当前 `bundle-ipsw-trust.py` 与 DarwinBoot `ValidTrustCaches` 要求版本 2，本包未加载或转换该缓存。`evidence/Q8B-syslogd.md` 也记录 62/63 文件服务卷中 55 个库（含 libSystem）不在 StaticTrustCache 中。当时遗留的“缺少这份缓存是否足以解释拒绝”现已由运行期 abort 原因与离线成员关系对应上。

## 3. 结论

- 当前 QEMU 终点 **不再是 SoftwareAES / nonce / Image4 / ignition**；这些路径已通过。
- 新卡点是 **dyld 在启动 `/sbin/launchd` 时加载原厂 Restore 卷内 `/usr/lib/libSystem.B.dylib`，AMFI/代码签名校验失败**；该切片只被原厂 v1 RestoreTrustCache 覆盖，而当前 QEMU 只加载 StaticTrustCache，未加载/转换 RestoreTrustCache。
- 本轮没有关闭 AMFI、修改代码签名或伪造 trust cache；下一步应在 QEMU-only 验证中寻找**合法原始输入**的加载方式（加载原厂 v1 rtsc，或在保持原厂条目不变的前提下提供其 v2 表示），再确认 `launchd_main`；实机则按真实固件信任路径验证。
