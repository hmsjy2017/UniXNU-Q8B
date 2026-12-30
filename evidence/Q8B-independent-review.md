# Q8B 认证边界与工具变更审查记录（task-4）

2026-12-29 · 工作树 `D:\GitHub\UniXNU-Q8B-kernel`（`port/q8b-kernel`）· 基线 `c426d50`，审查对象为 `2f056b3`、`02349dd`、`0ee15f7` 三个已提交变更。

> **审查者说明**：原计划的独立子 Agent 审查在运行中因模型错误（PI_AI_ERROR）中止且未产出文件。本记录由主 Agent 代为执行同一检查项（重新运行测试、复算摘要、逐文件审阅 diff），因此性质是**主 Agent 自查 + 机器复核**，不等同于独立第三方审查；遗留的独立复核需求见文末。

> **当前范围说明**：本记录审查的是 `2f056b3`、`02349dd`、`0ee15f7` 的历史产物，其中“仅 selector 0 / 保留非软件密钥拒绝”是旧会话自我限制的范围，已按当前三项目 [AGENTS.md](../AGENTS.md) 撤销，不是当前任务验收条件或受保护行为清单。历史测试结果保持原样；当前首要任务是恢复并验证固定上游完整 SoftwareAES（含设备标识、optional board/AKS hooks 与派生密钥兼容分支），同时保留原始 Image4、AMFI、代码签名、StaticTrustCache、CSR、卷认证和失败自检。

## 1. 范围与证据来源

| 变更 | 内容 | 提交 |
| --- | --- | --- |
| SoftwareAES 整合 | 从主树未提交工作区按字节带入 `scripts/q8b_aes.py`（+`prepare_variants`）、`scripts/q8b_aes_link.py`（分组中间文件隔离）、`tests/test_q8b_aes_vectors.py`；`SHA256SUMS` 同步 | `2f056b3` |
| Image4 nonce 契约 | 新增 `scripts/image4_nonce_contract.py`、`tests/test_image4_nonce_contract.py`（26 项）、`evidence/Q8B-nonce-contract.md` | `02349dd` |
| 运行时服务调研 | 新增 `evidence/Q8B-runtime-services.md` 与 `.json` | `02349dd` |
| 系统卷封印增量 | `scripts/apfs_seal.py`（+50 行）、`tests/test_apfs_seal.py`（4→9 项）及 `evidence/Q8B-installed-volume.md` | `02349dd` |
| CI 修复 | `image4_nonce_contract.py` 延迟导入 `kc_image`/`capstone`；测试 `setUpClass` 缺依赖时 skip；修正 `+0x444` 返回地址注释 | `0ee15f7` |

`git diff --name-only c426d50..HEAD -- patches Q8bPkg ci/Q8BSoftwareAES.cpp board.toml configs scripts/q8b_aes_offsets.json scripts/prelink.py tests/qemu_provider.py tests/qemu_manifest.py` 输出为空：**内核补丁、驱动适配器、板级配置、对象偏移表、预链接/打包脚本与 QEMU 提供者探针均未被修改**。

## 2. 复核方法与结果

### 2.1 自动化测试

在 `D:\GitHub\UniXNU-Q8B-kernel`、`$env:PYTHONUTF8='1'`、`$env:PYTHONPATH=(Resolve-Path out/tools).Path` 下：

- `python scripts/dev.py test` → `unit PASS 128 tests`（报告 `out/dev/20261229T111305.484735Z/summary.json`）。
- `python -B -m unittest tests.test_apfs_seal tests.test_volume_policies tests.test_image4_nonce_contract` → `Ran 41 tests ... OK`（apfs_seal 9 + volume_policies 6 + nonce_contract 26）。
- 向量测试：设置 `Q8B_AES_SOURCE=D:\GitHub\UniXNU-Q8B\out\v09\beta5\SoftwareAES`、`PATH` 加入 `out/dev/aes-tools/ziglang`、`PYTHONPATH` 指向含 `cryptography` 的 `out/dev/inspect-lib` 后 `python -B -m unittest tests.test_q8b_aes_vectors` → 4 tests OK（正负 KAT、CBC/ECB/CTR 分块/原地解密、拒绝路径）。宿主提供 CBC 与描述符，不是内核 corecrypto 集成测试。
- 无依赖宿主模拟：将 `sys.modules['kc_image']` 与 `sys.modules['capstone']` 置 `None` 后 `import image4_nonce_contract` 成功，`Image4NonceContractTest.setUpClass()` 抛 `unittest.SkipTest`（`missing dependency 'kc_image'`），测试运行结果 `testsRun 0 skipped 1 errors 0 failures 0`。这与 [Actions 52504272423](https://github.com/hmsjy2017/UniXNU-Q8B/actions/runs/52504272423) 的宿主日志 `Ran 105 tests ... OK (skipped=5)` 一致。
- 回归与驱动对照（主 Agent 在提交前后执行）：`dev.py regress` 7 组 ARM64 QEMU 全 PASS 且全部 `unchanged`；`dev.py provider out/v09/beta6/52473104112` 四组 PASS（`out/dev/20261229T094900.619382Z/provider.json`）。

### 2.2 摘要与工具确定性

- 内核缓存 `out/v07/ipsw/26C5035r/kernelcache.decompressed`：124,518,400 字节，SHA-256 `d1003b51…9fe9`，与 `image4_nonce_contract.py` 固定值及 `prelink.py` 的 `CACHE_SHA` 一致。
- `python scripts/image4_nonce_contract.py --json` 连续两次输出逐字节相同（SHA-256 `b097dc3b…b302`）；`verified_symbols` 为 33 个固定符号条目（工具文档与证据文件按此计），`unknowns` 5 项；`PINS` 的 33 个地址在 `_load` 中逐一与内核 symtab 比对，任一不符即抛 `ContractError`。
- 修正说明：`+0x444` 是尾部 `bl __panic_npx`（位于 `+0x440`）的返回地址，`__panic_npx` 把调用者 LR 存入 `[x29+8]`，与主线 `tests/qemu_manifest.py` 的 `lr == ENTANGLE+0x444` 自洽；证据正文与工具 `note` 已改正，不再称其为“偏差”。主线测试未改动。

### 2.3 APFS 报告回归对比

- 新报告 `out/dev/20261229T102308.651145Z-installed-volume/apfs-seals.json` 与旧报告 `out/dev/20261229T054017.322114Z/apfs-seals.json` 深度递归比较：旧报告的每个嵌套字段在新报告中值完全相同（无 `DIFF` 或 `missing`）；顶层键集合一致：`schema_version, command, ok, reference_revision, reference_headers, missing_media, os_systemos_tables_verified, os_systemos_verified, image4_policy_evaluated, boot_authenticated, handoff_written, tickets, unsealed_media, error`。`ok:false`、`error:"no APFS seal in selected volume: OS"`、`unsealed_media:["OS"]`、`image4_policy_evaluated/boot_authenticated/handoff_written` 全为 false。
- 新字段（`volume_role`、`volume_name`、`num_snapshots`、`extentref_tree`、`snapshot_metadata_tree`、`file_extent_tree` 等）仅为增量键，不改变既有字段语义或退出码。
- 三卷实测事实与 `evidence/Q8B-installed-volume.md` 一致：OS 恢复卷 sealed=false / integrity_oid=0 / fext_oid=0 / num_snapshots=0；SystemOS sealed=true（事务 23，7765 节点 / 500175 叶记录）；App sealed=true（事务 18，321 / 15274）。

### 2.4 结论边界检查

- **未发现**把静态分析、源码层结论、QEMU 观察写成“实机验证/启动成功/整机已认证”的表述：
  - `evidence/Q8B-nonce-contract.md` 明确“静态分析 ≠ 实机运行；不证明 Q8B 固件能提供何种服务”，列出 5 项 unknown（真实密钥、运行时 provider、expert+0x110 实现、运行时 nonce/slot、运行时返回值）。
  - `evidence/Q8B-runtime-services.md` 结论为“没有公开可核验的服务承接 selector 0x8a4；不能推断固件一定没有私有能力”，并建议向厂商索取文档。
  - `evidence/Q8B-installed-volume.md` 明确 OS 恢复卷未封印、缓存无同版已安装系统卷，`os_systemos_verified:true` 仅指卷内容与签名头/BuildManifest 一致，不是整机或启动认证。
  - `STATUS.md` 的 P0 待办仍保留“核实受信任 nonce 操作”“取得已安装系统卷”“确定受信启动路径”“验证 ignition_blob 返回与 launchd main”四项未勾选。
- **受保护行为未触碰**：`patches/xnu/**`、`ci/Q8BSoftwareAES.cpp`、`scripts/q8b_aes.py::prepare` 的固定摘要与仅接受 selector 0 的检查（`PREPARED`/`BAD_KAT`/`HEADER` 常量与 `selector == 0U` 替换逻辑保持原样）、AMFI、Image4、CSR（`lp-sip1=0`）、签名、指针认证、TrustCache 均未修改或放宽。`q8b_aes.py` 仅新增 `prepare_variants` 辅助函数；`q8b_aes_link.py` 仅把两个变体的中间文件分开保存并分别设置 `XNU_EXTRA_LD_ARCHIVES`，不改变编译选项、审计条件或固定摘要。

## 3. 发现与建议（非阻塞）

1. **独立审查缺失**：原独立子 Agent 因平台错误中止，未完成独立复核。建议后续由另一会话/人员复跑本记录第 2 节命令并对 `evidence/Q8B-runtime-services.md` 的厂商文档引用做抽样核对。
2. **APFS 新校验的适用范围**：`apfs_seal.py` 的 `btree_root()` 只校验根节点与 `btree_info`，不遍历全树；其假设（物理寻址 B 树根、subtype 15/16/31、`node_size==4096`）来自本 profile 三卷实测与 Apple File System Reference，若未来用于其他布局/块大小镜像，需先扩展参数化并用真实镜像复核。当前三卷全部通过，旧字段零变化。
3. **非契约性细节**：`image4_nonce_contract.py` 中 `PINS`、`ENTRIES` 等常量为固定 26C5035r 值，仅对该内核缓存有效；这是有意的 fail-closed 设计。
4. **文档时效**：`README.md`、`STATUS.md`、`porting.toml`、`evidence/Q8B-kernel-handoff.md` 已在后续文档提交中更新（不属于本审查对象代码）。`SHA256SUMS` 对该四个文档的摘要需在文档提交时同步重算。

## 4. 结论

**有条件通过**：三个代码/证据提交范围清晰、测试通过、旧报告字段无回归、受保护认证机制未被触碰、结论边界表述准确。唯一未满足项是“独立第三方审查”——因审查子 Agent 平台错误中止，本记录为主 Agent 自查；未发现需要阻止提交或回退的缺陷。建议在后续会话中安排独立复核（重点：`apfs_seal.py` 新校验的误伤面、`image4_nonce_contract.py` 的地址/指令断言抽样、运行时服务调研的引用抽查）。

回退风险：低。如需回退单个提交：`git revert --no-edit 0ee15f7 02349dd 2f056b3`（或仅回退 `0ee15f7` 而不影响其余功能，但宿主 CI 会重新失败）；回退后需同步重算 `SHA256SUMS`。
