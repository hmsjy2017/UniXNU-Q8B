# Q8B 系统卷封印与签名根只读核验（提交 02349dd）

2026-12-29 · 主机离线、只读检查。工作树 `D:\GitHub\UniXNU-Q8B-kernel`；本记录所述改动基于 `2f056b372933c3f863cfea5241438cb0972f57db`，随后以提交 `02349dd` 入库。本记录**不修改任何镜像、不挂载、不刷写**，只对本地已缓存的逻辑镜像重新计算摘要并解析 APFS 元数据；不涉及设备上的防回滚状态，也不执行 Image4 启动策略。

## 1. 改了什么

仅改动 `scripts/apfs_seal.py` 与 `tests/test_apfs_seal.py`（增量，未删除或放宽任何既有校验，CLI 与 `volume_policies.py` 的 JSON 字段全部保留）。`scripts/volume_policies.py` 与 `tests/test_volume_policies.py` 复核后未改：对照固定提交 `974f043` 的 VerifiedRoot `check_header`（`out/references/VerifiedRoot`，`git show HEAD:src/verified_root.c`），`verify_header` 已覆盖 544 字节头几何、代数、`VROOTKEY` 格式与固定公钥摘要、头部 SHA-256 和 RSA-3072 PKCS#1 v1.5 签名、卷 UUID 与镜像摘要，未发现既不放宽外部行为又有必要的改动点，保持原样并通过原有测试。

### scripts/apfs_seal.py

- **`omap()` 的 `resolve()`**（[scripts/apfs_seal.py:58](D:/GitHub/UniXNU-Q8B-kernel/scripts/apfs_seal.py#L58)）：沿 OMAP 分支下降时记录已访问物理块，拒绝环与超过 12 层的路径（`cyclic or excessive OMAP path`），不再依赖 `level` 递减自行终止；单节点读取逻辑不变，已有的 `invalid OMAP node`、排序和偏移检查未放宽。
- **新增 `btree_root()`**（[scripts/apfs_seal.py:113](D:/GitHub/UniXNU-Q8B-kernel/scripts/apfs_seal.py#L113)）：按本 profile 的实际布局校验由 APSB 直接以**物理块号**指定的 B 树根节点（`extentref=subtype 15`、`snapmeta=subtype 16`、`fext=subtype 31`）：对象类型 `0x40000002`、object id 等于物理块号、xid 不超过所选事务、校验和、subtype 必须匹配；节点标志必须含 ROOT，level<12，TOC 长度足够且 `start+length` 不越过 `btree_info`（根节点尾部 40 字节）；`btree_info` 的 `node_size == 4096`、`node_count` 在镜像块数内且非零、叶子节点 `key_count == count`、分支节点 `key_count >= count`、固定/非固定 KV 的大小字段与节点标志一致、最长键/值不超过块大小。只校验根节点与 `btree_info`，**不遍历整棵树**。
- **`check_apfs()` 新增的只读事实字段**（[scripts/apfs_seal.py:141](D:/GitHub/UniXNU-Q8B-kernel/scripts/apfs_seal.py#L141)）：原有字段 `volume_uuid`、`transaction`、`file_extents_checked`、`sealed_flag`、`integrity_oid`、`file_extent_tree_oid`、`metadata_nodes`、`leaf_records`、`root_sha256`、`metadata_tree_verified`、`reason` 的名称、含义与取值逻辑不变。新增：
  - `volume_role`（APSB 偏移 964 的 `role`，0 = NONE/USER，1 = SYSTEM，仅接受这两个值且保留字段 966 必须为 0）、`volume_name`（偏移 704 的 256 字节名，取到首个 NUL）、`volume_group_id`（偏移 1008 的 16 字节十六进制）、`num_snapshots`（偏移 216）、`snapshot_meta_ext_oid`（偏移 1000）；
  - `extentref_tree_oid`（偏移 144）、`snapshot_meta_tree_oid`（偏移 152）、`extentref_tree`、`snapshot_metadata_tree`；封印卷另报 `file_extent_tree`；
  - 每个树摘要为 `{oid, subtype, level, key_count, node_count}`（来自各 B 树根节点的 `btree_info`）。
- **新增的一致性校验**：
  - 两个树类型字段（偏移 120/124）必须为本 profile 的 `0x40000002`；`extentref_tree_oid` 与 `snapshot_meta_tree_oid` 必须非零（未封印卷也不允许缺）；`snapshot_metadata_tree.key_count == num_snapshots`（含超大值，如 `1<<63`）；
  - 对 `role` 之外的新增偏移字段仅做类型/范围校验，不推断"已安装"；
  - 封印卷（`incompat` 位 `0x20` 置位）必须有非零 `integrity_oid` 与 `file_extent_tree_oid`，`fext_tree_type`（偏移 1040，小端 u32）必须为 `0x40000002`；随后仍按原路径做 `integrity_meta`（type 30，版本 2/flag 0/hash type 1/offset 128）检查、`meta[128:160] == expected`（票据根）比对及整棵哈希元数据树校验；
  - 未封印卷仍要求 `integrity_oid == file_extent_tree_oid == 0` 且普通根树叶节点无哈希标志，行为与原实现一致。
- **报告向后兼容性**：新报告与既有报告 `out/dev/20261229T054017.322114Z/apfs-seals.json` 逐键比对，三卷原有 `apfs` 字段值全部相同，只新增键；顶层键、`reference_headers`、`tickets`、`unsealed_media`、`ok/error` 语义与退出码未变（封印检查整体仍因 OS 未封印返回 1）。

### tests/test_apfs_seal.py

合成 13 块（4 KiB）夹具，新增 5 项测试（总数 4 → 9），全部使用合成数据，不读取 Apple 文件：

- `test_tree_and_signed_root`：除原有节点/记录数与纠错用例外，断言新增字段及三棵物理树摘要 `{oid, subtype, level, key_count}`。
- `test_unsealed_restore_image_is_not_a_successful_seal`：保留原断言，并断言未封印卷仍会解析并报告 `extentref_tree`/`snapshot_metadata_tree`、`reason`、`num_snapshots`、`volume_role`、`volume_name`；不出现 `root_sha256`。
- `test_fixture_geometry_is_self_consistent`：夹具的校验和/对象号自检。
- `test_missing_or_inconsistent_metadata_tree_references`：extentref 或 snapmeta 为 0、`num_snapshots` 与快照树记录数不符（含 `1<<63` 超大值）、两记录数与 APSB 一致时的正例。
- `test_volume_identity_role_and_tree_types`：拒绝 role∈{2,4,0x41,0xffff}、保留字段非零、偏移 120/124 树类型异常、fext 树类型异常/为 0；接受 role 0；卷名截断在 NUL 的正例。
- `test_physical_btree_root_damage_is_rejected`：树根对象类型/subtype/校验和错误、清 ROOT 位后重算校验和、count=0xffffffff 的 TOC、count 超出表长、offset=0xffff、length=0、level=12、`node_size != 4096`、`node_count` 为 0 或超过镜像块数、叶子关键数不符、分支关键数少于 TOC 数、固定/非固定 KV 大小字段不一致、根地址超出镜像；分支树合理时接受并报告 level/key_count/node_count。
- `test_omap_cycle_oversized_and_truncated_images`：OMAP 分支指向自身、不可能的分支层级跳转（超出深度上限）、超大 TOC count、超大 offset、镜像截掉 1 字节/1 块/仅 1 块。
- `test_damaged_object_or_mapping` 与 `test_root_component` 原样保留。

## 2. 测试命令与结果

环境：Windows，pwsh 7.7.1；`PYTHONUTF8=1`；`PYTHONPATH=out/tools`（提供 cryptography 51.0.1）。

改动前基线（本地记录）：

```powershell
cd D:\GitHub\UniXNU-Q8B-kernel
$env:PYTHONUTF8='1'; $env:PYTHONPATH=(Resolve-Path out/tools).Path
python scripts/dev.py test
# unit PASS 8.86s 97 tests -> out/dev/20261229T095433.377266Z/summary.json
```

改动后（完整命令，实际运行结果）：

```powershell
$env:PYTHONUTF8='1'; $env:PYTHONPATH=(Resolve-Path out/tools).Path
python scripts/dev.py test
# unit     PASS  19.30s 128 tests
# Report out/dev/20261229T102634.108041Z/summary.json
```

- `summary.json`：`ok: true`，`results.unit: {ok: true, exit_code: 0, tests: 128}`（sha256 `b0714c7c4f2352f5234da511b62aa2db1104026fa5e078f6ff6b487b9c8b5ace`）；`unit.log` 中 `test_apfs_seal` 9 项全部 `ok`、`test_volume_policies` 6 项全部 `ok`。
- 项数说明：本任务开工时工作树已有并行任务的未跟踪文件（`scripts/image4_nonce_contract.py`、`tests/test_image4_nonce_contract.py`、`evidence/Q8B-runtime-services.*`，之后又出现 `evidence/Q8B-nonce-contract.md`），它们也被 `unittest discover` 计入套件，因此套件总数不是单由本任务决定。本任务自身把 `tests/test_apfs_seal.py` 从 4 项增至 9 项（新增 5 项），`tests/test_volume_policies.py` 仍为 6 项；这 15 项在本次日志中全部 `ok`。这些并行文件未由本任务读取、修改或依赖。
- 单独运行本次两个测试模块：`python -m unittest tests.test_apfs_seal tests.test_volume_policies -v` → 15 项全部通过。

## 3. 真实缓存镜像只读核验

命令（`python scripts/dev.py volumes ... --seals --json`，重定向到新建目录；镜像只读打开，未写入）：

```powershell
$media = @('--os','D:\UniXNU-Q8B-kernel\ipsw\26C5035r\extracted\141-22233-021.dmg',
           '--systemos','D:\UniXNU-Q8B-kernel\ipsw\26C5035r\extracted\141-22145-021.dmg',
           '--app','D:\UniXNU-Q8B-kernel\ipsw\26C5035r\141-22106-021.dmg')
python scripts/dev.py volumes @media --seals --json > out/dev/20261229T102308.651145Z-installed-volume/apfs-seals.json
```

运行产物目录：`out/dev/20261229T102308.651145Z-installed-volume/`（`apfs-seals.json` 4,422 字节，sha256 `5f1cb23ec5f36dbe02830de632cbd64545c735d0782865d68163c4410d0e8e74`；`apfs-seals.stderr` 为空；`apfs-seals.exit` 记录 `exit=1`）。进程退出码 1 是预期的"OS 未封印"整体结论，不是解析失败：三卷均已走到完成，报告 `ok:false`、`error:"no APFS seal in selected volume: OS"`、`missing_media:[]`、`unsealed_media:["OS"]`、`os_systemos_verified:true`、`os_systemos_tables_verified:false`、`image4_policy_evaluated:false`、`boot_authenticated:false`、`handoff_written:false`。

### 3.1 镜像与整卷摘要

以下 SHA-256 为本次用 Python `hashlib.file_digest` 对整个缓存文件重新计算，与三份 VROOT01 头中声明的 `image_sha256`、BuildManifest 对应组件的逻辑卷摘要吻合；BuildManifest 的 SHA-384 在 `volumes --seals` 内复核通过（`build_manifest_sha384` 三卷均存在）。三份头的 RSA-3072/SHA-256 签名、固定公钥摘要、卷 UUID、镜像摘要、块数与代数（均为 1）由 `verify_header` 复核，`reference_headers.*.media_verified` 均为 true。`stored_table_verified` 均为 false（本次没有 SHNGROOT 组合文件输入，符合预期）。

| 卷 | 缓存路径 | 字节数 | 整文件 SHA-256 | 类型 |
| --- | --- | ---: | --- | --- |
| OS | `D:\UniXNU-Q8B-kernel\ipsw\26C5035r\extracted\141-22233-021.dmg` | 14,493,417,472 | `40d8282eb8650da9b4d7437a981764c48d47ee4bdc5b8b362248f25ecbce0e70` | 从 `141-22233-021.dmg.aea` 解出的逻辑卷 |
| SystemOS | `D:\UniXNU-Q8B-kernel\ipsw\26C5035r\extracted\141-22145-021.dmg` | 2,917,138,432 | `14330ed990fe7022114b10718f4defe3049d49b6e5d52fd3ac71a487541cd1f3` | 从 `141-22145-021.dmg.aea` 解出的逻辑卷 |
| App | `D:\UniXNU-Q8B-kernel\ipsw\26C5035r\141-22106-021.dmg` | 54,525,952 | `797bb1e07e354e80e75d3be2658d8f586b343dbdc05cb93cb880e772ab0d23d1` | 直接使用的逻辑卷 |

同目录原始压缩件也计算了 SHA-256（仅记录，未与外部发布清单交叉比对）：`141-22233-021.dmg.aea` = `b7dbb5c6c3ee18ba43fcccb2e865aee008e4388f634bcfbd611b93bf9907d434`（11,408,506,880 字节）；`141-22145-021.dmg.aea` = `00f80636bede8b709d0f6342ebefef3ec25ac43b3db03e544f4ccf692ada736d`（2,483,027,968 字节）。`evidence/restore-26C5035r.sha256` 中未检索到 `141-22*` 成员条目，故未引用它作为这些镜像的摘要来源；历史摘要可对照 `evidence/Q8B-ignition.md` "三卷回读与封印核对" 与 `out/dev/20261229T054017.322114Z/apfs-seals.json`。

### 3.2 APFS 解析结果（来自新报告 `apfs-seals.json`）

统一从块 0 `NXSB`（xid 等于容器最大事务；`nx_sb.nx_max_file_systems` 后 100 项全零，单卷）经容器 OMAP 定位 APSB，再按 APSB `omap_oid` 与 APSB 事务解析卷内对象。

| 字段 | OS（恢复介质中的"Macintosh HD"） | SystemOS（cryptex） | App（cryptex） |
| --- | --- | --- | --- |
| 签名根来源 | apticket / isys | cryptex1 / cssy | cryptex1 / casy |
| 卷 UUID | `84581E99-85BE-4957-AC53-2947E887B3E4` | `6678E466-2F88-4C56-9408-DC7361BAA0BA` | `F2AEA010-C8EB-4AF8-92A9-4B90781CD668` |
| APSB 事务 | 690 | 23 | 18 |
| `volume_role` / 卷名 | 1 / `Macintosh HD` | 0 / `FizzSeedUpdate26C5035r.arm64eSystemCryptex` | 0 / `AppCryptex` |
| `incompat` 含 `0x20`（`sealed_flag`） | **false** | true | true |
| `integrity_oid` | **0** | 1963 | 1369 |
| `file_extent_tree_oid` | **0** | 63315 | 339 |
| `num_snapshots` | **0** | 0 | 0 |
| `volume_group_id` | 全零 | 全零 | 全零 |
| `extentref_tree_oid` → 根摘要 | 161344：subtype 15，level 2，key_count 264667，node_count 3185 | 65566：subtype 15，level 1，key_count 4608，node_count 45 | 441：subtype 15，level 1，key_count 2136，node_count 24 |
| `snapshot_meta_tree_oid` → 根摘要 | 164116：subtype 16，level 0，key_count 0，node_count 1 | 65591：subtype 16，level 0，key_count 0，node_count 1 | 304：subtype 16，level 0，key_count 0，node_count 1 |
| `snapshot_meta_ext_oid` | 0 | 0 | 0 |
| `file_extent_tree_oid` → fext 根摘要 | 不适用（oid 0） | 63315：subtype 31，level 1，key_count 4609，node_count 43 | 339：subtype 31，level 1，key_count 2136，node_count 21 |
| 哈希元数据树 | 未验证（普通根树，无哈希节点） | `metadata_nodes` 7765，`leaf_records` 500175，`root_sha256` `351e76088ce59a1762e62ce90eb31b9ef835732307992f03afb23023c9a19056` | `metadata_nodes` 321，`leaf_records` 15274，`root_sha256` `aec4f9984c0b1157a293fe10de5319c5d2dbdd9172948ead72039f35eae97a7d` |
| `metadata_tree_verified` | **false**；`reason:"no seal in selected APFS superblock"` | true | true |
| `file_extents_checked` | false | false | false |

另有 `tickets`：apticket 的 `original_digests` 为 `csys, dtre, isys, krnl, trst, msys`（`issuer_signature/set_signature` 均 true）；cryptex1 为 `casy, cssy, trcs`（均 true）。OS 的 `isys` 与 `Ap,SystemVolumeCanonicalMetadata`（msys）原件关系与既有记录一致：规范元数据树哈希匹配并不等于存在 APFS 封印；本次 OS 的 APSB 没有 `SEALED_VOLUME` 位且两处封印相关 oid 皆为零，**记录为"恢复卷未封印"**。

### 3.3 其它已缓存同版卷的排查（未联网下载）

- 在 `D:\UniXNU-Q8B-kernel\ipsw`、`out/ipsw`、`out/v09/beta4/ipsw`、`out/v08`、`out/v07` 及 `D:\GitHub\UniXNU-Q8B\out\dev\p0` 等目录查找 `*.dmg`、`*.aea`、`*.raw`、`*.img`：
  - `ipsw\26C5035r\` 下只有上表三份逻辑卷及两份 `.aea`；没有另一份 OS 逻辑卷或已安装容器的 raw/稀疏镜像。
  - `out/ipsw/26C5035r/` 仅存 `141-22162-021.dmg.aea.root_hash`（`Ap,ExclaveOSVolume`）和 `141-22247-021.dmg`（`Cryptex1,RosettaVolume`）的 **229 字节 IM4P 根哈希组件**及 `.json` 元数据，没有对应的逻辑卷镜像，无法读取 APSB，故未做封印判断。
  - `out/v09/beta4/ipsw/26C5035r/141-22079-021.dmg`（385,875,995 字节）的 `.json` 标注 `RestoreRamDisk`，文件头为 `0x308417…` 而非 NXSB/APSB APFS 镜像，不是系统卷。
  - 其余为测试用 `blank-md0.img`、`syslogd*.apfs` 等合成/重打包镜像，与真实系统卷无关。
- 结论：**本机未发现任何已缓存的、同版（26C5035r）的"已安装工场系统卷"**。当前可核验的三卷是擦除/恢复安装介质中的 OS（恢复环境 Macintosh HD）及两个已签名 cryptex 卷。

## 4. 结论边界

- 本次确认的只是：三份逻辑卷整卷 SHA-256 与小米 VROOT01 签名头一致，且与 BuildManifest 的 SHA-384 一致（离线核对）；cryptex 卷 **SystemOS** 与 **App** 的 APSB 带封印标志，其完整性元数据指向的根与 **cssy / casy** 签名根一致，整棵哈希元数据树（7,765 / 321 节点）逐节点校验通过；两卷的 extentref/snapmeta/fext 根节点与 `btree_info` 通过结构校验，`num_snapshots == 0`、快照元数据树为空（`key_count 0`）。
- **OS 逻辑卷未封印**：`sealed_flag=false`、`integrity_oid=0`、`file_extent_tree_oid=0`、`num_snapshots=0`、快照元数据树空；它只是恢复/擦除镜像里的 OS，而**不是已安装的工场系统卷**。因此本记录不支持"已安装系统卷已认证"或"设备启动链已认证"的表述；`os_systemos_verified:true` 仅指卷内容匹配参考头/整卷摘要，"封印检查"整体 `ok:false`。
- 检查范围只到所选 APSB 及其列出的根节点/哈希元数据树；**没有**遍历 extentref/fext 全树、没有逐文件核对数据区段（`file_extents_checked:false`）、没有选择或验证任何快照（所有卷快照数均为 0），没有核对卷组关系（三卷 `volume_group_id` 均为全零），没有执行 Image4 策略或读取设备 NVRAM/防回滚状态（`image4_policy_evaluated/boot_authenticated/handoff_written:false`），没有挂载或启动任何卷。
- 未验证的内容不作为已认证：系统卷封印（如后续拿到带快照的已封印系统卷）、快照 superblock/卷组一致性、逐文件数据完整性、运行时 `FSIOC_KERNEL_ROOTAUTH`、硬件和启动授权均待后续。

## 5. 下一步

1. 取得同版（26C5035r）的**已安装系统卷**或其一致容器镜像（如完整 IPSW 内另一卷、或从实机只读拉取的 System 容器），对同一 `volumes --seals` 流程运行并在报告中以 `unsealed_media`/`sealed_flag` 明确区分；只有该已封印系统卷的快照 superblock 才是 `FSIOC_KERNEL_ROOTAUTH` 等路径的可比对象。
2. 若拿到已安装卷：扩展 `apfs_seal.py` 解析快照元数据记录、从选定快照 superblock 取封印根，并与 `Ap,SystemVolumeCanonicalMetadata`/SystemVolume 根哈希组件交叉比对；再考虑对 fext/extentref 的全树遍历与逐文件范围核对（仍在只读主机侧）。
3. 把 SystemOS/App 已通过的封印结论仅用于确认恢复/安装 cryptex 组件自身完整性；不要外推为 OS 系统卷或整机启动已认证。
