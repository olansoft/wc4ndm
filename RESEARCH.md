# 加解密与密钥管理研究笔记

本文汇总电脑端小而美 4 备份文件的 `RMFH`/`RMFT` 封装格式、Android 端 `libaff_biz.so` 的密钥管理与轮换机制、Frida 捕获原理，以及在真实备份样本上的验证结果。

> 样本说明：文中的真实备份统计与偏移均基于脱敏后的本地样本与 `Android 小而美 8.0.81（3220，arm64）+ Tinker patch-3aeb5517`（`libaff_biz.so` SHA-256 为 `7020a5da2b515ce440636e0cc35cd367b56c6e6e0aa00ee87e1aa52f633e0387`）。

## 1. `RMFH`/`RMFT` 容器格式

每个加密文件长度至少为 256 字节，由 128 字节头部、密文负载和 128 字节尾部组成，使用 AES-GCM（无 AAD）加密。

| 区域 | 偏移与长度 | 内容 / 含义 |
| --- | --- | --- |
| `hdr[0:8]` | 偏移 `0`，8 字节 | 固定魔数 `52 4d 46 48 cc 9d 3d 60`（`RMFH` + `\xcc\x9d\x3d\x60`），硬编码于 `.rodata` `0x96c19e` |
| `hdr[8:10]` | 偏移 `8`，2 字节 | 小端 `uint16` `version`（当前支持 `1` 或 `2`，`>= 3` 报错） |
| `hdr[10]` | 偏移 `10`，1 字节 | `enc_algo_`（`0` 不加密，`1` GCM v1，`2` GCM v2） |
| `hdr[11:19]` | 偏移 `11`，8 字节 | 小端 `uint64` `key_id`（读取时传给密钥获取回调） |
| `hdr[19:31]` | 偏移 `19`，12 字节 | AES-GCM nonce/IV |
| `hdr[31]` | 偏移 `31`，1 字节 | 标志位（已检查样本均为 `0`） |
| `hdr[32:128]` | 偏移 `32`，96 字节 | 已检查样本均为全 `0` |
| 密文 | `[128:-128]` | 实际加密负载 |
| `ftr[0:8]` | 尾偏移 `0`，8 字节 | 固定魔数 `52 4d 46 54 a7 26 b7 33`（`RMFT` + `\xa7\x26\xb7\x33`），硬编码于 `.rodata` `0x96c1a6` |
| `ftr[8:10]` | 尾偏移 `8`，2 字节 | 小端 `uint16` 尾部版本（当前为 `1`） |
| `ftr[10:26]` | 尾偏移 `10`，16 字节 | AES-GCM tag |
| `ftr[26:128]` | 尾偏移 `26`，102 字节 | 已检查样本均为全 `0` |

补充细节：

- `libaff_biz.so` 在 `0x1c3477c` 与 `0x1c372cc` 两处初始化逻辑中已同时支持 `AES-128-GCM`（16 字节密钥）、`AES-192-GCM`（24 字节密钥）与 `AES-256-GCM`（32 字节密钥，对应 `DebugEncrypt256`）。
- 样本中 `hdr[8:11]` 为 `02 00 02` 的 `key_id = 0x64` 已在真机实测确认使用 **32 字节密钥（`AES-256-GCM`）**，`version = 2`、`enc_algo_ = 2`（`GCMEncrypterV2`），且已通过 GCM 校验。
- [cli.py](src/wc4_backup_decrypt/cli.py) 已支持 16 / 24 / 32 字节密钥（`AES-128/192/256-GCM`），并通过 `--key-map` 读取 JSONL 映射表按 `hdr[11:19]` 自动选密；已对包含全部 40 组 `key_id`（含 `0x64` AES-256-GCM）的 28,916 个 `RMFH` 文件完成全量 GCM 校验并 100% 通过。

## 2. `RoamKeyManager` 密钥管理与轮换机制

来自 `libaff_biz.so` 中 `roam_key_manager.cpp`（`0x1c48bb0`–`0x1c49570`）的静态分析：

### 2.1 独立密钥，而非主密钥派生

- 不同 `key_id` 对应**彼此独立的随机对称密钥**，由服务端接口生成并下发，不是从单一主密钥离线派生。
- 本地对比两把已捕获密钥（分别匹配 `key_id = 0x5e` 与 `0x65`）：长度均为 16 字节，汉明距离 `60/128` bit、`0/16` 字节相等，排除简单偏移/掩码关系。

### 2.2 轮换阈值（`0x1c48c0c`–`0x1c48c34`）

同时满足以下任一条件，或本地缺少 `last_enc_id.dat` 时，客户端触发轮换：

- **有效期上限**：`0x9a7ec7ff + 1 = 2,592,000,000` ms = **30 天**（`now - create_time > 0x9a7ec7ff`）。
- **加密体积上限**：`0x40000000 = 1,073,741,824` B = **1 GiB**（`encrypted_size > 1 GiB`）。

### 2.3 相关接口与本地缓存

- **创建新密钥**：`CreateRoamFileEncKeyCrossPlatform` → `/cgi-bin/micromsg-bin/chatrecordenckeygen`（返回新 `key_id`、`create_time` 与密钥）。创建成功后写入内存缓存表（`[x20 + 0x60]`），并将当前活跃密钥序列写入本地 `last_enc_id.dat`（`0x1c49110`–`0x1c49150`）。
- **获取历史密钥**：`GetDecKey`（`0x1c493d4`）先查内存表（`[x20 + 0x68]`）；未命中时调用 `GetRoamFileEncKeyCrossPlatform` → `/cgi-bin/micromsg-bin/chatrecordenckeysget`（请求携带 `enc_ids` 列表），返回后通过 `0x1c49358` 插入内存表。
- **备份文件加密长度检查**：读取 `last_enc_id.dat` 时会根据 `DebugEncrypt256` 相关标志位校验缓存密钥长度为 16 或 32 字节（日志 `refresh cache key to 16` / `refresh cache key to 32`）。

### 2.4 `libaff_biz.so` 关键偏移

| 偏移项 | `8.0.81 + tinker 3aeb5517` | `tinker 5065f051` | 说明 |
| --- | --- | --- | --- |
| SHA-256 | `7020a5da...f633e0387` | `2bd319a8...98ebc7339` | 库校验和（完整值见 [wechat4_key_hook.js](src/wc4_backup_decrypt/wechat4_key_hook.js)） |
| `RMFH` / `RMFT` 魔数 | `0x96c19e` / `0x96c1a6` | `0x96e78e` / `0x96e796` | `.rodata` 中 8 字节魔数 |
| `EVP_aes_128_gcm` 调用点 | `0x1c3477c` / `0x1c372cc` | `0x1c3cf14` / `0x1c3fa70` | 旁含 192/256 分支 |
| `RMFH` / `RMFT` 解析入口 | `0x1c36c00`–`0x1c37350` | `0x1c3f56c`（`RMFH`）/ `0x1c3f604`（`RMFT`） | 读取 `hdr[11:19]` 作为 `key_id` |
| `RoamKeyManager::GetEncKey` | `0x1c48bb0` | `0x1c5133c` | 含 30 天与 1 GiB 轮换检查；`args[0]` 为 `{uint64 key_id, std::string key}` |
| `insert_key` 辅助函数 | `0x1c49358` | `0x1c51ae4` | `(map*, const uint64* key_id, const std::string* key)` |
| `RoamKeyManager::GetDecKey` | `0x1c493d4` | `0x1c51b60` | `(std::string* out, this, uint64 key_id)`；未命中走 `chatrecordenckeysget` |
| `chatrecordenckeysget` CGI | `0x1c494f4` | `0x1c51c80` | 按 `enc_ids` 拉取历史密钥 |
| `/last_enc_id.dat` / `/roam_backupper.db` | `0x1c52924` / `0x1c52a98` | `0x1c5b0b8` / `0x1c5b22c` | 路径引用 |

另外，`8.0.81 + tinker 3aeb5517` 的 `RMFT` 尾部写入逻辑位于 `0x1c34600`–`0x1c34688`（`patch-5065f051` 的完整偏移尚未单独反汇编）。

用于真机测试 `(key_id, key)` 映射的实验探针见 [tools/wechat4_keyid_probe.js](tools/wechat4_keyid_probe.js) 与 [tools/probe_key_ids.py](tools/probe_key_ids.py)。

## 3. 备份元数据文件与实测现象

### 3.1 元数据文件分类

- **未加密（明文 protobuf）**：`detail.dat`、`pkg_info.dat`，以及设备哈希目录下的 `alt_name.dat`。
- **加密（`RMFH`）**：
  - `pkg.attr`：2 字节 protobuf（测试样本解密为 `08 02`）；
  - `phoneid.dat`：16 字符 ASCII 设备标识；
  - `backup_time.dat`、`phone_history.dat`、`tar_index.dat`：会话时间戳/设备记录与媒体 `.tar.enc` 索引 protobuf；
  - `Index/time.dat`、`Index/wholetime.dat`：纯 ASCII 毫秒时间戳；
  - 设备哈希目录 `backup.attr`：258 字节 `RMFH` 文件（样本中为更早创建的 `key_id = 0x2c`）。
- 已解密的元数据文件中均未发现 `key_id` 或密钥列表。

### 3.2 真实长期增量备份样本验证（28,875 个 `RMFH` 文件）

使用仅匹配 `key_id = 0x5e` 的密钥运行 `wc4-backup decrypt --check-key`（`ok=3,978, fail=24,897`），全部失败原因均为 GCM 校验失败：

- **`hdr[4:12]` 与校验结果 100% 一一对应**：共有 40 组不同 `hdr[4:12]`（`key_id` 分布在 `0x40`–`0x65`、`0x7e`、`0x80`），0 组混杂；`0x5e` 组 `3,978/3,978` 全部通过，其余 39 组 `0/24,897` 全部失败。
- **与文件磁盘 `mtime` 严格分段**：101 个小时段中 0 个混杂。
  - `0x40`–`0x55`（22 组，16 分钟集中写入，每组约 `835 MiB`–`2.24 GiB`）和 `0x57`–`0x5c`（6 组，6 分钟集中写入，约 `570 MiB`–`1.87 GiB`）符合 1 GiB 轮换阈值。
  - `0x5f`–`0x62`（4 组，11 分钟集中写入，共 5,609 个文件，`877 MiB`–`1.14 GiB`）同样符合 1 GiB 轮换阈值，但插在 `0x5e`（持续 `2026-10-07` 至 `2026-11-05`）的时间窗中间。
  - `0x56`（665 MiB，跨 27.4 天）与 `0x5d`（591 MiB，跨 29.96 天）符合 30 天有效期轮换。
  - `0x64`（`2026-11-15` 至 `2026-12-07`）的 `hdr[8:11]` 为 `02 00 02`，其余 39 组均为 `01 00 01`。
  - `0x80`（`2026-12-22 03:23`–`03:45`）先于 `0x7e`（`03:46`–`13:52`，含最新刷新的根目录元数据）出现。
- **会话与元数据一致性**：
  - `ChatPackage/<ts>-<ts>` 与同时间戳 `Index/<ts>-<ts>` 结果 `4,624/4,624` 完全一致。
  - `Index/time.dat`、`Index/wholetime.dat` 以及根目录 `backup_time.dat`、`phone_history.dat`、`phoneid.dat`、`tar_index.dat` 会在后续增量备份时被重写，使用最新 `key_id`；`pkg.attr` 保持初次创建时的 `key_id`（样本为 `0x40`）。
- **另一把本地密钥交叉验证**：匹配 `0x65`（同一备份目录中的 501 个文件，以及另一个新建测试备份的全部 12 个文件）。

## 4. Hook 与密钥捕获原理（现有实现）

Android 端可能同时加载系统自带和应用内置的 `libcrypto.so`。为避免硬编码加密库内部偏移，当前实现通过 `libaff_biz.so` 的 GOT 定位运行时实际绑定的函数：

1. **构建识别与地址解析**：[wechat4_key_hook.js](src/wc4_backup_decrypt/wechat4_key_hook.js) 确认目标为 arm64 且已加载 `libaff_biz.so` 后，依次比对 `BUILDS` 表中各构建在 `plt` 偏移处的 16 字节签名；命中后读取对应构建的 `cipher128`、`encrypt`、`decrypt` 三个 GOT 偏移，并校验解析出的函数属于路径包含 `/com.tencent.mm-` 的 `libcrypto.so`。新构建的偏移与签名由 [hook.py](src/wc4_backup_decrypt/hook.py) 自动从 ELF 动态段（`DT_JMPREL`、`DT_PLTRELSZ`、`DT_STRTAB`、`DT_SYMTAB`）和 `adrp/ldr/add/br` PLT 桩生成。
2. **上下文关联与候选采集**：脚本调用 `EVP_aes_128_gcm()` 获取算法指针，挂钩 `EVP_EncryptInit_ex` 与 `EVP_DecryptInit_ex`，以 `EVP_CIPHER_CTX` 指针跟踪使用 AES-128-GCM 的上下文（改用其他算法时移除）；读取非空 16 字节候选密钥并去重后发往宿主机。
3. **本地 GCM 校验**：[key.py](src/wc4_backup_decrypt/key.py) 在内存中用本地 `RMFH`/`RMFT` 文件校验候选密钥，首个通过至少一个文件认证的密钥以权限 `600` 写入输出文件。

> 局限：当前 [wechat4_key_hook.js](src/wc4_backup_decrypt/wechat4_key_hook.js) 只捕获 16 字节 AES-128-GCM 候选密钥且未关联 `key_id`，[key.py](src/wc4_backup_decrypt/key.py) 在命中首个样本后即退出，无法一次收集多把历史密钥。

### 4.1 实验探针真机验证（`tinker 5065f051` / `patch-9a569acf`）

- 直接对 `GetDecKey`（`0x1c51b60`）挂载 `onLeave` 跳板在 Frida 17.5.2（Android 17、PAC 启用）下会触发 `frida-agent-64.so + 0xed9744` 的 `SIGSEGV`（`backup-iam` 线程崩溃，且 `0x63` 曾读到异常 `len=64`）。
- 改为 [tools/wechat4_keyid_probe.js](tools/wechat4_keyid_probe.js) 的默认 `after-call` 模式（在 `0x1c3fe68` 与 `0x1c3d5ac` 仅用 `onEnter` 单点读取返回结果，避开 `onLeave` 跳板）后运行稳定无崩溃：
  - 在小备份 `files/19` 上捕获到 `0x2c`（`backup.attr`）、`0x65`（原有文件，`MATCH`）与 `0x7e`（当前活跃加密密钥，与 `files/11` 共用）；
  - 在大备份 `files/11`（当前共 40 个 `key_id`、`28,910` 个 `RMFH` 文件）上单次捕获 **31 组唯一 `(key_id, key)`**：`files/11` 内命中 **30/40 个 `key_id`**（`22,006/28,910` 个文件，`76.1%`），全部 `MATCH`，另含设备级 `0x2c`；
  - `0x63` 恢复为正常 16 字节密钥（`MATCH`）；`0x64` 确认为 **32 字节密钥（`AES-256-GCM`、`MATCH`）**，因此只跟踪 `EVP_aes_128_gcm` 的 `EVP_decrypt` 交叉校验不会打印 `0x64`。
  - 随后补齐其余 10 个 `key_id`（`0x50`–`0x55`、`0x5c`、`0x5f`–`0x61`），使用 `wc4-backup decrypt --key-map --check-key` 对 `files/11` 全量 **28,916 / 28,916** 个 `RMFH` 文件（40 组 `key_id`，含 `0x64` AES-256-GCM）完成校验，**`ok=28916, fail=0`**。
  - 注意：运行时日志显示的库路径为 `patch-9a569acf`，但签名桩及上述偏移与 `patch-5065f051` 完全一致。

## 5. 待验证问题

- `roam_backupper.db` 表结构与上层 Java/Kotlin 代码是否还另有历史密钥缓存（C++ `GetDecKey` 未命中内存表时直接走 `chatrecordenckeysget`）。
- 并发任务或服务端分配逻辑为何导致 `0x5e` 之后穿插 `0x5f`–`0x62`，以及 `0x80` 先于 `0x7e` 出现。
- `hdr[8:11] = 02 00 02`（`0x64`，`AES-256-GCM`）此前何时开启、为何后续 `0x65`/`0x7e`/`0x80` 又切回 `01 00 01`（`AES-128-GCM`）。
- 备份到 U 盘等移动存储设备时 `key_id` 与服务端接口是否不同。

## 参考文献

- [《解开Windows微信4.0版本的手机聊天记录备份文件》](https://www.52pojie.cn/thread-2068774-1-1.html)
