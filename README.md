# 小而美 4 备份解密

离线提取密钥、解密并导出电脑端小而美 4 新版「备份与恢复」生成的备份文件。

## 命令一览

在项目根目录运行 `uv run wc4-backup --help` 查看全部子命令；在其他目录运行时加上 `--project <path/to/repo>`。

| 命令                 | 作用                                                       | 额外依赖                                           |
| -------------------- | ---------------------------------------------------------- | -------------------------------------------------- |
| `wc4-backup key`     | 通过 Frida 从运行中的 Android 小而美捕获并校验备份密钥     | 可选依赖 `key`（Frida）、USB 连接与 `frida-server` |
| `wc4-backup hook`    | 解析 `libaff_biz.so` 的 ELF 导入信息，输出或写入 hook 偏移 | 仅 `--from-device` 需要 `adb` 与 root（`su`）      |
| `wc4-backup decrypt` | 校验并解密单个备份目录（或用 `--check-key` 仅验密）        | 无（核心依赖 `cryptography`、`tqdm`）              |
| `wc4-backup export`  | 将已解密的 `ChatPackage` 导出为 HTML 与 JSONL              | 无（仅标准库）                                     |

## 运行环境

- **小而美**：解密与导出支持电脑版 4.0 及以上版本的备份；密钥提取目前仅支持 Android 端（arm64），已验证构建见下文。
- **Python**：3.10 及以上版本，推荐使用 `uv` 自动管理环境并安装核心依赖 `cryptography>=42` 与 `tqdm>=4.66`。
- **Frida**（仅 `wc4-backup key`）：声明为可选依赖 `key`（`frida>=17.5.2`），通过 `uv run --extra key` 安装。设备端需以 root 运行与客户端**完全同版本**的 `frida-server`。在 Android 17 等新系统上，若 `frida-server` 日志出现 `Unable to save SELinux policy to the kernel`、注入报错 `agent connection closed unexpectedly`，先执行 `adb shell su -c 'setenforce 0'`。
- **adb 与 root**（仅 `wc4-backup hook --from-device`）：用于读取运行中小而美进程的 `/proc/<pid>/maps` 并拉取实际加载的 `libaff_biz.so`。分析本地 `.so` 文件不需要 adb 或 root。

## 备份目录结构

电脑端每次「备份到电脑」会生成一个以纯数字命名的独立目录：

```text
xwechat_backup/wxid_<账号>/<设备哈希>/files/<备份编号>/   <- 单个备份
    pkg.attr、pkg_info.dat、backup_time.dat、detail.dat ...
    <账号哈希>/ChatPackage/...、Index/...、Media/...
```

`key`、`decrypt`、`export` 只接受纯数字命名的 `<备份编号>` 级目录（下文写作 `<path/to/backup_no>`），传入上级目录或非数字目录名会直接报错。

除 `decrypt --check-key` 外，`key`、`decrypt`、`export` 都必须通过 `-o` / `--output` 显式指定输出路径：

- `key` 的 `-o` 指定待创建的密钥文件路径（必须尚未存在，且父目录须已存在）。
- `decrypt` 和 `export` 的 `-o` 指定待创建的 `<备份编号>` 级输出目录（必须尚未存在，且父目录须已存在）。

## 密钥提取

### 适用范围

电脑端不保存备份解密密钥，必须在手机执行备份或恢复时从运行进程中动态捕获。

**同一个长期增量备份目录中会包含多把独立密钥。** 小而美 4 按「30 天或 1 GiB」的阈值轮换密钥，并在 `RMFH` 头部的 `hdr[11:19]` 记录 64 位 `key_id`；当前 `wc4-backup key` 每次仅捕获并保存一把 16 字节 AES-128-GCM 密钥，只能解密对应 `key_id` 的文件（完整结论见 [RESEARCH.md](RESEARCH.md)）。此外，备份到 U 盘等移动存储设备所用的密钥与电脑备份不同，本工具目前仅面向电脑备份。

### 已验证构建

| `libaff_biz.so` SHA-256                                            | 客户端构建                                                           |
| ------------------------------------------------------------------ | -------------------------------------------------------------------- |
| `6cbe9c6f29c0a1ccf9075dd7824d495c5b7fbc02cf90b796718a89fad051260b` | Android 小而美 8.0.79（3183，arm64）                                 |
| `0d52011e17e606bac830a10dc660d12d9fba34a11f176c50d7fe0ae9981097f9` | Android 小而美 8.0.81（3220，arm64），APK 内置库                     |
| `7020a5da2b515ce440636e0cc35cd367b56c6e6e0aa00ee87e1aa52f633e0387` | Android 小而美 8.0.81（3220，arm64）+ Tinker 热更新 `patch-3aeb5517` |

### 适配新版本或热更新

即使 APK 版本号不变，小而美也可能通过 Tinker 热更新加载 `/data/data/com.tencent.mm/tinker/<patch>/...` 下的 `libaff_biz.so`，与 APK 内置库不同。

遇到未收录的构建时，`wc4-backup hook` 可直接解析 ELF64 AArch64 动态段（`DT_JMPREL`、`DT_PLTRELSZ`、`DT_STRTAB`、`DT_SYMTAB`）得到三个 `EVP_*` 导入的 GOT 槽，并解码 `adrp/ldr/add/br` PLT 桩生成签名：

- `--from-device`：通过 `adb`（需 root）定位小而美实际加载的 `libaff_biz.so`，拉取到 `samples/libaff_biz_<名称>.so`（非 Tinker 路径保存为 `samples/libaff_biz_apk.so`）；多台设备时用 `--serial <序列号>` 指定，多个小而美进程时可用 `--pid <PID>` 指定目标进程。
- `--write`：按 SHA-256 去重后，将该构建追加到 [wechat4_key_hook.js](src/wc4_backup_decrypt/wechat4_key_hook.js) 的 `BUILDS` 表。
- `--version`：指定写入 `BUILDS` 的版本标签（默认使用库文件名主干）。
- `--json`：以 JSON 格式输出分析结果。

```sh
# 手机已 root 且小而美正在运行：拉取实际加载的库、分析并注册
uv run wc4-backup hook --from-device --write --version "8.0.82 (tinker xxxx)"

# 指定进程（例如小而美的辅助进程）
uv run wc4-backup hook --from-device --pid 12345 --write

# 分析本地已有的 .so 文件
uv run wc4-backup hook <path/to/libaff_biz.so> --json
```

只有当 `.rela.plt` 中缺少上述三个导入，或 PLT 桩不再是 `adrp/ldr/add/br` 序列时，才需要人工逆向。

### 捕获密钥

通过 USB 连接手机，确认小而美已启动且同版本 `frida-server` 正在以 root 运行，然后执行：

```sh
uv run --extra key wc4-backup key <path/to/backup_no> \
  -o <path/to/wechat-backup.key>
```

- 终端提示「观察器已就绪」后，在手机上发起「备份到电脑」。
- 候选密钥只在内存中与本地 `RMFH`/`RMFT` 文件（按体积从小到大排序）做 GCM 校验。首个通过至少一个文件认证的密钥会以权限 `600` 写入 16 字节原始二进制文件，随后程序退出。
- `-o` / `--output` 为必选参数，指定文件必须不存在且父目录已存在；存在多个关联进程时可用 `--pid` 显式指定小而美主进程 PID。
- 退出码：`0` 表示已捕获并保存；`1` 表示未捕获到有效密钥（例如按 `Ctrl+C` 中断）；`2` 表示参数、设备或脚本错误。

## 解密备份

### 使用方法

```sh
# 单密钥备份
uv run wc4-backup decrypt <path/to/backup_no> \
  --key-file <path/to/wechat-backup.key> \
  -o <path/to/decrypt_backup_no> \
  --extract-media

# 多 key_id 备份（使用 probe_key_ids.py 生成的 JSONL 映射表）
uv run wc4-backup decrypt <path/to/backup_no> \
  --key-map <path/to/probe_keys.jsonl> \
  -o <path/to/decrypt_backup_no> \
  --extract-media
```

- 除 `--check-key` 外，`-o` / `--output` 为必选参数，输出目录必须不存在且父目录已存在。
- `--key-file` 支持 16 / 24 / 32 字节原始二进制密钥，或 32 / 48 / 64 位十六进制文本（允许带 `0x`/`0X` 前缀、空格、冒号或连字符），分别对应 AES-128/192/256-GCM。
- `--key-map` 读取包含 `key_id` 与 `key_hex` 的 JSONL 文件（可直接传入 `tools/probe_key_ids.py` 的输出），按每个文件 `RMFH` 头的 `hdr[11:19]` 自动选密；与 `--key-file` 互斥，且在开始解密前会预检是否缺少任何 `key_id`。
- 省略 `--key-file` 和 `--key-map` 时，程序会隐藏回显并提示交互输入十六进制密钥。
- 查看完整参数运行 `uv run wc4-backup decrypt --help`。

若只想验证密钥是否匹配某个备份，加上 `--check-key`（此时可省略 `-o`）：程序对备份内全部 `RMFH` 文件执行 GCM 认证，不创建输出目录、不写入任何文件。校验过程中通过 `tqdm` 进度条与 `logging` 输出进度（`ok`/`fail` 计数）、失败警告（终端最多逐条打印前 10 个）、按 `key_id` 的汇总及结果摘要（全部输出到标准错误）；全部通过返回 `0`，任一失败返回 `2`。如需保存包含每个文件通过与失败明细的完整 `DEBUG` 日志，可额外传入 `--log-file <path/to/check.log>`（文件必须不存在、父目录须已存在，写入权限为 `600`）。

```sh
uv run wc4-backup decrypt <path/to/backup_no> \
  --key-map <path/to/probe_keys.jsonl> --check-key

# 同时保存完整校验日志到文件
uv run wc4-backup decrypt <path/to/backup_no> \
  --key-map <path/to/probe_keys.jsonl> --check-key \
  --log-file <path/to/check.log>
```

### 解密规则与安全保护

1. **输出目录检查**：输出目录必须不存在、父目录必须已存在，且不能与备份目录相同或互相嵌套。
2. **文件筛选与层级保持**：仅处理非符号链接且前 4 字节为 `RMFH` 的普通文件，并保留原始相对目录结构；目录中没有 `RMFH` 文件时报错退出。
3. **输出命名规则**：
   - 以 `.tar.enc` 结尾的文件去掉 `.enc`，保存为 `.tar`；
   - 直接位于 `ChatPackage/` 或 `Index/` 目录下的文件追加 `.pb`；
   - 其余文件追加 `.dec`。
4. **媒体解包（`--extract-media`）**：写入 `.tar` 后，仅解包普通文件与目录到同名目录（去掉 `.tar` 后缀）。检测到 NUL 字节、绝对路径、`.`/`..` 穿越、符号链接、特殊文件或越界路径时立即中止。
5. **内存校验与失败回滚**：每个文件在内存中完成解密与 GCM 校验后再写入磁盘。解密、写入或解包任一步失败，程序都会中止并删除本次创建的整个输出目录。

## 导出聊天记录

### 使用方法

```sh
uv run wc4-backup export <path/to/decrypt_backup_no> \
  -o <path/to/export_backup_no>
```

这里的输入 `<path/to/decrypt_backup_no>` 为已解密的备份目录；`-o` / `--output` 为必选参数。

### 输出文件与权限

程序会扫描输入目录下直接位于 `ChatPackage/` 中的非符号链接普通文件。输出目录必须不存在、父目录必须已存在，且不能与输入目录相同或互相嵌套；导出中途出错时，程序会删除已创建的输出目录并返回非零退出码。

生成的目录权限为 `700`，以下文件权限均为 `600`：

- `messages.html`：独立 HTML 页面，可直接用浏览器打开。时间按 UTC 显示，正文经过 HTML 转义；富媒体消息保留原始 XML 或引用。若字段 4 不是有效 UTF-8，页面会显示占位提示并指向 JSONL。
- `messages.jsonl`：每行一条消息，包含 `source`、`record_index`、`type`、`field_2`、`field_3`、`content`、`timestamp_ms`（十进制字符串或 `null`）、`time_utc`（UTC ISO-8601，精确到毫秒）、`fields`（全部原始 protobuf 字段：整数记为 `{"uint64": "<十进制字符串>"}`，字节记为 `{"base64": "<Base64>"}`）以及 `raw_message_base64`。
- `envelopes.jsonl`：每行一个 `ChatPackage` 文件，记录 `source`、`record_count`、`other_top_fields` 和 `other_group_fields`。

## 技术研究

`RMFH`/`RMFT` 完整头尾字段、`RoamKeyManager` 密钥轮换机制（30 天 / 1 GiB）、真实备份统计以及 Frida Hook 原理已迁移至 [RESEARCH.md](RESEARCH.md)。

## 参考文献

- [《解开Windows微信4.0版本的手机聊天记录备份文件》](https://www.52pojie.cn/thread-2068774-1-1.html)
