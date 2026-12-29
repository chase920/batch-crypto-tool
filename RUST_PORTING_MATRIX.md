# Python → Rust 行为迁移矩阵

基准分支：`python-final-backup-2026-12-14`
Rust 工作分支：`rust-tauri-rewrite-v2`

本表按 Python `tests/test_regressions.py` 的 23 个回归测试和 `core/crypto_core.py` 的核心函数建立。标记为“未实现”的功能不得在新 UI 中显示为已支持。

| Python 回归场景 | Python 核心入口/行为 | Rust 状态 |
|---|---|---|
| UOS 20 x86_64 兼容性基线 | `.github/workflows/rust-uos20-compat.yml` | 2026-12-18 CI 已通过 manylinux2014/glibc 2.17 核心构建、符号版本检查及证据制品上传（workflow run 50197404552）；仅验证 Rust 核心 ABI 基线，不代表 UOS 实机、Tauri/GTK/WebKitGTK 或 DEB 安装已通过 |
| 批量任务执行器 | `batch::run_batch` | 核心执行器已实现顺序加解密、单项失败隔离、逐项进度回调、成功/失败汇总及 AtomicBool 协作式取消；新增独立 `rust/desktop` Tauri 2 命令桥接：扫描/预览、文件与文件夹选择、待确认、启动任务、进度事件、取消、结果报告、本地 JSONL 持久化任务定义与中断任务重新执行；窗口关闭会请求任务协作式取消，并等待最多 30 秒后退出。恢复需重新输入密码，密码不落盘；恢复为整批重跑而非断点续传，已存在输出继续拒绝覆盖。新增默认解密输出路径测试。**实现已提交，Windows/Linux 桌面编译与测试尚未获得本轮 Actions 结果**；既有核心 API 测试证据见 workflow run 50197404412；已新增 `rust/src/checkpoint.rs`（`6be69a7`，已由 `1fe2e33` 导出），支持单文件级断点续传与输出 SHA-256 校验重入队，待接入 `batch.rs` 与桌面 UI |
| Tauri 2 桌面业务界面/命令桥接 | `rust/desktop` | 已新增独立桌面 crate、Tauri 2 配置/能力白名单、原生文件/目录选择器、扫描/预览、批量加解密、进度/取消/结果事件、任务 JSONL 日志、未完成任务列表与重新执行；密码不持久化。**待 Windows 2022/Ubuntu 22.04 CI 编译、单测和 UI 实机验收**；UOS GTK/WebKitGTK 及桌面启动尚未验收 |
| 文件内容探测（PDF/OLE/OOXML/ZIP/UTF-8 文本） | 新增 `content_probe::probe_content` | 已实现保守、只读的内容探测：PDF/OLE 魔数、合法 ZIP 容器与 OOXML 必需部件联合识别、UTF-8 文本候选及 Unknown；最多读取 8 KiB 前缀并按需检查 ZIP 目录，截断/损坏 ZIP 魔数返回 Unknown。扫描器将分类写入 ScanEntry.content，批量预览在用户确认后将提示复制到 BatchItem.content；测试状态以最新 Actions 为准。探测结果不代表文件安全或格式加密支持 |
| 内容签名分发（BENC1F1E/WinZip AES） | `file_dispatch::encrypt_path`, `decrypt_path`, `detect_container` | 已实现扩展名加密路由、BENC 魔数识别、ZIP 中央目录单条目 WinZip AES 方法号（AES/99）与加密标志联合识别；普通 ZIP 与仅带 ZipCrypto 加密标志的条目均不再误判为 WinZip AES；新增普通 ZIP、ZipCrypto 标志误判两项回归测试；2026-12-18 Windows/Ubuntu 完整测试通过（workflow run 50197404412）；`34b26f6` 已切换为 native-first 分发（PDF AES-256 与 `.zip` 原位 AES-256 优先；其余封装为 WinZip AES-256 `.zip`；旧 `BENC1F1E` 仅只读解密） |
| CSV/TSV AES ZIP 原始字节往返 | `encrypt_zip`, `decrypt_zip`, `zip_inner_names` | 已实现 `csv_tsv` 业务 API：同目录 `.zip`、WinZip AES-256、原始字节无损往返、保留源文件、拒绝覆盖；单测覆盖 BOM/CRLF/控制字节、错误密码和目标冲突；Python pyzipper 双向 CI 通过 |
| XLS 转 XLSX 原生密码 | `encrypt_legacy_xls_as_xlsx` | 未实现 |
| 随机密码覆盖旧值 | `app.run_task` password generation | 已实现基础模块 `rust/src/password_policy.rs`（`f8509f0`，已由 `1fe2e33` 导出，待 CI 与桌面 UI 接入） |
| PDF 加密状态识别/重复跳过 | `_encrypt_pdf_inplace`, `_is_pdf_encrypted`, `detect_file` | 新增 `pdf` 模块，使用 `pdf-encrypt 0.3.1` 的 PDF Standard Security Handler 默认 AES-256：新建 `.protected.pdf`，保留原件；解密到显式目标；解析 PDF 加密字典识别密文；加密后使用密码重新打开验证，解密后确认已移除加密字典；错误密码、损坏文件和目标冲突失败关闭。已接入 `file_dispatch` 与批量执行路径，并新增往返、错误密码、重复加密、损坏输入和分发测试；`pdf-encrypt 0.3.1` API 文档确认默认 AES-256 并提供 encrypt/decrypt 文件接口（docs.rs），但**本次新增依赖及测试尚未获得 Actions 验证**。PDF 签名/表单/特殊扩展兼容性和 Adobe/Edge/Chrome 阅读器互操作仍需真实样本验证；`12af9b1` 已新增 `stringprep 0.1.5` 实现 ISO 32000-2 R6 SASLprep 密码规范化校验（待 CI/实机验证） |
| ZIP 后缀解密还原 | `encrypt_zip`, `decrypt_zip` | 未实现 |
| 密码清单导入状态 | `detect_file`, key-list import | 已实现基础模块 `rust/src/password_policy.rs`（`f8509f0`，已由 `1fe2e33` 导出，待 CI 与桌面 UI 接入） |
| 自查表标题匹配 | `app.parse_excel` | 未实现 |
| 自查表完整路径识别 | `app.parse_excel` | 未实现 |
| 文件夹批量随机密码/坏条目继续 | `app.scan_folder`, `app.run_task` | 新增 `scan::scan_paths` 确定性递归扫描 API；新增 `batch::preview_encrypt` 扫描到批量任务预览转换：默认已识别密文跳过、未知文件进入待确认列表，只有显式确认才加入待执行队列；桌面 UI 已接入扫描/预览和待确认流程；扫描器递归识别测试既有 Windows/Ubuntu CI 通过 |
| 扫描识别已加密文件 | `detect_file`, `is_protected` | 已有只读扫描 API 识别 BENC1F1E 与本工具单条目 WinZip AES；普通 ZIP 不误判；未识别文件只标记为 NotOurContainer，不等同于确认明文 |
| ZIP 原位 AES 加密 | `encrypt_zip_inplace`, `decrypt_zip_inplace` | 已实现（`34b26f6`，`rust/src/aes_zip.rs`，待 CI 验证） |
| 7z/RAR AES ZIP 封装 | archive wrapping in `app.py` | 未实现 |
| ET 文件 AES ZIP 往返 | `encrypt_zip`, `decrypt_zip` | 未实现 |
| 多流 OLE ET 字节保真 | `_ole_collect`, `_cfb_build` | 未实现 |
| CSV 扫描解密还原 | ZIP origin metadata | 未实现 |
| 同名文件冲突保护 | `available_output_path`, safe writes | 基础文件层已实现；`34b26f6` 已在 `rust/src/safe_fs.rs` 新增 `replace_with_backup`（备份与验证失败回滚） |
| 伪 XLS/HTML/XML 转换 | `_sniff_kind`, `_text_table_sheets` | 未实现 |
| 非法字符 CSV 字节保真/gz/tar | archive conversion helpers | 未实现 |
| 无原生密码格式封装 | ZIP wrapper | 未实现 |
| CSV 精度及明文跳过 | CSV fidelity checks | 未实现 |
| GBK ZIP 文件名/tar 符号链接 | ZIP name decoding, tar conversion | GBK ZIP 文件名已实现（`34b26f6`，`encoding_rs 0.8.44`）；tar 符号链接仍未实现 |
| AES-GCM 密码日志/恢复 | journal encryption and recovery | 已新增 `rust/src/journal.rs`（`2aba391`，已由 `1fe2e33` 导出，`BCTJRNL1` AES-256-GCM + AAD + `zeroize`），待对接 Python 日志兼容解码与桌面 UI |
| 流式加密文件格式 | `encrypt_file`, `decrypt_file` | 已实现 BENC1F1E v2 流式加密、v1 GCM/v2 解密；Python ↔ Rust v1/v2 双向交叉测试通过 |

## 当前 Rust 基础能力

- 流式 SHA-256：`sha256_reader`。
- 安全新文件写入：`safe_fs::write_new_atomically`，先同目录临时写入、同步，再以 no-clobber 方式提交。
- 流式复制：`safe_fs::copy_new_atomically`。
- BENC1F1E：新加密采用与 Python 一致的 PBKDF2-HMAC-SHA256 + AES-256-CTR + HMAC-SHA256 v2；兼容读取旧 AES-256-GCM v1 和流式 v2。
- 目标已存在时拒绝覆盖；写入失败不发布半成品。
- 不主动删除源文件；源文件删除必须由上层在完整验证成功后显式决定。

## 下一阶段顺序

1. 恢复 GitHub Actions Runner 分配并完成 Windows/Linux 与 UOS glibc 2.17 验证。
2. **P0 阻断项**：建立 Tauri 2 桌面壳和命令桥接，将 `scan_paths`、`preview_encrypt`、`run_batch_with_cancel` 接入 UI，完成待确认交互、进度、取消、结果报告及任务状态管理。
3. 将扫描结果中的内容类型接入批量预览/Tauri UI；继续补充损坏 ZIP、截断 OOXML 和编码边界测试。
4. 实现 AES-256-GCM 流式文件容器及密码派生，先建立格式版本、盐、nonce、认证标签和篡改检测测试。
5. PDF 原生 AES-256 适配已提交，需先完成本次 CI/真实 PDF 样本验证，再推进 Office/ZIP 适配。
6. 建立 Python ↔ Rust 交叉解密测试向量。
