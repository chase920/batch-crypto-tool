# Rust + Tauri 重构工作区

本分支从 Python 主线快照独立建立；Python 最终保底快照保存在 `python-final-backup-2026-12-14`。本分支的提交不会自动进入 `main`。

## 项目质量与开发文档

- [质量管理规范](../QUALITY_MANAGEMENT.md)：所有开发者必须遵循的测试、审查、CI、跨平台验收和发布质量门槛。
- [开发技术与工程实践手册](../DEVELOPMENT_GUIDE.md)：Rust 技术栈、模块/API、工程实践和问题经验。
- [开发历史](../DEVELOPMENT_HISTORY.md)：每轮研发的提交、测试证据和遗留风险。
- [Python → Rust 迁移矩阵](../RUST_PORTING_MATRIX.md)：功能迁移状态。

## 已实现并通过 CI 验证的底层能力

- 流式 SHA-256。
- 安全新文件写入：同目录临时文件、同步落盘、no-clobber 原子提交；目标已存在时拒绝覆盖，失败不发布半成品。
- 流式文件复制。
- BENC1F1E 加密容器：新加密采用与 Python 基线相同的 v2 格式（PBKDF2-HMAC-SHA256 + AES-256-CTR + HMAC-SHA256）；解密兼容 v1 AES-256-GCM 与 v2 流式格式。
- Python ↔ Rust BENC1F1E 双向兼容测试：Python v1/v2 密文由 Rust 解密，Python 验证并解密 Rust v2 输出；Windows 2022 与 Ubuntu 22.04 CI 通过。
- WinZip AES-256 单文件容器：Rust 可解密 Python pyzipper 生成的 AES ZIP，Python 也可解密 Rust 输出；Windows 2022 与 Ubuntu 22.04 CI 通过。
- 内容签名分发层（`file_dispatch`）：CSV/TSV 路由到 WinZip AES-256 原始字节容器；PDF 扩展名与 PDF 魔数一致时路由到 PDF 原生 AES-256 Standard Security Handler，输出为同目录 `<stem>.protected.pdf` 并保留原件；其余格式路由到 BENC1F1E。BENC 按魔数识别，ZIP 解析中央目录并要求恰好一个条目，同时检查加密标志和 WinZip AES 方法号（AES/99）；PDF 通过解析加密字典识别，不按后缀推断密文。普通 ZIP、ZipCrypto 不会被误判为本工具 AES 密文。PDF 使用 `pdf-encrypt 0.3.1` / `lopdf 0.40.0`，加密后用指定密码重新打开验证，解密后检查加密字典已移除；所有输出先写入私有临时目录，再经 no-clobber 安全复制发布。已新增 PDF 往返、错误密码、重复加密、损坏 PDF 和目标冲突测试；这些新增测试尚待本次 CI 执行验证。
- 扫描到批量预览（`batch::preview_encrypt`）：默认只把本工具已加密文件放入跳过列表，未知文件进入待确认列表；只有调用方显式确认后才进入待加密队列。确认加入的 `BatchItem` 会保留扫描时的 `ContentKind` 提示，执行器不信任该提示作为安全依据。此 API 只生成预览，不执行加密或修改文件。
- 只读目录扫描（`scan::scan_paths`）：支持多根路径、可选递归、路径去重和稳定排序；遍历时跳过已观测到的符号链接，目录/文件读取错误独立记录；基于路径的 std::fs 仍存在并发替换 TOCTOU 窗口，不能作为对抗恶意并发修改的沙箱；识别本工具 BENC 与单条目 WinZip AES 容器。对未识别容器的文件附加 `ScanEntry.content` 内容提示（PDF/OLE/OOXML/普通 ZIP/UTF-8 文本/Unknown），按魔数识别扩展名伪装的 PDF；探测失败记录为扫描问题。未识别容器仍不等于明文或可安全加密。
- CSV/TSV 业务入口（`csv_tsv`）：按原始字节封装为同目录 `<文件名>.zip`，不转码、不转 XLSX、不改变 BOM、换行、公式文本或非法字节；解密到调用方指定的 CSV/TSV 路径。源文件保留，由上层在校验成功后决定是否删除；拒绝覆盖已有目标。

- 批量任务执行器（`batch`）：按输入顺序执行加密/解密，单文件失败不阻断后续任务，提供逐项完成回调与成功/失败汇总；新增 AtomicBool 协作式取消，调用方可从其他线程请求取消，执行器在当前文件操作完成后停止启动后续文件，并通过报告给出已完成与待处理数量；源文件保留，输出仍走安全原子写入。当前仍为同步执行器，不会强制中断正在运行的单文件加解密操作，尚无并发调度和持久化任务记录。

## UOS 20 兼容性目标

目标实机：统信桌面操作系统 UOS 20 专业版 1032、x86_64、Linux 4.19.0-amd64-desktop、兆芯 KaiXian KX-U6780A 2.7GHz、16GB RAM。

新增 `.github/workflows/rust-uos20-compat.yml`：在 manylinux2014 x86_64（glibc 2.17）环境运行 Rust 单元/跨语言测试并构建 Rust 核心共享库，检查其未引用高于 glibc 2.17 的符号并上传构建证据。该工作流是旧系统 ABI 基线检查，不是 UOS 实机验收；当前仓库尚无 Tauri 桌面壳，GTK/WebKitGTK、桌面启动、DEB 安装/卸载及兆芯实机运行仍待后续实现和验证。

## 当前仍未完成

尚无完整 Tauri 桌面界面、持久化批量任务队列、PDF/Office/普通 ZIP/7z/RAR 等格式适配、密码清单与加密日志或安装包。CSV/TSV 目前提供经过测试的 Rust 业务 API，扫描器已可附加内容类型提示，但尚未接入 GUI 和持久化批量任务队列，不能视为完整桌面产品已支持。

## 最近一次已核实 CI 验收（2026-12-18；不覆盖本轮新增 PDF 代码）

- Windows 2022：Rust 单元测试 29/29（Unix 符号链接专项测试按平台条件编译跳过）、交叉集成测试 2/2，通过；Ubuntu 22.04：Rust 单元测试 30/30、交叉集成测试 2/2，通过。Run: https://github.com/chase920/batch-crypto-tool/actions/runs/50197404412
- manylinux2014 / glibc 2.17：核心库 Release 构建、glibc 符号上限检查、输出验证和制品上传全部通过。Run: https://github.com/chase920/batch-crypto-tool/actions/runs/50197404552
- UOS 基线制品：`rust-uos20-glibc217-x86_64`（Actions artifact）。这不是 UOS 实机测试，也不验证 Tauri/GTK/WebKitGTK、DEB 安装或兆芯设备运行。
- 本轮曾发现并修复 BatchPreview trait bound、ZIP AES 额外字段识别、扫描器测试未启用递归，以及 UOS 制品复制路径错误；上述最终代码/工作流均在通过的运行中验证。

之前 `runner_id=0`、`steps=[]` 的 Runner 分配异常已不再复现；当前 Windows/Linux 与 glibc 2.17 CI 均已实际执行并通过。

## 检查方式

```sh
cargo test --manifest-path rust/Cargo.toml
python rust/scripts/cross_language_compat.py
```

云端 CI 在 Windows 2022 和 Ubuntu 22.04 上运行 Rust 单元测试及 Python ↔ Rust 交叉兼容测试。23 项 Python 回归场景的迁移状态见仓库根目录 `RUST_PORTING_MATRIX.md`；设计与发布门槛见 `RUST_REWRITE_PLAN.md`；技术规范与踩坑经验见 `DEVELOPMENT_GUIDE.md`；按日期追踪提交、测试和遗留事项见 `DEVELOPMENT_HISTORY.md`。
