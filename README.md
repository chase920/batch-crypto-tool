# 批量加解密工具

双平台（Windows / UOS）批量文档加密/解密工具，本地 Web 界面，完全离线运行。

**开发者：审计部天津分部**

## 设计原则

被加密的文件无论何时都应仅用密码单独打开，不应还要用本工具才能解密读取：

- 原生打开密码、格式不变：OOXML（xlsx/docx/pptx 等）、PDF、ZIP 容器原地 AES 条目密码
- Office 格式支持：DOCX/DOCM/DOTX/DOTM、XLSX/XLSM/XLTX/XLTM/XLSB、PPTX/PPTM/POTX/POTM 等使用 Office 打开密码；旧 XLS/XLT 转换为 XLSX 后加密。CSV/TSV 直接以 AES-256 ZIP 加密并保留原始字节；DOC/PPT/WPS、ODT/ODS/ODP、RTF、TXT 等无原生打开密码的格式使用 AES-256 ZIP。
- gz/tar 家族转 AES 密码 ZIP
- 打包 AES 密码 ZIP：doc/ppt/wps/txt/ODF/图片音视频/7z/rar 等无原生密码格式
- 旧版原地密文与旧密码清单仍可解密

## 安全

- 本地服务带每启动随机令牌，校验 Host/Origin/Content-Type
- 密码不设最大长度；CSV/XLS/ET ZIP 加密前后进行 SHA-256 内容校验
- 密码日志 AES-256-GCM 加密落盘，日志写入失败时禁止加密
- 写入统一走备份→原子写→校验→失败恢复

## 结构

- `app.py` 后端服务
- `core/crypto_core.py` 加解密核心
- `web/` 前端（Apple 毛玻璃风格）
- `tests/test_regressions.py` 回归测试（22 项）
- `build/` 打包脚本（注入原 PyInstaller 包，保留原 bootloader）

## 测试

```bash
BENC_JOURNAL=/tmp/journal.jsonl python tests/test_regressions.py
```

## UOS 构建

统信 UOS amd64 安装包由 GitHub Actions 自动构建，使用 glibc 2.17 兼容基线。
构建环境内单独编译带共享库的 Python 3.9，仅用于生成 PyInstaller 单文件程序；Python 运行时及应用依赖随程序打包，目标 UOS 不依赖系统预装的 Python，也不要求用户安装或切换 Python 版本。构建产物包含 Debian 安装包（.deb）和便携版压缩包。

## Rust 重构开发文档

Rust/Tauri 重构在独立分支 `rust-tauri-rewrite-v2` 进行，与 Python 保底版本隔离。新开发者请先阅读：

- [质量管理规范](QUALITY_MANAGEMENT.md)：质量门禁、缺陷分级、测试策略、代码审查、跨平台验收和发布标准。
- [开发技术与工程实践手册](DEVELOPMENT_GUIDE.md)：语言、模块/函数索引、Rust 所有权与错误处理、加密/文件安全、历史问题和优秀实践。
- [开发历史](DEVELOPMENT_HISTORY.md)：按日期记录迭代目标、关键提交、问题修复、测试证据和遗留风险。
- [Python → Rust 迁移矩阵](RUST_PORTING_MATRIX.md)：各业务功能的实现状态及测试证据。
- [Rust 重构计划](RUST_REWRITE_PLAN.md)：迁移路线、兼容要求和发布门槛。
- [Rust 工作区说明](rust/README.md)：当前已实现能力、CI 结果和本地检查命令。

注意：Rust 核心 CI 通过不等于完整 Tauri 桌面产品已完成；UOS glibc ABI 基线也不等于 UOS 实机验收。以迁移矩阵和工作流的最新证据为准。
