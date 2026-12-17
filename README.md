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

## 启动体验

程序先启动轻量本地页面，再在后台初始化加密核心和异常退出恢复记录。初始化期间页面明确显示状态，业务 API 会拒绝提前执行；初始化成功后自动进入可操作状态，失败时提示查看用户目录下的启动日志。该设计优先改善首屏呈现，不把“页面已显示”冒充“加密服务已就绪”。

## 安全

- 本地服务带每启动随机令牌，校验 Host/Origin/Content-Type
- 密码不设最大长度；CSV/XLS/ET ZIP 加密前后进行 SHA-256 内容校验
- 密码日志 AES-256-GCM 加密落盘，日志写入失败时禁止加密
- 写入统一走备份→原子写→校验→失败恢复

## 结构

- `app.py` 后端服务
- `core/crypto_core.py` 加解密核心
- `web/` 前端（Apple 毛玻璃风格）
- `tests/test_regressions.py` 回归测试（38 项），覆盖 ZIP 异常、空文件、错误密码、模拟替换失败及大文件完整性
- 安全依赖固定为 cryptography 51.0.1、cffi 2.x、pypdf 6.21.4、pyzipper 0.4.0；Office 加密依赖按 Windows/UOS Python 运行时分别锁定
- Windows 与 UOS 均内嵌 CPython 3.11，并统一使用 msoffcrypto-tool 6.1.2，确保 Office 加解密行为一致
- `build/` 打包脚本（注入原 PyInstaller 包，保留原 bootloader）

## 测试

```bash
BENC_JOURNAL=/tmp/journal.jsonl python tests/test_regressions.py
```


## UOS 构建

统信 UOS amd64 安装包由 GitHub Actions 自动构建，使用 glibc 2.17 兼容基线。
构建环境内编译并随程序打包 OpenSSL 3.5.10 运行库，并编译带共享库的 Python 3.11.18，仅用于生成 PyInstaller 单文件程序；Python 运行时及应用依赖随程序打包，目标 UOS 不依赖系统预装的 Python，也不要求用户安装或切换 Python 版本。构建产物包含 Debian 安装包（.deb）和便携版压缩包。
