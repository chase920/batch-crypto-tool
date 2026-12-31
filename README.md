# 批量加解密工具

双平台（Windows / UOS）批量文档加密/解密工具，本地 Web 界面，完全离线运行。

## 设计原则

全格式**单一加密方式**：所有文件（含 xlsx/xls/et/csv/tsv/txt/doc/pdf/压缩包等）一律生成 AES-256 密码 ZIP（原名.zip），包内保留原文件名与原始字节；不做任何格式转置，不弹 Office 打开密码框，不出现多种加密方式并存。

- 生成后以密码回读并逐字节比对 SHA-256，确认密码包完好；
- 校验通过后强制移除明文原件；移除失败立即撤销刚生成的密码包并报错，绝不留「明文仍在、像没加密」的情况；
- 已加密文件与已存在目标包自动跳过，杜绝 `.zip.zip.zip` 后缀累加；
- 凭密码用任意解压软件即可取出原文件，不依赖本工具；解密侧兼容历史 Office 原生密码、原地 GCM 与旧 `.enc` 清单。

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
