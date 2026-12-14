# Rust + Tauri 重构工作区

本分支从 Python 主线快照独立建立；Python 最终保底快照保存在 `python-final-backup-2026-12-14`。本分支的提交不会自动进入 `main`。

## 当前已实现

- 流式 SHA-256：`sha256_reader`。
- 安全新文件写入：同目录临时文件、同步落盘、no-clobber 原子提交。
- 流式文件复制；目标已存在时拒绝覆盖；失败不发布半成品。
- BENC1F1E 加密容器：
  - 新加密：与 Python 基线相同的 v2 格式，PBKDF2-HMAC-SHA256 + AES-256-CTR + HMAC-SHA256。
  - 解密：兼容旧 v1 AES-256-GCM 和 v2 流式格式。
  - 解密先验证认证标签，密码错误或密文损坏时不发布明文输出。\n- Python ↔ Rust 双向兼容性测试：Python v1/v2 密文可由 Rust 解密，Rust v2 密文可由 Python 验证并解密；Windows 2022 与 Ubuntu 22.04 CI 均通过。\n- WinZip AES-256 单文件容器模块：正在加入 Python pyzipper 双向兼容测试，可用于 CSV/TSV 原始字节封装；本次 CI 尚在运行。
  - 不主动删除源文件。

## 当前尚未实现

尚无完整 Tauri 桌面界面、任务队列、Office/PDF/ZIP 格式适配、密码清单与加密日志、批量处理或安装包。当前代码是经过 Windows/Ubuntu 单元测试的底层模块，不是可供最终用户使用的软件版本。

## 检查方式

```sh
cargo test --manifest-path rust/Cargo.toml
```

云端 CI 在 Windows 2022 和 Ubuntu 22.04 上运行同一组单元测试。迁移进度和 23 项 Python 回归场景见仓库根目录 `RUST_PORTING_MATRIX.md`；设计与发布门槛见 `RUST_REWRITE_PLAN.md`。
