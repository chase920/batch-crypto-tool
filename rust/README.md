# Rust + Tauri 重构工作区

本分支从最新 Python 主线提交建立，Python 最终保底快照保存在 `python-final-backup-2026-12-14`。

当前仅为工程起点：包含流式 SHA-256 与单元测试；尚未实现文件加密/解密、Office/PDF/ZIP 格式处理或 Tauri 桌面壳，不能作为用户可用版本。

设计和验收要求见仓库根目录 `RUST_REWRITE_PLAN.md`。

本地检查：
```sh
cargo test --manifest-path rust/Cargo.toml
```
