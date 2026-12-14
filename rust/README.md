# Rust 重构工作区

本目录是独立重构起点，不是可供用户使用的替代版本。

- 当前仅包含流式 SHA-256 基础能力和单元测试。
- 尚未实现文件加密、解密、Office/PDF/ZIP 格式处理或 Tauri 桌面壳。
- 设计与迁移验收要求见仓库根目录的 [RUST_REWRITE_PLAN.md](../RUST_REWRITE_PLAN.md)。

本地检查：

```sh
cargo test --manifest-path rust/Cargo.toml
```
