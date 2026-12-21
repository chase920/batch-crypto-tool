# 批量加解密工具开发技术与工程实践手册

> 文档类型：持续维护的工程知识库  
> 当前基准：2026-12-18  
> 适用仓库：`chase920/batch-crypto-tool`  
> Rust 工作分支：`rust-tauri-rewrite-v2`  
> Python 保底基线：`python-final-backup-2026-12-14`（提交 `8ad1a9c8af49d00a6f7c98e82baa710172c2313f4c30d2f9c8d0f111f31d6fc8`）

## 0. 维护规则（所有开发者必须遵守）

1. 本手册与代码同步更新。新增模块、重要函数、依赖、格式支持、测试策略、CI/打包方式或安全边界发生变化时，必须在同一 PR/提交中更新本手册及相关矩阵。
2. 新增 Bug 修复经验必须记录：现象、复现条件、根因、修复、回归测试、影响平台、尚存限制。没有证据的推测必须标注“待验证”。
3. 迁移状态以 `RUST_PORTING_MATRIX.md` 为准；设计目标和发布门槛以 `RUST_REWRITE_PLAN.md` 为准；本手册解释“如何开发、为什么这样开发、如何避免重复犯错”。
4. 只在 `rust-tauri-rewrite-v2` 推进 Rust 重构。不得修改 `main` 或 Python 保底分支，不得以文档提交为由提前合并或发布。
5. 不允许把 CI 通过、glibc ABI 检查通过写成 UOS 实机验收通过；不允许把已实现的 Rust API 写成 GUI 已支持。
6. 每次提交前检查文档中的文件路径、函数名、测试数量和工作流链接是否仍准确。

### 0.1 质量管理规范

所有开发任务必须遵循根目录 `QUALITY_MANAGEMENT.md`。该规范是质量门禁的权威依据，覆盖任务启动检查、编码安全要求、PR 审查、测试分层、CI/跨平台验收、缺陷分级和发布门槛。若本手册中的技术经验与质量门禁发生交叉，以质量管理规范的强制门槛为准；本手册负责解释技术实现和经验细节。

## 1. 项目技术栈与职责

| 技术 | 当前/计划用途 | 开发注意事项 |
|---|---|---|
| Python 3 | 历史版本业务实现、回归基准、跨语言兼容测试 | 保留 Python 行为基线；不要在 Rust 迁移时悄悄改变用户可见语义 |
| Rust 2021 | 新加密核心、容器解析、文件 I/O、扫描、批量任务 | 优先安全 Rust；明确所有权、错误边界和文件副作用 |
| TypeScript / JavaScript | 前端交互、任务状态与结果呈现 | 不在前端重复实现安全决策；以后端返回状态为准 |
| HTML / CSS | Web UI | 保持可访问性、加载反馈和错误提示 |
| Tauri 2（已建立桌面壳，待平台验收） | `rust/desktop` 桌面窗口、文件选择、命令桥接、批量任务和打包 | 最小权限；命令参数必须在 Rust 侧重新校验；UOS WebKitGTK/实机仍待验证 |
| TOML | Cargo 项目和依赖配置 | 锁定关键依赖版本；评估 MSRV 和跨平台支持 |
| YAML | GitHub Actions | CI 必须真实执行，不能只看 workflow 创建成功 |
| JSON | Tauri 配置、结构化数据/权限配置 | 不把不可信前端输入直接当作可信路径或权限 |
| Shell / Python 脚本 | 构建、测试辅助、跨语言兼容验证 | 脚本失败必须使 CI 失败，不允许吞错 |

### 1.1 当前代码结构（Rust 工作分支）

- `app.py`、`core/`、`web/`、`tests/`：Python 历史实现及基准。
- `rust/Cargo.toml`：Rust crate 配置；当前 edition 为 2021。
- `rust/src/lib.rs`：Rust 库模块入口。
- `rust/src/safe_fs.rs`：安全新文件写入、流式复制。
- `rust/src/legacy_container.rs`：BENC1F1E 历史/当前容器格式处理。
- `rust/src/aes_zip.rs`：WinZip AES ZIP 处理。
- `rust/src/csv_tsv.rs`：CSV/TSV 原始字节封装业务入口。
- `rust/src/file_dispatch.rs`：按扩展名/容器内容分发加解密及密文识别。
- `rust/src/scan.rs`：目录/路径扫描和容器识别。
- `rust/src/batch.rs`：批量任务、预览、进度回调和协作式取消。
- `rust/tests/`：Rust 集成测试。
- `rust/desktop/Cargo.toml`、`rust/desktop/src/`：Tauri 2 桌面 crate、命令桥接和本地 JSONL 任务日志。\n- `rust/desktop/ui/`：中文桌面 UI、原生文件/目录选择、进度/取消及任务恢复交互。\n- `rust/desktop/capabilities/default.json`：Tauri 最小权限 capability。\n- `rust/scripts/cross_language_compat.py`：Python ↔ Rust 兼容性测试。
- `.github/workflows/`：Windows/Linux、UOS ABI 基线等自动化工作流。
- `RUST_PORTING_MATRIX.md`：Python 功能到 Rust 的迁移追踪。
- `RUST_REWRITE_PLAN.md`：迁移路线和发布门槛。

> 注意：Tauri 2 桌面壳已在 `rust/desktop` 建立；Windows/Linux CI 编译和 UI 实机操作尚待验收，UOS GTK/WebKitGTK 与 DEB 安装运行仍未验证。

## 2. Rust 必须掌握的语言机制

### 2.1 所有权、借用与生命周期

- `T`：拥有数据；适用于需要控制资源生命周期的场景。
- `&T`：不可变借用；只读函数参数优先考虑借用，避免不必要的复制。
- `&mut T`：可变借用；保证同一时刻可变访问的唯一性。
- `String` / `&str`：拥有的 UTF-8 字符串与字符串切片；只读参数优先 `&str`。
- `Vec<u8>` / `&[u8]`：拥有字节缓冲区与字节切片；二进制文件不要强制转 UTF-8。
- `PathBuf` / `&Path`：拥有路径与借用路径；路径不是普通字符串，避免手工拼接分隔符。
- `Clone`：复制数据可能增加内存和性能成本；不要为绕过借用检查器而盲目 clone。
- `Arc<T>`：跨线程共享所有权；配合 `AtomicBool` 实现轻量协作式取消。
- `Mutex<T>` / `RwLock<T>`：共享可变状态；锁范围尽量短，避免在持锁期间执行慢 I/O。

**本项目实践：** 文件内容优先采用 `Read`/`Write` 流式处理，不把大文件整体读入内存；文件路径参数优先使用 `&Path`；批量任务取消使用原子标志，而不是强制终止正在执行的文件操作。

### 2.2 错误处理

- `Result<T, E>`：可失败操作的返回类型；文件、密码、解密、解析均应显式处理失败。
- `Option<T>`：可能缺失的值；不要用空字符串伪装缺失状态。
- `?`：向上层传播错误；只在上层有能力补充上下文或决定恢复策略时传播。
- `match` / `if let`：对不同错误或状态作明确分支。
- `anyhow`：应用内部错误上下文；库 API 若需稳定、可枚举错误，后续可评估专用错误类型。
- 禁止用 `unwrap()`/`expect()` 处理用户输入、文件系统、密码和容器解析等运行时不确定操作；仅在测试或确有不变量且解释充分时使用。

### 2.3 常见函数、类型与 trait

| API / trait | 用途 | 本项目使用建议 |
|---|---|---|
| `std::io::Read::read` / `read_exact` | 流式读取/读取固定长度 | 处理短读、EOF 和 I/O 错误 |
| `std::io::Write::write_all` / `flush` | 完整写入/刷新缓冲 | 不能假设一次 write 写完全部字节 |
| `std::io::copy` | 流式复制 | 大文件复制避免整体载入内存 |
| `std::fs::metadata` | 文件元数据 | 结果可能过期，不能作为安全授权依据 |
| `Path::extension` / `file_name` / `parent` | 路径信息 | 扩展名只能作为路由提示，不能代替内容识别 |
| `std::sync::atomic::AtomicBool` | 协作式取消 | 定义清楚取消检查点和报告语义 |
| `sha2::Sha256` | SHA-256 校验 | 校验完整数据流；哈希不等于认证 |
| `hmac` | 消息认证码 | 比较认证值须使用库提供的安全验证接口 |
| `pbkdf2` | 密码派生 | 盐、迭代参数、格式版本必须写入/可恢复 |
| `zeroize` | 尽可能清理敏感内存 | 降低残留风险，不承诺清除所有副本或系统交换区 |
| `tempfile` | 临时文件 | 临时文件放目标同目录，确保同文件系统提交 |
| `zip` | ZIP/WinZip AES | 区分 AES、ZipCrypto、普通 ZIP；解析边界需严格 |
| `serde`（后续按需） | 结构化序列化 | 对外数据结构应做版本兼容设计 |

### 2.4 模块与 API 设计

- 通过 `mod` 分离职责，尽量让每个模块围绕一个清晰业务边界。
- `pub` 只暴露必要接口；内部实现保持私有。
- 优先用枚举表达有限状态（例如容器识别结果），避免多个布尔值组合出非法状态。
- 文件系统副作用集中在安全文件层；格式模块负责内容转换，不自行随意覆盖源文件。
- 纯逻辑函数与 I/O 函数分离，方便单元测试。
- 函数应短小、命名表达行为；不要为了“减少行数”牺牲错误处理和安全边界。

## 3. 本项目 Rust 核心函数/模块索引

| 模块/入口 | 职责与关键语义 | 修改时必须覆盖 |
|---|---|---|
| `safe_fs::write_new_atomically` | 同目录临时文件写入、同步并以 no-clobber 方式提交新目标 | 目标已存在、写入失败、提交失败、残留临时文件、源文件保留 |
| `safe_fs::copy_new_atomically` | 流式复制到安全的新目标 | 大文件、短读/写错误、冲突、失败清理 |
| `sha256_reader` | 流式 SHA-256 | 空文件、大文件、读取错误、与独立实现比对 |
| `legacy_container` | BENC1F1E v1/v2 容器加解密 | v1/v2 交叉兼容、错误密码、篡改、截断、错误头部 |
| `aes_zip` | WinZip AES ZIP 单条目处理 | Python pyzipper 双向兼容、错误密码、条目数和元数据 |
| `csv_tsv` | CSV/TSV 原始字节 AES ZIP 往返 | BOM、CRLF、非法 UTF-8、控制字节、源文件保留 |
| `file_dispatch::encrypt_path` | 按输入类型路由加密 | 扩展名欺骗、目标扩展名、冲突、未知格式 |
| `file_dispatch::decrypt_path` | 根据容器识别结果路由解密 | 错误密码、损坏容器、输出路径、未知格式拒绝 |
| `file_dispatch::detect_container` | 判断本工具容器 | 普通 ZIP、ZipCrypto、WinZip AES 标志/方法号、BENC 魔数 |
| `scan::scan_paths` | 多根路径扫描、去重、稳定排序、错误记录 | 递归/非递归、权限错误、符号链接、重复路径 |
| `batch::preview_encrypt` | 扫描结果转待确认/跳过/待处理预览 | 未知文件不得自动认定明文；已加密文件默认跳过 |
| `batch::run_batch` | 顺序批量执行、逐项回调、错误隔离、结果汇总 | 单项失败隔离、取消、空任务、缺少目标路径 |

> 函数索引根据当前源代码和迁移矩阵维护。函数签名变化时，应同步补充参数、返回类型、错误类型和调用关系。

## 4. 加密与文件安全工程规则（最高优先级）

### 4.1 不自行发明密码算法

- 采用经过广泛审查的成熟密码库；不得自行实现 AES、GCM、CTR、HMAC 或 PBKDF2。
- AEAD（如 AES-GCM）必须保证同一密钥下 nonce 不重复；nonce 生成、存储、读取和版本兼容必须有测试。
- 认证失败时不得输出或发布部分明文文件。
- 不能把 SHA-256 校验当作消息认证；不能把 CTR 加密误认为自带完整性保护。
- 密码派生参数（盐、迭代次数/成本）、算法标识、nonce、认证标签和格式版本必须可解析、可验证。
- 任何格式升级必须保留旧格式读取能力，并提供跨语言测试向量。
- 错误密码、篡改密文、截断数据必须失败关闭（fail closed）。

当前 BENC1F1E 兼容事实：新写入采用与 Python 基线兼容的 v2（PBKDF2-HMAC-SHA256 + AES-256-CTR + HMAC-SHA256）；解密兼容旧 v1 AES-256-GCM 和 v2 流式格式。不能把 v2 描述成 AEAD；必须先完成认证验证再发布明文。

### 4.2 原子写入与数据保护

标准流程：

1. 在目标文件同一目录创建唯一临时文件。
2. 流式写入临时文件，检查每一步 I/O 错误。
3. 完成必要的 flush/sync 和完整性验证。
4. 以拒绝覆盖（no-clobber）的原子提交方式发布目标。
5. 任一步失败，清理临时文件；绝不留下看似成功的半成品。
6. 默认保留源文件；只有上层在验证完整成功后，才可通过显式业务决策删除源文件。

不要用“先检查目标不存在，再普通写入”的方式防止覆盖：检查和创建之间存在竞态。必须让最终创建动作本身具备 no-clobber 语义。

### 4.3 路径、符号链接与 TOCTOU

当前扫描器基于路径的 `std::fs` 操作，可以跳过扫描时观察到的符号链接，但扫描检查与后续打开之间仍存在 TOCTOU（检查时与使用时）竞态。它不是对抗恶意并发替换的沙箱。

因此：
- 不得将“跳过符号链接”描述为完全消除符号链接攻击。
- 对不可信目录、恶意并发修改环境，后续需评估基于目录句柄/文件描述符的安全打开方式及平台差异。
- 扫描结果只是预览，不是永久授权；执行前应重新验证文件对象和目标冲突。
- 不要把未知容器简单标成明文；`NotOurContainer` 只表示未识别为本工具格式。

### 4.4 文件格式识别

- 扩展名只能用于提示和业务路由，不是可信内容证明。
- 密文识别优先检查魔数、容器头、ZIP 中央目录、条目数、加密标志和压缩/加密方法。
- 普通 ZIP 与 ZipCrypto 不能误判为本工具 WinZip AES 密文。
- 对不支持或无法确定的格式拒绝处理并给出可理解错误；禁止伪成功。
- 格式转换必须证明原始内容可还原；CSV/TSV 不得擅自转码或转成 XLSX。

## 5. 本项目已经遇到的问题与经验

| 问题/现象 | 根因或风险 | 已采取/必须采取的做法 |
|---|---|---|
| Python 与 Rust 重写容易出现行为漂移 | 只迁移算法，忽略原有文件副作用、格式识别和用户体验 | 以 Python 回归用例建立行为矩阵；逐项迁移，不支持的功能不在 UI 宣称支持 |
| CSV/TSV 加密后原始内容可能变化 | 文本解码/编码、换行标准化、BOM 丢失、非法字节被替换 | 按原始字节封装 AES ZIP；覆盖 BOM、CRLF、控制字节和非法 UTF-8 |
| 旧密文兼容失败风险 | 新旧容器算法/头部版本不同 | 明确容器版本，保留 v1 解密；建立 Python ↔ Rust 双向交叉测试 |
| 普通 ZIP 被误判成加密文件 | 只根据 ZIP 魔数或通用加密位判断不充分 | 检查中央目录、单条目约束、加密标志和 WinZip AES 方法号（99）；添加普通 ZIP/ZipCrypto 误判测试 |
| ZIP AES 额外字段识别问题 | ZIP AES 扩展字段解析边界容易出错 | 使用真实 Python pyzipper 样本做双向兼容测试，校验字段长度和方法号 |
| 扫描器递归测试未启用递归 | 测试调用参数与测试意图不一致 | 测试名、参数和断言三者必须一致；构造嵌套目录验证 |
| UOS 构建制品复制路径错误 | 工作流中构建输出与上传路径不一致 | CI 对制品路径执行存在性检查，再上传并验证 artifact |
| GitHub Actions 曾出现 Runner 分配异常（runner_id=0、steps=[]） | 工作流未真正进入 Runner 执行阶段 | 不能只看 workflow 状态；检查 job runner_id、steps、日志及测试报告 |
| 扫描器符号链接安全边界 | 路径扫描存在检查/打开之间的 TOCTOU 窗口 | 文档明确限制，不作过度安全承诺；未来研究句柄相对安全打开 |
| 取消批量任务 | 不能安全强杀正在进行的文件操作 | 使用 AtomicBool 协作式取消；当前文件完成后停止启动下一项，并报告完成/待处理数量 |
| UOS glibc 兼容性 | 通用 Linux 构建不代表旧系统 ABI 可用 | manylinux2014/glibc 2.17 符号检查作为基线；最终仍需 UOS 20 1032 实机验收 |
| 单元测试通过不等于桌面应用可用 | Rust 核心、Tauri、GTK/WebKitGTK、DEB 生命周期是不同层 | 分层验收：核心、桌面启动、文件对话框、关闭清理、安装/卸载、实机运行 |

### 5.1 当前已验证的测试证据（2026-12-18）

- Windows 2022：29 项 Rust 单元测试、2 项 Python ↔ Rust 交叉集成测试通过。
- Ubuntu 22.04：30 项 Rust 单元测试、2 项 Python ↔ Rust 交叉集成测试通过。
- UOS ABI 基线：manylinux2014 x86_64 / glibc 2.17 核心构建、符号版本检查和证据制品上传通过。
- 对应 Rust 检查工作流：Run [50197799742](https://github.com/chase920/batch-crypto-tool/actions/runs/50197799742)。
- 迁移矩阵记录的核心与 UOS 工作流：Run [50197404412](https://github.com/chase920/batch-crypto-tool/actions/runs/50197404412)、[50197404552](https://github.com/chase920/batch-crypto-tool/actions/runs/50197404552)。

测试数量是特定提交和平台条件下的快照，后续以最新 CI 为准。Windows 不编译 Unix 专属符号链接测试，因此与 Ubuntu 数量相差 1 项是平台条件差异，不是测试失败。

## 6. 测试策略与命令

### 6.1 本地基础检查

在仓库根目录执行：

```bash
cargo fmt --manifest-path rust/Cargo.toml -- --check
cargo check --manifest-path rust/Cargo.toml
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml
python rust/scripts/cross_language_compat.py
```

如果本地未安装 Python 测试依赖，先按工作流安装脚本中的依赖；不得因本地环境缺依赖而跳过 CI 交叉测试。

### 6.2 必须覆盖的测试维度

- 正常文件：空文件、小文件、大文件、二进制文件。
- 文本边界：UTF-8、BOM、CRLF、LF、GBK/非法 UTF-8 字节。
- 密码：正确、错误、空值、超长、Unicode。
- 容器：正确版本、旧版本、错误魔数、截断、篡改、未知版本。
- 路径：Unicode、空格、超长路径、目标已存在、源目标相同、权限不足。
- 文件系统：磁盘写入失败、临时文件清理、并发目标冲突、符号链接边界。
- 批量：空列表、单项失败隔离、取消时机、回调触发取消、完成/待处理计数。
- 跨语言：Python 写 Rust 读、Rust 写 Python 读；每种格式双向验证。
- 平台：Windows 10 x64 目标环境、Windows CI、Ubuntu CI、UOS 20 1032 实机。

### 6.3 测试设计原则

1. 每个 Bug 修复必须增加能在旧代码上失败、在修复后通过的回归测试。
2. 测试不仅断言返回值，还要检查文件是否存在、字节是否一致、源文件是否保留、临时文件是否清理。
3. 对加密流程检查“失败时无明文半成品、无覆盖、无源文件丢失”。
4. 随机测试必须固定或记录 seed，确保失败可复现。
5. 单元测试、集成测试、跨语言测试和实机测试不可互相替代。
6. 不允许通过降低断言、忽略错误或跳过测试来制造绿色 CI。

## 7. CI、构建与跨平台经验

- Windows 与 Linux 必须分别执行 Rust 测试；平台条件编译测试应明确说明。
- CI 必须检查实际 Runner、执行步骤、退出码、日志和测试数量。
- UOS 目标为统信桌面操作系统 UOS 20 专业版 1032、x86_64、Linux 4.19.0-amd64-desktop、兆芯 KaiXian KX-U6780A 2.7GHz、16GB RAM。
- glibc 2.17 是兼容性基线之一，不代表桌面依赖已兼容。
- 完整桌面版还需验证 Tauri 2、GTK/WebKitGTK、系统 WebView、文件选择器、窗口关闭后的后台进程清理、DEB 安装/卸载。
- 打包前确认版本号、架构、依赖、产物文件名、SHA256、安装/卸载行为和运行日志。
- 任何跨平台修复都应在 Windows 与 Linux 两侧回归，不能只依赖开发者主机。

## 8. Tauri 2 接入原则（桌面壳完成前的设计约束）

1. Rust 核心逻辑与 Tauri command 分层；核心模块应能脱离 GUI 独立测试。
2. 命令只负责参数校验、调用业务层和返回结构化结果，不承载复杂加密逻辑。
3. 前端传来的路径、输出名、密码、任务 ID 均视为不可信输入；Rust 侧重新校验。
4. capability 权限遵循最小授权；只开放当前窗口确实需要的命令和系统能力。
5. 长任务应提供进度、错误和协作式取消；不得阻塞 UI 主线程。
6. 窗口关闭时应明确处理后台任务、子进程和临时资源，避免“前端关闭、后台残留”。
7. Tauri capability 不能替代 Rust 命令本身的安全校验；核心 Rust 代码仍须自行防御错误输入。

## 9. 外部优秀实践与参考资料

以下资料用于指导设计，不代表本项目已经采用其全部做法。引入新 crate 前还要审查版本、MSRV、许可证、维护状态和目标平台支持。

### Rust 语言与工程

- [The Rust Programming Language（官方书）](https://doc.rust-lang.org/book/)：所有权、借用、错误处理、模块和测试。
- [Rust Reference](https://doc.rust-lang.org/reference/)：语言语义的权威参考；遇到编译器行为、trait、生命周期或平台条件问题时查阅。
- [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/)：公共 API 命名、错误、类型和兼容性设计；公共函数还应记录错误条件和示例。
- [Rust Clippy](https://doc.rust-lang.org/clippy/)：静态 lint；CI 建议将警告视为失败。
- [Cargo Book](https://doc.rust-lang.org/cargo/)：依赖、workspace、构建和测试。
- [Rust By Example](https://doc.rust-lang.org/rust-by-example/)：可运行的小型语言示例。
- [Apollo Rust Best Practices Skill](https://github.com/apollographql/skills/tree/main/skills/rust-best-practices)：借用、错误处理、测试与代码审查实践。

### Tauri 与桌面安全

- [Tauri 2 官方文档](https://v2.tauri.app/)：桌面应用结构、命令和插件。
- [Tauri Capabilities](https://v2.tauri.app/security/capabilities/)：按窗口/webview 最小授权；capability 不能保护有漏洞的 Rust 核心。
- [Tauri State Management](https://v2.tauri.app/develop/state-management/)：应用状态管理和命令访问。

### 密码学与文件安全

- [RustCrypto AEADs](https://github.com/RustCrypto/AEADs)：成熟 AEAD 实现集合。
- [aes-gcm crate 文档](https://docs.rs/aes-gcm/latest/aes_gcm/)：AES-GCM API 和 nonce 唯一性要求。
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)：密钥、算法和存储安全原则。
- [Rust tempfile 文档](https://docs.rs/tempfile/latest/tempfile/)：临时文件/目录 API；仍需结合原子提交语义设计。特别注意：`persist_noclobber` 文档指出其跨平台原子性并无绝对保证，失败/进程崩溃时可能残留额外硬链接；不得仅凭 API 名称推断所有平台具有相同原子语义，必须检查本项目实际实现并做平台测试。

### 自动化与质量

- [GitHub Actions 官方文档](https://docs.github.com/actions)：矩阵构建、制品、缓存和工作流诊断。
- [GitHub Actions Security Hardening](https://docs.github.com/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)：第三方 Action 固定版本、权限最小化和供应链安全。
- [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)：记录可读的版本变更。
- [Semantic Versioning](https://semver.org/)：版本兼容策略。

## 10. 新开发者快速上手

建议顺序：

1. 阅读本文件，理解技术栈和安全红线。
2. 阅读 `RUST_REWRITE_PLAN.md`，明确不可破坏的 Python 行为和发布门槛。
3. 阅读 `RUST_PORTING_MATRIX.md`，选择尚未实现的功能，不重复实现已完成工作。
4. 阅读 `rust/README.md` 和 `rust/Cargo.toml`，了解当前能力与依赖。
5. 从 `safe_fs.rs`、`legacy_container.rs`、`file_dispatch.rs`、`batch.rs` 阅读核心调用链。
6. 运行第 6 节全部本地检查，再阅读 CI 工作流。
7. 选择一个边界清楚的任务：先补测试，再实现，再运行 Windows/Linux CI。
8. 更新迁移矩阵、开发历史和本手册后提交 PR。

## 11. 开发历史与文档协同

每轮研发除更新本手册外，还必须追加根目录 `DEVELOPMENT_HISTORY.md`。技术手册记录可复用的做法和规范；开发历史记录按时间排序的目标、变更、关键提交、问题根因、测试证据和遗留风险。不要把未实现计划写成成果，也不要把旧提交的 CI 结果套用到新提交。README 是入口索引，迁移矩阵是功能状态事实来源，Rust README 是当前工作区能力说明。

## 12. 每次迭代的文档更新模板

每次新增重要经验时，追加以下记录（可放入开发历史文档）：

```markdown
### YYYY-MM-DD：问题/功能标题
- 分支/提交：
- 模块/函数：
- 现象与复现条件：
- 根因（已证实证据）：
- 修复方案：
- 新增/修改测试：
- Windows CI：
- Linux CI：
- UOS ABI / 实机结果：
- 对兼容性/安全性的影响：
- 尚存限制与后续任务：
- 相关代码/PR/Actions 链接：
```

每次文档审查清单：
- [ ] 新增函数/模块已加入索引
- [ ] 依赖与技术栈已更新
- [ ] Bug 经验包含回归测试
- [ ] 迁移矩阵状态准确
- [ ] Windows/Linux CI 证据真实
- [ ] UOS ABI 与实机结论没有混淆
- [ ] 未实现功能没有写成已支持
- [ ] 安全限制和已知风险已披露

## 13. 当前未完成、需持续补充的主题

- Tauri 2 command、capability、窗口生命周期和进程退出策略的实际实现经验。
- TypeScript 前端与 Rust 命令的数据契约、错误码和进度事件。
- PDF、Office OOXML、旧 XLS、ODF、ZIP/7z/RAR 等格式的兼容性研究与实现经验。
- 持久化批量任务队列、取消恢复、日志和密码清单安全。
- Windows 10 实机与 UOS 20 1032 兆芯实机验收记录。
- 安装包签名、依赖审计、SBOM、漏洞扫描和发布回滚策略。
- 性能基准：冷启动、内存峰值、大文件吞吐、并发数和取消响应时间。

---

**维护原则：代码是事实来源，测试是行为证据，迁移矩阵是进度状态，本手册是工程经验。四者必须一致。**
