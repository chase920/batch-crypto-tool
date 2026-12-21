# 批量加解密工具开发历史

> 本文件记录可从 Git 提交、CI 工作流或项目研发记录核实的重要迭代。  
> 当前维护分支：`rust-tauri-rewrite-v2`  
> 记录基准：2026-12-18  
> 原则：提交 SHA 和 Actions 结果优先于口头进度；未能核实的事项标注“待验证”，不补造提交、不把计划写成成果。

## 1. 如何阅读本历史

- **开发技术与工程实践手册**：解释技术栈、函数、编码规范、踩坑经验。
- **本开发历史**：回答每一阶段做了什么、为什么做、产生了什么结果。
- **RUST_PORTING_MATRIX.md**：回答各功能目前是否实现、测试证据及未完成状态。
- **RUST_REWRITE_PLAN.md**：回答目标架构、迁移顺序和发布门槛。
- **rust/README.md**：回答 Rust 工作区当前实际能力及限制。

时间均为 UTC；如需北京时间（UTC+8），在 UTC 时间上加 8 小时。

## 2. 项目阶段概览

| 阶段 | 时间 | 主要目标 | 当前结论 |
|---|---|---|---|
| Python 稳定基线 | 2026-12-14 前后 | 保留可交付的 Python 版本，冻结迁移对照基准 | 基线分支及提交记录在重构计划中 |
| Rust 核心迁移 | 2026-12-14 至 12-17 | 加密容器、文件安全、CSV/TSV、ZIP 识别、扫描和批量任务 | 多项底层 API 已实现；功能状态以迁移矩阵为准 |
| 跨平台质量加固 | 2026-12-17 至 12-18 | 修复编译/测试问题，验证 Windows、Ubuntu 和 UOS ABI 基线 | 2026-12-18 对应 CI 通过 |
| 工程文档建设 | 2026-12-18 | 建立技术手册、迁移知识和开发历史 | 本文档与手册持续更新 |

## 3. 重要迭代记录

### 2026-12-18：内容类型进入批量任务预览；CI 生成可审查的 rustfmt 补丁

**新增业务能力**
- `BatchItem` 新增可选 `content: Option<ContentKind>`，由 `preview_encrypt` 从 `ScanEntry.content` 复制。
- 批量预览确认后，调用方可直接读取文件类型提示，供将来的前端展示和格式策略使用；执行器不把该字段当作安全判定或信任输入。
- 增加测试断言，确保用户确认的 PDF 候选在批量任务项中仍保留 `ContentKind::Pdf`。

**质量工程改进**
- Rust formatting job 先检查提交中的原始代码；若失败，CI 在独立副本上运行 `cargo fmt`，生成二进制补丁并上传 `rustfmt-review-patch` artifact。
- 格式检查仍以提交中的源文件结果作为强制门禁，补丁上传成功不会把失败改成通过。
- Run [50224501003](https://github.com/chase920/batch-crypto-tool/actions/runs/50224501003) 已成功生成并上传 artifact ID `17195255716`，文件为 `rustfmt-review-patch.zip`，大小约 8.8 KB；补丁涉及多个既有模块的格式统一，可供审查和应用。

**提交**
- `075c29de` — ci: publish rustfmt patch for review without bypassing gate
- `6344839c` — feat: preserve content hints in batch preview items
- `dfd17995` — test: assert batch preview retains content classification
- `3c6e0767` — docs: record content hints in batch task previews
- `b71442aa` — docs: describe content-aware batch preview metadata

**验证**
- Rust Rewrite Checks Run [50224573279](https://github.com/chase920/batch-crypto-tool/actions/runs/50224573279)，对应代码提交 `dfd17995`：Ubuntu 22.04 Rust 编译、单元测试和跨语言测试成功；Clippy 成功；前端/Python 静态检查成功；Windows job 当时仍在运行；Rustfmt 门禁仍失败。
- Rustfmt 补丁生成、上传步骤成功，但还未应用到仓库，也未重新验证格式门禁。
- 最新文档提交会触发新一轮 Actions；需要以最终 HEAD 对应的 run 作为验收证据。

**剩余事项**
- 应用并审查 rustfmt 补丁，随后在 Windows/Ubuntu 和 UOS ABI 基线重新验证。
- 扫描/预览目前仍是 Rust API，未接入 Tauri 桌面 UI。
- PDF/OLE/OOXML 类型识别只是内容提示，不代表相应格式的加密、解密、宏保留或安全检查已经实现。

### 2026-12-18：将内容探测接入目录扫描，并强化损坏 ZIP 处理

**目标**
- 让内容识别从独立 API 进入真实的目录扫描结果，为批量预览和后续 UI 提供结构化类型信息。
- 防止仅带 ZIP 魔数但结构损坏的文件被错误标记为普通 ZIP。

**变更**
- `ScanEntry` 新增 `content: Option<ContentKind>`：
  - 已识别为本工具密文的文件，`content=None`；
  - 未识别容器的文件附带 PDF/OLE/OOXML/ZipArchive/Utf8Text/Unknown 内容提示；
  - 内容探测失败时保留文件扫描条目，并在 `ScanReport.issues` 追加错误，不因探测失败中断整个目录扫描。
- 扫描器继续以本工具密文签名识别为优先；内容探测只是提示，不把 NotOurContainer 自动解释为明文或可安全加密。
- 新增扫描回归测试：将 PDF 内容改名为 `.csv` 后仍按文件签名识别；普通 ZIP 在扫描结果中标记为 ZipArchive。
- 内容探测器现在对 ZIP 魔数后无法解析为合法 ZIP 的截断/损坏文件返回 Unknown；新增真实二进制截断 ZIP fixture 测试。
- 更新 Rust README 与迁移矩阵；修复上一轮矩阵表格中的错误行分隔。

**提交**
- `364b2cf2` — feat: include content classification in scan results
- `f7bd266d` — test: cover content metadata in batch preview
- `e67e0f3b` — docs: correct and update content probing migration status
- `af83d174` — docs: document content-aware filesystem scanning
- `9d3b9758` — fix: reject malformed ZIP signatures during probing
- `d4611429` — test: correct truncated ZIP byte fixture
- `7993f2c5` — test: correct truncated ZIP byte fixture
- `a99de4e3` — docs: repair migration matrix row separator

**验证**
- 前一阶段提交 `a45e51a3` 对应 Run [50222236397](https://github.com/chase920/batch-crypto-tool/actions/runs/50222236397)：Windows 2022、Ubuntu 22.04 Rust 单元测试成功；Clippy、前端/Python 静态检查成功；Rustfmt 门禁仍失败。
- 当前扫描集成及损坏 ZIP 修复后的 CI 正在执行；尚未将其标记为通过。
- 最新已知 UOS ABI 基线 Run [50222236412](https://github.com/chase920/batch-crypto-tool/actions/runs/50222236412) 成功；该结果仍不代表 UOS 20 实机验收。

**遗留事项**
- Rustfmt 检查仍存在历史格式差异，必须修复，不能关闭门禁。
- `ScanEntry.content` 尚未进入批量预览的数据结构和 Tauri UI；当前只完成扫描 API 集成。
- 内容探测不验证 Office XML 语义、宏、外部关系或文件安全性；后续需增加损坏 OOXML、超大文件和 UTF-8 边界样本。
- 新增代码必须等待当前 SHA 对应的 Windows/Ubuntu CI 全部完成后，才能确认测试通过。


### 2026-12-18：跨平台测试恢复与保守内容探测首版

**目标**
- 在 Rust 格式门禁仍失败的情况下，独立收集真实的跨平台编译、单元测试和跨语言兼容结果。
- 为后续 PDF、Office、ZIP 格式适配提供只读内容识别基础，避免仅按扩展名路由。

**变更**
- 新增 `rust/src/content_probe.rs`，提供 `content_probe::probe_content`：
  - 识别 PDF 与 OLE Compound File 魔数；
  - 对 ZIP 检查中央目录，并以 `[Content_Types].xml` 加 Word/Excel/PowerPoint 部件组合识别 OOXML；
  - 区分普通 ZIP、UTF-8 文本候选和 Unknown；
  - 只读取最多 8 KiB 文件前缀，ZIP 识别时再读取目录结构，不把整个文件载入内存。
- 在 `rust/src/lib.rs` 注册公开模块。
- 新增测试覆盖 PDF/OLE/文本/未知二进制、普通 ZIP 与 OOXML 区分、文件不存在错误。
- 更新 `RUST_PORTING_MATRIX.md`，明确该能力是只读探测，不等同于加密支持或安全判定。

**质量边界**
- 内容探测不证明文件安全、无恶意或未加密；未知格式仍必须由上层确认。
- ZIP/OOXML 仅通过结构标记做初步分类，尚未验证 Office 文档语义、宏、外部关系或损坏文件恢复。
- UTF-8 文本候选不等同于 CSV/TSV 识别，也不做内容转换。

**提交**
- `0de63d36` — feat: add conservative file content probing
- `1bce2786` — feat: expose conservative content probe module
- `764013bb` — docs: record conservative content probing capability

**验证**
- 变更提交后 Actions 正在触发；本记录不提前标记新增探测测试通过。
- Rust Rewrite Checks Run [50217756632](https://github.com/chase920/batch-crypto-tool/actions/runs/50217756632)，对应旧提交 `62633b1b`：Windows 2022 与 Ubuntu 22.04 的 `cargo check`、Rust 单元测试及 Python↔Rust 交叉测试均成功；Clippy 与前端/Python 静态检查成功；Rust formatting gate 失败。
- Rust UOS 20 Compatibility Baseline Run [50217756673](https://github.com/chase920/batch-crypto-tool/actions/runs/50217756673) 成功，但只代表既有 glibc 2.17 ABI/构建基线，不是 UOS 20 实机验收。

**剩余工作**
- 在扫描预览/Tauri UI 接入内容探测，避免仅凭扩展名判断格式。
- 增加伪装扩展名、截断 ZIP、损坏 OOXML、超大文件和多字节 UTF-8 边界测试。
- 修复 8 个 Rust 模块的 rustfmt 差异；格式门禁仍阻断合并。
- 当前新增内容探测尚未获得本次提交 SHA 对应的 CI 验证。


### 2026-12-18：将基础质量门禁接入 GitHub Actions

**目标**
- 把质量规范中的可自动验证项转化为每次 Rust 重构分支提交都会执行的 CI 检查。
- 避免仅以 `cargo test` 成功作为 Rust 质量完成的依据。

**变更**
- Rust Windows 2022 与 Ubuntu 22.04 job 增加 `cargo fmt -- --check`、`cargo check` 和 `cargo clippy --all-targets -- -D warnings`。
- 保留原有 Python ↔ Rust 跨语言兼容测试（该脚本内部执行 Rust 全量测试）。
- 新增静态检查 job：Node.js 检查 `web/app.js` 语法，Python compileall 检查应用、核心模块和测试源文件语法。
- 明确当前前端为原生 JavaScript，没有 TypeScript/Vite/npm 构建配置；不虚构 TS/Vite 构建通过状态。

**提交**
- `c6b6a49b` — ci: enforce Rust formatting check and Clippy gates
- `c065a64c` — ci: add frontend and Python syntax gates

**验证**
- 变更提交后 GitHub Actions 需针对最终提交重新运行；结果待核实。
- 新门禁目前不包含 Python 完整回归测试、依赖漏洞扫描、Action pinning、覆盖率阈值或 UOS 实机测试，这些仍是后续建设项。



### 2026-12-18：建立项目质量管理规范

**目标**
- 将开源社区成熟的工程质量实践转化为本项目可执行的研发、测试、审查和发布门禁。
- 固化质量优先、质量与开发量并重的迭代要求。

**参考与设计**
- 参考 LLVM Developer Policy、Google Engineering Practices、Rust Forge Review Policy、Apache Hop Code Review Guide、GitLab Code Review Guidelines、Clippy、SQA Baseline、OWASP Cryptographic Storage Cheat Sheet 和 GitHub Actions Security Hardening。
- 按本项目加密文件数据安全、Python/Rust 兼容、Windows/UOS 双平台和 UOS 目标设备约束进行裁剪。
- 明确 S0–S3 缺陷分级、测试分层、CI 证据规则、发布门槛和每轮质量检查清单。
- 固化用户提出的迭代调节规则：Bug 率高于 5% 时，下一轮计划开发量增加 15%；增量用于测试、审查和修复，不得降低质量门槛。

**变更**
- 新增 `QUALITY_MANAGEMENT.md`。
- 更新根目录 `README.md`、`DEVELOPMENT_GUIDE.md`、本文件和 `rust/README.md`，建立文档体系入口与职责边界。

**提交**
- `08bd0575` — docs: add project quality management standard（创建质量管理规范；后续入口更新提交另行记录）。

**CI**
- 本次为文档变更。最新已核查的 `5aa83087` 对应 Rust Rewrite Checks Run [50212651211](https://github.com/chase920/batch-crypto-tool/actions/runs/50212651211) 成功，UOS 20 Compatibility Baseline Run [50212651205](https://github.com/chase920/batch-crypto-tool/actions/runs/50212651205) 成功。
- 上述 CI 对应的是创建质量规范前的提交 `5aa83087`，不能冒充本次文档提交的 CI 证据；本次提交后的 CI 状态需以新运行记录为准。

**遗留**
- 本规范定义流程门槛，不代表尚未实现的自动化门禁已全部配置；后续应逐项将可自动检查项落入 GitHub Actions。


### 2026-12-18：开发知识库与历史机制建立

**目标**
- 将 Rust 和项目经验沉淀为长期文档。
- 让新开发者能够从技术栈、函数索引、测试方式和历史问题快速上手。
- 建立每轮研发同步更新文档的要求。

**变更**
- 新增 `DEVELOPMENT_GUIDE.md`：语言与技术栈、Rust 所有权/借用/错误处理、核心模块函数索引、文件与密码学安全、问题经验、测试和 CI 规范、外部参考资料。
- 更新根目录 `README.md`，增加开发文档入口。
- 新增本文件 `DEVELOPMENT_HISTORY.md`，记录迭代历史及证据规则。

**提交**
- `ad1188b5` — docs: add Rust and project engineering practices guide
- `f760f12f` — docs: link engineering guide from README
- `e68cd999` — docs: expand Rust references and atomic file caveats

**验证**
- Rust Rewrite Checks：Run [50205406008](https://github.com/chase920/batch-crypto-tool/actions/runs/50205406008)，Windows 2022 和 Ubuntu 22.04 两个 job 均成功。
- UOS 20 Compatibility Baseline：Run [50205406073](https://github.com/chase920/batch-crypto-tool/actions/runs/50205406073)，manylinux2014/glibc 2.17 x86_64 构建、基线输出验证和证据制品上传均成功。
- 注意：这只证明文档提交所对应源代码通过既有 CI/ABI 基线，不代表完整 Tauri 桌面应用或 UOS 实机验收通过。

### 2026-12-18：扫描器安全边界和平台测试证据澄清

**目标**
- 避免将符号链接过滤夸大为完整的路径安全保证。
- 让不同平台的测试数量差异有明确解释。
- 保留可核实的 Windows/Linux 和 glibc 2.17 CI 证据。

**变更**
- 记录基于路径的扫描/打开之间仍存在 TOCTOU 竞态窗口。
- 明确 Unix 符号链接专项测试按平台条件编译，Windows 与 Linux 测试数量可不同。
- 记录 UOS ABI 基线的构建和符号版本检查证据。

**相关提交**
- `a67f9e75` — Clarify scanner symlink race-safety boundary
- `fcac67c2` — Document scanner TOCTOU limitation in migration matrix
- `b3fa9d92` — Document scanner path-race security limitation
- `8f406d0c` — Record verified cross-platform and glibc 2.17 CI results
- `fff12383` — Clarify Windows and Linux test counts by platform

**验证**
- Rust Rewrite Checks：Run [50197799742](https://github.com/chase920/batch-crypto-tool/actions/runs/50197799742) 成功。
- UOS 20 Compatibility Baseline：Run [50197799744](https://github.com/chase920/batch-crypto-tool/actions/runs/50197799744) 成功。

### 2026-12-18：批量预览、WinZip AES 识别和 CI 修复

**目标**
- 防止扫描后未经确认就把未知文件加入加密队列。
- 避免普通 ZIP 或 ZipCrypto 被误判为本工具 WinZip AES 密文。
- 修复 CI 暴露的编译、测试和制品路径问题。

**变更**
- 新增 `batch::preview_encrypt`：已识别本工具密文进入跳过列表；未知文件进入待确认列表；显式确认后才进入待执行队列。
- ZIP 识别加强为解析中央目录，并联合检查条目数量、加密标志和 WinZip AES 方法号/额外字段。
- 修复 BatchPreview trait bound 编译问题。
- 修复 AES extra-field 比较边界问题。
- 修复扫描器递归测试未启用递归参数的问题。
- 修复 UOS ABI 证据制品复制路径问题。

**相关提交**
- `68491f2e` — Add safe scan-to-batch encryption preview
- `66a63129` — Restrict ZIP detection to WinZip AES entries
- `c42561e7` — Identify WinZip AES using validated AES-256 extra field
- `a76340e2` — Fix batch preview trait bounds from CI compiler feedback
- `d4e38d61` — Harden AES extra-field comparison
- `b30bc65b` — Fix scanner regression test to enable directory recursion
- `23fdcace` — Fix UOS compatibility artifact path collision
- `4314d380` — Export UOS ABI evidence to workflow artifact directory

**经验**
- 测试名称、调用参数和断言必须一致；测试“递归”时必须显式启用递归。
- ZIP 魔数不等于加密 ZIP；加密标志也不等于 WinZip AES。
- CI 编译反馈应转化为最小回归测试，而不是只修改到编译通过。
- 制品上传前必须验证源文件路径和目标目录真实存在。

**验证**
- 以上功能后续在 Run [50197799742](https://github.com/chase920/batch-crypto-tool/actions/runs/50197799742) 中通过 Windows/Linux Rust 检查。

### 2026-12-17：目录扫描和 ZIP 内容识别基础

**目标**
- 为后续批量任务建立确定性扫描能力。
- 避免仅凭 ZIP 文件头判断加密状态。

**相关提交（按 Git 历史）**
- `32804688` — Add safe deterministic filesystem scanner for batch workflows
- `d2bf6326` — Expose safe filesystem scanner module
- `b209f709` — Detect encrypted ZIP entries instead of ZIP signatures
- `1c150915` — Document safe filesystem scanning and encrypted ZIP detection
- `6bbc667b` — Avoid moving scan classification from borrowed entries
- `cbc0b3fd` — Make mixed scan-root test types explicit

**经验**
- 扫描结果需稳定排序、路径去重并独立记录遍历错误。
- 多根路径混合测试应显式构造不同路径类型。
- 借用数据的分类应避免不必要的所有权移动。
- 扫描只提供预览信息，不构成执行阶段的永久安全授权。

## 4. 已确认的历史功能基线（非完整发布清单）

截至 2026-12-18，Rust 工作区文档和迁移矩阵记录了以下底层能力：

- 流式 SHA-256、同目录临时文件和拒绝覆盖的安全新文件写入、流式复制。
- BENC1F1E v1/v2 解密兼容及与 Python 基线的交叉测试。
- WinZip AES-256 单条目处理和 Python pyzipper 双向兼容测试。
- CSV/TSV 原始字节 AES ZIP 往返 API，覆盖 BOM、CRLF、控制字节等边界。
- 文件内容分发、普通 ZIP/ZipCrypto 与本工具 AES ZIP 的区分。
- 只读目录扫描、扫描结果到批量预览、顺序批量任务和协作式取消。

**重要限制：** 上述为 Rust 核心层能力，不代表全部已接入 GUI。PDF、Office、普通 ZIP 原位加密、7z/RAR、完整密码日志、持久化任务队列、完整 Tauri 桌面壳及 UOS 实机验收的状态，必须以最新 `RUST_PORTING_MATRIX.md` 和 `rust/README.md` 为准。


### 2026-12-18：Clippy 首轮问题修复与 CI 诊断进一步解耦

**发现**
- 将 rustfmt 拆出后，Windows/Ubuntu 的 Rust job 不再被格式错误提前终止。
- 本次 Ubuntu `cargo check` 成功，Clippy 随后暴露 3 项 lint：`needless_option_as_deref`、`io_other_error`、`cloned_ref_to_slice_refs`。
- 前端 JavaScript 和 Python 静态检查成功。该次 job 在 Clippy 失败后仍未执行测试，说明测试与 lint 也需要独立诊断。

**代码修复**
- `file_dispatch.rs`：移除冗余 `Option::as_deref()`，直接对 ZIP extra data 执行 `is_some_and`；不改变 WinZip AES 识别条件。
- `safe_fs.rs`：测试注入错误改用 `io::Error::other`，保持模拟 I/O 失败语义。
- `scan.rs`：测试中用 `std::slice::from_ref` 替代克隆路径构造单元素切片。
- 每项均为局部 lint 修复，不修改生产算法或文件处理行为。

**CI 调整**
- 新增独立 `clippy` job，继续将 `-D warnings` 作为强制门槛。
- Rust Windows/Ubuntu job 保留 `cargo check` 与 Rust/跨语言测试，不再被 Clippy 失败提前阻断。
- 格式、Clippy、平台测试和前端/Python 静态检查分别报告；任一门禁失败仍会使整体工作流失败。

**提交**
- `f8c0fc7f` — fix: simplify WinZip AES extra-field option check
- `4a5223bb` — test: use io Error other constructor
- `665bd704` — test: avoid cloning missing scan root
- `d6cb70cb` — ci: isolate Clippy gate from Rust tests
- 质量规范文档更新：本记录所在提交链中。

**验证状态**
- 上述 lint 修复已提交，但尚未获得修复后对应 SHA 的 Clippy 成功证据。
- Rustfmt 差异仍未解决；Rust 测试结果也待新工作流运行完成。
- 不得把修复提交或工作流触发视为验证通过。

### 2026-12-18：Rust CI 诊断解耦与并行质量检查

**目标**
- 避免格式检查失败导致同一 job 后续编译、Clippy、单元测试和跨语言测试全部被跳过。
- 让格式质量门禁继续保持强制，同时收集独立的代码正确性诊断。

**变更**
- 将 `.github/workflows/rust-rewrite-check.yml` 的 `cargo fmt --check` 从 Windows/Ubuntu 测试 job 中拆出，新增独立 Ubuntu `formatting` job。
- Windows 2022 与 Ubuntu 22.04 的 Rust job 不再因格式不合规而提前终止，继续执行 `cargo check`、Clippy 和 Rust/跨语言测试。
- 格式 job 仍然作为工作流必需成功条件；此调整不放宽格式标准，只消除诊断链路上的不必要短路。
- 更新 `QUALITY_MANAGEMENT.md`，明确格式门禁独立执行的策略。

**验证**
- 变更已提交，GitHub Actions 已由 push 事件触发；必须以该提交对应的 format、Windows、Ubuntu、static-checks 和 UOS 运行结果为准。
- 工作流 YAML/脚本的实际运行结果尚待本次 Actions 完成；不能提前宣称检查通过。

**提交**
- `b8dbc614` — ci: isolate Rust formatting gate from test execution
- 质量规范文档提交：见本记录所在提交历史。

**剩余风险**
- Rust 源码原有 rustfmt 差异尚未修复；独立 job 仍会失败，合并门槛仍然不通过。
- 当前执行环境没有 Rust 工具链，无法在本地执行 `cargo fmt`；需要从有 Rust stable/rustfmt 的 runner 获取格式化结果后审查。
- 本轮不涉及 `main`、Python 保底分支或正式发布。

### 2026-12-18：质量门禁复核与格式修复执行环境阻塞

**复核范围**
- 重新读取 `rust-tauri-rewrite-v2` 分支、最近提交和 Actions 运行记录。
- 分支 HEAD 仍为 `9b123cdbd538fb6d454805be5a37d197021193a93d645025c51d8cd8b7e6d868`；`main` 未修改。
- Rust Rewrite Checks Run [50216817938](https://github.com/chase920/batch-crypto-tool/actions/runs/50216817938) 对应源码提交 `ca4e92bd`：前端/Python 静态检查成功；Windows 2022 与 Ubuntu 22.04 的 Rust job 均在 `cargo fmt --check` 失败；`cargo check`、Clippy、Rust 单元及跨语言测试均被跳过。
- Rust UOS 20 Compatibility Baseline Run [50216900095](https://github.com/chase920/batch-crypto-tool/actions/runs/50216900095) 对应源码提交 `9b123cdb`，运行成功；该结果仅代表既有 UOS ABI/构建基线通过，不代表完整 Tauri 应用或目标 UOS 20 实机验收通过。
- 进一步查看 Windows job 日志，确认格式差异来自 Rustfmt 对代码布局的标准化，不是 Rust 编译器或业务测试错误。失败文件包括前述 8 个 Rust 模块。

**执行环境限制**
- 当前执行容器未安装 `rustfmt`、`cargo`；且无法解析访问 GitHub 主机，不能在本地安全地拉取仓库并运行格式化。
- 不能仅凭 CI 日志中的局部差异手工重写整个 Rust crate，也不能关闭/弱化 `cargo fmt --check` 来制造绿色结果。
- 本轮因此未提交格式化代码，避免不完整或未经真实 Rustfmt 验证的改动进入主开发分支。

**当前状态与下一步**
- 格式门禁仍为阻断状态；check、Clippy 和测试尚未执行，不得标记通过。
- 下一步需在具备 Rust stable + rustfmt 的受控开发环境执行 `cargo fmt --manifest-path rust/Cargo.toml`，审阅纯格式化 diff 后提交，再由 Windows/Ubuntu CI 执行完整验证。
- 现有分支保护查询显示该分支未启用保护规则或必需状态检查；质量门禁工作流当前是自动报告，不等于 GitHub 已强制阻止未通过的 PR 合并。启用保护规则需具备仓库管理权限并在确认规则后单独配置。

### 2026-12-18：质量门禁首次运行结果与格式债务发现

**CI 证据**
- Rust Rewrite Checks Run [50216793301](https://github.com/chase920/batch-crypto-tool/actions/runs/50216793301)，对应提交 `c065a64c`：静态检查 job 成功（Node.js `node --check web/app.js`、Python `compileall` 均通过）；Ubuntu Rust job 在 `cargo fmt --check` 失败，后续 `cargo check`、Clippy 和 Rust/跨语言测试因此被跳过；Windows job 当时仍在运行，不能计为通过。
- 格式检查日志显示 `aes_zip.rs`、`batch.rs`、`csv_tsv.rs`、`file_dispatch.rs`、`legacy_container.rs`、`lib.rs`、`safe_fs.rs`、`scan.rs` 等文件存在 rustfmt 差异。
- 随后提交 `6e0068f6` 的 Rust Rewrite Checks Run [50216813118](https://github.com/chase920/batch-crypto-tool/actions/runs/50216813118) 当时仍在运行；其 UOS 基线 Run [50216813195](https://github.com/chase920/batch-crypto-tool/actions/runs/50216813195) 因后续提交触发并发取消。不得将取消记录写为通过。

**结论与后续**
- 新门禁已成功发现原先 CI 未检查的格式一致性问题；这是既有格式债务，不是本次工作流语法错误。
- 下一项修复任务是对 Rust crate 执行统一 `cargo fmt` 并提交纯格式化变更，然后重新运行 fmt、check、Clippy、全量测试及 Windows/Linux 双平台检查。
- 在格式化修复及完整 CI 通过前，Rust 质量门禁状态为**未通过/待修复**，不得合并或发布。
- 当前前端是原生 JavaScript，Node.js 语法检查成功；仓库无 TypeScript/Vite 配置，因此没有声称通过 TS/Vite 编译。

## 5. 每轮研发记录模板

新记录追加在本文件最前面的“重要迭代记录”之后，保持时间倒序：

```markdown
### YYYY-MM-DD：迭代标题

**目标**
- 本轮要解决的用户问题/技术债。

**变更**
- 模块、函数、前端、工作流和文档变更。

**问题与根因**
- 现象、复现条件、证据；未确认原因必须标记待验证。

**解决方案**
- 代码改动及设计取舍。

**测试**
- fmt / check / clippy / Rust tests：
- Python ↔ Rust 交叉测试：
- Windows Actions：
- Ubuntu Actions：
- UOS ABI 基线：
- UOS/Windows 实机验收：

**提交与关联**
- Commit：
- PR：
- Actions：
- 迁移矩阵/技术手册更新：

**剩余风险**
- 未实现、未覆盖平台、待验证问题。
```

## 6. 研发历史维护要求

1. 每轮实质性研发完成后追加记录；仅有计划、未落地代码的事项不得记为完成。
2. 一个迭代可包含多个提交，必须列出关键提交 SHA；不要只记录最终提交而丢失修复过程。
3. 测试记录必须对应具体 commit SHA 和 Actions run；不能把旧提交的绿色结果套用到新代码。
4. CI 被取消、排队、Runner 未启动或缺少步骤时，明确写明状态，不得写“测试通过”。
5. 失败后修复的过程应保留：失败现象、根因、修复提交和最终验证链接。
6. 版本发布另设发布记录，注明 tag、版本号、安装包、校验和、平台实测及回滚方式。
7. 不覆盖历史记录；发现错误时追加更正说明并链接原记录。
8. 每次新增格式支持，记录真实样本来源、外部工具互操作性、边界测试及不支持条件。
9. 每次安全相关变更，记录威胁模型、保证范围和剩余风险。
10. 文档与代码同 PR/同一研发任务更新；若因紧急修复暂时无法同步，必须在该轮结束前补齐。


### 2026-12-21：启动 P0/P1 集中攻坚，提交 PDF 原生 AES-256 适配首版

**本轮起始检查**
- 确认维护分支为 `rust-tauri-rewrite-v2`；未在 `main`、Python 保底分支或 PR #3（该 PR 是独立 Windows/UOS 启动修复分支）上修改代码。
- 当前迁移矩阵确认：扫描/预览/批量执行器已有 Rust API，但没有 Tauri 命令桥接、任务 UI 或持久化队列；PDF 原生加密此前未实现。
- 复核历史 SHA `9b123cdb` 的 Actions：Windows 2022 与 Ubuntu 22.04 均因 rustfmt 检查失败而跳过 cargo check、Clippy 和测试；前端/Python 静态检查成功；同 SHA 的 UOS glibc 2.17 基线成功。该证据不覆盖本轮新提交。
- 仓库现有工作流只有 push / pull_request / workflow_dispatch 触发器；当前 GitHub 连接器未提供 workflow_dispatch 动作。通过连接器 API 写入的提交没有返回对应 Actions run，因此本轮新增代码目前标记为“待 CI 验证”，不将其表述为通过。

**P1 PDF 代码变更**
- 固定新增依赖 `pdf-encrypt = 0.3.1` 和 `lopdf = 0.40.0`，调用成熟 PDF Standard Security Handler 实现，默认采用 PDF 2.0 AES-256。
- 新增 `rust/src/pdf.rs`：PDF 魔数检查、加密字典识别、加密到新文件、解密到显式目标、输出密码验证、失败关闭和源文件保留。
- 加密输出使用 `<stem>.protected.pdf`；临时工作区位于目标目录内，完成校验后才通过 no-clobber 安全复制发布。
- `file_dispatch` 新增 `ContainerKind::Pdf`，PDF 密文按内部加密字典识别，并将 PDF 加密/解密接入批量执行器使用的统一分发入口。
- 新增测试：AES-256 加密/解密往返、Unicode 密码、源文件保留、错误密码不发布输出、重复加密拦截、目标冲突不覆盖、损坏 PDF 失败关闭及 PDF 分发测试。
- 更新 `RUST_PORTING_MATRIX.md`、`rust/README.md`，明确 P1 PDF 已提交但尚未通过本轮 CI；明确 P0 Tauri UI 仍未完成。

**相关提交**
- `daf35675` — pin PDF security handler dependencies
- `c5794251` — add native PDF AES-256 encryption and verification
- `8a34ab4d` — expose PDF crypto module
- `6ab769d7` — route native PDF encryption and decryption
- `440cc7ea` — cover native PDF dispatch round trip
- `bc5bb25d` — update P0 batch and P1 PDF migration status
- `7dae7320` — document native PDF support and P0 UI gap

**验证状态与风险**
- 新增 PDF 代码尚未在 Windows/Ubuntu/UOS CI 编译或执行；不得标记 P1 已验收。
- 尚未在 Adobe Acrobat/Reader、Edge、Chrome 或其他主流 PDF 阅读器中验证 AES-256 打开兼容性。
- PDF 签名、表单、嵌入附件、XFA、增量更新和特殊厂商扩展的保留情况尚未建立样本矩阵。
- P0 的 Tauri 2 应用壳、命令桥接、前端进度/取消/错误报告及持久化队列尚未实现；本轮尚未达到用户要求的 P0/P1 停止条件。
- 未发布版本、未创建正式 tag、未合并任何分支。


### 2026-12-21：P0 Tauri 桌面业务闭环与可恢复批量任务首版

**起始检查**
- 研发范围仅限 `rust-tauri-rewrite-v2`。PR #4 仍为 Draft，base 为 `main`，不得合并；PR #3 是独立 UOS/Windows 修复分支，不纳入本轮。
- 本轮检查的 Rust 分支已有核心扫描、预览、批量执行 API，但不存在 `src-tauri`、桌面入口或 UI。
- 对此前 PDF 依赖核对 docs.rs：`pdf-encrypt 0.3.1` 的 `encrypt_pdf` / `decrypt_pdf` 文件接口存在，默认加密配置为 AES-256；这只能确认 API 文档，不能替代本项目编译和真实 PDF 互操作测试。
- 最新 SHA 的 Actions 查询（push 与 pull_request）均未返回运行记录。GitHub 连接器未提供 workflow_dispatch；容器无 Rust/rustfmt 工具链，且外网 DNS 不可用，不能在本地编译或生成 rustfmt 补丁。

**P0 代码变更**
- 新增独立 `rust/desktop` Tauri 2 crate，避免把桌面运行时依赖引入纯 Rust 核心库。
- 新增 Tauri 2 配置、构建脚本、Windows GUI 入口、最小权限 capability 与原生 dialog 插件。
- 新增中文桌面界面：原生多文件/文件夹选择、递归扫描、扫描结果、加密预览、未识别文件显式确认、加密/解密、密码输入、进度、取消、成功/失败报告。
- 新增 Tauri commands：`scan_files`、`preview_encryption`、`start_batch`、`cancel_batch`、`list_pending_jobs`、`resume_pending_job`、`read_job_history`。
- 批量任务放入 Tauri blocking pool，不在 UI 线程执行；进度与完成结果通过事件推送。
- 本地 app-data 中以 JSONL 持久化任务定义、进度和结果；不写入密码。异常退出后可列出未完成任务，要求重新输入密码后重新执行；这是整批重跑，不是断点续传，已有输出仍因 no-clobber 规则拒绝覆盖。
- 解密默认输出名改为 `<stem>.decrypted.<ext>`，避免默认覆盖原件；可通过 UI 提供显式目标路径。
- 新增默认解密输出路径单元测试。

**CI 变更**
- Rust Rewrite Checks 加入 Ubuntu Tauri 系统依赖安装、Windows/Ubuntu 桌面 crate 编译与测试、桌面 JS 语法和 Tauri JSON 配置检查。
- rustfmt patch 生成步骤现在覆盖核心 crate 与桌面 crate。
- 这些是工作流配置变更；当前提交未获得 Actions run，不能声称 CI 通过。核心 crate 现有 rustfmt 债务仍需在实际 Actions 中生成/应用补丁。

**关键提交**
- `b98425d5` — Tauri 桌面 crate manifest
- `7847e352` — 桌面入口
- `7f344879` — Tauri 命令桥接与任务日志初版
- `0a0dccf0` — 释放完成任务状态并注册 dialog 插件
- `93478227` — 文件选择权限
- `68f8c98a` — 原生文件/目录选择 UI
- `d8919bfd` — 安全默认解密输出路径
- `53fb5806` — 默认输出路径测试
- `3a4b50bb` / `85ec025e` / `9040b18f` — 持久化任务定义、中断任务重新执行、恢复防重复及任务注册顺序修复
- `75efe6f6` / `3a3aeace` / `bad1e95c` — Windows/Linux 桌面编译、测试和静态检查工作流
- `758b6348` — Rust README 更新
- `9ab38504` — 迁移矩阵更新
- `29a62e93` — 修正预览命令中误放的任务快照变量

**尚未验收**
- Tauri crate 在 Windows/Ubuntu 编译与单测尚无本轮 Actions 证据；桌面 UI 未进行实际点击/文件选择测试。
- UOS 20 GTK/WebKitGTK 依赖、兆芯设备启动、DEB 打包安装/卸载未测试；glibc 2.17 核心库基线不能替代 Tauri 桌面验证。
- PDF P1 新依赖与测试同样没有本轮 Windows/Linux Actions 证据，亦未完成 Adobe Reader/Edge/Chrome 互操作。
- rustfmt 质量门禁此前失败，当前核心 Rust 文件的格式债务仍待 CI patch 修复。
- 任务恢复采用整批重跑，不保存密码、不保存单文件断点；如果此前部分文件已成功输出，恢复时会因目标已存在而报告冲突，需要用户处理后再次执行。
- 本轮未合并 PR、未修改 main/Python 保底分支、未创建 tag、未发布安装包。


### 2026-12-21：P0 桌面任务恢复与 CI 静态质量补强（追加记录）

- 修复 UI 路径列表换行拼接，避免多文件选择被当成一个路径；修复 UI 初始化尾部脚本语法并增加任务完成后队列刷新。
- 提交后清空前端密码输入框；桌面任务线程使用 `zeroize::Zeroizing<String>` 管理密码缓冲区，任务日志不保存密码。
- 任务 ID 使用纳秒时间戳、进程 ID 和进程内计数器，降低跨进程日志文件名碰撞风险。
- JSONL 日志追加前检查最后一个字节；若进程崩溃留下未换行的尾记录，追加前补齐换行，避免新记录与残缺记录拼接。
- 扫描和预览命令改为在 Tauri blocking pool 中执行，避免目录扫描占用 UI/async worker；批量任务句柄显式保留为 detached task。
- 默认解密输出路径补充无文件名/无扩展名路径边界处理。
- CI 增加桌面 crate Clippy（warnings denied）；Linux clippy runner 安装 Tauri 2 WebKitGTK/GTK 系统依赖。
- 使用本地 Node.js 22 对镜像的桌面 `app.js` 执行 `node --check`，语法检查通过；该检查不是 Tauri WebView 交互测试。
- 最新提交 `926e1cb0` 的 Actions push 与 pull_request 查询仍均无 run 记录；PR #4 重新打开后仍未触发工作流。没有 Rust/rustfmt 工具链，不能本地 cargo check/test/fmt/clippy。
- 仍需在 GitHub Actions 获得 Windows 2022 / Ubuntu 22.04 绿色构建，应用 rustfmt patch 并复测；UOS GTK/WebKitGTK/兆芯实机与 PDF 阅读器互操作继续列为阻断验收项。


### 2026-12-21：P0/P1 代码复核与最终验收阻塞记录

- 复核 PDF 验证逻辑后，将“密码验证”和“磁盘加密状态验证”拆开：先用指定密码成功加载输出，再重新无密码读取磁盘文件并检查 /Encrypt 字典，避免把已认证内存文档的状态误当作磁盘文件加密状态。
- 复核 Tauri 桌面任务恢复流程，增加恢复互斥预留，避免两个并发恢复请求启动重复任务；只有旧任务日志成功写入 resumed 标记后才释放预留。
- 桌面扫描与预览均在 Tauri blocking pool 执行；批量任务也在 blocking pool 执行，UI 通过事件获取进度和结果。
- 桌面密码在 Rust 任务线程使用 zeroize::Zeroizing<String>；前端提交后清空密码框，JSONL 不记录密码。
- 更新 DEVELOPMENT_GUIDE.md、QUALITY_MANAGEMENT.md、RUST_REWRITE_PLAN.md，把 Tauri 桌面壳和 PDF 实施状态写入工程文档，并明确任务恢复不是断点续传、密码清单/加密审计日志仍未完成。
- 核对 Tauri 2 官方文档：dialog 插件支持多文件/目录选择，withGlobalTauri 可通过 window.__TAURI__.dialog.open 调用；Linux Tauri 2 的 WebKitGTK 4.1 依赖与 Ubuntu 22.04 基线相符。
- 核对 pdf-encrypt 0.3.1 docs.rs：encrypt_pdf 默认 AES-256，decrypt_pdf 使用提供的密码；lopdf 文档确认 /Encrypt 字典可用于检测磁盘加密状态。此为 API/文档核验，不等于本项目构建和阅读器互操作通过。
- 最新分支提交：9e92bdbc。Actions push 与 pull_request 仍无运行记录；PR #4 保持 Draft，重新打开也未触发工作流。当前无法执行 Rust 编译、rustfmt、Clippy 和单测。
- **最终结论：P0/P1 代码实现已大幅推进，但尚未达到质量管理规范的验收停止条件。** 未合并 main、未修改 Python 保底分支、未创建正式 tag、未发布安装包。


### 2026-12-21：P0 应用关闭与批量任务协作式清理

- Tauri 窗口收到关闭请求时先阻止立即退出，向所有活动批量任务发送协作式取消标志；当前文件操作结束后，批量引擎不再启动后续文件。
- 桌面进程等待活动任务清理，最多 30 秒后关闭窗口；UI 显示“正在取消后续任务并等待当前文件安全结束”状态。
- 新增单元测试验证关闭请求会向所有活动任务设置取消标志。
- 该实现不强杀当前文件操作；若单个文件操作超过 30 秒，关闭超时仍可能终止进程，未完成任务由 JSONL 日志保留并在下次启动时重新执行。尚需 Windows/UOS 实机验证窗口事件和线程退出时序。
- 最新相关提交：`24adcde9`（关闭请求取消）、`3b96619f`（等待任务退出）、`ec1058c6`（通知 UI）、`6b3e651b`（修复 UI 监听器换行语法）。


### 2026-12-21：P0 窗口关闭等待与 UI 反馈补充

- CloseRequested 首次触发时调用 prevent_close，发出 shutdown-requested 事件并设置所有活动任务的取消标志。
- 任务队列清空后由后台阻塞线程再次调用 window.close；第二次关闭事件因 closing 原子标志已设置而放行。
- 最多等待 30 秒，避免单文件 I/O 异常导致窗口永久无法关闭；超时后退出，JSONL 未完成记录保留供下次启动重新执行。
- UI 在等待期间禁用新的任务启动/取消按钮并显示清理提示。
- Node.js 22 对镜像 UI 脚本执行 node --check 通过；Tauri WindowEvent 关闭 API 已核对官方 docs.rs；仍需实际 Windows/UOS 窗口事件测试。
- 相关提交：3b96619f、ec1058c6、bb47a790、6b3e651b。


### 2026-12-21：首次触发 Rust/UOS CI，Runner 阶段失败

- 通过 PR #4 重新打开触发了当前分支 SHA 的 push workflow：Rust Rewrite Checks run `50744939998`（run #197）；UOS 20 Compatibility Baseline run `50744939967`（run #151）。
- Rust workflow 的 Windows、Ubuntu、Clippy、formatting、static-checks 五个 job 均 completed/failure；UOS glibc 2.17 job 也 completed/failure。
- 查询全部 job steps 返回空数组，job logs URL 为 null；下载 job logs 返回 BlobNotFound，run artifacts 为空。说明失败发生在步骤日志/runner 执行之前，无法从现有证据判断是私有仓库 hosted runner 配额、runner 分配还是其他 GitHub Actions 服务问题。
- 已对两个 workflow run 执行 rerun-failed-jobs；重跑后仍无步骤日志并失败。不能把这次结果归因于 Rust 源码编译错误，也不能标记测试通过。
- 仓库当前为 private；建议仓库管理员检查 GitHub Actions billing/minutes、Actions enabled 状态及 runner availability，或提供可用 self-hosted runner。待 runner 可执行后，优先获取 rustfmt-review-patch，再根据实际编译/测试日志修复。


### 2026-12-21：修复 Tauri AppState 源码分隔符并复查 CI

- 在 `rust/desktop/src/lib.rs` 发现 AppState 的 `cancellations` 字段后包含字面量 `\\n`，而非源码换行；该内容会导致 Rust 语法解析失败。已在提交中改为真实换行。
- 修复提交：`0c9d44e657f58382e4f151d7d722fa08c74f2f42cb7ecad0cd10bf01c7020723`。
- 该 push 触发 Rust Rewrite Checks run #200（`50748772300`）及 UOS 20 Compatibility Baseline run #154（`50748772344`）；所有 job 再次在步骤启动前显示 failure，steps 为 null、logs_url 为 null，仍无可读取的构建日志。不能据此认定源码编译成功或失败。
- 当前仍缺 Rust 工具链，无法本地 cargo check/test/fmt/clippy。下一步必须先恢复 GitHub Actions runner 执行能力，再根据实际日志验收；UOS ABI workflow 不是 UOS GUI 实机测试。
