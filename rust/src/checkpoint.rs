//! 单文件级断点续传与幂等恢复模块（`rust/src/checkpoint.rs`）。
//!
//! 设计目标：
//! - 替代“整批重跑”的恢复策略：按 `item_id` 追加式记录每个文件的执行状态。
//! - 恢复时自动跳过已完成且输出仍存在（以及可选 SHA-256 校验通过）的条目；
//!   对中断时处于 `InProgress`、`Pending` 或 `Failed` 的条目生成待执行队列。
//! - 严格不存储明文密码；恢复时仍由调用方重新输入密码或从加密审计日志读取。
//! - JSONL 尾部若因掉电/强杀产生半行，读取时记录警告而不影响前序已完成记录。

use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 单文件任务状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemState {
    Pending,
    InProgress,
    Completed,
    Skipped,
    Failed,
}

/// 追加写入检查点 JSONL 的单条状态事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointEvent {
    pub job_id: String,
    pub item_id: String,
    pub source_path: String,
    pub output_path: Option<String>,
    pub state: ItemState,
    pub output_sha256: Option<String>,
    pub error: Option<String>,
    pub timestamp_ms: u64,
}

/// 重放事件后聚合出的单个文件最终状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemSnapshot {
    pub job_id: String,
    pub item_id: String,
    pub source_path: String,
    pub output_path: Option<String>,
    pub state: ItemState,
    pub output_sha256: Option<String>,
    pub error: Option<String>,
    pub last_timestamp_ms: u64,
}

/// 检查点加载结果。
#[derive(Debug)]
pub struct CheckpointLoadResult {
    pub items: BTreeMap<String, ItemSnapshot>,
    /// 被忽略的损坏行（1-based 行号, 错误信息）。
    pub corrupted_lines: Vec<(usize, String)>,
}

/// 断点续传恢复计划。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumePlan {
    /// 可安全跳过的已完成条目 ID。
    pub completed_ids: Vec<String>,
    /// 本身标记为跳过（如已加密）的条目 ID。
    pub skipped_ids: Vec<String>,
    /// 需要重新执行的条目 ID（含 Pending、中断的 InProgress、Failed，
    /// 以及输出文件缺失或校验不一致的 Completed）。
    pub to_execute_ids: Vec<String>,
    /// 因输出缺失或 SHA-256 不一致而被重新入队的原 Completed 条目。
    pub invalidated_completed_ids: Vec<(String, String)>,
}

/// 追加写入一条检查点事件并调用 `sync_all`。
pub fn append_event(path: &Path, event: &CheckpointEvent) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建检查点目录失败: {}", parent.display()))?;
        }
    }
    let mut line = serde_json::to_string(event).context("序列化检查点事件失败")?;
    line.push('\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("打开检查点文件失败: {}", path.display()))?;
    file.write_all(line.as_bytes())
        .with_context(|| format!("写入检查点事件失败: {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("同步检查点文件失败: {}", path.display()))?;
    Ok(())
}

/// 从检查点 JSONL 读取并重放指定 `job_id` 的状态（按 `item_id` 后写覆盖）。
pub fn load_job_state(path: &Path, job_id: &str) -> Result<CheckpointLoadResult> {
    let file = File::open(path)
        .with_context(|| format!("打开检查点文件失败: {}", path.display()))?;
    let reader = BufReader::new(file);

    let mut items = BTreeMap::new();
    let mut corrupted_lines = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = match line_res {
            Ok(l) => l,
            Err(err) => {
                corrupted_lines.push((line_no, format!("读取行失败: {}", err)));
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let event: CheckpointEvent = match serde_json::from_str(trimmed) {
            Ok(e) => e,
            Err(err) => {
                corrupted_lines.push((line_no, format!("JSON 解析失败: {}", err)));
                continue;
            }
        };
        if event.job_id != job_id {
            continue;
        }

        items.insert(
            event.item_id.clone(),
            ItemSnapshot {
                job_id: event.job_id,
                item_id: event.item_id,
                source_path: event.source_path,
                output_path: event.output_path,
                state: event.state,
                output_sha256: event.output_sha256,
                error: event.error,
                last_timestamp_ms: event.timestamp_ms,
            },
        );
    }

    Ok(CheckpointLoadResult {
        items,
        corrupted_lines,
    })
}

/// 基于已记录的检查点状态与当前磁盘输出校验，生成单文件级断点续传计划。
pub fn build_resume_plan(
    snapshots: &BTreeMap<String, ItemSnapshot>,
    expected_item_ids: &[String],
    verify_output_hash: bool,
) -> ResumePlan {
    let mut completed_ids = Vec::new();
    let mut skipped_ids = Vec::new();
    let mut to_execute_ids = Vec::new();
    let mut invalidated_completed_ids = Vec::new();
    let mut seen = HashSet::new();

    for item_id in expected_item_ids {
        if !seen.insert(item_id.clone()) {
            continue;
        }
        match snapshots.get(item_id) {
            None => to_execute_ids.push(item_id.clone()),
            Some(snap) => match snap.state {
                ItemState::Skipped => skipped_ids.push(item_id.clone()),
                ItemState::Pending | ItemState::InProgress | ItemState::Failed => {
                    to_execute_ids.push(item_id.clone());
                }
                ItemState::Completed => match check_completed_output(snap, verify_output_hash) {
                    Ok(()) => completed_ids.push(item_id.clone()),
                    Err(reason) => {
                        invalidated_completed_ids.push((item_id.clone(), reason));
                        to_execute_ids.push(item_id.clone());
                    }
                },
            },
        }
    }

    ResumePlan {
        completed_ids,
        skipped_ids,
        to_execute_ids,
        invalidated_completed_ids,
    }
}

fn check_completed_output(snap: &ItemSnapshot, verify_hash: bool) -> std::result::Result<(), String> {
    let out_path_str = snap
        .output_path
        .as_deref()
        .ok_or_else(|| "检查点缺少 output_path".to_string())?;
    let out_path = Path::new(out_path_str);
    if !out_path.exists() {
        return Err(format!("输出文件已不存在: {}", out_path_str));
    }
    if verify_hash {
        if let Some(expected_sha) = snap.output_sha256.as_deref() {
            let actual_sha = stream_sha256_hex(out_path)
                .map_err(|e| format!("计算输出文件 SHA-256 失败: {}", e))?;
            if actual_sha != expected_sha {
                return Err(format!(
                    "输出文件 SHA-256 不一致（预期 {}，实际 {}）",
                    expected_sha, actual_sha
                ));
            }
        }
    }
    Ok(())
}

/// 流式计算文件 SHA-256（小写 hex），避免大文件整体读入内存。
pub fn stream_sha256_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path)
        .with_context(|| format!("打开文件计算 SHA-256 失败: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("读取文件失败: {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn ev(
        job_id: &str,
        item_id: &str,
        state: ItemState,
        out: Option<String>,
        sha: Option<String>,
        ts: u64,
    ) -> CheckpointEvent {
        CheckpointEvent {
            job_id: job_id.to_string(),
            item_id: item_id.to_string(),
            source_path: format!("/src/{}.bin", item_id),
            output_path: out,
            state,
            output_sha256: sha,
            error: None,
            timestamp_ms: ts,
        }
    }

    #[test]
    fn resume_skips_completed_and_retries_interrupted_or_failed() {
        let dir = tempdir().unwrap();
        let ckpt = dir.path().join("job.ckpt.jsonl");
        let out_a = dir.path().join("a.out");
        std::fs::write(&out_a, b"ok-data").unwrap();
        let sha_a = stream_sha256_hex(&out_a).unwrap();

        append_event(
            &ckpt,
            &ev("j1", "a", ItemState::InProgress, None, None, 1),
        )
        .unwrap();
        append_event(
            &ckpt,
            &ev(
                "j1",
                "a",
                ItemState::Completed,
                Some(out_a.to_string_lossy().to_string()),
                Some(sha_a),
                2,
            ),
        )
        .unwrap();
        append_event(&ckpt, &ev("j1", "b", ItemState::Skipped, None, None, 3)).unwrap();
        append_event(
            &ckpt,
            &ev("j1", "c", ItemState::InProgress, None, None, 4),
        )
        .unwrap();
        append_event(&ckpt, &ev("j1", "d", ItemState::Failed, None, None, 5)).unwrap();

        let mut f = OpenOptions::new().append(true).open(&ckpt).unwrap();
        write!(f, "{{\"job_id\":\"j1\",\"item_id\":\"e\"").unwrap();

        let loaded = load_job_state(&ckpt, "j1").unwrap();
        assert_eq!(loaded.corrupted_lines.len(), 1);

        let expected = vec![
            "a".to_string(),
            "b".to_string(),
            "c".to_string(),
            "d".to_string(),
            "e".to_string(),
        ];
        let plan = build_resume_plan(&loaded.items, &expected, true);
        assert_eq!(plan.completed_ids, vec!["a"]);
        assert_eq!(plan.skipped_ids, vec!["b"]);
        assert_eq!(plan.to_execute_ids, vec!["c", "d", "e"]);
        assert!(plan.invalidated_completed_ids.is_empty());
    }

    #[test]
    fn resume_requeues_completed_when_output_missing_or_corrupted() {
        let dir = tempdir().unwrap();
        let ckpt = dir.path().join("job.ckpt.jsonl");
        let out_missing = dir.path().join("missing.out");
        let out_tampered = dir.path().join("tampered.out");
        std::fs::write(&out_tampered, b"original").unwrap();
        let sha_original = stream_sha256_hex(&out_tampered).unwrap();
        std::fs::write(&out_tampered, b"modified").unwrap();

        append_event(
            &ckpt,
            &ev(
                "j2",
                "m",
                ItemState::Completed,
                Some(out_missing.to_string_lossy().to_string()),
                None,
                1,
            ),
        )
        .unwrap();
        append_event(
            &ckpt,
            &ev(
                "j2",
                "t",
                ItemState::Completed,
                Some(out_tampered.to_string_lossy().to_string()),
                Some(sha_original),
                2,
            ),
        )
        .unwrap();

        let loaded = load_job_state(&ckpt, "j2").unwrap();
        let plan = build_resume_plan(&loaded.items, &["m".into(), "t".into()], true);
        assert!(plan.completed_ids.is_empty());
        assert_eq!(plan.to_execute_ids, vec!["m", "t"]);
        assert_eq!(plan.invalidated_completed_ids.len(), 2);
    }
}
