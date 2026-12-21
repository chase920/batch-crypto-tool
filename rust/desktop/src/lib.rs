//! Tauri command bridge and durable batch-job journal for the desktop UI.
use batch_crypto_tool::{batch, scan};
use serde::Serialize;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::{AppHandle, Emitter, Manager, State};

static NEXT_JOB_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct AppState {
    cancellations: Arc<Mutex<std::collections::HashMap<String, Arc<AtomicBool>>>>,\n    closing: AtomicBool,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScanRequest {
    paths: Vec<String>,
    recursive: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanEntryDto {
    path: String,
    status: String,
    content_type: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanResponse {
    entries: Vec<ScanEntryDto>,
    issues: Vec<String>,
    skipped_symlinks: usize,
    encrypted_count: usize,
    unrecognized_count: usize,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreviewRequest {
    paths: Vec<String>,
    recursive: bool,
    confirm_unrecognized: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewResponse {
    ready: Vec<String>,
    already_encrypted: Vec<String>,
    awaiting_confirmation: Vec<String>,
    issues: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchRequest {
    action: String,
    paths: Vec<String>,
    destinations: Option<Vec<String>>,
    recursive: bool,
    confirm_unrecognized: bool,
    password: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProgressEvent {
    job_id: String,
    current: usize,
    total: usize,
    source: String,
    succeeded: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PendingJobDto {
    job_id: String,
    action: String,
    paths: Vec<String>,
    recursive: bool,
    confirm_unrecognized: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CompletionEvent {
    job_id: String,
    total: usize,
    completed: usize,
    succeeded: usize,
    failed: usize,
    pending: usize,
    cancelled: bool,
    successes: Vec<String>,
    failures: Vec<String>,
}

fn request_cancel_all(state: &AppState) {
    if let Ok(jobs) = state.cancellations.lock() {
        for cancel in jobs.values() {
            cancel.store(true, Ordering::Release);
        }
    }
}

fn default_decryption_destination(source: &std::path::Path) -> PathBuf {
    let name = source.file_name().unwrap_or(std::ffi::OsStr::new("file")).to_string_lossy();
    let base = if name.to_ascii_lowercase().ends_with(".protected.pdf") {
        name[..name.len() - ".protected.pdf".len()].to_string() + ".pdf"
    } else if name.to_ascii_lowercase().ends_with(".enc") {
        name[..name.len() - 4].to_string()
    } else if name.to_ascii_lowercase().ends_with(".zip") {
        name[..name.len() - 4].to_string()
    } else {
        format!("{name}.decrypted")
    };
    let base_path = PathBuf::from(base);
    let file_stem = base_path.file_stem().unwrap_or(std::ffi::OsStr::new("file")).to_string_lossy();
    match base_path.extension().and_then(|value| value.to_str()) {
        Some(extension) => source.with_file_name(format!("{file_stem}.decrypted.{extension}")),
        None => source.with_file_name(format!("{file_stem}.decrypted")),
    }
}

fn scan_response(report: scan::ScanReport) -> ScanResponse {
    let entries = report.entries.iter().map(|entry| ScanEntryDto {
        path: entry.path.display().to_string(),
        status: match &entry.kind {
            scan::ScanKind::Encrypted(kind) => format!("已加密：{kind:?}"),
            scan::ScanKind::NotOurContainer => "未识别，需确认".to_string(),
        },
        content_type: entry.content.map(|kind| format!("{kind:?}")),
    }).collect();
    ScanResponse {
        entries,
        issues: report.issues.iter().map(|issue| format!("{}：{}", issue.path.display(), issue.error)).collect(),
        skipped_symlinks: report.skipped_symlinks,
        encrypted_count: report.encrypted_count(),
        unrecognized_count: report.unrecognized_count(),
    }
}

fn journal_path(app: &AppHandle, job_id: &str) -> Result<PathBuf, String> {
    let root = app.path().app_data_dir().map_err(|error| error.to_string())?;
    Ok(root.join("jobs").join(format!("{job_id}.jsonl")))
}

fn append_journal(app: &AppHandle, job_id: &str, record: &impl Serialize) -> Result<(), String> {
    let path = journal_path(app, job_id)?;
    let parent = path.parent().ok_or_else(|| "任务日志目录无效".to_string())?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let mut file = OpenOptions::new().create(true).append(true).read(true).open(path)
        .map_err(|error| error.to_string())?;
    if file.metadata().map_err(|error| error.to_string())?.len() != 0 {
        file.seek(SeekFrom::End(-1)).map_err(|error| error.to_string())?;
        let mut last = [0_u8; 1];
        file.read_exact(&mut last).map_err(|error| error.to_string())?;
        if last[0] != b'\n' {
            file.write_all(b"\n").map_err(|error| error.to_string())?;
        }
    }
    serde_json::to_writer(&mut file, record).map_err(|error| error.to_string())?;
    file.write_all(b"\n").map_err(|error| error.to_string())?;
    file.sync_data().map_err(|error| error.to_string())
}

#[tauri::command]
async fn scan_files(request: ScanRequest) -> Result<ScanResponse, String> {
    if request.paths.is_empty() {
        return Err("请至少输入一个文件或目录路径".into());
    }
    let roots: Vec<PathBuf> = request.paths.into_iter().map(PathBuf::from).collect();
    let recursive = request.recursive;
    tauri::async_runtime::spawn_blocking(move || scan_response(scan::scan_paths(&roots, recursive)))
        .await
        .map_err(|error| format!("扫描任务执行失败：{error}"))
}

#[tauri::command]
async fn preview_encryption(request: PreviewRequest) -> Result<PreviewResponse, String> {
    if request.paths.is_empty() {
        return Err("请至少输入一个文件或目录路径".into());
    }
    let roots: Vec<PathBuf> = request.paths.into_iter().map(PathBuf::from).collect();
    let recursive = request.recursive;
    let confirm_unrecognized = request.confirm_unrecognized;
    tauri::async_runtime::spawn_blocking(move || {
        let report = scan::scan_paths(&roots, recursive);
        let preview = batch::preview_encrypt(&report, confirm_unrecognized);
        PreviewResponse {
            ready: preview.items.iter().map(|item| item.source.display().to_string()).collect(),
            already_encrypted: preview.already_encrypted.iter().map(|path| path.display().to_string()).collect(),
            awaiting_confirmation: preview.awaiting_confirmation.iter().map(|path| path.display().to_string()).collect(),
            issues: preview.issues.iter().map(|issue| format!("{}：{}", issue.path.display(), issue.error)).collect(),
        }
    })
    .await
    .map_err(|error| format!("预览任务执行失败：{error}"))
}

#[tauri::command]
fn start_batch(
    app: AppHandle,
    state: State<'_, AppState>,
    request: BatchRequest,
) -> Result<String, String> {
    if request.password.is_empty() {
        return Err("密码不能为空".into());
    }
    if request.paths.is_empty() {
        return Err("请至少选择一个文件或目录".into());
    }
    let action = match request.action.as_str() {
        "encrypt" => batch::BatchAction::Encrypt,
        "decrypt" => batch::BatchAction::Decrypt,
        _ => return Err("不支持的批量任务类型".into()),
    };
    let saved_paths = request.paths.clone();
    let saved_destinations = request.destinations.clone();
    let saved_action = request.action.clone();
    let saved_recursive = request.recursive;
    let saved_confirm = request.confirm_unrecognized;
    let roots: Vec<PathBuf> = request.paths.into_iter().map(PathBuf::from).collect();
    let report = scan::scan_paths(&roots, request.recursive);
    let items = match action {
        batch::BatchAction::Encrypt => {
            let preview = batch::preview_encrypt(&report, request.confirm_unrecognized);
            if !preview.awaiting_confirmation.is_empty() {
                return Err(format!("有 {} 个未识别文件尚未确认；勾选确认后再执行", preview.awaiting_confirmation.len()));
            }
            if preview.items.is_empty() {
                return Err("没有可加密的文件；已加密文件会自动跳过".into());
            }
            preview.items
        }
        batch::BatchAction::Decrypt => {
            let destinations = request.destinations.unwrap_or_default();
            let mut items = Vec::new();
            for entry in report.entries {
                if let scan::ScanKind::Encrypted(_) = entry.kind {
                    let destination = destinations.get(items.len()).filter(|value| !value.trim().is_empty())
                        .map(PathBuf::from)
                        .or_else(|| Some(default_decryption_destination(&entry.path)));
                    items.push(batch::BatchItem { source: entry.path, destination, content: None });
                }
            }
            if items.is_empty() {
                return Err("没有发现本工具支持的加密文件".into());
            }
            items
        }
    };

    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|error| error.to_string())?.as_nanos();
    let job_id = format!("job-{}-{}-{}", now, std::process::id(), NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed));
    let cancel = Arc::new(AtomicBool::new(false));
    append_journal(&app, &job_id, &serde_json::json!({
        "event": "started",
        "jobId": job_id,
        "action": saved_action,
        "paths": saved_paths,
        "destinations": saved_destinations,
        "recursive": saved_recursive,
        "confirmUnrecognized": saved_confirm,
        "total": items.len(),
        "timestampNs": now
    }))?;
    state.cancellations.lock().map_err(|_| "任务状态锁不可用".to_string())?
        .insert(job_id.clone(), cancel.clone());

    let app_for_task = app.clone();
    let cancellations_for_task = state.cancellations.clone();
    let job_for_task = job_id.clone();
    let password = zeroize::Zeroizing::new(request.password);
    let _task = tauri::async_runtime::spawn_blocking(move || {
        let progress_app = app_for_task.clone();
        let progress_job = job_for_task.clone();
        let report = batch::run_batch_with_cancel(action, &items, password.as_str(), &cancel, |current, total, item, succeeded| {
            let event = ProgressEvent {
                job_id: progress_job.clone(),
                current,
                total,
                source: item.source.display().to_string(),
                succeeded,
            };
            let _ = append_journal(&progress_app, &progress_job, &serde_json::json!({
                "event": "progress",
                "current": current,
                "total": total,
                "source": event.source,
                "succeeded": succeeded
            }));
            let _ = progress_app.emit("batch-progress", event);
        });
        let completion = CompletionEvent {
            job_id: job_for_task.clone(),
            total: report.total,
            completed: report.completed,
            succeeded: report.succeeded(),
            failed: report.failed(),
            pending: report.pending(),
            cancelled: report.cancelled,
            successes: report.successes.iter().map(|item| format!("{} → {}", item.source.display(), item.destination.display())).collect(),
            failures: report.failures.iter().map(|item| format!("{}：{}", item.source.display(), item.error)).collect(),
        };
        let _ = append_journal(&app_for_task, &job_for_task, &serde_json::json!({
            "event": "completed",
            "total": completion.total,
            "completed": completion.completed,
            "succeeded": completion.succeeded,
            "failed": completion.failed,
            "pending": completion.pending,
            "cancelled": completion.cancelled,
            "successes": completion.successes,
            "failures": completion.failures
        }));
        let _ = app_for_task.emit("batch-completed", completion);
        if let Ok(mut jobs) = cancellations_for_task.lock() {
            jobs.remove(&job_for_task);
        }
    });
    Ok(job_id)
}

#[tauri::command]
fn cancel_batch(state: State<'_, AppState>, job_id: String) -> Result<(), String> {
    let jobs = state.cancellations.lock().map_err(|_| "任务状态锁不可用".to_string())?;
    let cancel = jobs.get(&job_id).ok_or_else(|| "任务不存在或已经结束".to_string())?;
    cancel.store(true, Ordering::Release);
    Ok(())
}


#[tauri::command]
fn list_pending_jobs(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<PendingJobDto>, String> {
    let root = app.path().app_data_dir().map_err(|error| error.to_string())?.join("jobs");
    if !root.exists() {
        return Ok(Vec::new());
    }
    let active = state.cancellations.lock().map_err(|_| "任务状态锁不可用".to_string())?;
    let mut pending = Vec::new();
    for entry in fs::read_dir(root).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("jsonl") {
            continue;
        }
        let job_id = path.file_stem().and_then(|value| value.to_str()).unwrap_or_default().to_string();
        if active.contains_key(&job_id) {
            continue;
        }
        let contents = fs::read_to_string(&path).map_err(|error| error.to_string())?;
        let mut lines = contents.lines();
        let Some(first) = lines.next() else { continue };
        let first: serde_json::Value = serde_json::from_str(first).map_err(|error| error.to_string())?;
        let last: Option<serde_json::Value> = contents.lines().next_back().and_then(|line| serde_json::from_str(line).ok());
        if first.get("event").and_then(|value| value.as_str()) != Some("started")
            || last.as_ref().and_then(|value| value.get("event")).and_then(|value| value.as_str()) == Some("completed")
            || last.as_ref().and_then(|value| value.get("event")).and_then(|value| value.as_str()) == Some("resumed") {
            continue;
        }
        let paths: Vec<String> = serde_json::from_value(first.get("paths").cloned().unwrap_or_default())
            .map_err(|error| error.to_string())?;
        pending.push(PendingJobDto {
            job_id,
            action: first.get("action").and_then(|value| value.as_str()).unwrap_or("encrypt").to_string(),
            paths,
            recursive: first.get("recursive").and_then(|value| value.as_bool()).unwrap_or(false),
            confirm_unrecognized: first.get("confirmUnrecognized").and_then(|value| value.as_bool()).unwrap_or(false),
        });
    }
    pending.sort_by(|left, right| left.job_id.cmp(&right.job_id));
    Ok(pending)
}

#[tauri::command]
fn resume_pending_job(
    app: AppHandle,
    state: State<'_, AppState>,
    job_id: String,
    password: String,
) -> Result<String, String> {
    if !job_id.starts_with("job-") || job_id.contains('/') || job_id.contains('\\') {
        return Err("任务编号无效".into());
    }
    if password.is_empty() {
        return Err("恢复任务前请重新输入密码；密码不会持久化保存".into());
    }
    if state.cancellations.lock().map_err(|_| "任务状态锁不可用".to_string())?.contains_key(&job_id) {
        return Err("该任务仍在运行，不能重复恢复".into());
    }
    let path = journal_path(&app, &job_id)?;
    let contents = fs::read_to_string(&path).map_err(|error| error.to_string())?;
    let last: Option<serde_json::Value> = contents.lines().last().and_then(|line| serde_json::from_str(line).ok());
    let last_event = last.as_ref().and_then(|value| value.get("event")).and_then(|value| value.as_str());
    if last_event == Some("completed") || last_event == Some("resumed") {
        return Err("该任务已经完成或已恢复，不能重复执行".into());
    }
    let first_line = contents.lines().next().ok_or_else(|| "任务日志为空".to_string())?;
    let first: serde_json::Value = serde_json::from_str(first_line).map_err(|error| error.to_string())?;
    if first.get("event").and_then(|value| value.as_str()) != Some("started") {
        return Err("任务记录格式无效".into());
    }
    let request = BatchRequest {
        action: first.get("action").and_then(|value| value.as_str()).unwrap_or("encrypt").to_string(),
        paths: serde_json::from_value(first.get("paths").cloned().unwrap_or_default()).map_err(|error| error.to_string())?,
        destinations: serde_json::from_value(first.get("destinations").cloned().unwrap_or(serde_json::Value::Null))
            .map_err(|error| error.to_string())?,
        recursive: first.get("recursive").and_then(|value| value.as_bool()).unwrap_or(false),
        confirm_unrecognized: first.get("confirmUnrecognized").and_then(|value| value.as_bool()).unwrap_or(false),
        password,
    };
    let cancellation_map = state.cancellations.clone();
    {
        let mut jobs = cancellation_map.lock().map_err(|_| "任务状态锁不可用".to_string())?;
        if jobs.contains_key(&job_id) {
            return Err("该任务正在恢复，不能重复执行".into());
        }
        jobs.insert(job_id.clone(), Arc::new(AtomicBool::new(false)));
    }
    let new_job = match start_batch(app.clone(), state, request) {
        Ok(new_job) => new_job,
        Err(error) => {
            if let Ok(mut jobs) = cancellation_map.lock() {
                jobs.remove(&job_id);
            }
            return Err(error);
        }
    };
    append_journal(&app, &job_id, &serde_json::json!({
        "event": "resumed",
        "newJobId": new_job
    }))?;
    if let Ok(mut jobs) = cancellation_map.lock() {
        jobs.remove(&job_id);
    }
    Ok(new_job)
}

#[tauri::command]
fn read_job_history(app: AppHandle, job_id: String) -> Result<String, String> {
    if !job_id.starts_with("job-") || job_id.contains('/') || job_id.contains('\\') {
        return Err("任务编号无效".into());
    }
    let path = journal_path(&app, &job_id)?;
    fs::read_to_string(path).map_err(|error| error.to_string())
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            scan_files,
            preview_encryption,
            start_batch,
            cancel_batch,
            list_pending_jobs,
            resume_pending_job,
            read_job_history
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                if state.closing.swap(true, Ordering::AcqRel) {
                    return;
                }
                api.prevent_close();
                let _ = window.emit("shutdown-requested", true);
                request_cancel_all(&state);
                let cancellations = state.cancellations.clone();
                let close_window = window.clone();
                let _shutdown = tauri::async_runtime::spawn_blocking(move || {
                    let deadline = Instant::now() + Duration::from_secs(30);
                    loop {
                        let no_active_jobs = cancellations
                            .lock()
                            .map(|jobs| jobs.is_empty())
                            .unwrap_or(true);
                        if no_active_jobs || Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    let _ = close_window.close();
                });
            }
        })
        .run(tauri::generate_context!())
        .expect("启动批量加解密桌面应用失败");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_request_cancels_all_active_batch_jobs_cooperatively() {
        let state = AppState::default();
        let first = Arc::new(AtomicBool::new(false));
        let second = Arc::new(AtomicBool::new(false));
        state.cancellations.lock().unwrap().insert("one".into(), first.clone());
        state.cancellations.lock().unwrap().insert("two".into(), second.clone());

        request_cancel_all(&state);

        assert!(first.load(Ordering::Acquire));
        assert!(second.load(Ordering::Acquire));
    }

    #[test]
    fn default_decryption_paths_keep_format_extensions_and_avoid_originals() {
        assert_eq!(
            default_decryption_destination(std::path::Path::new("table.csv.zip")),
            PathBuf::from("table.decrypted.csv")
        );
        assert_eq!(
            default_decryption_destination(std::path::Path::new("report.protected.pdf")),
            PathBuf::from("report.decrypted.pdf")
        );
        assert_eq!(
            default_decryption_destination(std::path::Path::new("archive.txt.enc")),
            PathBuf::from("archive.decrypted.txt")
        );
    }
}
