const invoke = window.__TAURI__.core.invoke;
const listen = window.__TAURI__.event.listen;
const openDialog = window.__TAURI__.dialog.open;
const el = (id) => document.getElementById(id);
let activeJob = null;

function pathsFrom(id) {
  return el(id).value.split(/\r?\n/).map(v => v.trim()).filter(Boolean);
}
function show(id, message, type = "") {
  const node = el(id);
  node.textContent = message;
  node.className = "result " + type;
}
function requestBase() {
  return { paths: pathsFrom("paths"), recursive: el("recursive").checked };
}
function addSelectedPaths(selected) {
  if (!selected) return;
  const values = Array.isArray(selected) ? selected : [selected];
  const existing = new Set(pathsFrom("paths"));
  for (const value of values) existing.add(value);
  el("paths").value = [...existing].join("\n");
}
el("choose-files").addEventListener("click", async () => {
  try {
    const selected = await openDialog({ multiple: true, directory: false, title: "选择待处理文件" });
    addSelectedPaths(selected);
  } catch (e) { show("scan-result", String(e), "error"); }
});
el("choose-folders").addEventListener("click", async () => {
  try {
    const selected = await openDialog({ multiple: true, directory: true, title: "选择待扫描文件夹" });
    addSelectedPaths(selected);
  } catch (e) { show("scan-result", String(e), "error"); }
});

async function refreshPendingJobs() {
  const host = el("pending-jobs");
  host.replaceChildren();
  try {
    const jobs = await invoke("list_pending_jobs");
    if (!jobs.length) {
      host.textContent = "没有需要恢复的任务。";
      return;
    }
    for (const job of jobs) {
      const row = document.createElement("div");
      row.className = "pending-row";
      const summary = document.createElement("span");
      summary.textContent = `${job.action === "encrypt" ? "加密" : "解密"} · ${job.paths.length} 个输入 · ${job.jobId}`;
      const button = document.createElement("button");
      button.className = "secondary";
      button.textContent = "重新执行";
      button.addEventListener("click", async () => {
        try {
          const password = el("password").value;
          if (!password) throw new Error("请先重新输入任务密码；密码不会保存在本地日志中");
          const newJob = await invoke("resume_pending_job", { jobId: job.jobId, password });
          el("password").value = "";
          activeJob = newJob;
          el("job-id").textContent = "恢复任务编号：" + newJob;
          el("cancel").disabled = false;
          el("progress-label").textContent = "已恢复任务，正在重新扫描并执行";
          show("task-result", "任务已恢复。为避免保存密码，恢复时需要重新输入密码；已存在的输出文件仍会受到覆盖保护。");
          await refreshPendingJobs();
        } catch (e) { show("task-result", String(e), "error"); }
      });
      row.append(summary, button);
      host.append(row);
    }
  } catch (e) {
    host.textContent = "读取任务队列失败：" + String(e);
  }
}
el("refresh-pending").addEventListener("click", refreshPendingJobs);
function renderScan(data) {
  const lines = [
    `扫描文件：${data.entries.length}；已识别加密：${data.encryptedCount}；未识别：${data.unrecognizedCount}；跳过符号链接：${data.skippedSymlinks}`,
    ...data.entries.map(e => `${e.status} | ${e.path}${e.contentType ? " | " + e.contentType : ""}`),
    ...data.issues.map(e => "扫描问题 | " + e)
  ];
  show("scan-result", lines.join("\n"), data.issues.length ? "error" : "success");
}
async function scan() {
  const paths = pathsFrom("paths");
  if (!paths.length) throw new Error("请先输入文件或目录路径");
  const data = await invoke("scan_files", { request: { ...requestBase() } });
  renderScan(data);
  return data;
}
el("scan").addEventListener("click", async () => {
  try { await scan(); } catch (e) { show("scan-result", String(e), "error"); }
});
el("preview").addEventListener("click", async () => {
  try {
    const data = await invoke("preview_encryption", { request: {
      ...requestBase(), confirmUnrecognized: el("confirm").checked
    }});
    show("scan-result", [
      `可执行：${data.ready.length}；已加密跳过：${data.alreadyEncrypted.length}；待确认：${data.awaitingConfirmation.length}`,
      ...data.ready.map(p => "待加密 | " + p),
      ...data.alreadyEncrypted.map(p => "跳过 | " + p),
      ...data.awaitingConfirmation.map(p => "待确认 | " + p),
      ...data.issues.map(p => "问题 | " + p)
    ].join("\n"), data.awaitingConfirmation.length ? "error" : "success");
  } catch (e) { show("scan-result", String(e), "error"); }
});
el("action").addEventListener("change", () => {
  el("dest-wrap").hidden = el("action").value !== "decrypt";
});
el("start").addEventListener("click", async () => {
  try {
    const password = el("password").value;
    if (!password) throw new Error("请输入密码");
    const action = el("action").value;
    const request = {
      ...requestBase(),
      action,
      confirmUnrecognized: el("confirm").checked,
      password,
      destinations: action === "decrypt" ? pathsFrom("destinations") : null
    };
    const jobId = await invoke("start_batch", { request });
    el("password").value = "";
    activeJob = jobId;
    el("job-id").textContent = "任务编号：" + jobId;
    el("cancel").disabled = false;
    el("progress-bar").style.width = "0%";
    el("progress-label").textContent = "任务已启动";
    show("task-result", "正在处理，请勿关闭应用。取消操作会在当前文件处理完成后生效。");
  } catch (e) { show("task-result", String(e), "error"); }
});
el("cancel").addEventListener("click", async () => {
  if (!activeJob) return;
  try {
    await invoke("cancel_batch", { jobId: activeJob });
    el("progress-label").textContent = "已请求取消，正在完成当前文件…";
    el("cancel").disabled = true;
  } catch (e) { show("task-result", String(e), "error"); }
});
listen("shutdown-requested", () => {\n  el("progress-label").textContent = "正在取消后续任务并等待当前文件安全结束…";\n  el("start").disabled = true;\n  el("cancel").disabled = true;\n});\nlisten("batch-progress", async ({ payload }) => {
  if (payload.jobId !== activeJob) return;
  const percent = payload.total ? Math.round(payload.current / payload.total * 100) : 0;
  el("progress-bar").style.width = percent + "%";
  el("progress-label").textContent = `已处理 ${payload.current}/${payload.total}：${payload.succeeded ? "成功" : "失败"}`;
});
listen("batch-completed", async ({ payload }) => {
  if (payload.jobId !== activeJob) return;
  el("cancel").disabled = true;
  el("progress-bar").style.width = (payload.total ? Math.round(payload.completed / payload.total * 100) : 100) + "%";
  el("progress-label").textContent = payload.cancelled ? "任务已取消" : "任务完成";
  show("task-result", [
    `总数：${payload.total}；已处理：${payload.completed}；成功：${payload.succeeded}；失败：${payload.failed}；待处理：${payload.pending}`,
    ...payload.successes.map(v => "成功 | " + v),
    ...payload.failures.map(v => "失败 | " + v)
  ].join("\n"), payload.failed ? "error" : "success");
  await refreshPendingJobs();
  try {
    const log = await invoke("read_job_history", { jobId: payload.jobId });
    el("journal").textContent = log;
  } catch (e) { el("journal").textContent = String(e); }
});
refreshPendingJobs();