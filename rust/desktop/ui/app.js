const invoke = window.__TAURI__.core.invoke;
const listen = window.__TAURI__.event.listen;
const openDialog = window.__TAURI__.dialog.open;
const el = (id) => document.getElementById(id);
let activeJob = null;

function pathsFrom(id) {
  return el(id).value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
}

function show(id, message, type = "") {
  const node = el(id);
  node.textContent = message;
  node.className = "result-message" + (type ? " " + type : "");
}

function requestBase() {
  return { paths: pathsFrom("paths"), recursive: el("recursive").checked };
}

function addSelectedPaths(selected) {
  if (!selected) return;
  const values = Array.isArray(selected) ? selected : [selected];
  const existing = new Set(pathsFrom("paths"));
  values.forEach((value) => existing.add(value));
  el("paths").value = Array.from(existing).join("\n");
}

function setProgress(percent) {
  const value = Math.max(0, Math.min(100, percent));
  el("progress-bar").style.setProperty("--progress", String(value / 100));
  el("execution").querySelector('[role="progressbar"]').setAttribute("aria-valuenow", String(value));
}

el("choose-files").addEventListener("click", async () => {
  try {
    const selected = await openDialog({ multiple: true, directory: false, title: "选择待处理文件" });
    addSelectedPaths(selected);
  } catch (error) {
    show("scan-result", String(error), "error");
  }
});

el("choose-folders").addEventListener("click", async () => {
  try {
    const selected = await openDialog({ multiple: true, directory: true, title: "选择待扫描文件夹" });
    addSelectedPaths(selected);
  } catch (error) {
    show("scan-result", String(error), "error");
  }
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
    jobs.forEach((job) => {
      const row = document.createElement("div");
      row.className = "pending-row";
      const summary = document.createElement("span");
      summary.textContent = (job.action === "encrypt" ? "加密" : "解密") + " · " +
        job.paths.length + " 个输入 · " + job.jobId;
      const button = document.createElement("button");
      button.className = "secondary";
      button.textContent = "重新执行";
      button.addEventListener("click", async () => {
        try {
          const password = el("password").value;
          if (!password) {
            throw new Error("请先重新输入任务密码；密码不会保存在本地日志中");
          }
          const newJob = await invoke("resume_pending_job", { jobId: job.jobId, password });
          el("password").value = "";
          activeJob = newJob;
          el("job-id").textContent = "恢复任务编号：" + newJob;
          el("cancel").disabled = false;
          el("progress-label").textContent = "已恢复任务，正在重新扫描并执行";
          setProgress(0);
          show("task-result", "任务已恢复。为避免保存密码，恢复时需要重新输入密码；已存在的输出文件仍会受到覆盖保护。");
          await refreshPendingJobs();
        } catch (error) {
          show("task-result", String(error), "error");
        }
      });
      row.append(summary, button);
      host.append(row);
    });
  } catch (error) {
    host.textContent = "读取任务队列失败：" + String(error);
  }
}

el("refresh-pending").addEventListener("click", refreshPendingJobs);

function renderScan(data) {
  const lines = [
    "扫描文件：" + data.entries.length + "；已识别加密：" + data.encryptedCount +
      "；未识别：" + data.unrecognizedCount + "；跳过符号链接：" + data.skippedSymlinks,
    ...data.entries.map((entry) => entry.status + " | " + entry.path +
      (entry.contentType ? " | " + entry.contentType : "")),
    ...data.issues.map((issue) => "扫描问题 | " + issue)
  ];
  show("scan-result", lines.join("\n"), data.issues.length ? "error" : "success");
}

async function scan() {
  const paths = pathsFrom("paths");
  if (!paths.length) throw new Error("请先输入文件或目录路径");
  const data = await invoke("scan_files", { request: requestBase() });
  renderScan(data);
  return data;
}

el("scan").addEventListener("click", async () => {
  try {
    await scan();
  } catch (error) {
    show("scan-result", String(error), "error");
  }
});

el("preview").addEventListener("click", async () => {
  try {
    const data = await invoke("preview_encryption", {
      request: {
        ...requestBase(),
        confirmUnrecognized: el("confirm").checked
      }
    });
    show("scan-result", [
      "可执行：" + data.ready.length + "；已加密跳过：" + data.alreadyEncrypted.length +
        "；待确认：" + data.awaitingConfirmation.length,
      ...data.ready.map((path) => "待加密 | " + path),
      ...data.alreadyEncrypted.map((path) => "跳过 | " + path),
      ...data.awaitingConfirmation.map((path) => "待确认 | " + path),
      ...data.issues.map((path) => "问题 | " + path)
    ].join("\n"), data.awaitingConfirmation.length ? "error" : "success");
  } catch (error) {
    show("scan-result", String(error), "error");
  }
});

const actionDropdown = el("action-dropdown");
const actionTrigger = el("action-trigger");
const actionMenu = el("action-options");

function closeActionMenu(returnFocus) {
  actionMenu.hidden = true;
  actionTrigger.setAttribute("aria-expanded", "false");
  if (returnFocus) actionTrigger.focus();
}

function selectAction(value) {
  const option = actionMenu.querySelector('[data-value="' + value + '"]');
  if (!option) return;
  el("action").value = value;
  el("action-value").textContent = value === "decrypt" ? "批量解密" : "批量加密";
  actionMenu.querySelectorAll('[role="option"]').forEach((item) => {
    item.setAttribute("aria-selected", item.dataset.value === value ? "true" : "false");
  });
  el("dest-wrap").hidden = value !== "decrypt";
  closeActionMenu(true);
}

actionTrigger.addEventListener("click", () => {
  const opening = actionMenu.hidden;
  actionMenu.hidden = !opening;
  actionTrigger.setAttribute("aria-expanded", opening ? "true" : "false");
  if (opening) {
    const selected = actionMenu.querySelector('[aria-selected="true"]');
    if (selected) selected.focus();
  }
});

actionTrigger.addEventListener("keydown", (event) => {
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  event.preventDefault();
  if (actionMenu.hidden) {
    actionMenu.hidden = false;
    actionTrigger.setAttribute("aria-expanded", "true");
  }
  const options = Array.from(actionMenu.querySelectorAll('[role="option"]'));
  const selectedIndex = options.findIndex((option) => option.getAttribute("aria-selected") === "true");
  const targetIndex = event.key === "ArrowUp" ? options.length - 1 : Math.max(0, selectedIndex);
  if (options[targetIndex]) options[targetIndex].focus();
});

actionMenu.addEventListener("click", (event) => {
  const option = event.target.closest("[data-value]");
  if (option) selectAction(option.dataset.value);
});

actionMenu.addEventListener("keydown", (event) => {
  const options = Array.from(actionMenu.querySelectorAll('[role="option"]'));
  const currentIndex = options.indexOf(document.activeElement);
  let nextIndex = currentIndex;
  if (event.key === "ArrowDown") nextIndex = Math.min(options.length - 1, currentIndex + 1);
  else if (event.key === "ArrowUp") nextIndex = Math.max(0, currentIndex - 1);
  else if (event.key === "Home") nextIndex = 0;
  else if (event.key === "End") nextIndex = options.length - 1;
  else if (event.key === "Escape") {
    event.preventDefault();
    closeActionMenu(true);
    return;
  } else {
    return;
  }
  event.preventDefault();
  if (options[nextIndex]) options[nextIndex].focus();
});

document.addEventListener("pointerdown", (event) => {
  if (!actionDropdown.contains(event.target) && !actionMenu.hidden) closeActionMenu(false);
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
    setProgress(0);
    el("progress-label").textContent = "任务已启动";
    show("task-result", "正在处理，请勿关闭应用。取消操作会在当前文件处理完成后生效。");
  } catch (error) {
    show("task-result", String(error), "error");
  }
});

el("cancel").addEventListener("click", async () => {
  if (!activeJob) return;
  try {
    await invoke("cancel_batch", { jobId: activeJob });
    el("progress-label").textContent = "已请求取消，正在完成当前文件…";
    el("cancel").disabled = true;
  } catch (error) {
    show("task-result", String(error), "error");
  }
});

listen("shutdown-requested", () => {
  el("progress-label").textContent = "正在取消后续任务并等待当前文件安全结束…";
  el("start").disabled = true;
  el("cancel").disabled = true;
});

listen("batch-progress", ({ payload }) => {
  if (payload.jobId !== activeJob) return;
  const percent = payload.total ? Math.round(payload.current / payload.total * 100) : 0;
  setProgress(percent);
  el("progress-label").textContent = "已处理 " + payload.current + "/" + payload.total +
    "：" + (payload.succeeded ? "成功" : "失败");
});

listen("batch-completed", async ({ payload }) => {
  if (payload.jobId !== activeJob) return;
  el("cancel").disabled = true;
  setProgress(payload.total ? Math.round(payload.completed / payload.total * 100) : 100);
  el("progress-label").textContent = payload.cancelled ? "任务已取消" : "任务完成";
  show("task-result", [
    "总数：" + payload.total + "；已处理：" + payload.completed +
      "；成功：" + payload.succeeded + "；失败：" + payload.failed + "；待处理：" + payload.pending,
    ...payload.successes.map((value) => "成功 | " + value),
    ...payload.failures.map((value) => "失败 | " + value)
  ].join("\n"), payload.failed ? "error" : "success");
  await refreshPendingJobs();
  try {
    const log = await invoke("read_job_history", { jobId: payload.jobId });
    el("journal").textContent = log;
  } catch (error) {
    el("journal").textContent = String(error);
  }
});

const helpOverlay = el("help-overlay");
const helpDialog = el("help-dialog");
let helpReturnFocus = null;

function openHelp() {
  helpReturnFocus = document.activeElement;
  helpOverlay.hidden = false;
  document.body.classList.add("modal-open");
  el("help-done").focus();
}

function closeHelp() {
  helpOverlay.hidden = true;
  document.body.classList.remove("modal-open");
  if (helpReturnFocus && typeof helpReturnFocus.focus === "function") {
    helpReturnFocus.focus();
  }
  helpReturnFocus = null;
}

el("help-open").addEventListener("click", openHelp);
el("help-close").addEventListener("click", closeHelp);
el("help-done").addEventListener("click", closeHelp);
helpOverlay.addEventListener("click", (event) => {
  if (event.target === helpOverlay) closeHelp();
});

document.addEventListener("keydown", (event) => {
  if (helpOverlay.hidden) return;
  if (event.key === "Escape") {
    event.preventDefault();
    closeHelp();
    return;
  }
  if (event.key !== "Tab") return;
  const focusable = Array.from(helpDialog.querySelectorAll(
    'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
  )).filter((node) => node.getClientRects().length > 0);
  if (!focusable.length) {
    event.preventDefault();
    helpDialog.focus();
    return;
  }
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
});

const guideBanner = el("guide-banner");
const guideSteps = [
  {
    target: "workspace-primary",
    title: "第 1 步：选择处理范围",
    text: "先选择文件或文件夹，也可以粘贴路径；扫描结果会显示已识别、未识别和跳过的文件。"
  },
  {
    target: "workspace-settings",
    title: "第 2 步：设置任务",
    text: "输入密码并选择加密或解密。解密时可展开目标路径设置；密码不会写入任务日志。"
  },
  {
    target: "execution",
    title: "第 3 步：执行并核对结果",
    text: "开始任务后查看进度、成功和失败明细；中断任务可在重新输入密码后恢复。"
  }
];
let guideIndex = 0;
let guideActive = false;
let highlightedNode = null;

function clearGuideHighlight() {
  if (highlightedNode) highlightedNode.classList.remove("tour-highlight");
  highlightedNode = null;
}

function endGuide() {
  guideActive = false;
  clearGuideHighlight();
  guideBanner.hidden = true;
}

function renderGuideStep() {
  const step = guideSteps[guideIndex];
  clearGuideHighlight();
  el("guide-title").textContent = step.title;
  el("guide-text").textContent = step.text;
  el("guide-progress").textContent = (guideIndex + 1) + " / " + guideSteps.length;
  el("guide-prev").hidden = guideIndex === 0;
  el("guide-next").textContent = guideIndex === guideSteps.length - 1 ? "完成" : "下一步";
  el("guide-skip").textContent = "跳过指引";
  highlightedNode = el(step.target);
  highlightedNode.classList.add("tour-highlight");
  highlightedNode.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

function startGuide() {
  guideActive = true;
  guideIndex = 0;
  guideBanner.hidden = false;
  renderGuideStep();
}

el("guide-prev").addEventListener("click", () => {
  if (!guideActive || guideIndex === 0) return;
  guideIndex -= 1;
  renderGuideStep();
});

el("guide-next").addEventListener("click", () => {
  if (!guideActive) {
    startGuide();
    return;
  }
  if (guideIndex >= guideSteps.length - 1) {
    endGuide();
    return;
  }
  guideIndex += 1;
  renderGuideStep();
});

el("guide-skip").addEventListener("click", endGuide);

el("help-replay").addEventListener("click", () => {
  closeHelp();
  startGuide();
});

function registerVisit() {
  try {
    const previous = Number(window.localStorage.getItem("boc-ui-visit-count")) || 0;
    const current = previous + 1;
    window.localStorage.setItem("boc-ui-visit-count", String(current));
    return current;
  } catch (error) {
    return 4;
  }
}

const visitCount = registerVisit();
if (visitCount === 1) {
  startGuide();
} else if (visitCount <= 3) {
  guideBanner.hidden = false;
  el("guide-title").textContent = "需要快速熟悉操作吗？";
  el("guide-text").textContent = "可查看三步操作指引，也可直接开始处理。";
  el("guide-progress").textContent = "";
  el("guide-prev").hidden = true;
  el("guide-next").textContent = "查看操作指引";
  el("guide-skip").textContent = "关闭提示";
}

refreshPendingJobs();
