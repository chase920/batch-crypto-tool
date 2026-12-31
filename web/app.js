/* ============================================================
   批量加解密工具 - 前端交互逻辑（v2.8.4）
   统一界面设计标准 v1.4 · 智能识别 · 心跳自动退出
   ============================================================ */
const $ = (id) => document.getElementById(id);

let parsedRows = [];       // 加密页文件列表
let decRows = [];          // 解密页文件列表
let pollTimer = null;
let hbTimer = null;
let lastLogSeq = 0;        // 增量日志游标
let selectedExcel = null;
let modalResolve = null;
let pwdMode = 'manual';
let fileSource = 'table';  // 加密页来源：table / folder / files
let decSource = 'list';    // 解密页来源：list / files / folder
let taskPwdMode = 'manual';// 当前任务实际使用的密码模式
let lastHandledTaskId = null; // 已处理的任务ID（防止完成事件重复触发强制导出）

document.addEventListener('DOMContentLoaded', () => {
  initReadability();
  initTheme();
  bindEvents();
  initOnboarding();
  checkService();
  startPolling();
  startHeartbeat();
});

/* 关闭/刷新页面时通知后端（sendBeacon 可靠送达），后端带宽限避免刷新误杀 */
window.addEventListener('beforeunload', () => {
  try { navigator.sendBeacon('/api/bye', '{}'); } catch (e) {}
  stopTour();
});

function bindEvents() {
  const fi = $('excelFile'), zone = $('uploadZone');
  fi.addEventListener('change', e => { if (e.target.files.length) setExcelFile(e.target.files[0]); });
  bindDropZone(zone, files => setExcelFile(files[0]));

  const mf = $('multiFiles'), mz = $('filesDrop');
  mf.addEventListener('change', e => { if (e.target.files.length) uploadDroppedFiles(e.target.files); });
  bindDropZone(mz, files => uploadDroppedFiles(files));

  const lf = $('listFile'), lz = $('listDrop');
  lf.addEventListener('change', e => { if (e.target.files.length) importKeyList(e.target.files[0]); });
  bindDropZone(lz, files => importKeyList(files[0]), 'over');

  // 解密：文件选择 + 拖拽（含文件夹）
  const dmf = $('decMultiFiles'), dmz = $('decFilesDrop');
  dmf.addEventListener('change', e => { if (e.target.files.length) decUploadFiles(e.target.files); });
  bindDropZone(dmz, files => decUploadFiles(files), 'over');
  // 选择整个文件夹：webkitRelativePath 保留目录结构
  const ddir = $('decDirInput');
  ddir.addEventListener('change', e => { if (e.target.files.length) decUploadFiles(e.target.files); });

  $('parseBtn').addEventListener('click', parseTable);
  $('eyeBtn').addEventListener('click', () => toggleEye('password'));
  $('eyeBtnDec').addEventListener('click', () => toggleEye('decPwd'));
  $('clearLog').addEventListener('click', () => { $('logBody').innerHTML = ''; });

  document.querySelectorAll('.toggle-advanced').forEach(btn => {
    btn.addEventListener('click', () => {
      const t = $(btn.dataset.target);
      const open = btn.classList.toggle('open');
      t.classList.toggle('open', open);
      btn.setAttribute('aria-expanded', String(open));
    });
  });

  // 密码模式单选卡片键盘支持
  document.querySelectorAll('.radio-card').forEach(card => {
    card.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        setPwdMode(card.id === 'rcManual' ? 'manual' : (card.id === 'rcSingle' ? 'single' : 'random'));
      }
    });
  });

  // 顶栏滚动后加细微阴影，区分固定层与内容
  const topbar = document.querySelector('.topbar');
  const syncTopbar = () => topbar.classList.toggle('scrolled', window.scrollY > 4);
  window.addEventListener('scroll', syncTopbar, { passive: true });
  syncTopbar();

  $('modalCancel').addEventListener('click', () => closeModal(false));
  $('modalConfirm').addEventListener('click', () => closeModal(true));
  $('modalOverlay').addEventListener('click', e => { if (e.target === $('modalOverlay')) closeModal(false); });
}

function bindDropZone(zone, cb, overClass) {
  overClass = overClass || 'dragover';
  ['dragenter','dragover'].forEach(ev => zone.addEventListener(ev, e => { e.preventDefault(); zone.classList.add(overClass); }));
  ['dragleave','drop'].forEach(ev => zone.addEventListener(ev, e => { e.preventDefault(); zone.classList.remove(overClass); }));
  zone.addEventListener('drop', e => { if (e.dataTransfer.files.length) cb(e.dataTransfer.files); });
}

/* ============================================================
   可读缩放 / 字号档位 / 自定义 listbox / 深浅色
   ============================================================ */
const ZOOM_LEVELS = [0.75, 0.8, 0.9, 1, 1.1, 1.25, 1.5];
const FONT_LABELS = { md: '标准', lg: '大', xl: '特大' };
let zoomNow = 1, wheelAcc = 0, wheelTimer = null;

function setZoom(v, persist) {
  zoomNow = v;
  document.documentElement.style.setProperty('--page-zoom', String(v));
  $('zoomReset').textContent = Math.round(v * 100) + '%';
  $('zoomOut').disabled = v <= ZOOM_LEVELS[0];
  $('zoomIn').disabled = v >= ZOOM_LEVELS[ZOOM_LEVELS.length - 1];
  if (persist) localStorage.setItem('boc-ui-zoom', String(v));
  positionTour();
}
function setFontScale(key, persist) {
  if (!FONT_LABELS[key]) return;
  document.documentElement.setAttribute('data-fontsize', key);
  $('fontValue').textContent = FONT_LABELS[key];
  document.querySelectorAll('#fontMenu .dropdown__option').forEach(o => {
    o.setAttribute('aria-selected', String(o.dataset.fontsize === key));
  });
  if (persist) localStorage.setItem('boc-ui-fontsize', key);
  positionTour();
}
function initDropdown() {
  const trigger = $('fontTrigger'), menu = $('fontMenu'), options = Array.from(menu.querySelectorAll('.dropdown__option'));
  let activeIdx = Math.max(0, options.findIndex(o => o.getAttribute('aria-selected') === 'true'));
  const open = () => {
    menu.hidden = false;
    trigger.setAttribute('aria-expanded', 'true');
    activeIdx = Math.max(0, options.findIndex(o => o.getAttribute('aria-selected') === 'true'));
    options[activeIdx].focus();
  };
  const close = (restoreFocus) => {
    menu.hidden = true;
    trigger.setAttribute('aria-expanded', 'false');
    if (restoreFocus) trigger.focus();
  };
  trigger.addEventListener('click', () => { menu.hidden ? open() : close(false); });
  trigger.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault(); open();
    }
  });
  options.forEach((opt, idx) => {
    opt.tabIndex = -1;
    opt.addEventListener('click', () => { setFontScale(opt.dataset.fontsize, true); close(true); });
    opt.addEventListener('keydown', e => {
      if (e.key === 'ArrowDown') { e.preventDefault(); activeIdx = (idx + 1) % options.length; options[activeIdx].focus(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); activeIdx = (idx - 1 + options.length) % options.length; options[activeIdx].focus(); }
      else if (e.key === 'Home') { e.preventDefault(); options[0].focus(); }
      else if (e.key === 'End') { e.preventDefault(); options[options.length - 1].focus(); }
      else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setFontScale(opt.dataset.fontsize, true); close(true); }
      else if (e.key === 'Escape') { e.preventDefault(); close(true); }
    });
  });
  document.addEventListener('click', e => { if (!$('fontDropdown').contains(e.target)) close(false); });
}
function initReadability() {
  const savedZoom = parseFloat(localStorage.getItem('boc-ui-zoom'));
  setZoom(ZOOM_LEVELS.includes(savedZoom) ? savedZoom : 1, false);
  setFontScale(localStorage.getItem('boc-ui-fontsize') || 'md', false);
  initDropdown();
  $('zoomOut').addEventListener('click', () => {
    const idx = ZOOM_LEVELS.indexOf(zoomNow);
    if (idx > 0) setZoom(ZOOM_LEVELS[idx - 1], true);
  });
  $('zoomIn').addEventListener('click', () => {
    const idx = ZOOM_LEVELS.indexOf(zoomNow);
    if (idx < ZOOM_LEVELS.length - 1) setZoom(ZOOM_LEVELS[idx + 1], true);
  });
  $('zoomReset').addEventListener('click', () => setZoom(1, true));
  window.addEventListener('wheel', e => {
    if (!e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    wheelAcc += e.deltaY;
    clearTimeout(wheelTimer);
    wheelTimer = setTimeout(() => { wheelAcc = 0; }, 120);
    if (Math.abs(wheelAcc) < 12) return;
    const dir = wheelAcc < 0 ? 1 : -1;
    const idx = ZOOM_LEVELS.indexOf(zoomNow) + dir;
    if (idx >= 0 && idx < ZOOM_LEVELS.length) setZoom(ZOOM_LEVELS[idx], true);
    wheelAcc = 0;
  }, { passive: false });
  window.addEventListener('keydown', e => {
    if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
    const k = e.key;
    if (k === '=' || k === '+') { e.preventDefault(); $('zoomIn').click(); }
    else if (k === '-' || k === '_') { e.preventDefault(); $('zoomOut').click(); }
    else if (k === '0') { e.preventDefault(); setZoom(1, true); }
  });
}
function initTheme() {
  const saved = localStorage.getItem('boc-ui-theme');
  const dark = saved ? saved === 'dark' : (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  $('themeBtn').setAttribute('aria-label', dark ? '切换浅色模式' : '切换深色模式');
  $('themeBtn').addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-theme') !== 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('boc-ui-theme', next);
    $('themeBtn').setAttribute('aria-label', next === 'dark' ? '切换浅色模式' : '切换深色模式');
  });
}

/* ============================================================
   帮助弹窗与渐进式新手指引（第 1 次引导 / 2–3 次轻提示 / 第 4 次静默）
   ============================================================ */
const TOUR_STEPS = [
  { target: 'tourSource', title: '选择文件来源', desc: '支持 Excel 自查表、文件夹扫描或直接选文件；按表头智能匹配列，无需固定 I/J 列。' },
  { target: 'tourPassword', title: '设置密码模式', desc: '统一密码适合整批文件；单独密码与随机密码完成后会强制导出密码清单，请妥善保存。' },
  { target: 'tourAction', title: '执行加密', desc: '点击「一键加密全部」开始；也可在右侧文件列表中对单个文件单独加密。' },
  { target: 'tourResult', title: '查看结果与清单', desc: '统计、进度与文件状态实时更新；加密完成后点击「导出密码清单」保存完整路径与密码。' },
];
let tourIdx = 0, tourActive = false, helpReturnFocus = null, modalReturnFocus = null;

function trapFocus(container, e) {
  const items = Array.from(container.querySelectorAll('button:not(:disabled), [href], input:not(:disabled), [tabindex]:not([tabindex="-1"])'))
    .filter(el => el.offsetParent !== null);
  if (!items.length) return;
  const first = items[0], last = items[items.length - 1];
  if (e.key === 'Tab') {
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
}
function initOnboarding() {
  $('helpBtn').addEventListener('click', openHelp);
  $('helpClose').addEventListener('click', closeHelp);
  $('helpOverlay').addEventListener('click', e => { if (e.target === $('helpOverlay')) closeHelp(); });
  $('helpReplay').addEventListener('click', () => { closeHelp(); startTour(); });
  $('dismissBanner').addEventListener('click', () => { $('onboardBanner').classList.add('hidden'); });
  $('tourSkip').addEventListener('click', stopTour);
  $('tourPrev').addEventListener('click', () => { if (tourIdx > 0) { tourIdx--; renderTour(); } });
  $('tourNext').addEventListener('click', () => {
    if (tourIdx < TOUR_STEPS.length - 1) { tourIdx++; renderTour(); }
    else stopTour();
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      if (tourActive) { stopTour(); return; }
      if ($('helpOverlay').classList.contains('show')) { closeHelp(); return; }
      if ($('modalOverlay').classList.contains('show')) { closeModal(false); return; }
    }
    if ($('helpOverlay').classList.contains('show')) trapFocus($('helpOverlay').querySelector('.modal'), e);
    if ($('modalOverlay').classList.contains('show')) trapFocus($('modalOverlay').querySelector('.modal'), e);
  });
  let visits = parseInt(localStorage.getItem('boc-ui-visit-count') || '0', 10) || 0;
  visits++;
  localStorage.setItem('boc-ui-visit-count', String(visits));
  if (visits === 1) setTimeout(startTour, 320);
  else if (visits === 2 || visits === 3) $('onboardBanner').classList.remove('hidden');
}
function openHelp() {
  helpReturnFocus = document.activeElement;
  $('helpOverlay').classList.add('show');
  $('helpClose').focus();
}
function closeHelp() {
  $('helpOverlay').classList.remove('show');
  if (helpReturnFocus && helpReturnFocus.focus) helpReturnFocus.focus();
}
function startTour() {
  if (tourActive) stopTour();
  switchMode('enc');
  tourIdx = 0; tourActive = true;
  $('tourVeil').classList.remove('hidden');
  $('tourCard').classList.remove('hidden');
  renderTour();
}
function renderTour() {
  if (!tourActive) return;
  const step = TOUR_STEPS[tourIdx];
  $('tourStep').textContent = `${tourIdx + 1} / ${TOUR_STEPS.length}`;
  $('tourTitle').textContent = step.title;
  $('tourDesc').textContent = step.desc;
  $('tourPrev').disabled = tourIdx === 0;
  $('tourNext').textContent = tourIdx === TOUR_STEPS.length - 1 ? '完成' : '下一步';
  const bar = $('tourBarFill');
  if (bar) bar.style.transform = `scaleX(${(tourIdx + 1) / TOUR_STEPS.length})`;
  positionTour();
}
function positionTour() {
  if (!tourActive) return;
  const step = TOUR_STEPS[tourIdx];
  const el = $(step.target);
  if (!el) return;
  const r = el.getBoundingClientRect();
  const veil = $('tourVeil'), card = $('tourCard');
  const pad = 4;
  veil.style.top = Math.max(0, r.top - pad) + 'px';
  veil.style.left = Math.max(0, r.left - pad) + 'px';
  veil.style.width = Math.min(window.innerWidth, r.width + pad * 2) + 'px';
  veil.style.height = Math.min(window.innerHeight, r.height + pad * 2) + 'px';
  const cw = card.offsetWidth || 320, ch = card.offsetHeight || 180;
  let top = r.bottom + 12;
  if (top + ch > window.innerHeight - 12) top = Math.max(12, r.top - ch - 12);
  let left = Math.max(12, Math.min(r.left, window.innerWidth - cw - 12));
  card.style.top = top + 'px';
  card.style.left = left + 'px';
}
function stopTour() {
  if (!tourActive) return;
  tourActive = false;
  $('tourVeil').classList.add('hidden');
  $('tourCard').classList.add('hidden');
}
window.addEventListener('resize', positionTour);
window.addEventListener('scroll', positionTour, true);

/* ---------------- 心跳 ---------------- */
function startHeartbeat() {
  if (hbTimer) clearInterval(hbTimer);
  const ping = () => fetch('/api/ping').catch(() => {});
  ping();
  hbTimer = setInterval(ping, 4000); // 每4秒心跳，远小于后端25秒超时
}

/* ---------------- 工具 ---------------- */
function toggleEye(id) { const i = $(id); i.type = i.type === 'password' ? 'text' : 'password'; }
function escapeHtml(s) { const d = document.createElement('div'); d.textContent = s == null ? '' : String(s); return d.innerHTML; }
function shortPath(p) {
  if (!p) return '—';
  const s = String(p).replace(/\\/g, '/');
  const parts = s.split('/');
  if (parts.length <= 3) return s;
  return '…/' + parts.slice(-3).join('/');
}
function toast(msg, type = 'ok') {
  const el = $('toast'); el.textContent = msg; el.className = 'toast show ' + type;
  clearTimeout(el._t); el._t = setTimeout(() => el.className = 'toast', 2800);
}
function setFieldError(inputId, errorId, msg) {
  const input = $(inputId), err = $(errorId);
  if (!input || !err) return;
  if (msg) {
    err.textContent = msg;
    err.classList.add('show');
    input.setAttribute('aria-invalid', 'true');
    input.setAttribute('aria-describedby', errorId);
    input.focus();
  } else {
    err.classList.remove('show');
    input.removeAttribute('aria-invalid');
    if (input.getAttribute('aria-describedby') === errorId) input.removeAttribute('aria-describedby');
  }
}
const FIELD_ERROR_MAP = {
  password: 'passwordError', folderPath: 'folderPathError',
  decFolderPath: 'decFolderPathError', decPwd: 'decPwdError'
};
Object.keys(FIELD_ERROR_MAP).forEach(id => {
  const el = $(id);
  if (el) el.addEventListener('input', () => setFieldError(id, FIELD_ERROR_MAP[id], ''));
});
function addLog(msg, level = 'info') {
  const b = $('logBody');
  const line = document.createElement('div');
  line.className = 'log-line log-' + level;
  line.innerHTML = `<span class="log-time">${new Date().toTimeString().slice(0,8)}</span><span></span>`;
  line.lastChild.textContent = msg;
  b.appendChild(line); b.scrollTop = b.scrollHeight;
}
function setStatus(text, type) {
  $('statusText').textContent = text;
  document.querySelector('.status-dot').classList.toggle('busy', type === 'busy');
}
function switchMode(m) {
  const isEnc = m === 'enc';
  $('encPanel').classList.toggle('hidden', !isEnc);
  $('decPanel').classList.toggle('hidden', isEnc);
  $('tabEnc').setAttribute('aria-selected', String(isEnc));
  $('tabDec').setAttribute('aria-selected', String(!isEnc));
  if (tourActive) positionTour();
}
function setPwdMode(m) {
  pwdMode = m;
  [['rcManual','manual'],['rcSingle','single'],['rcRandom','random']].forEach(([id, key]) => {
    const sel = key === m;
    $(id).classList.toggle('sel', sel);
    $(id).setAttribute('aria-checked', String(sel));
  });
  $('manualPwdBox').classList.toggle('hidden', m !== 'manual');
  $('singlePwdBox').classList.toggle('hidden', m !== 'single');
  $('randomPwdBox').classList.toggle('hidden', m !== 'random');
  window._encSinglePwd = (m === 'single');
  if (m !== 'manual') setFieldError('password', 'passwordError', '');
  // 单独模式需在列表显示密码框
  renderEncTable();
}
function showModal(title, desc, confirmText, cancelText, opts) {
  opts = opts || {};
  modalReturnFocus = document.activeElement;
  $('modalTitle').textContent = title; $('modalDesc').textContent = desc;
  $('modalConfirm').textContent = confirmText;
  $('modalCancel').textContent = cancelText || '取消';
  $('modalCancel').style.display = opts.noCancel ? 'none' : '';
  $('modalIcon').className = 'modal-icon ' + (opts.danger ? 'danger' : (opts.success ? 'success' : ''));
  $('modalOverlay').classList.add('show');
  (opts.noCancel ? $('modalConfirm') : $('modalCancel')).focus();
  return new Promise(resolve => { modalResolve = resolve; });
}
function closeModal(result) {
  $('modalOverlay').classList.remove('show');
  if (modalReturnFocus && modalReturnFocus.focus) modalReturnFocus.focus();
  if (modalResolve) { modalResolve(result); modalResolve = null; }
}
function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result.split(',')[1]); r.onerror = reject;
    r.readAsDataURL(file);
  });
}
async function api(path, data) {
  const res = await fetch(path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data || {}),
  });
  return res.json();
}

/* ---------------- 配置 ---------------- */
function getEncConfig() {
  const auto = $('autoHeader') ? $('autoHeader').checked : false;
  return {
    auto_header: auto,
    path_col: +$('pathCol').value || 0, name_col: +$('nameCol').value || 0,
    sheet_index: +$('sheetIndex').value || 0, header_row: +$('headerRow').value || 0,
    root_dir: $('rootDir').value.trim(), old_prefix: $('oldPrefix').value.trim(),
    new_prefix: $('newPrefix').value.trim(), convert_slash: $('convertSlash').checked,
    suffix: $('suffix').value || '.zip',
  };
}
function getDecConfig() {
  return {
    suffix: $('decSuffix').value || '.zip', old_prefix: $('decOldPrefix').value.trim(),
    new_prefix: $('decNewPrefix').value.trim(), root_dir: $('decRootDir').value.trim(),
    convert_slash: $('decConvertSlash').checked,
  };
}

/* ============================================================
   加密页
   ============================================================ */
function setSource(src) {
  fileSource = src;
  document.querySelectorAll('#srcSwitch .src-btn').forEach(b => b.classList.toggle('sel', b.dataset.src === src));
  $('srcTable').classList.toggle('hidden', src !== 'table');
  $('srcFolder').classList.toggle('hidden', src !== 'folder');
  $('srcFiles').classList.toggle('hidden', src !== 'files');
  refreshEncReady();
}
function refreshEncReady() {
  const has = parsedRows.length > 0;
  $('encryptBtn').disabled = !has;
  $('listCount').textContent = `共 ${parsedRows.length} 个文件`;
  $('statTotal').textContent = parsedRows.length;
}
function applyScannedRows(rows, label) {
  parsedRows = (rows || []).map(r => ({ ...r, status: 'wait', pwd: r.pwd || '' }));
  renderEncTable(); refreshEncReady();
  if (parsedRows.length) {
    setStatus(`已加载 ${parsedRows.length} 个文件`, 'ready');
    addLog(`${label}，共 ${parsedRows.length} 个文件`, 'success');
    toast(`已加载 ${parsedRows.length} 个文件`);
  } else {
    toast('未找到可处理的文件', 'err'); addLog(`${label}，但未找到文件`, 'warn');
  }
}
async function pickFolder() {
  const btn = $('pickFolderBtn'); btn.disabled = true; btn.classList.add('loading'); btn.textContent = '正在选择…';
  try {
    const data = await api('/api/pick_folder', { recursive: $('folderRecursive').checked });
    if (data.cancelled) { addLog('已取消选择文件夹'); return; }
    if (!data.ok) throw new Error(data.error || '选择失败');
    $('folderPath').value = data.folder || '';
    $('folderNote').innerHTML = `已扫描文件夹：<b>${escapeHtml(data.folder)}</b>（${$('folderRecursive').checked ? '含子文件夹' : '仅当前层'}）`;
    applyScannedRows(data.rows, '文件夹扫描完成');
  } catch (err) { addLog(`选择文件夹失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
  finally { btn.disabled = false; btn.classList.remove('loading'); btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>选择文件夹（弹出系统窗口）`; }
}
async function scanFolderPath() {
  const folder = $('folderPath').value.trim();
  if (!folder) { setFieldError('folderPath', 'folderPathError', '请输入要扫描的文件夹路径。'); return; }
  try {
    const data = await api('/api/scan_folder', { folder, recursive: $('folderRecursive').checked });
    if (!data.ok) throw new Error(data.error || '扫描失败');
    $('folderNote').innerHTML = `已扫描文件夹：<b>${escapeHtml(data.folder)}</b>（${$('folderRecursive').checked ? '含子文件夹' : '仅当前层'}）`;
    applyScannedRows(data.rows, '文件夹扫描完成');
  } catch (err) { addLog(`扫描失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
}
async function pickFiles() {
  const btn = $('pickFilesBtn'); btn.disabled = true; btn.classList.add('loading'); btn.textContent = '正在选择…';
  try {
    const data = await api('/api/pick_files', {});
    if (data.cancelled) { addLog('已取消选择文件'); return; }
    if (!data.ok) throw new Error(data.error || '选择失败');
    applyScannedRows(data.rows, '已选择文件');
  } catch (err) { addLog(`选择文件失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
  finally { btn.disabled = false; btn.classList.remove('loading'); btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>选择文件（可多选，弹出系统窗口）`; }
}
async function uploadDroppedFiles(fileList) {
  try {
    const files = [];
    for (const f of fileList) files.push({ name: f.name, b64: await fileToBase64(f) });
    const data = await api('/api/drop_files', { files });
    if (!data.ok) throw new Error(data.error || '上传失败');
    $('filesDropTitle').textContent = `已载入 ${data.count} 个文件`;
    $('filesDrop').classList.add('has-file');
    applyScannedRows(data.rows, '文件已存入工作目录 ' + data.workdir);
    addLog(`拖拽文件已存入工作目录：${data.workdir}`, 'info');
  } catch (err) { addLog(`载入文件失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
}
function setExcelFile(file) {
  selectedExcel = file;
  $('uploadTitle').textContent = file.name;
  $('uploadZone').classList.add('has-file');
  $('parseBtn').disabled = false;
}
async function parseTable() {
  if (!selectedExcel) { toast('请先选择 Excel 表格', 'err'); return; }
  const btn = $('parseBtn'); btn.disabled = true; btn.classList.add('loading'); btn.textContent = '解析中…';
  try {
    const b64 = await fileToBase64(selectedExcel);
    const data = await api('/api/parse', { file_b64: b64, ...getEncConfig() });
    if (!data.ok) throw new Error(data.error || '解析失败');
    // 展示标题自动匹配结果
    if (data.col_info && data.col_info.auto) {
      const ci = data.col_info;
      const el = $('colMatchInfo');
      if (el) {
        el.classList.remove('hidden');
        const methodText = { split: '路径列 + 文件名列', fullpath: '单列完整路径', nameonly: '仅文件名列', fallback: '未识别到表头关键词，使用默认列', manual: '手动指定' }[ci.method] || ci.method;
        el.innerHTML = `<b>已按表头自动匹配</b>：${escapeHtml(methodText)} · 路径列第 ${ci.path_col || '—'} 列、文件名列第 ${ci.name_col || '—'} 列` +
          (ci.headers && ci.headers.length ? `<br><span>表头：${escapeHtml(ci.headers.slice(0, 12).join(' | '))}</span>` : '');
      }
      // 回填检测到的列号到输入框，便于用户核对
      if (ci.path_col) $('pathCol').value = ci.path_col;
      if (ci.name_col) $('nameCol').value = ci.name_col;
    }
    applyScannedRows(data.rows, '表格解析完成');
  } catch (err) { addLog(`解析失败：${err.message}`, 'error'); toast(`解析失败：${err.message}`, 'err'); }
  finally { btn.disabled = false; btn.classList.remove('loading'); btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4L12 14.01l-3-3"/></svg>解析表格`; }
}

function renderEncTable() {
  const tb = $('fileTableBody');
  if (!parsedRows.length) {
    tb.innerHTML = `<tr><td colspan="6"><div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg></div><p class="empty-title">选择文件后，文件列表将显示在这里</p><p class="empty-sub">支持 Excel 自查表、文件夹扫描或直接选择文件</p></div></td></tr>`;
    return;
  }
  const singlePwd = hasSinglePwd();
  tb.innerHTML = parsedRows.map((r, i) => {
    const tag = statusTag(r.status, '加密');
    const pwdShow = singlePwd
      ? `<input type="text" class="pwd-input" value="${escapeHtml(r.pwd || '')}" placeholder="单独密码" aria-label="第 ${r.row} 行单独密码" oninput="parsedRows[${i}].pwd=this.value">`
      : (r.pwd ? escapeHtml(r.pwd) : '<span>—</span>');
    const op = r.status !== 'run'
      ? `<button class="btn btn-ghost btn-sm" type="button" onclick="encryptOne(${i})">${r.status === 'ok' ? '重加密' : '单独加密'}</button>` : '';
    const exist = r.plain_exists ? '存在' : '缺失';
    const method = r.method || 'zip';
    const methodChip = method === 'office' ? '<span class="mchip office">原生密码</span>'
      : method === 'inplace' ? '<span class="mchip inplace">原地加密</span>'
      : '<span class="mchip zip">加密ZIP</span>';
    const mLabel = { office: '打开密码', inplace: '原地', zip: '密码ZIP' }[method] || '';
    return `<tr>
      <td class="row-num">${r.row}</td>
      <td class="fname" title="${escapeHtml(r.name)}"><span class="fname-text">${escapeHtml(r.name)}</span>${methodChip}</td>
      <td class="path-cell" title="${escapeHtml(r.actual || r.full)}">${escapeHtml(shortPath(r.actual || r.full))}<span class="meta">${mLabel} · 明文${exist}</span></td>
      <td class="pwd-cell">${pwdShow}</td>
      <td>${tag}</td>
      <td>${op}</td>
    </tr>`;
  }).join('');
}
function statusTag(status, verb) {
  return status === 'ok' ? `<span class="tag tag-ok">已${verb}</span>`
    : status === 'err' ? '<span class="tag tag-err">失败</span>'
    : status === 'run' ? '<span class="tag tag-run">处理中</span>'
    : status === 'skip' ? '<span class="tag tag-skip">跳过</span>'
    : `<span class="tag tag-wait">待${verb}</span>`;
}
function hasSinglePwd() {
  // 单文件独立密码：解析后为每行填了不同密码时显示密码输入框（由 setPwdMode 控制）
  return window._encSinglePwd === true;
}

/* ============================================================
   解密页
   ============================================================ */
function setDecSource(src) {
  decSource = src;
  document.querySelectorAll('#decSrcSwitch .src-btn').forEach(b => b.classList.toggle('sel', b.dataset.src === src));
  $('decSrcList').classList.toggle('hidden', src !== 'list');
  $('decSrcFiles').classList.toggle('hidden', src !== 'files');
  $('decSrcFolder').classList.toggle('hidden', src !== 'folder');
}
function buildDecRows(rows, label) {
  decRows = (rows || []).map(r => ({ ...r, status: r.encrypted ? 'wait' : 'skip', pwd: r.pwd || '' }));
  renderDecTable();
  $('decTotal').textContent = decRows.length;
  $('decListCount').textContent = `共 ${decRows.length} 个文件`;
  $('decryptBtn').disabled = decRows.length === 0;
  const encCount = decRows.filter(r => r.encrypted).length;
  $('decMatch').textContent = encCount;
  if (decRows.length) {
    addLog(`${label}，共 ${decRows.length} 个文件，识别到 ${encCount} 个加密文件`, 'success');
    toast(`已加载 ${decRows.length} 个文件（${encCount} 个已加密）`);
  } else {
    toast('未找到文件', 'err'); addLog(`${label}，但未找到文件`, 'warn');
  }
}
async function importKeyList(file) {
  try {
    const text = await file.text();
    const data = await api('/api/import_keylist', { content: text, ...getDecConfig() });
    if (!data.ok) throw new Error(data.error || '清单解析失败');
    window._encSinglePwd = false;
    buildDecRows(data.rows, `密码清单导入成功（${data.source === 'csv' ? 'CSV' : 'JSON'}）`);
    $('listDropTitle').textContent = `已导入：${file.name}（${data.count} 条）`;
    $('listDrop').classList.add('has-file');
  } catch (err) { addLog(`清单导入失败：${err.message}`, 'error'); toast('导入失败：' + err.message, 'err'); }
}
async function decPickFiles() {
  const btn = $('decPickFilesBtn'); btn.disabled = true; btn.classList.add('loading'); btn.textContent = '正在选择…';
  try {
    const data = await api('/api/pick_files', { detect: true });
    if (data.cancelled) { addLog('已取消选择文件'); return; }
    if (!data.ok) throw new Error(data.error || '选择失败');
    buildDecRows(data.rows, '已选择文件并智能识别');
  } catch (err) { addLog(`选择失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
  finally { btn.disabled = false; btn.classList.remove('loading'); btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>选择文件（可多选，弹出系统窗口）`; }
}
async function decUploadFiles(fileList) {
  try {
    const files = [];
    for (const f of fileList) {
      files.push({ name: f.name, rel: f.webkitRelativePath || '', b64: await fileToBase64(f) });
    }
    const data = await api('/api/detect_files', { files });
    if (!data.ok) throw new Error(data.error || '识别失败');
    $('decFilesDropTitle').textContent = `已载入 ${data.count} 个文件（${data.enc_count} 个加密）`;
    $('decFilesDrop').classList.add('has-file');
    buildDecRows(data.rows, '文件已智能识别（工作目录 ' + data.workdir + '）');
  } catch (err) { addLog(`识别失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
}
async function decPickFolder() {
  const btn = $('decPickFolderBtn'); btn.disabled = true; btn.classList.add('loading'); btn.textContent = '正在选择…';
  try {
    const data = await api('/api/pick_folder', { recursive: $('decFolderRecursive').checked, detect: true });
    if (data.cancelled) { addLog('已取消选择文件夹'); return; }
    if (!data.ok) throw new Error(data.error || '选择失败');
    $('decFolderPath').value = data.folder || '';
    $('decFolderNote').innerHTML = `已扫描文件夹：<b>${escapeHtml(data.folder)}</b>（${$('decFolderRecursive').checked ? '含子文件夹' : '仅当前层'}），识别 ${data.rows.filter(r=>r.encrypted).length} 个加密文件`;
    buildDecRows(data.rows, '文件夹扫描并识别完成');
  } catch (err) { addLog(`扫描失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
  finally { btn.disabled = false; btn.classList.remove('loading'); btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>选择文件夹（弹出系统窗口）`; }
}
async function decScanFolderPath() {
  const folder = $('decFolderPath').value.trim();
  if (!folder) { setFieldError('decFolderPath', 'decFolderPathError', '请输入要扫描的文件夹路径。'); return; }
  try {
    const data = await api('/api/scan_folder', { folder, recursive: $('decFolderRecursive').checked, detect: true });
    if (!data.ok) throw new Error(data.error || '扫描失败');
    buildDecRows(data.rows, '文件夹扫描并识别完成');
  } catch (err) { addLog(`扫描失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
}
function applyBatchPwd() {
  const pwd = $('decPwd').value;
  if (!pwd) { setFieldError('decPwd', 'decPwdError', '请先填写批量统一密码，再应用到全部文件。'); return; }
  setFieldError('decPwd', 'decPwdError', '');
  decRows.forEach(r => { if (r.encrypted) r.pwd = pwd; });
  renderDecTable();
  toast(`已将密码应用到 ${decRows.filter(r=>r.encrypted).length} 个文件`);
}
function detTag(r) {
  if (!r.encrypted) return '<span class="dchip none">未加密</span>';
  const m = r.enc_type;
  const map = {
    office: '<span class="dchip office">Office密码</span>',
    pdf: '<span class="dchip pdf">PDF密码</span>',
    inplace: '<span class="dchip inplace">原地密文</span>',
    zip_aes: '<span class="dchip zip">密码ZIP</span>',
  };
  return map[m] || '<span class="dchip none">已加密</span>';
}
function renderDecTable() {
  const tb = $('decTableBody');
  if (!decRows.length) {
    tb.innerHTML = `<tr><td colspan="6"><div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg></div><p class="empty-title">选择文件后，智能识别结果将显示在这里</p><p class="empty-sub">支持密码清单导入、拖拽文件或扫描文件夹</p></div></td></tr>`;
    return;
  }
  tb.innerHTML = decRows.map((r, i) => {
    const tag = statusTag(r.status, '解密');
    const pwdInput = `<input type="text" class="pwd-input" value="${escapeHtml(r.pwd || '')}" placeholder="${r.encrypted ? '输入密码' : '无'}" aria-label="第 ${r.row} 行解密密码" ${r.encrypted ? '' : 'disabled'} oninput="decRows[${i}].pwd=this.value">`;
    const op = r.encrypted && r.status !== 'run'
      ? `<button class="btn btn-ghost btn-sm" type="button" onclick="decryptOne(${i})">${r.status === 'ok' ? '重试' : '单解'}</button>` : '';
    const pathInfo = escapeHtml(shortPath(r.enc_path || r.plain_path || r.full));
    return `<tr>
      <td class="row-num">${r.row}</td>
      <td class="fname" title="${escapeHtml(r.name)}">${escapeHtml(r.name)}</td>
      <td class="path-cell" title="${escapeHtml(r.note || '')}">${pathInfo}${detTag(r)}${r.note ? `<span class="meta">${escapeHtml(r.note)}</span>` : ''}</td>
      <td class="pwd-cell">${pwdInput}</td>
      <td>${tag}</td>
      <td>${op}</td>
    </tr>`;
  }).join('');
}

/* ============================================================
   加解密执行
   ============================================================ */
function confirmRun(mode) {
  const isEnc = mode === 'encrypt';
  let list = isEnc ? parsedRows : decRows;
  if (!list.length) { toast(isEnc ? '请先选择要加密的文件' : '请先选择要解密的文件', 'err'); return; }
  if (isEnc && pwdMode === 'manual' && !$('password').value) {
    setFieldError('password', 'passwordError', '请输入加密密码后再执行加密。'); return;
  }
  if (isEnc && pwdMode === 'single') {
    // 单独密码：只提交填了密码的文件
    const filled = list.filter(r => (r.pwd || '').trim());
    if (!filled.length) { toast('请在文件列表中至少为一个文件填写单独密码', 'err'); return; }
    list = filled;
  }
  if (!isEnc) {
    const enc = list.filter(r => r.encrypted);
    if (!enc.length) { toast('未识别到加密文件，无需解密', 'err'); return; }
    if (!$('decPwd').value && !enc.some(r => r.pwd)) {
      setFieldError('decPwd', 'decPwdError', '请输入统一解密密码，或在列表中为文件单独输入密码。'); return;
    }
  }
  const del = (isEnc ? $('autoDelete').checked : $('decAutoDelete').checked);
  const delWarn = del ? (isEnc ? '\n\n⚠ 已开启删除源文件：加密成功后将删除原始文件！' : '\n\n⚠ 已开启删除密文：解密成功后将删除密文文件！') : '';
  showModal(
    isEnc ? '确认批量加密' : '确认批量解密',
    `即将对 ${list.length} 个文件执行${isEnc ? '加密' : '解密'}。${delWarn}\n\n密码错误将导致解密失败，请确保密码正确。`,
    isEnc ? '开始加密' : '开始解密'
  ).then(ok => { if (ok) runTask(mode, list); });
}

async function runTask(mode, list, resetKeylist = null) {
  const cfg = mode === 'encrypt' ? getEncConfig() : getDecConfig();
  if (mode === 'encrypt') taskPwdMode = pwdMode;
  const payload = {
    mode, files: list,
    password: mode === 'encrypt' ? $('password').value : $('decPwd').value,
    suffix: cfg.suffix,
    auto_delete: mode === 'encrypt' ? $('autoDelete').checked : $('decAutoDelete').checked,
    pwd_mode: mode === 'encrypt' ? pwdMode : 'manual',
    reset_keylist: resetKeylist == null ? (mode === 'encrypt') : resetKeylist,
    convert_slash: cfg.convert_slash,
    root_dir: cfg.root_dir, old_prefix: cfg.old_prefix, new_prefix: cfg.new_prefix,
  };
  try {
    const data = await api('/api/run', payload);
    if (!data.ok) throw new Error(data.error || '启动失败');
    if (mode === 'encrypt') {
      $('statSuccess').textContent = '0'; $('statFailed').textContent = '0';
      $('progressFill').classList.remove('dec');
      $('encryptBtn').disabled = true; $('stopBtn').style.display = '';
    } else {
      $('decSuccess').textContent = '0'; $('decFailed').textContent = '0';
      $('progressFill').classList.add('dec');
      $('decryptBtn').disabled = true; $('decStopBtn').style.display = '';
    }
    setStatus(mode === 'encrypt' ? '正在加密' : '正在解密', 'busy');
  } catch (err) { addLog(`启动失败：${err.message}`, 'error'); toast(`启动失败：${err.message}`, 'err'); }
}

async function encryptOne(idx) {
  const r = parsedRows[idx];
  if (pwdMode === 'single' && !(r.pwd || '').trim()) { toast('请为该文件填写单独密码', 'err'); return; }
  if (pwdMode === 'manual' && !$('password').value) { setFieldError('password', 'passwordError', '请输入加密密码后再执行加密。'); return; }
  r.status = 'run'; renderEncTable();
  await runTask('encrypt', [{ ...r }], false);
  pendingEncIndex = idx;
}
async function decryptOne(idx) {
  const r = decRows[idx];
  if (!r.pwd && !$('decPwd').value) { toast('请输入该文件的解密密码', 'err'); return; }
  r.status = 'run'; renderDecTable();
  await runTask('decrypt', [{ ...r, pwd: r.pwd || $('decPwd').value }], false);
  pendingDecIndex = idx;
}
let pendingEncIndex = null, pendingDecIndex = null;

function stopTask() {
  showModal('停止任务', '确定停止当前任务吗？已处理的文件不会回滚。', '停止任务').then(ok => {
    if (ok) api('/api/stop', {});
  });
}

/* ============================================================
   密码清单导出（含强制导出）
   ============================================================ */
async function exportList(silent) {
  try {
    const data = await api('/api/export_keylist', { format: 'json' });
    if (!data.ok) throw new Error(data.error || '导出失败');
    const ts = new Date().toISOString().slice(0,19).replace(/[:T]/g, '');
    download(new Blob([data.content], { type: 'application/json' }), `密码清单_${ts}.json`);
    const data2 = await api('/api/export_keylist', { format: 'csv' });
    if (data2.ok) download(new Blob([data2.content], { type: 'text/csv;charset=utf-8' }), `密码清单_${ts}.csv`);
    addLog(`已导出密码清单（${data.count} 条，含完整文件位置）`, 'success');
    if (!silent) toast(`已导出 ${data.count} 条密码清单`);
    return true;
  } catch (err) { addLog(`导出清单失败：${err.message}`, 'error'); if (!silent) toast('导出失败：' + err.message, 'err'); return false; }
}
function download(blob, name) {
  const url = URL.createObjectURL(blob), a = document.createElement('a');
  a.href = url; a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url); }, 1500);
}

/* ============================================================
   进度轮询（增量日志，降低负载）+ 强制导出
   ============================================================ */
function startPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(async () => {
    try {
      const res = await fetch('/api/progress?after=' + lastLogSeq);
      const t = await res.json();
      updateProgress(t);
    } catch (e) { /* 服务暂不可用 */ }
  }, 400);
}
function updateProgress(t) {
  const isEnc = t.mode === 'encrypt';
  const pct = t.total ? Math.round(t.done / t.total * 100) : 0;
  const fill = isEnc ? $('progressFill') : $('decProgressFill');
  const label = isEnc ? $('progressLabel') : $('decProgressLabel');
  const percent = isEnc ? $('progressPercent') : $('decProgressPercent');
  const current = isEnc ? $('progressCurrent') : $('decProgressCurrent');
  fill.style.width = pct + '%'; percent.textContent = pct + '%';

  if (isEnc) { $('statSuccess').textContent = t.success ?? 0; $('statFailed').textContent = t.failed ?? 0; }
  else { $('decSuccess').textContent = t.success ?? 0; $('decFailed').textContent = t.failed ?? 0; }

  if (t.keylist) {
    $('statPwdCount').textContent = t.keylist.length;
    $('exportBtn').disabled = t.keylist.length === 0;
    // 把本次生成的密码回填显示（含随机密码），仅用于查看，不会作为下次加密输入
    if (parsedRows.length) {
      t.keylist.forEach(k => {
        const row = parsedRows.find(x => x.row === k.row && x.name === k.name);
        if (row && k.password) row.pwd = k.password;
      });
    }
  }

  // 增量日志渲染
  if (t.logs && t.logs.length) {
    const b = $('logBody');
    t.logs.forEach(l => {
      const line = document.createElement('div');
      line.className = 'log-line log-' + l.level;
      line.innerHTML = `<span class="log-time">${l.time}</span><span></span>`;
      line.lastChild.textContent = l.msg;
      b.appendChild(line);
    });
    b.scrollTop = b.scrollHeight;
    if (t.log_seq > lastLogSeq) lastLogSeq = t.log_seq;
  }

  if (t.running) {
    label.textContent = (isEnc ? '正在加密 ' : '正在解密 ') + `${t.done}/${t.total}`;
    current.textContent = t.current ? `处理中：${t.current}` : '准备中…';
    lastHandledTaskId = null; // 新任务运行，重置去重标记
    return;
  }
  if (!t.finished) return;
  // 用后端 task_id 去重：同一个任务的完成事件只处理一次，避免反复下载清单
  const tid = t.task_id || 0;
  if (lastHandledTaskId === tid) return;
  lastHandledTaskId = tid;

  label.textContent = '任务已完成';
  current.textContent = `成功 ${t.success} · 失败 ${t.failed} · 跳过 ${t.skipped}`;
  $('stopBtn').style.display = 'none'; $('decStopBtn').style.display = 'none';
  $('encryptBtn').disabled = parsedRows.length === 0;
  $('decryptBtn').disabled = decRows.length === 0;
  setStatus('就绪', 'ready');

  if (isEnc) {
    if (pendingEncIndex != null && parsedRows[pendingEncIndex]) {
      parsedRows[pendingEncIndex].status = t.success > 0 ? 'ok' : (t.failed > 0 ? 'err' : 'skip');
      pendingEncIndex = null;
    }
    if (t.total === parsedRows.length) {
      parsedRows.forEach(r => { if (r.status === 'wait' || r.status === 'run') r.status = 'ok'; });
    }
    renderEncTable();
    // 随机密码 / 单文件独立密码：强制导出清单
    const needForce = (taskPwdMode === 'random') || (window._encSinglePwd === true);
    if (needForce && t.success > 0) {
      forceExportOnce();
    }
  } else {
    if (pendingDecIndex != null && decRows[pendingDecIndex]) {
      decRows[pendingDecIndex].status = t.success > 0 ? 'ok' : (t.failed > 0 ? 'err' : 'skip');
      pendingDecIndex = null;
    }
    if (t.total === decRows.length) {
      decRows.forEach(r => { if (r.encrypted && (r.status === 'wait' || r.status === 'run')) r.status = 'ok'; });
    }
    renderDecTable();
  }
  t.finished = false; // 消费完成标记
}

let forceExporting = false;
async function forceExportOnce() {
  if (forceExporting) return;
  forceExporting = true;
  try {
    const ok = await exportList(true);
    showModal(
      '密码清单已强制导出',
      ok
        ? '本次使用了随机密码/单文件独立密码，密码清单已自动下载（JSON + CSV）。\n\n请妥善保存，密码丢失将无法解密文件！'
        : '未能自动下载清单，请立即点击"导出密码清单"手动保存，否则无法解密！',
      '我知道了', undefined, { success: true, noCancel: true }
    );
  } finally {
    forceExporting = false; // task_id 去重已保证同一任务只触发一次
  }
}

async function checkService() {
  try {
    const res = await fetch('/api/ping'); const d = await res.json();
    if (!d.ok) throw new Error(); setStatus('服务已就绪', 'ready');
  } catch (e) { setStatus('服务连接失败', 'busy'); }
}
