/* ============================================================
   批量加解密工具 - 前端交互逻辑（v2）
   精美桌面 UI + 智能识别 + 心跳自动退出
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
let handledTaskId = null;   // 已处理过完成事件的任务ID，防止轮询反复触发导出
let forceExportedTaskId = null;

document.addEventListener('DOMContentLoaded', () => {
  bindEvents();
  checkService();
  startPolling();
  startHeartbeat();
});

/* 关闭/刷新页面时通知后端。sendBeacon 无法设置本工具必需的 X-Benc-Token，
   因此使用带认证头的 keepalive fetch，确保卸载阶段仍可发送小型关闭请求。 */
window.addEventListener('beforeunload', () => {
  try {
    fetch('/api/bye', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: '{}',
      keepalive: true,
    }).catch(() => {});
  } catch (e) {}
});

function bindEvents() {
  const fi = $('excelFile'), zone = $('uploadZone');
  fi.addEventListener('change', e => { if (e.target.files.length) setExcelFile(e.target.files[0]); });
  bindDropZone(zone, files => setExcelFile(files[0]));

  const mf = $('multiFiles'), mz = $('filesDrop');
  mf.addEventListener('change', e => { if (e.target.files.length) uploadDroppedFiles(e.target.files, false); });
  bindDropZone(mz, files => uploadDroppedFiles(files, false));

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
      const expanded = btn.getAttribute('aria-expanded') !== 'true';
      btn.classList.toggle('open', expanded); t.classList.toggle('open', expanded);
      btn.setAttribute('aria-expanded', String(expanded));
      btn.setAttribute('aria-label', expanded ? '收起设置' : '展开设置');
    });
  });

  $('tabEnc').parentElement.addEventListener('keydown', e => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
    e.preventDefault();
    const next = e.key === 'Home' ? 'enc' : e.key === 'End' ? 'dec'
      : (e.target.id === 'tabEnc' ? 'dec' : 'enc');
    switchMode(next); $('tab' + (next === 'enc' ? 'Enc' : 'Dec')).focus();
  });

  $('modalCancel').addEventListener('click', () => closeModal(false));
  $('modalConfirm').addEventListener('click', () => closeModal(true));

  document.querySelectorAll('.radio-row[role="radiogroup"]').forEach(group => {
    group.querySelectorAll('[role="radio"]').forEach(card => {
      card.addEventListener('keydown', e => {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        e.preventDefault();
        setPwdMode(card.id === 'rcManual' ? 'manual' : card.id === 'rcSingle' ? 'single' : 'random');
      });
    });
    group.addEventListener('keydown', e => {
      if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].includes(e.key)) return;
      const modes = ['manual', 'single', 'random'];
      const current = modes.findIndex(mode => $('rc' + mode.charAt(0).toUpperCase() + mode.slice(1)).getAttribute('aria-checked') === 'true');
      const next = e.key === 'Home' ? 0 : e.key === 'End' ? modes.length - 1
        : (current + (['ArrowRight', 'ArrowDown'].includes(e.key) ? 1 : -1) + modes.length) % modes.length;
      e.preventDefault();
      setPwdMode(modes[next]);
      $('rc' + modes[next].charAt(0).toUpperCase() + modes[next].slice(1)).focus();
    });
  });

  document.addEventListener('keydown', e => {
    if (!$('modalOverlay').classList.contains('show')) return;
    if (e.key === 'Escape' && $('modalCancel').style.display !== 'none') {
      e.preventDefault(); closeModal(false); return;
    }
    if (e.key !== 'Tab') return;
    const cancel = $('modalCancel'), confirm = $('modalConfirm');
    const first = cancel.style.display === 'none' ? confirm : cancel;
    const last = confirm;
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault(); last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault(); first.focus();
    }
  });
}

function bindDropZone(zone, cb, overClass) {
  overClass = overClass || 'dragover';
  ['dragenter','dragover'].forEach(ev => zone.addEventListener(ev, e => { e.preventDefault(); zone.classList.add(overClass); }));
  ['dragleave','drop'].forEach(ev => zone.addEventListener(ev, e => { e.preventDefault(); zone.classList.remove(overClass); }));
  zone.addEventListener('drop', e => { if (e.dataTransfer.files.length) cb(e.dataTransfer.files); });
}

/* ---------------- 心跳 ---------------- */
function startHeartbeat() {
  if (hbTimer) clearInterval(hbTimer);
  const ping = () => fetch('/api/ping', { headers: authHeaders() }).catch(() => {});
  ping();
  hbTimer = setInterval(ping, 4000); // 每4秒心跳，远小于后端25秒超时
}

/* ---------------- 工具 ---------------- */
function toggleEye(id) {
  const input = $(id), button = $(id === 'password' ? 'eyeBtn' : 'eyeBtnDec');
  const visible = input.type === 'password';
  input.type = visible ? 'text' : 'password';
  button.setAttribute('aria-pressed', String(visible));
  button.setAttribute('aria-label', (visible ? '隐藏' : '显示') + (id === 'password' ? '加密密码' : '解密密码'));
}
function escapeHtml(s) { const d = document.createElement('div'); d.textContent = s == null ? '' : String(s); return d.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;'); }
const BENC_TOKEN = (document.querySelector('meta[name="benc-token"]') || {}).content || '';
function authHeaders(extra) { return Object.assign({ 'X-Benc-Token': BENC_TOKEN }, extra || {}); }
function shortPath(p) {
  if (!p) return '—';
  const s = String(p).replace(/\\/g, '/');
  const parts = s.split('/');
  if (parts.length <= 3) return s;
  return '…/' + parts.slice(-3).join('/');
}
function fmtSize(n) { n = Number(n) || 0; return n < 1048576 ? (n/1024).toFixed(1)+'KB' : (n/1048576).toFixed(2)+'MB'; }
function toast(msg, type = 'ok') {
  const el = $('toast'); el.textContent = msg; el.className = 'toast show ' + type;
  clearTimeout(el._t); el._t = setTimeout(() => el.className = 'toast', 2800);
}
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
  $('tabEnc').className = 'tab ' + (isEnc ? 'active-enc' : '');
  $('tabDec').className = 'tab ' + (isEnc ? '' : 'active-dec');
  $('tabEnc').setAttribute('aria-selected', String(isEnc));
  $('tabDec').setAttribute('aria-selected', String(!isEnc));
  $('tabEnc').tabIndex = isEnc ? 0 : -1;
  $('tabDec').tabIndex = isEnc ? -1 : 0;
  $('encPanel').hidden = !isEnc;
  $('decPanel').hidden = isEnc;
}
function setPwdMode(m) {
  pwdMode = m;
  $('rcManual').classList.toggle('sel', m === 'manual');
  $('rcSingle').classList.toggle('sel', m === 'single');
  $('rcRandom').classList.toggle('sel', m === 'random');
  ['manual', 'single', 'random'].forEach(mode => {
    const card = $('rc' + mode.charAt(0).toUpperCase() + mode.slice(1));
    card.setAttribute('aria-checked', String(m === mode));
    card.tabIndex = m === mode ? 0 : -1;
  });
  $('manualPwdBox').classList.toggle('hidden', m !== 'manual');
  $('singlePwdBox').classList.toggle('hidden', m !== 'single');
  $('randomPwdBox').classList.toggle('hidden', m !== 'random');
  window._encSinglePwd = (m === 'single');
  // 单独模式需在列表显示密码框
  renderEncTable();
}
function showModal(title, desc, confirmText, cancelText, opts) {
  opts = opts || {};
  $('modalTitle').textContent = title; $('modalDesc').textContent = desc;
  $('modalConfirm').textContent = confirmText;
  $('modalCancel').textContent = cancelText || '取消';
  $('modalCancel').style.display = opts.noCancel ? 'none' : '';
  $('modalIcon').className = 'modal-icon ' + (opts.danger ? 'danger' : (opts.success ? 'success' : ''));
  _modalReturnFocus = document.activeElement;
  $('modalOverlay').classList.add('show');
  const confirm = $('modalConfirm');
  if (confirm && confirm.offsetParent !== null) confirm.focus();
  else $('modalOverlay').querySelector('[role="dialog"]').focus();
  return new Promise(resolve => { modalResolve = resolve; });
}
let _modalReturnFocus = null;
function closeModal(result) {
  $('modalOverlay').classList.remove('show');
  if (modalResolve) { modalResolve(result); modalResolve = null; }
  if (_modalReturnFocus && typeof _modalReturnFocus.focus === 'function') _modalReturnFocus.focus();
  _modalReturnFocus = null;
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
    method: 'POST', headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(data || {}),
  });
  return res.json();
}

/* ---------------- 配置 ---------------- */
function getEncConfig() {
  return {
    path_col: +$('pathCol').value || 9, name_col: +$('nameCol').value || 10,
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
  document.querySelectorAll('#srcSwitch .src-btn').forEach(b => {
    const selected = b.dataset.src === src;
    b.classList.toggle('sel', selected); b.setAttribute('aria-pressed', String(selected));
  });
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
  parsedRows = (rows || []).map(r => ({ ...r, status: r.encrypted ? 'skip' : 'wait', reason: r.encrypted ? '文件已加密' : '', pwd: r.pwd || '' }));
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
  const btn = $('pickFolderBtn'); btn.disabled = true; btn.textContent = '正在选择…';
  try {
    const data = await api('/api/pick_folder', { recursive: $('folderRecursive').checked });
    if (data.cancelled) { addLog('已取消选择文件夹'); return; }
    if (!data.ok) throw new Error(data.error || '选择失败');
    $('folderPath').value = data.folder || '';
    $('folderNote').innerHTML = `已扫描文件夹：<b>${escapeHtml(data.folder)}</b>（${$('folderRecursive').checked ? '含子文件夹' : '仅当前层'}）`;
    applyScannedRows(data.rows, '文件夹扫描完成');
  } catch (err) { addLog(`选择文件夹失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
  finally { btn.disabled = false; btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>选择文件夹（弹出系统窗口）`; }
}
async function scanFolderPath() {
  const folder = $('folderPath').value.trim();
  if (!folder) { alert('请输入文件夹路径'); return; }
  try {
    const data = await api('/api/scan_folder', { folder, recursive: $('folderRecursive').checked });
    if (!data.ok) throw new Error(data.error || '扫描失败');
    $('folderNote').innerHTML = `已扫描文件夹：<b>${escapeHtml(data.folder)}</b>（${$('folderRecursive').checked ? '含子文件夹' : '仅当前层'}）`;
    applyScannedRows(data.rows, '文件夹扫描完成');
  } catch (err) { addLog(`扫描失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
}
async function pickFiles() {
  const btn = $('pickFilesBtn'); btn.disabled = true; btn.textContent = '正在选择…';
  try {
    const data = await api('/api/pick_files', {});
    if (data.cancelled) { addLog('已取消选择文件'); return; }
    if (!data.ok) throw new Error(data.error || '选择失败');
    applyScannedRows(data.rows, '已选择文件');
  } catch (err) { addLog(`选择文件失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
  finally { btn.disabled = false; btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>选择文件（可多选，弹出系统窗口）`; }
}

async function uploadChunked(file, detect) {
  // 大文件分块上传（4MB/片），避免整文件 base64 占内存
  const CHUNK = 4 * 1024 * 1024;
  const total = Math.max(1, Math.ceil(file.size / CHUNK));
  let last = null;
  for (let i = 0; i < total; i++) {
    const slice = file.slice(i * CHUNK, (i + 1) * CHUNK);
    const b64 = await fileToBase64(slice);
    last = await api('/api/drop_chunk',
      { name: file.name, index: i, total, b64, detect: !!detect });
    if (!last.ok) throw new Error(last.error || '上传失败');
  }
  return last;
}

async function uploadDroppedFiles(fileList, detect) {
  try {
    const rows = []; let workdir = '';
    for (const f of fileList) {
      const d = await uploadChunked(f, false);
      rows.push(...(d.rows || [])); workdir = d.workdir || workdir;
    }
    const data = { ok: true, rows, count: rows.length, workdir };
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
  if (!selectedExcel) { alert('请先选择 Excel 表格'); return; }
  const btn = $('parseBtn'); btn.disabled = true; btn.textContent = '解析中…';
  try {
    const b64 = await fileToBase64(selectedExcel);
    const data = await api('/api/parse', { file_b64: b64, filename: selectedExcel.name, ...getEncConfig() });
    if (!data.ok) throw new Error(data.error || '解析失败');
    applyScannedRows(data.rows, '表格解析完成');
    if (data.match_info) {
      const m = data.match_info;
      addLog(m.mode === 'title'
        ? `已按标题自动匹配：工作表「${m.sheet}」第${m.header_row}行表头，路径列=${m.path_col || m.full_col || '—'}，文件名列=${m.name_col || '—'}`
        : `未识别到标题，已按固定列兜底：路径列=${m.path_col}，文件名列=${m.name_col}`, 'info');
    }
  } catch (err) { addLog(`解析失败：${err.message}`, 'error'); alert(`解析失败：${err.message}`); }
  finally { btn.disabled = false; btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="M22 4L12 14.01l-3-3"/></svg>解析表格`; }
}

function renderEncTable() {
  const tb = $('fileTableBody');
  if (!parsedRows.length) {
    tb.innerHTML = `<tr><td colspan="6"><div class="empty"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg><p>选择文件后，文件列表将显示在这里</p></div></td></tr>`;
    return;
  }
  const singlePwd = hasSinglePwd();
  tb.innerHTML = parsedRows.map((r, i) => {
    const tag = statusTag(r.status, '加密', r.reason);
    const pwdShow = singlePwd
      ? `<input type="text" class="pwd-input" value="${escapeHtml(r.pwd || '')}" placeholder="单独密码" oninput="parsedRows[${i}].pwd=this.value">`
      : (r.pwd ? escapeHtml(r.pwd) : '<span style="color:#A1A1A6">—</span>');
    const op = r.status === 'run' ? ''
      : (r.encrypted && r.status !== 'ok')
        ? '<span style="color:#9A9AA0;font-size:12px">已加密</span>'
        : `<button class="btn btn-enc btn-sm" onclick="encryptOne(${i})">${r.status === 'ok' ? '重加密' : '单独加密'}</button>`;
    const exist = r.encrypted ? '已加密 · 将跳过' : (r.plain_exists ? '明文存在' : '明文缺失');
    const method = r.method || 'zip';
    const ext = (r.name || '').toLowerCase().match(/\.[^.]+$/)?.[0] || '';
    const zipKind = ['.zip', '.jar', '.war', '.ear'].includes(ext) ? 'inplace-zip'
      : ['.gz', '.bz2', '.xz', '.lzma', '.tar', '.tgz', '.tbz2', '.txz'].includes(ext) ? 'convert-zip'
      : 'wrap-zip';
    const isLegacyXls = ['.xls', '.xlt'].includes(ext);
    const methodChip = method === 'office' ? (isLegacyXls
      ? '<span class="mchip office">转XLSX密码</span>'
      : '<span class="mchip office">原生密码</span>')
      : method === 'csv' ? '<span class="mchip office">旧版CSV兼容</span>'
      : method === 'inplace' ? '<span class="mchip inplace">原地加密（旧版）</span>'
      : zipKind === 'inplace-zip' ? '<span class="mchip zip">原地加密码</span>'
      : zipKind === 'convert-zip' ? '<span class="mchip zip">转密码zip</span>'
      : '<span class="mchip zip">打包密码zip</span>';
    const mLabel = method === 'zip'
      ? { 'inplace-zip': '不套壳不改名', 'convert-zip': '解密还原原格式', 'wrap-zip': '原名.zip' }[zipKind]
      : method === 'office' && isLegacyXls ? '转换为 XLSX'
      : { office: '打开密码', csv: '旧版兼容解密', inplace: '旧版兼容' }[method] || '';
    return `<tr>
      <td class="row-num">${r.row}</td>
      <td class="fname" title="${escapeHtml(r.name)}">${escapeHtml(r.name)}</td>
      <td class="path-cell" title="${escapeHtml(r.actual || r.full)}">${escapeHtml(shortPath(r.actual || r.full))}<br>${methodChip}<span style="color:#9A9AA0;margin-left:6px">${mLabel} · ${exist}</span></td>
      <td class="pwd-cell">${pwdShow}</td>
      <td>${tag}</td>
      <td>${op}</td>
    </tr>`;
  }).join('');
}
function statusTag(status, verb, reason) {
  const why = reason ? `：${escapeHtml(reason)}` : '';
  return status === 'ok' ? `<span class="tag tag-ok">已${verb}</span>`
    : status === 'err' ? `<span class="tag tag-err" title="${escapeHtml(reason || '')}">失败${why}</span>`
    : status === 'run' ? '<span class="tag tag-run">处理中</span>'
    : status === 'skip' ? `<span class="tag tag-skip" title="${escapeHtml(reason || '')}">跳过${why}</span>`
    : `<span class="tag tag-wait">待${verb}</span>`;
}
function hasSinglePwd() {
  // 单文件独立密码：解析后为每行填了不同密码时显示密码输入框（由 setSinglePwdMode 控制）
  return window._encSinglePwd === true;
}

/* ============================================================
   解密页
   ============================================================ */
function setDecSource(src) {
  decSource = src;
  document.querySelectorAll('#decSrcSwitch .src-btn').forEach(b => {
    const selected = b.dataset.src === src;
    b.classList.toggle('sel', selected); b.setAttribute('aria-pressed', String(selected));
  });
  $('decSrcList').classList.toggle('hidden', src !== 'list');
  $('decSrcFiles').classList.toggle('hidden', src !== 'files');
  $('decSrcFolder').classList.toggle('hidden', src !== 'folder');
}
function buildDecRows(rows, label) {
  decRows = (rows || []).map(r => { const enc = (r.encrypted != null ? r.encrypted : r.enc_exists); return { ...r, encrypted: !!enc, status: enc ? 'wait' : 'skip', pwd: r.pwd || '' }; });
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
    const buf = await file.arrayBuffer();
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); }
    catch (e) { text = new TextDecoder('gb18030').decode(buf); }
    const data = await api('/api/import_keylist', { content: text, ...getDecConfig() });
    if (!data.ok) throw new Error(data.error || '清单解析失败');
    window._encSinglePwd = false;
    buildDecRows(data.rows, `密码清单导入成功（${data.source === 'csv' ? 'CSV' : 'JSON'}）`);
    $('listDropTitle').textContent = `已导入：${file.name}（${data.count} 条）`;
    $('listDrop').classList.add('has-file');
  } catch (err) { addLog(`清单导入失败：${err.message}`, 'error'); toast('导入失败：' + err.message, 'err'); }
}
async function decPickFiles() {
  const btn = $('decPickFilesBtn'); btn.disabled = true; btn.textContent = '正在选择…';
  try {
    const data = await api('/api/pick_files', { detect: true });
    if (data.cancelled) { addLog('已取消选择文件'); return; }
    if (!data.ok) throw new Error(data.error || '选择失败');
    buildDecRows(data.rows, '已选择文件并智能识别');
  } catch (err) { addLog(`选择失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
  finally { btn.disabled = false; btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>选择文件（可多选，弹出系统窗口）`; }
}
async function decUploadFiles(fileList) {
  try {
    const rows = []; let workdir = '';
    for (const f of fileList) {
      const d = await uploadChunked(f, true);
      rows.push(...(d.rows || [])); workdir = d.workdir || workdir;
    }
    const data = { ok: true, rows, count: rows.length,
      enc_count: rows.filter(r => r.encrypted).length, workdir };
    if (!data.ok) throw new Error(data.error || '识别失败');
    $('decFilesDropTitle').textContent = `已载入 ${data.count} 个文件（${data.enc_count} 个加密）`;
    $('decFilesDrop').classList.add('has-file');
    buildDecRows(data.rows, '文件已智能识别（工作目录 ' + data.workdir + '）');
  } catch (err) { addLog(`识别失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
}
async function decPickFolder() {
  const btn = $('decPickFolderBtn'); btn.disabled = true; btn.textContent = '正在选择…';
  try {
    const data = await api('/api/pick_folder', { recursive: $('decFolderRecursive').checked, detect: true });
    if (data.cancelled) { addLog('已取消选择文件夹'); return; }
    if (!data.ok) throw new Error(data.error || '选择失败');
    $('decFolderPath').value = data.folder || '';
    $('decFolderNote').innerHTML = `已扫描文件夹：<b>${escapeHtml(data.folder)}</b>（${$('decFolderRecursive').checked ? '含子文件夹' : '仅当前层'}），识别 ${data.rows.filter(r=>r.encrypted).length} 个加密文件`;
    buildDecRows(data.rows, '文件夹扫描并识别完成');
  } catch (err) { addLog(`扫描失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
  finally { btn.disabled = false; btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>选择文件夹（弹出系统窗口）`; }
}
async function decScanFolderPath() {
  const folder = $('decFolderPath').value.trim();
  if (!folder) { alert('请输入文件夹路径'); return; }
  try {
    const data = await api('/api/scan_folder', { folder, recursive: $('decFolderRecursive').checked, detect: true });
    if (!data.ok) throw new Error(data.error || '扫描失败');
    buildDecRows(data.rows, '文件夹扫描并识别完成');
  } catch (err) { addLog(`扫描失败：${err.message}`, 'error'); toast('失败：' + err.message, 'err'); }
}
function applyBatchPwd() {
  const pwd = $('decPwd').value;
  if (!pwd) { toast('请先填写批量统一密码', 'err'); return; }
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
    inplace: '<span class="dchip inplace">旧版原地密文</span>',
    zip_aes: '<span class="dchip zip">密码ZIP</span>',
  };
  return map[m] || '<span class="dchip none">已加密</span>';
}
function renderDecTable() {
  const tb = $('decTableBody');
  if (!decRows.length) {
    tb.innerHTML = `<tr><td colspan="6"><div class="empty"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg><p>选择文件后，智能识别结果将显示在这里</p></div></td></tr>`;
    return;
  }
  tb.innerHTML = decRows.map((r, i) => {
    const tag = statusTag(r.status, '解密');
    const pwdInput = `<input type="text" class="pwd-input" value="${escapeHtml(r.pwd || '')}" placeholder="${r.encrypted ? '输入密码' : '无'}" ${r.encrypted ? '' : 'disabled'} oninput="decRows[${i}].pwd=this.value">`;
    const op = r.encrypted && r.status !== 'run'
      ? `<button class="btn btn-dec btn-sm" onclick="decryptOne(${i})">${r.status === 'ok' ? '重试' : '单解'}</button>` : '';
    const pathInfo = escapeHtml(shortPath(r.enc_path || r.plain_path || r.full));
    return `<tr>
      <td class="row-num">${r.row}</td>
      <td class="fname" title="${escapeHtml(r.name)}">${escapeHtml(r.name)}</td>
      <td class="path-cell" title="${escapeHtml(r.note || '')}">${pathInfo}<br>${detTag(r)}<span style="color:#9A9AA0;margin-left:6px">${escapeHtml(r.note || '')}</span></td>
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
  if (isEnc) {
    // 以界面上实际选中的密码模式卡片为准，防止状态不一致时
    // 误按“单独密码”只提交填了密码的少数文件
    if ($('rcRandom').classList.contains('sel')) pwdMode = 'random';
    else if ($('rcSingle').classList.contains('sel')) pwdMode = 'single';
    else if ($('rcManual').classList.contains('sel')) pwdMode = 'manual';
  }
  let list = isEnc ? parsedRows.slice() : decRows;
  if (!list.length) { alert(isEnc ? '请先选择要加密的文件' : '请先选择要解密的文件'); return; }
  if (isEnc && pwdMode === 'manual' && !$('password').value) {
    alert('请输入加密密码'); $('password').focus(); return;
  }
  if (isEnc && pwdMode === 'single') {
    // 单独密码：只提交填了密码的文件
    const filled = list.filter(r => (r.pwd || '').trim());
    if (!filled.length) { alert('请在文件列表中至少为一个文件填写单独密码'); return; }
    list = filled;
  }
  if (!isEnc) {
    const enc = list.filter(r => r.encrypted);
    if (!enc.length) { alert('未识别到加密文件，无需解密'); return; }
    list = enc;
    if (!$('decPwd').value && !enc.some(r => r.pwd)) {
      alert('请输入统一解密密码，或在列表中为文件单独输入密码'); return;
    }
  }
  const del = (isEnc ? $('autoDelete').checked : $('decAutoDelete').checked);
  const delWarn = del ? (isEnc ? '\n\n⚠ 已开启删除源文件：加密成功后将删除原始文件！' : '\n\n⚠ 已开启删除密文：解密成功后将删除密文文件！') : '';
  showModal(
    isEnc ? '确认批量加密' : '确认批量解密',
    `即将对 ${list.length} 个文件执行${isEnc ? '加密' : '解密'}。${isEnc && list.some(r => r.encrypted) ? `\n其中 ${list.filter(r => r.encrypted).length} 个已加密，将跳过（避免重复加密）。` : ''}${delWarn}\n\n密码错误将导致解密失败，请确保密码正确。`,
    isEnc ? '开始加密' : '开始解密'
  ).then(ok => { if (ok) runTask(mode, list); });
}

let _runStarting = false;
async function runTask(mode, list, resetKeylist = null) {
  if (_runStarting) return false;
  _runStarting = true;
  $('encryptBtn').disabled = true; $('decryptBtn').disabled = true;
  try { return await _runTaskInner(mode, list, resetKeylist); }
  finally { _runStarting = false; }
}
async function _runTaskInner(mode, list, resetKeylist = null) {
  const cfg = mode === 'encrypt' ? getEncConfig() : getDecConfig();
  if (mode === 'encrypt') taskPwdMode = pwdMode;
  const filesPayload = list.map(r => {
    const copy = { ...r };
    // 随机/统一模式绝不带行内旧密码，避免顶替新生成的随机密码
    if (mode === 'encrypt' && pwdMode !== 'single') copy.pwd = '';
    return copy;
  });
  const payload = {
    mode, files: filesPayload,
    password: mode === 'encrypt'
      ? (pwdMode === 'manual' ? $('password').value : '')
      : $('decPwd').value,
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
    return true;
  } catch (err) {
    // 启动请求失败时恢复操作按钮，避免界面永久停留在禁用状态。
    $('encryptBtn').disabled = parsedRows.length === 0;
    $('decryptBtn').disabled = decRows.length === 0;
    $('stopBtn').style.display = 'none';
    $('decStopBtn').style.display = 'none';
    setStatus('启动失败', 'ready');
    addLog(`启动失败：${err.message}`, 'error');
    alert(`启动失败：${err.message}`);
    return false;
  }
}

async function encryptOne(idx) {
  const r = parsedRows[idx];
  if (pwdMode === 'manual' && !$('password').value && !r.pwd) { alert('请输入加密密码'); return; }
  r.status = 'run'; renderEncTable();
  const started = await runTask('encrypt', [{ ...r }], false);
  if (!started) {
    r.status = r.encrypted ? 'skip' : 'wait';
    renderEncTable();
    return;
  }
  pendingEncIndex = idx;
}
async function decryptOne(idx) {
  const r = decRows[idx];
  if (!r.pwd && !$('decPwd').value) { alert('请输入该文件的解密密码'); return; }
  r.status = 'run'; renderDecTable();
  const started = await runTask('decrypt', [{ ...r, pwd: r.pwd || $('decPwd').value }], false);
  if (!started) {
    r.status = 'wait';
    renderDecTable();
    return;
  }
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
      const res = await fetch('/api/progress?after=' + lastLogSeq, { headers: authHeaders() });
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
  fill.style.transform = 'scaleX(' + (pct/100) + ')'; percent.textContent = pct + '%';

  if (isEnc) { $('statSuccess').textContent = t.success ?? 0; $('statFailed').textContent = t.failed ?? 0; }
  else { $('decSuccess').textContent = t.success ?? 0; $('decFailed').textContent = t.failed ?? 0; }

  if (t.keylist) {
    $('statPwdCount').textContent = t.keylist.length;
    $('exportBtn').disabled = t.keylist.length === 0;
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
    const byteProgress = t.current_total_bytes > 0
      ? `（${fmtSize(t.current_bytes)} / ${fmtSize(t.current_total_bytes)}）` : '';
    current.textContent = t.stalled
      ? `进度超过 120 秒未更新：${t.current || '当前文件'}。任务仍在后台运行，可尝试停止。`
      : (t.current ? `处理中：${t.current}${byteProgress}` : '准备中…');
    return;
  }
  if (!t.finished) return;
  if (t.task_id != null && t.task_id === handledTaskId) return;
  handledTaskId = t.task_id;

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
    (t.results || []).forEach(res => {
      const row = parsedRows.find(x => x.row === res.row && x.name === res.name);
      if (row) { row.status = res.status; row.reason = res.message || ''; if (res.status === 'ok') row.encrypted = true; }
    });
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
    (t.results || []).forEach(res => {
      const row = decRows.find(x => x.row === res.row && x.name === res.name);
      if (row) row.status = res.status;
    });
    renderDecTable();
  }
  t.finished = false; // 消费完成标记
}

async function forceExportOnce() {
  if (forceExportedTaskId != null && forceExportedTaskId === handledTaskId) return;
  forceExportedTaskId = handledTaskId;
  const ok = await exportList(true);
  showModal(
    '密码清单已强制导出',
    ok
      ? '本次使用了随机密码/单文件独立密码，密码清单已自动下载（JSON + CSV）。\n\n请妥善保存，密码丢失将无法解密文件！'
      : '未能自动下载清单，请立即点击"导出密码清单"手动保存，否则无法解密！',
    '我知道了', undefined, { success: true, noCancel: true }
  );
}

async function checkService() {
  try {
    const res = await fetch('/api/ping', { headers: authHeaders() }); const d = await res.json();
    if (!d.ok) throw new Error(); setStatus('服务已就绪', 'ready');
  } catch (e) { setStatus('服务连接失败', 'busy'); }
}
