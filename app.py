# -*- coding: utf-8 -*-
"""
批量加解密工具 - 后端服务（开发者：审计部天津分部）
==============================================
纯本地运行，不联网、不上传。本地 HTTP 服务为 Web 界面提供 API。
关闭浏览器标签后，心跳超时自动退出。

v2.1 修复：
1. 密码清单导入后正确标记 encrypted（此前缺字段，前端误报"无需解密"）。
2. 自查表按标题名称自动匹配路径列/文件名列（固定列仅作兜底）。
3. 随机密码严格优先于旧密码/统一密码；任务完成只处理一次，
   不再反复触发密码清单下载。
4. 解密密码 ZIP 时按包内原始文件名还原，只去掉一层后缀，不叠加 .zip。
5. CSV/TSV 使用经 SHA-256 回读校验的 AES-256 ZIP；旧 XLS/XLT 转换为经验证的 Office 加密 XLSX。
6. 密码无最大长度限制；旧版 XLSX 转制密文仍保留解密兼容。
"""
import io
import os
import sys
import shutil
import subprocess
import traceback
import time  # Needed by startup diagnostics before application imports.

STARTUP_LOG_PATH = os.path.join(
    os.path.expanduser('~'), '.batch-crypto', 'startup.log')


def _startup_log(stage, error=None):
    """仅记录启动故障；日志保存在用户目录且权限限制为 0600。"""
    try:
        os.makedirs(os.path.dirname(STARTUP_LOG_PATH), mode=0o700,
                    exist_ok=True)
        detail = '' if error is None else '\n' + ''.join(
            traceback.format_exception(type(error), error,
                                       error.__traceback__))
        stamp = time.strftime('%Y-%m-%dT%H:%M:%S')
        with open(STARTUP_LOG_PATH, 'a', encoding='utf-8') as f:
            f.write('[%s] %s%s\n' % (stamp, stage, detail))
        try:
            os.chmod(STARTUP_LOG_PATH, 0o600)
        except OSError:
            pass
    except Exception:
        pass


def _notify_startup_error(message):
    """在 UOS 图形桌面提供可见提示；失败时仍保留诊断日志。"""
    if sys.platform != 'linux':
        return
    executable = shutil.which('notify-send')
    if executable:
        try:
            subprocess.Popen(
                [executable, '批量加解密工具启动失败', message],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True)
        except Exception:
            pass


def _open_local_ui(url):
    """使用 UOS 桌面启动器并检查退出状态，失败时再尝试常见浏览器。"""
    if os.environ.get('BENC_NO_BROWSER') == '1':
        return False
    if sys.platform != 'linux':
        try:
            return bool(webbrowser.open(url, new=1, autoraise=True))
        except Exception as exc:
            _startup_log('默认浏览器启动失败', exc)
            return False

    # webbrowser.open 在 Linux 上可能只报告 xdg-open 已被派生，
    # 无法发现 xdg-open 随后因默认浏览器缺失而退出；这里检查真实退出码。
    launchers = (
        ('xdg-open', [url]),
        ('gio', ['open', url]),
    )
    for name, arguments in launchers:
        executable = shutil.which(name)
        if not executable:
            continue
        try:
            result = subprocess.run(
                [executable, *arguments], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=8, check=False)
            if result.returncode == 0:
                return True
            _startup_log(
                '%s 启动浏览器失败（退出码 %s）' % (name, result.returncode),
                RuntimeError(result.stderr.decode('utf-8', errors='replace')[-1000:]))
        except Exception as exc:
            _startup_log('%s 启动浏览器异常' % name, exc)

    for name in ('firefox', 'chromium', 'chromium-browser',
                 'google-chrome'):
        executable = shutil.which(name)
        if not executable:
            continue
        try:
            subprocess.Popen(
                [executable, url], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
            return True
        except Exception as exc:
            _startup_log('%s 浏览器启动失败' % name, exc)
    _startup_log('未找到可用的图形浏览器；本地服务可能已启动但界面未打开')
    _notify_startup_error(
        '未能自动打开浏览器。请检查系统默认浏览器，或查看 ~/.batch-crypto/startup.log')
    return False


try:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, 'w', encoding='utf-8')
    else:
        try:
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            sys.stdout = io.TextIOWrapper(
                sys.stdout.buffer, encoding='utf-8', errors='replace')
except Exception:
    sys.stdout = open(os.devnull, 'w', encoding='utf-8')
try:
    if sys.stderr is None:
        sys.stderr = open(os.devnull, 'w', encoding='utf-8')
    else:
        try:
            sys.stderr.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            sys.stderr = io.TextIOWrapper(
                sys.stderr.buffer, encoding='utf-8', errors='replace')
except Exception:
    sys.stderr = open(os.devnull, 'w', encoding='utf-8')

import base64
import csv
import json
import secrets
import string
import tempfile
import threading
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
    BASE_DIR = sys._MEIPASS
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# 加密核心延迟到 HTTP 页面可见后加载，避免重型依赖阻塞首屏。
# API 在 CORE_READY 前拒绝执行，防止初始化期间误操作。
crypto_core = None
CORE_READY = threading.Event()
CORE_ERROR = {'message': ''}


def _initialize_runtime():
    global crypto_core
    try:
        from core import crypto_core as _crypto_core
        crypto_core = _crypto_core
    except Exception as exc:
        CORE_ERROR['message'] = str(exc)
        _startup_log('加载加密核心失败', exc)
        _notify_startup_error(
            '加密引擎初始化失败。请查看 ~/.batch-crypto/startup.log。')
        CORE_READY.set()
        return

    # 恢复记录扫描不是加密核心可用的前置条件；即使日志损坏，
    # 也不能因此让整个工具无法使用。恢复异常单独记录。
    try:
        rec = recovery_items()
        if rec:
            print('检测到 %d 个上次异常退出未完成的加密记录，'
                  '密码已保存在加密日志中，可在界面导出清单恢复。'
                  % len(rec))
    except Exception as exc:
        _startup_log('读取异常退出恢复记录失败', exc)
    finally:
        CORE_READY.set()


def runtime_status():
    if not CORE_READY.is_set():
        return {'ready': False, 'initializing': True, 'error': ''}
    error = CORE_ERROR.get('message', '')
    return {'ready': not bool(error), 'initializing': False,
            'error': error}


PORT = int(os.environ.get('BENC_PORT', '8765'))
WEB_DIR = os.path.join(BASE_DIR, 'web')
VERSION = '2.8.2'

TASK = {
    'running': False, 'finished': False, 'mode': None, 'total': 0,
    'done': 0, 'success': 0, 'failed': 0, 'skipped': 0, 'current': '',
    'logs': [], 'stop_requested': False, 'start_time': None,
    'end_time': None, 'keylist': [], 'pwd_mode': 'manual',
    'task_id': 0, 'results': [], 'keylist_exported': True,
    'current_bytes': 0, 'current_total_bytes': 0,
    'last_progress_at': None, 'cancelled': False,
}
TASK_LOCK = threading.Lock()
LOG_SEQ = 0
LAST_PING = time.time()
CLOSING = False
BYE_AT = 0.0
SERVER_REF = {'server': None, 'port': PORT}
HEARTBEAT_TIMEOUT = int(os.environ.get('BENC_HB_TIMEOUT', '90'))
# 每启动随机令牌：注入页面，API 必须携带，防止其他网页/进程调用
API_TOKEN = os.environ.get('BENC_TOKEN') or secrets.token_urlsafe(32)
RUN_LOCK = threading.Lock()
JOURNAL_PATH = os.environ.get('BENC_JOURNAL') or os.path.join(
    os.path.expanduser('~'), '.batch-crypto', 'keylist-journal.jsonl')


class JournalError(IOError):
    pass


def _restrict_acl(path):
    """访问控制：Unix 0600/0700；Windows 用 icacls 仅授权当前用户。"""
    try:
        os.chmod(path, 0o700 if os.path.isdir(path) else 0o600)
    except Exception:
        pass
    if sys.platform == 'win32':
        try:
            import subprocess
            user = os.environ.get('USERNAME') or ''
            if user:
                subprocess.run(
                    ['icacls', path, '/inheritance:r',
                     '/grant:r', user + ':F'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=10,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except Exception:
            pass


def _journal_key():
    key_path = os.path.join(os.path.dirname(JOURNAL_PATH), 'journal.key')
    d = os.path.dirname(JOURNAL_PATH)
    os.makedirs(d, exist_ok=True)
    _restrict_acl(d)
    if os.path.exists(key_path):
        with open(key_path, 'rb') as f:
            key = f.read()
        if len(key) != 32:
            raise JournalError('密码日志密钥损坏')
        return key
    key = secrets.token_bytes(32)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(key)
        f.flush()
        os.fsync(f.fileno())
    _restrict_acl(key_path)
    return key


def journal_password(entry):
    """加密前把密码加密落盘（AES-256-GCM，密钥独立文件 0600）。
    写入失败抛 JournalError，调用方必须禁止启动/继续加密。"""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = _journal_key()
        nonce = secrets.token_bytes(12)
        ct = AESGCM(key).encrypt(
            nonce, json.dumps(entry, ensure_ascii=False).encode('utf-8'),
            None)
        line = json.dumps({
            'v': 1,
            'nonce': base64.b64encode(nonce).decode(),
            'ct': base64.b64encode(ct).decode()})
        with open(JOURNAL_PATH, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
            f.flush()
            os.fsync(f.fileno())
        _restrict_acl(JOURNAL_PATH)
    except JournalError:
        raise
    except Exception as e:
        raise JournalError('密码日志写入失败，已禁止加密：%s' % e)


def journal_entries():
    """读取并解密密码日志（兼容旧明文行）。"""
    entries = []
    if not os.path.exists(JOURNAL_PATH):
        return entries
    key = None
    with open(JOURNAL_PATH, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if obj.get('v') == 1 and 'ct' in obj:
                try:
                    if key is None:
                        key = _journal_key()
                    from cryptography.hazmat.primitives.ciphers.aead \
                        import AESGCM
                    plain = AESGCM(key).decrypt(
                        base64.b64decode(obj['nonce']),
                        base64.b64decode(obj['ct']), None)
                    entries.append(json.loads(plain.decode('utf-8')))
                except Exception:
                    continue
            else:
                entries.append(obj)
    return entries


def journal_preflight():
    journal_password({
        'time': datetime.now().isoformat(timespec='seconds'),
        'status': 'preflight'})


def recovery_items():
    """异常退出恢复：已记录密码但未标记完成、且密文已存在的条目。"""
    planned = {}
    for e in journal_entries():
        k = (e.get('plain_path'), e.get('enc_path'))
        if e.get('status') == 'planned':
            planned[k] = e
        elif e.get('status') == 'done':
            planned.pop(k, None)
            planned.pop((e.get('plain_path'), e.get('planned_enc')), None)
    return [e for e in planned.values()
            if e.get('enc_path') and os.path.exists(e['enc_path'])]


BYE_GRACE = 6
HB_LOCK = threading.Lock()
DIALOG_LOCK = threading.Lock()


def touch_ping():
    global LAST_PING, CLOSING
    with HB_LOCK:
        LAST_PING = time.time()
        CLOSING = False


def log(msg, level='info'):
    global LOG_SEQ
    ts = datetime.now().strftime('%H:%M:%S')
    with TASK_LOCK:
        LOG_SEQ += 1
        TASK['logs'].append(
            {'seq': LOG_SEQ, 'time': ts, 'level': level, 'msg': str(msg)})
        if len(TASK['logs']) > 500:
            TASK['logs'] = TASK['logs'][-500:]
    print('[%s] [%s] %s' % (ts, level, msg))


def safe_basename(path):
    """跨平台取文件名：同时识别 Windows 的 \\ 与 Unix 的 /。"""
    return str(path or '').replace('\\', '/').rstrip('/').split('/')[-1]


def join_path(dir_val, name_val):
    """拼接目录与文件名；目录本身已含文件名时不重复拼接。"""
    dir_val = str(dir_val or '').strip()
    name_val = str(name_val or '').strip()
    if not dir_val:
        return name_val
    if not name_val:
        return dir_val
    if safe_basename(dir_val) == name_val:
        return dir_val
    if dir_val.endswith('\\') or dir_val.endswith('/'):
        return dir_val + name_val
    sep = '\\' if '\\' in dir_val else '/'
    return dir_val + sep + name_val


def apply_path_mapping(full, old_prefix, new_prefix, convert_slash):
    p = str(full or '')
    if old_prefix:
        candidates = [old_prefix]
        alt = old_prefix.replace('/', '\\') if '/' in old_prefix \
            else old_prefix.replace('\\', '/')
        if alt != old_prefix:
            candidates.append(alt)
        for cand in candidates:
            if p.startswith(cand):
                p = new_prefix + p[len(cand):]
                break
    if convert_slash:
        p = p.replace('\\', '/')
    return p


def resolve_method(item, fallback_path=''):
    m = str(item.get('method') or '').strip().lower()
    if m in ('office', 'inplace', 'zip', 'enc', 'csv'):
        return m
    p = (item.get('plain_path') or item.get('enc_path') or fallback_path
         or item.get('actual') or item.get('full') or item.get('name') or '')
    return crypto_core.file_kind(p)



# ---------------------------------------------------------------------------
# 自查表解析：按标题名称自动匹配列，固定列号仅作兜底
# ---------------------------------------------------------------------------
_PATH_TITLES = {
    '文件路径', '路径', '存放路径', '存储路径', '所在路径', '文件目录',
    '目录', '所在目录', '文件夹', '文件夹路径', '文件所在目录',
    '文件存放路径', '附件路径', '文档路径', 'path', 'filepath',
    'file path', 'directory', 'folder', 'dir',
}
_NAME_TITLES = {
    '文件名', '文件名称', '名称', '文档名', '文档名称', '附件名',
    '附件名称', '文件', 'filename', 'file name', 'name',
}
_FULL_TITLES = {
    '完整路径', '文件完整路径', '全路径', '绝对路径', '文件全路径',
    'fullpath', 'full path',
}


def _norm_title(value):
    s = str(value or '').strip().lower()
    for ch in ' \t\r\n：:（）()[]-_':
        s = s.replace(ch, '')
    return s


_PATH_NORM = {_norm_title(t) for t in _PATH_TITLES}
_NAME_NORM = {_norm_title(t) for t in _NAME_TITLES}
_FULL_NORM = {_norm_title(t) for t in _FULL_TITLES}


def _match_header_row(row):
    path_idx = name_idx = full_idx = None
    for idx, cell in enumerate(row):
        title = _norm_title(cell)
        if not title:
            continue
        if title in _FULL_NORM and full_idx is None:
            full_idx = idx
        elif title in _PATH_NORM and path_idx is None:
            path_idx = idx
        elif title in _NAME_NORM and name_idx is None:
            name_idx = idx
    score = 0
    if name_idx is not None and (path_idx is not None or full_idx is not None):
        score = 3
    elif full_idx is not None:
        score = 2
    elif name_idx is not None or path_idx is not None:
        score = 1
    return path_idx, name_idx, full_idx, score


def _rows_from_sheet(rows, path_col, name_col, header_row):
    best = None
    for idx, row in enumerate(rows[:20]):
        path_idx, name_idx, full_idx, score = _match_header_row(row)
        if score and (best is None or score > best[0]):
            best = (score, idx, path_idx, name_idx, full_idx)
            if score == 3:
                break
    if best and best[0] >= 2:
        _score, header_idx, path_idx, name_idx, full_idx = best
        matched = {
            'mode': 'title',
            'header_row': header_idx + 1,
            'path_col': (path_idx + 1) if path_idx is not None else None,
            'name_col': (name_idx + 1) if name_idx is not None else None,
            'full_col': (full_idx + 1) if full_idx is not None else None,
        }
        start = header_idx + 1
    else:
        path_idx = path_col - 1
        name_idx = name_col - 1
        full_idx = None
        matched = {'mode': 'fixed', 'header_row': header_row,
                   'path_col': path_col, 'name_col': name_col,
                   'full_col': None}
        start = header_row
    out = []
    for r_idx in range(start, len(rows)):
        row = rows[r_idx]

        def cell(i):
            if i is None or i >= len(row) or row[i] is None:
                return ''
            return str(row[i]).strip()

        dir_val = cell(path_idx)
        name_val = cell(name_idx)
        full_val = cell(full_idx)
        if full_val and not name_val:
            name_val = safe_basename(full_val)
            dir_val = full_val[:len(full_val) - len(name_val)].rstrip('\\/')
        elif full_val and not dir_val:
            dir_val = full_val
        if not name_val and dir_val:
            base = safe_basename(dir_val)
            if '.' in base:
                name_val = base
        if not name_val:
            continue
        if _norm_title(name_val) in _NAME_NORM:
            continue
        out.append({'row': r_idx + 1, 'dir': dir_val, 'name': name_val,
                    'full': join_path(dir_val, name_val)})
    return out, matched


def _read_table_sheets(file_path):
    ext = crypto_core.ext_of(file_path)
    if ext in ('.csv', '.txt'):
        with open(file_path, 'rb') as f:
            raw = f.read()
        text = None
        for enc in ('utf-8-sig', 'gb18030'):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            text = raw.decode('utf-8', errors='replace')
        return [('CSV', list(csv.reader(io.StringIO(text))))]
    if ext == '.xls':
        try:
            import xlrd
        except ImportError:
            raise ValueError('未内置 xls 自查表读取库，请另存为 xlsx 后导入')
        wb = xlrd.open_workbook(file_path)
        sheets = []
        for si in range(wb.nsheets):
            ws = wb.sheet_by_index(si)
            rows = [[ws.cell_value(r, c) for c in range(ws.ncols)]
                    for r in range(ws.nrows)]
            sheets.append((ws.name, rows))
        return sheets
    import openpyxl
    wb = openpyxl.load_workbook(file_path, data_only=True, read_only=True)
    try:
        sheets = []
        for ws in wb.worksheets:
            rows = [list(r) for r in ws.iter_rows(values_only=True)]
            sheets.append((ws.title, rows))
        return sheets
    finally:
        wb.close()


def parse_excel(file_path, path_col, name_col, sheet_index, header_row):
    sheets = _read_table_sheets(file_path)
    if not sheets:
        raise ValueError('表格中没有工作表')
    if sheet_index < 0 or sheet_index >= len(sheets):
        raise ValueError('工作表序号 %d 超出范围，共 %d 个工作表'
                         % (sheet_index, len(sheets)))
    order = [sheet_index] + [i for i in range(len(sheets)) if i != sheet_index]
    fallback = None
    for si in order:
        rows, matched = _rows_from_sheet(
            sheets[si][1], path_col, name_col, header_row)
        matched['sheet'] = sheets[si][0]
        matched['sheet_index'] = si
        if matched['mode'] == 'title' and rows:
            return rows, matched
        if fallback is None and rows:
            fallback = (rows, matched)
    if fallback:
        return fallback
    rows, matched = _rows_from_sheet(
        sheets[sheet_index][1], path_col, name_col, header_row)
    matched['sheet'] = sheets[sheet_index][0]
    matched['sheet_index'] = sheet_index
    return rows, matched


# ---------------------------------------------------------------------------
# 路径解析（修复后缀叠加：解密只去掉一层密码包后缀）
# ---------------------------------------------------------------------------

def _strip_one_suffix(path, suffix):
    """去掉一层后缀（大小写不敏感）。suffix 如 .zip；去不掉则原样返回。"""
    if not path or not suffix:
        return path
    if path.lower().endswith(suffix.lower()) and len(path) > len(suffix):
        return path[:-len(suffix)]
    return path


def resolve_paths(item, mode, suffix, root_dir, old_prefix, new_prefix,
                  convert_slash, method):
    """计算某项实际路径，返回 (plain_path, enc_path)。"""
    raw_full = item.get('full') or item.get('path') or ''
    actual = item.get('actual') or ''
    stored_plain = item.get('plain_path') or ''
    stored_enc = item.get('enc_path') or ''
    name = item.get('name') or safe_basename(raw_full or actual or stored_plain)

    def mapped(p):
        if not p:
            return ''
        if root_dir:
            return os.path.join(root_dir, safe_basename(p))
        return apply_path_mapping(p, old_prefix, new_prefix, convert_slash)

    ext = suffix or ('.zip' if method == 'zip' else '.enc')

    if mode == 'encrypt':
        plain_path = actual or stored_plain or mapped(raw_full) or raw_full
        if method == 'office' and crypto_core.ext_of(plain_path) in crypto_core.LEGACY_XLS:
            enc_path = os.path.splitext(plain_path)[0] + '.xlsx'
        elif method in ('office', 'inplace'):
            enc_path = plain_path
        elif method == 'csv':
            # CSV 无原生密码：转同名 .xlsx 加打开密码
            enc_path = os.path.splitext(plain_path)[0] + '.xlsx'
        elif method == 'zip' and (
                crypto_core.is_zip_container_ext(plain_path)
                or crypto_core.is_convertible_archive(plain_path)):
            # zip 容器原地加密码；gz/tar 转密码 zip（同目录改后缀）
            enc_path = plain_path
        else:
            enc_path = plain_path + ext
        return plain_path, enc_path

    # 解密
    if method == 'csv':
        plain_path = mapped(stored_plain) or actual or mapped(raw_full) \
            or raw_full
        enc_path = mapped(stored_enc) or (
            os.path.splitext(plain_path)[0] + '.xlsx')
        return plain_path, enc_path
    if method in ('office', 'inplace'):
        target = ''
        for cand in (stored_enc, actual, stored_plain, mapped(raw_full)):
            cand = mapped(cand) if cand in (stored_enc, stored_plain) else cand
            if cand and os.path.exists(cand):
                target = cand
                break
        if not target:
            target = mapped(stored_enc or stored_plain) or actual or raw_full
        return target, target

    # zip / enc：先定密文路径，再由密文路径去掉一层后缀定明文路径；
    # 清单里的 plain_path 仅在它与密文不同且目录可信时用作目录参考，
    # 文件名最终以 zip 包内原始文件名为准（在 _decrypt_one 中校正）。
    enc_path = ''
    for cand in (stored_enc, actual, mapped(raw_full)):
        cand_mapped = mapped(cand) if cand == stored_enc else cand
        if cand_mapped and os.path.exists(cand_mapped):
            enc_path = cand_mapped
            break
    if not enc_path:
        base = mapped(stored_plain or raw_full)
        enc_path = (base + ext) if base else ''
    plain_path = _strip_one_suffix(enc_path, ext)
    if plain_path == enc_path:
        # 后缀对不上（如清单后缀设置不同）：尝试常见后缀
        for alt in ('.zip', '.enc'):
            stripped = _strip_one_suffix(enc_path, alt)
            if stripped != enc_path:
                plain_path = stripped
                break
    if stored_plain and mapped(stored_plain) != enc_path:
        # 清单记录的明文位置优先（换目录解密时靠它），但绝不能等于密文路径
        plain_path = mapped(stored_plain)
    return plain_path, enc_path


def _record_result(row, name, status, message=''):
    with TASK_LOCK:
        TASK['results'].append(
            {'row': row, 'name': name, 'status': status, 'message': message})


def _bump(field):
    with TASK_LOCK:
        TASK[field] += 1


def _task_cancel_check():
    with TASK_LOCK:
        return bool(TASK.get('stop_requested'))


def _task_progress(done, total):
    with TASK_LOCK:
        TASK['current_bytes'] = int(done or 0)
        TASK['current_total_bytes'] = int(total or 0)
        TASK['last_progress_at'] = time.time()


def _encrypt_one(item, row, name, method, src, dst, file_pwd, raw_full,
                 auto_delete, cancel_check=None, progress_callback=None):
    if not os.path.exists(src):
        log('第%s行 跳过：源文件不存在 → %s' % (row, src), 'warn')
        _bump('skipped')
        _record_result(row, name, 'skip', '源文件不存在')
        return
    size = os.path.getsize(src)
    # 已加密检测以文件实际状态为准，避免重复加密叠加后缀
    detected = crypto_core.detect_file(src)
    if detected['encrypted']:
        log('第%s行 跳过：文件已加密（%s）→ %s'
            % (row, detected['note'], name), 'warn')
        _bump('skipped')
        _record_result(row, name, 'skip', '文件已加密')
        return
    if method == 'office':
        converted = crypto_core.encrypt_office_inplace(
            src, file_pwd, remove_source=(auto_delete or
                crypto_core.ext_of(src) in crypto_core.LEGACY_XLS))
        if isinstance(converted, tuple) and converted[0] == 'xlsx':
            # 旧版 XLS/XLT 或文本型伪 XLS 转为标准 XLSX 后加 Office 打开密码
            log('第%s行 加密成功（已转换为带 Office 打开密码的 XLSX）：%s'
                % (row, os.path.basename(converted[1])))
            final_plain, final_enc = src, converted[1]
        else:
            if not crypto_core.is_office_encrypted(src):
                raise IOError('加密后校验失败：未检测到打开密码')
            log('第%s行 加密成功（原生打开密码，打开时弹密码框）：%s'
                % (row, name))
            final_plain, final_enc = src, src
    elif method == 'inplace':
        # 旧清单里的原地加密方式已废弃：改打包 AES 密码 ZIP，
        # 保证仅凭密码即可打开
        zip_path = src + '.zip'
        if os.path.exists(zip_path):
            log('第%s行 跳过：目标密码包已存在 → %s'
                % (row, os.path.basename(zip_path)), 'warn')
            _bump('skipped')
            _record_result(row, name, 'skip', '目标密码包已存在')
            return
        crypto_core.encrypt_zip(src, zip_path, file_pwd, cancel_check,
                                     progress_callback)
        log('第%s行 加密成功（已打包为 AES 密码 ZIP，打开时弹密码框）：%s'
            % (row, os.path.basename(zip_path)))
        if auto_delete:
            os.remove(src)
        final_plain, final_enc = src, zip_path
    elif method == 'zip' and dst == src:
        # zip 容器原地加条目密码（压缩软件弹密码框）；gz/tar 转
        # AES 密码 ZIP；7z/rar 等整体打包为 AES 密码 ZIP
        if crypto_core.is_zip_container_ext(src):
            crypto_core.encrypt_zip_inplace(src, file_pwd, cancel_check,
                                              progress_callback)
            log('第%s行 加密成功（ZIP 原地加密码，打开时弹密码框）：%s'
                % (row, name))
            final_plain, final_enc = src, src
        elif crypto_core.is_convertible_archive(src):
            # gz/tar 等无原生密码：转 AES 密码 ZIP，压缩软件弹密码框
            zip_path = crypto_core.convert_archive_to_encrypted_zip(
                src, file_pwd, remove_source=auto_delete)
            log('第%s行 加密成功（已转为 AES 密码 ZIP，打开时弹密码框，'
                '解密还原原格式）：%s' % (row, os.path.basename(zip_path)))
            final_plain, final_enc = src, zip_path
        else:
            # 7z/rar 等无可写原生密码：整体打包为 AES 密码 ZIP，
            # 仅凭密码用压缩软件即可取出原件
            zip_path = dst or (src + '.zip')
            if os.path.exists(zip_path):
                log('第%s行 跳过：目标密码包已存在 → %s'
                    % (row, os.path.basename(zip_path)), 'warn')
                _bump('skipped')
                _record_result(row, name, 'skip', '目标密码包已存在')
                return
            crypto_core.encrypt_zip(src, zip_path, file_pwd)
            log('第%s行 加密成功（AES-256 ZIP，已校验内容与原件一致）：%s'
                % (row, os.path.basename(zip_path)))
            # CSV/TSV/XLS/XLT 必须移除明文源文件，否则加密失去意义。
            # 其他格式仍遵循界面中的“加密后删除原件”设置。
            force_remove_plain = crypto_core.ext_of(src) in (
                crypto_core.CSV_EXTS | crypto_core.LEGACY_XLS | crypto_core.ET_EXTS)
            if auto_delete or force_remove_plain:
                try:
                    os.remove(src)
                    log('第%s行 已移除明文原件：%s' % (row, name))
                except OSError as e:
                    try:
                        if os.path.exists(zip_path):
                            os.remove(zip_path)
                    except OSError:
                        pass
                    raise IOError('无法移除明文原件，已撤销本次加密输出：%s' % e)
            final_plain, final_enc = src, zip_path
    elif method == 'zip':
        if os.path.exists(dst):
            log('第%s行 跳过：目标密码包已存在 → %s'
                % (row, os.path.basename(dst)), 'warn')
            _bump('skipped')
            _record_result(row, name, 'skip', '目标密码包已存在')
            return
        crypto_core.encrypt_zip(src, dst, file_pwd, cancel_check,
                                 progress_callback)
        log('第%s行 加密成功（AES-256 ZIP，已校验内容与原件一致）：%s'
            % (row, os.path.basename(dst)))
        force_remove_plain = crypto_core.ext_of(src) in (
            crypto_core.CSV_EXTS | crypto_core.LEGACY_XLS | crypto_core.ET_EXTS)
        if auto_delete or force_remove_plain:
            try:
                os.remove(src)
                log('第%s行 已移除明文原件：%s' % (row, name))
            except OSError as e:
                try:
                    if os.path.exists(dst):
                        os.remove(dst)
                except OSError:
                    pass
                raise IOError('无法移除明文原件，已撤销本次加密输出：%s' % e)
        final_plain, final_enc = src, dst
    else:  # enc 旧格式
        if os.path.exists(dst) and dst != src:
            log('第%s行 跳过：目标已存在 → %s' % (row, os.path.basename(dst)),
                'warn')
            _bump('skipped')
            _record_result(row, name, 'skip', '目标已存在')
            return
        crypto_core.encrypt_file(src, dst, file_pwd, cancel_check,
                                  progress_callback)
        log('第%s行 加密成功（旧格式 .enc）：%s' % (row, name))
        if auto_delete and dst != src:
            os.remove(src)
        final_plain, final_enc = src, dst
    try:
        journal_password({
            'time': datetime.now().isoformat(timespec='seconds'),
            'row': row, 'name': name, 'method': method,
            'plain_path': os.path.abspath(final_plain),
            'enc_path': os.path.abspath(final_enc),
            'planned_enc': os.path.abspath(dst),
            'password': file_pwd, 'status': 'done'})
    except JournalError as e:
        log('第%s行 %s' % (row, e), 'warn')
    with TASK_LOCK:
        TASK['keylist'].append({
            'row': row, 'name': name, 'path': raw_full,
            'plain_path': os.path.abspath(final_plain),
            'enc_path': os.path.abspath(final_enc),
            'method': method, 'password': file_pwd, 'size': size,
            'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        })
        TASK['success'] += 1
    _record_result(row, name, 'ok')


def _decrypt_one(item, row, name, method, plain_path, enc_path, file_pwd,
                 auto_delete, cancel_check=None, progress_callback=None):
    # 以文件实际加密状态校正方式（兼容旧清单：xls 曾记为 inplace 等）
    target = enc_path if os.path.exists(enc_path) else plain_path
    if os.path.exists(target):
        detected = crypto_core.detect_file(target)
        if detected['encrypted']:
            if method != 'csv':
                method = detected['method']
        else:
            # 未加密文件绝不触碰（此前明文 zip 会被重写并报成功）
            log('第%s行 跳过：未检测到加密 → %s' % (row, name), 'warn')
            _bump('skipped')
            _record_result(row, name, 'skip', '未检测到加密')
            return
    if method == 'csv':
        if not os.path.exists(enc_path):
            log('第%s行 跳过：加密文件不存在 → %s' % (row, enc_path), 'warn')
            _bump('skipped')
            _record_result(row, name, 'skip', '加密文件不存在')
            return
        plain_path = crypto_core.available_output_path(plain_path)
        crypto_core.decrypt_xlsx_as_csv(enc_path, plain_path, file_pwd)
        log('第%s行 解密成功（还原为 CSV）：%s'
            % (row, os.path.basename(plain_path)))
        if auto_delete and os.path.exists(enc_path):
            os.remove(enc_path)
            log('第%s行 已删除密文 XLSX：%s'
                % (row, os.path.basename(enc_path)))
    elif method == 'office':
        if not os.path.exists(target):
            log('第%s行 跳过：加密文件不存在 → %s' % (row, target), 'warn')
            _bump('skipped')
            _record_result(row, name, 'skip', '加密文件不存在')
            return
        converted = crypto_core.decrypt_office_inplace(
            target, file_pwd, remove_source=auto_delete)
        if isinstance(converted, tuple) and converted[0] in ('csv', 'xls'):
            log('第%s行 解密成功（已还原为 %s 格式）：%s'
                % (row, converted[0].upper(),
                   os.path.basename(converted[1])))
        else:
            log('第%s行 解密成功（已移除打开密码，格式不变）：%s'
                % (row, name))
    elif method == 'inplace':
        if not os.path.exists(target):
            log('第%s行 跳过：加密文件不存在 → %s' % (row, target), 'warn')
            _bump('skipped')
            _record_result(row, name, 'skip', '加密文件不存在')
            return
        crypto_core.decrypt_inplace(target, file_pwd)
        log('第%s行 解密成功（原地还原，文件名不变）：%s' % (row, name))
    else:
        if not os.path.exists(enc_path):
            log('第%s行 跳过：加密文件不存在 → %s' % (row, enc_path), 'warn')
            _bump('skipped')
            _record_result(row, name, 'skip', '加密文件不存在')
            return
        if method == 'zip':
            restored = crypto_core.decrypt_archive_zip(
                enc_path, file_pwd, remove_source=auto_delete)
            if restored:
                log('第%s行 解密成功（已还原为原压缩格式）：%s'
                    % (row, os.path.basename(restored)))
                _bump('success')
                _record_result(row, name, 'ok')
                return
            inner = crypto_core.zip_inner_names(enc_path)
            # 原地加密的 zip：清单 plain==enc，或条目不是单个同名文件
            wrapped = bool(inner) and len(inner) == 1 and \
                safe_basename(enc_path) == safe_basename(inner[0]) + '.zip'
            if crypto_core.is_zip_container_ext(enc_path) and not wrapped:
                crypto_core.decrypt_zip_inplace(enc_path, file_pwd, cancel_check,
                                              progress_callback)
                plain_path = enc_path
                log('第%s行 解密成功（已移除 ZIP 密码，文件名不变）：%s'
                    % (row, name))
                _bump('success')
                _record_result(row, name, 'ok')
                return
            # 旧版套壳：文件名以包内原始文件名为准 a.pdf.zip → a.pdf
            if inner:
                out_dir = os.path.dirname(plain_path) or os.path.dirname(enc_path)
                plain_path = os.path.join(out_dir, safe_basename(inner[0]))
            if os.path.abspath(plain_path) == os.path.abspath(enc_path):
                plain_path = _strip_one_suffix(enc_path, '.zip')
            # 原件可能由旧版本留下：不覆盖现存明文，改用“_解密”文件名输出。
            plain_path = crypto_core.available_output_path(plain_path)
            crypto_core.decrypt_zip(enc_path, plain_path, file_pwd, cancel_check,
                                    progress_callback)
        else:
            crypto_core.decrypt_file(enc_path, plain_path, file_pwd, cancel_check,
                                     progress_callback)
        log('第%s行 解密成功（还原为）：%s'
            % (row, os.path.basename(plain_path)))
        if auto_delete and os.path.abspath(enc_path) != os.path.abspath(plain_path):
            if os.path.exists(enc_path):
                os.remove(enc_path)
                log('第%s行 已删除密文：%s' % (row, os.path.basename(enc_path)))
    _bump('success')
    _record_result(row, name, 'ok')


def _random_pwd(length=24):
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def _run_one(item, mode, mode_cn, password, suffix, auto_delete,
             root_dir, old_prefix, new_prefix, convert_slash, pwd_mode):
    row = item.get('row', '?')
    raw_full = item.get('full') or item.get('path') or ''
    name = item.get('name') or safe_basename(raw_full)
    display = item.get('display') or name
    method = resolve_method(item, raw_full or name)
    # 新加密任务只按当前文件真实格式选择策略，不沿用旧密码清单中的历史方法。
    if mode == 'encrypt':
        method_path = (item.get('actual') or item.get('full') or raw_full or name)
        method = crypto_core.file_kind(method_path)
    plain_path, enc_path = resolve_paths(
        item, mode, suffix, root_dir, old_prefix, new_prefix,
        convert_slash, method)
    # 密码选择严格按模式，互不串扰（修复随机密码被旧密码顶替）：
    # - 随机：每文件新生成，忽略行内旧密码与统一密码框内容
    # - 单独：只用行内密码
    # - 统一（加密）：只用统一密码
    # - 解密：行内密码（清单带出）优先，其次统一密码
    if mode == 'encrypt' and pwd_mode == 'random':
        # AES ZIP 密码不受 XLS/ET 旧式原生格式的 15 位限制。
        file_pwd = _random_pwd(24)
    elif mode == 'encrypt' and pwd_mode == 'single':
        file_pwd = item.get('pwd') or ''
    elif mode == 'encrypt':
        file_pwd = password or ''
    else:
        file_pwd = item.get('pwd') or password or ''
    with TASK_LOCK:
        TASK['current'] = '第%s行 · %s · %s' % (row, display, method)
    if not file_pwd:
        raise ValueError('未设置密码')
    if mode == 'encrypt':
        journal_password({
            'time': datetime.now().isoformat(timespec='seconds'),
            'row': row, 'name': name, 'method': method,
            'plain_path': os.path.abspath(plain_path),
            'enc_path': os.path.abspath(enc_path),
            'password': file_pwd, 'pwd_mode': pwd_mode,
            'status': 'planned'})
        _encrypt_one(item, row, name, method, plain_path, enc_path,
                     file_pwd, raw_full, auto_delete, _task_cancel_check,
                     _task_progress)
    else:
        _decrypt_one(item, row, name, method, plain_path, enc_path,
                     file_pwd, auto_delete, _task_cancel_check,
                     _task_progress)
    return row, name


def run_task(files, mode, password, suffix='.zip', auto_delete=False,
             root_dir='', old_prefix='', new_prefix='', convert_slash=False,
             pwd_mode='manual', reset_keylist=True):
    """批量任务入口：单文件异常隔离，所有退出路径均恢复状态并释放锁。"""
    with TASK_LOCK:
        TASK['task_id'] += 1
        task_id = TASK['task_id']
        TASK.update({
            'running': True, 'finished': False, 'mode': mode,
            'total': len(files), 'done': 0, 'success': 0, 'failed': 0,
            'skipped': 0, 'current': '', 'stop_requested': False,
            'start_time': datetime.now().isoformat(),
            'end_time': None, 'pwd_mode': pwd_mode, 'results': [],
            'current_bytes': 0, 'current_total_bytes': 0,
            'last_progress_at': time.time(), 'cancelled': False,
        })
        if reset_keylist:
            TASK['keylist'] = []
            TASK['keylist_exported'] = False
    mode_cn = '加密' if mode == 'encrypt' else '解密'
    try:
        log('开始批量%s，共 %d 个文件' % (mode_cn, len(files)))
        if mode == 'encrypt':
            log('规则：现代 Office/PDF→原生打开密码；XLS/XLT→转加密 XLSX；CSV/TSV/ET/ETT→AES-256密码ZIP；'
                'zip→原地加密码；gz/tar→转AES密码zip；其他无原生密码格式→打包AES密码zip')
            log('密码模式：%s' % {
                'random': '随机密码（每文件独立新生成，24 位）',
                'single': '单文件单独密码',
            }.get(pwd_mode, '统一密码'))
        for item in files:
            if _task_cancel_check():
                with TASK_LOCK:
                    TASK['cancelled'] = True
                log('用户请求停止任务，已在文件边界安全停止', 'warn')
                break
            row = item.get('row', '?') if isinstance(item, dict) else '?'
            name = (item.get('name') or '') if isinstance(item, dict) else ''
            with TASK_LOCK:
                TASK['current_bytes'] = 0
                TASK['current_total_bytes'] = 0
                TASK['last_progress_at'] = time.time()
            try:
                row, name = _run_one(
                    item, mode, mode_cn, password, suffix, auto_delete,
                    root_dir, old_prefix, new_prefix, convert_slash, pwd_mode)
            except InterruptedError as exc:
                with TASK_LOCK:
                    TASK['cancelled'] = True
                    TASK['stop_requested'] = True
                log('当前文件已安全中止：%s' % exc, 'warn')
                _bump('skipped')
                _record_result(row, name or str(row), 'skip', '用户停止任务')
                break
            except JournalError as exc:
                log('密码日志不可用，已中止整批加密：%s' % exc, 'error')
                _bump('failed')
                _record_result(row, name or str(row), 'err', str(exc))
                break
            except Exception as exc:
                log('第%s行 %s失败：%s' % (row, mode_cn, exc), 'error')
                _bump('failed')
                _record_result(row, name or str(row), 'err', str(exc))
            finally:
                _bump('done')
    except Exception as exc:
        log('批量任务发生未处理异常：%s' % exc, 'error')
    finally:
        elapsed = 0
        try:
            elapsed = (datetime.now()
                       - datetime.fromisoformat(TASK['start_time'])).total_seconds()
        except Exception:
            pass
        with TASK_LOCK:
            summary = (TASK['success'], TASK['failed'], TASK['skipped'])
            was_cancelled = bool(TASK.get('cancelled'))
            TASK['running'] = False
            TASK['finished'] = True
            TASK['current'] = ''
            TASK['current_bytes'] = 0
            TASK['current_total_bytes'] = 0
            TASK['end_time'] = datetime.now().isoformat()
        # 先释放任务锁，再写日志；即使日志输出异常也不能遗留锁。
        if RUN_LOCK.locked():
            try:
                RUN_LOCK.release()
            except RuntimeError:
                pass
        log('批量%s结束：成功 %d，失败 %d，跳过 %d，耗时 %.1f 秒%s'
            % (mode_cn, summary[0], summary[1], summary[2], elapsed,
               '（已停止）' if was_cancelled else ''), 'success')
    return task_id

def build_row(idx, path, detect=False):
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        return None
    method = crypto_core.file_kind(path)
    row = {
        'row': idx, 'name': os.path.basename(path), 'full': path,
        'path': path, 'actual': path, 'display': os.path.basename(path),
        'method': method, 'size': os.path.getsize(path),
    }
    if detect:
        info = crypto_core.detect_file(path)
        row.update({
            'encrypted': info['encrypted'], 'enc_type': info['enc_type'],
            'note': info['note'], 'plain_path': path, 'enc_path': path,
            'enc_exists': info['encrypted'],
            'plain_exists': not info['encrypted'],
            'method': info['method'],
        })
        if info['enc_type'] == 'zip_aes':
            inner = crypto_core.zip_inner_names(path)
            if inner:
                row['plain_path'] = os.path.join(
                    os.path.dirname(path), safe_basename(inner[0]))
            else:
                stripped = _strip_one_suffix(path, '.zip')
                row['plain_path'] = stripped if stripped != path \
                    else path + '_dec'
    else:
        info = crypto_core.detect_file(path)
        row['plain_exists'] = not info['encrypted']
        row['enc_exists'] = info['encrypted']
        row['encrypted'] = info['encrypted']
        row['enc_type'] = info['enc_type']
        row['note'] = info['note']
    return row


def rows_from_paths(paths, detect=False):
    rows = []
    for idx, p in enumerate(paths, start=1):
        r = build_row(idx, p, detect)
        if r:
            rows.append(r)
    return rows


def native_pick_folder():
    import tkinter as tk
    from tkinter import filedialog
    with DIALOG_LOCK:
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)
        try:
            path = filedialog.askdirectory(title='选择文件夹')
        finally:
            root.destroy()
    return path or ''


def native_pick_files():
    import tkinter as tk
    from tkinter import filedialog
    with DIALOG_LOCK:
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)
        try:
            paths = filedialog.askopenfilenames(title='选择文件（可多选）')
        finally:
            root.destroy()
    return list(paths) if paths else []


def scan_folder(folder, recursive=True, detect=False):
    folder = os.path.abspath(folder)
    if not os.path.isdir(folder):
        raise ValueError('文件夹不存在：' + str(folder))
    if recursive:
        walker = os.walk(folder)
    else:
        names = os.listdir(folder)
        dirs = [d for d in names if os.path.isdir(os.path.join(folder, d))]
        files = [f for f in names if os.path.isfile(os.path.join(folder, f))]
        walker = [(folder, dirs, files)]
    rows = []
    idx = 0
    for root, _dirs, files in walker:
        for name in sorted(files):
            if name.startswith('~$') or name.endswith(('.benc_tmp', '.benc_backup')):
                continue
            low = name.lower()
            if (low.startswith('密码清单') or low.startswith('keylist')) \
                    and low.rsplit('.', 1)[-1] in ('json', 'csv'):
                continue
            full = os.path.join(root, name)
            r = build_row(idx + 1, full, detect)
            if r:
                idx += 1
                r['row'] = idx
                rows.append(r)
    return rows


def save_dropped(files, workdir):
    os.makedirs(workdir, exist_ok=True)
    paths = []
    for f in files:
        name = safe_basename(str(f.get('name', '')))
        rel = str(f.get('rel', '') or '').replace('\\', '/').lstrip('/')
        # 防目录穿越
        rel = '/'.join(p for p in rel.split('/') if p not in ('', '.', '..'))
        if not name:
            continue
        try:
            raw = base64.b64decode(f.get('b64', ''))
        except Exception:
            continue
        subdir = os.path.dirname(rel) if rel else ''
        target_dir = os.path.join(workdir, subdir) if subdir else workdir
        os.makedirs(target_dir, exist_ok=True)
        target = os.path.join(target_dir, name)
        if os.path.exists(target):
            stem, ext = os.path.splitext(name)
            k = 2
            while os.path.exists(os.path.join(
                    target_dir, '%s(%d)%s' % (stem, k, ext))):
                k += 1
            target = os.path.join(target_dir, '%s(%d)%s' % (stem, k, ext))
        with open(target, 'wb') as g:
            g.write(raw)
        paths.append(target)
    return paths


# ---------------------------------------------------------------------------
# 密码清单 CSV 归一化（中英文表头、大小写不敏感）
# ---------------------------------------------------------------------------
CSV_HEADER_MAP = {
    '序号': 'row', 'row': 'row',
    '文件名': 'name', 'name': 'name',
    '加密方式': 'method', 'method': 'method',
    '密码': 'password', 'password': 'password', 'pwd': 'password',
    '原始完整路径': 'path', 'path': 'path', 'full': 'path',
    '本机明文路径': 'plain_path', 'plain_path': 'plain_path',
    '本机密文路径': 'enc_path', 'enc_path': 'enc_path',
    '大小(字节)': 'size', '大小（字节）': 'size', 'size': 'size',
    '加密时间': 'time', 'time': 'time',
}
METHOD_CN_REV = {
    '表格原生密码': 'office', '表格密码': 'office', '原生打开密码': 'office',
    'pdf原生': 'office', 'office': 'office',
    '原地加密': 'inplace', 'inplace': 'inplace',
    '加密zip': 'zip', '密码zip': 'zip', 'aes-256密码zip': 'zip', 'zip': 'zip',
    '旧格式': 'enc', '旧格式.enc': 'enc', 'enc': 'enc',
    '转xlsx原生密码': 'csv', 'csv转xlsx': 'csv',
}


def normalize_method(value, name=''):
    m = str(value or '').strip().lower()
    if m in METHOD_CN_REV:
        return METHOD_CN_REV[m]
    if m in ('office', 'inplace', 'zip', 'enc', 'csv'):
        return m
    return crypto_core.file_kind(name) if name else 'zip'


def normalize_csv_rows(text):
    reader = csv.DictReader(io.StringIO(text))
    out = []
    for raw in reader:
        item = {}
        for k, v in raw.items():
            if k is None:
                continue
            key = CSV_HEADER_MAP.get(str(k).strip().lstrip('\ufeff'),
                                     str(k).strip())
            item[key] = v
        item['method'] = normalize_method(
            item.get('method'), str(item.get('name') or ''))
        out.append(item)
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code, body, content_type='application/json; charset=utf-8'):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode('utf-8')
        elif isinstance(body, str):
            body = body.encode('utf-8')
        try:
            self.send_response(code)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json_body(self):
        length = int(self.headers.get('Content-Length') or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode('utf-8'))
        except Exception:
            return {}

    def _check_request(self, need_token):
        host = (self.headers.get('Host') or '').strip()
        hostname = host.rsplit(':', 1)[0].strip('[]').lower() \
            if host else ''
        if hostname not in ('127.0.0.1', 'localhost', '::1'):
            self._send(403, {'ok': False, 'error': 'forbidden host'})
            return False
        origin = self.headers.get('Origin')
        if origin:
            port = SERVER_REF.get('port') or PORT
            allowed = {'http://127.0.0.1:%d' % port,
                       'http://localhost:%d' % port}
            if origin not in allowed:
                self._send(403, {'ok': False, 'error': 'forbidden origin'})
                return False
        if need_token:
            token = self.headers.get('X-Benc-Token') or ''
            if not secrets.compare_digest(token, API_TOKEN):
                self._send(403, {'ok': False, 'error': 'forbidden'})
                return False
        return True

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._check_request(path.startswith('/api/')):
            return
        touch_ping()
        if path in ('/', '/index.html'):
            return self._serve_file(
                os.path.join(WEB_DIR, 'index.html'),
                'text/html; charset=utf-8')
        if path == '/app.js':
            return self._serve_file(
                os.path.join(WEB_DIR, 'app.js'),
                'application/javascript; charset=utf-8')
        if path == '/style.css':
            return self._serve_file(
                os.path.join(WEB_DIR, 'style.css'),
                'text/css; charset=utf-8')
        if path == '/api/ping':
            status = runtime_status()
            return self._send(200, {
                'ok': status['ready'], 'version': VERSION, **status})
        if path == '/api/progress':
            qs = parse_qs(parsed.query)
            try:
                after = int(qs.get('after', ['0'])[0])
            except Exception:
                after = 0
            with TASK_LOCK:
                body = {k: TASK[k] for k in (
                    'running', 'finished', 'mode', 'total', 'done',
                    'success', 'failed', 'skipped', 'current',
                    'stop_requested', 'start_time', 'end_time', 'keylist',
                    'pwd_mode', 'task_id', 'results', 'current_bytes',
                    'current_total_bytes', 'last_progress_at', 'cancelled')}
                body['logs'] = [x for x in TASK['logs'] if x['seq'] > after]
                body['log_seq'] = LOG_SEQ
                body['stalled'] = bool(
                    TASK['running'] and TASK.get('current_total_bytes', 0) > 0
                    and TASK.get('last_progress_at')
                    and time.time() - TASK['last_progress_at'] > 120)
            return self._send(200, body)
        return self._send(404, {'ok': False, 'error': 'not found'})

    def _serve_file(self, file_path, content_type):
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
        except Exception:
            return self._send(404, {'ok': False, 'error': 'file not found'})
        if file_path.endswith('index.html'):
            data = data.replace(b'__BENC_TOKEN__',
                                API_TOKEN.encode('utf-8'))
        return self._send(200, data, content_type)

    def do_POST(self):
        if not self._check_request(True):
            return
        ctype = (self.headers.get('Content-Type') or '').split(';')[0]
        if ctype.strip().lower() != 'application/json':
            return self._send(415, {'ok': False,
                                    'error': 'application/json required'})
        touch_ping()
        path = urlparse(self.path).path
        routes = {
            '/api/parse': self.api_parse,
            '/api/run': self.api_run,
            '/api/stop': self.api_stop,
            '/api/import_keylist': self.api_import_keylist,
            '/api/export_keylist': self.api_export_keylist,
            '/api/check': self.api_check,
            '/api/pick_folder': self.api_pick_folder,
            '/api/scan_folder': self.api_scan_folder,
            '/api/pick_files': self.api_pick_files,
            '/api/drop_files': self.api_drop_files,
            '/api/drop_chunk': self.api_drop_chunk,
            '/api/recovery': self.api_recovery,
            '/api/detect_files': self.api_detect_files,
            '/api/bye': self.api_bye,
            '/api/ping': lambda: self._send(
                200, {'ok': runtime_status()['ready'],
                      'version': VERSION, **runtime_status()}),
        }
        handler = routes.get(path)
        if handler is None:
            return self._send(404, {'ok': False, 'error': 'not found'})
        if path not in ('/api/ping', '/api/bye') and not CORE_READY.is_set():
            return self._send(503, {
                'ok': False, 'initializing': True,
                'error': '加密引擎正在初始化，请稍候再操作'})
        if path not in ('/api/ping', '/api/bye') and CORE_ERROR.get('message'):
            return self._send(503, {
                'ok': False, 'initializing': False,
                'error': '加密引擎初始化失败，请查看启动日志'})
        try:
            return handler()
        except Exception as e:
            log('接口 %s 失败：%s' % (path, e), 'error')
            return self._send(200, {'ok': False, 'error': str(e)})

    def api_stop(self):
        self._json_body()
        with TASK_LOCK:
            TASK['stop_requested'] = True
        return self._send(200, {'ok': True})

    def api_parse(self):
        data = self._json_body()
        file_path = data.get('file_path', '') or ''
        b64 = data.get('file_b64', '') or ''
        filename = str(data.get('filename', '') or '')
        tmp = None
        try:
            if b64:
                suffix = crypto_core.ext_of(filename) or '.xlsx'
                fd, tmp = tempfile.mkstemp(suffix=suffix)
                with os.fdopen(fd, 'wb') as f:
                    f.write(base64.b64decode(b64))
                file_path = tmp
            if not file_path or not os.path.exists(file_path):
                raise ValueError('表格文件不存在，请重新选择')
            rows, matched = parse_excel(
                file_path,
                int(data.get('path_col', 9) or 9),
                int(data.get('name_col', 10) or 10),
                int(data.get('sheet_index', 0) or 0),
                int(data.get('header_row', 1) or 0),
            )
            convert_slash = bool(data.get(
                'convert_slash', sys.platform != 'win32'))
            old_prefix = data.get('old_prefix', '') or ''
            new_prefix = data.get('new_prefix', '') or ''
            root_dir = data.get('root_dir', '') or ''
            for r in rows:
                if root_dir:
                    actual = os.path.join(root_dir, safe_basename(r['full']))
                else:
                    actual = apply_path_mapping(
                        r['full'], old_prefix, new_prefix, convert_slash)
                method = crypto_core.file_kind(r['name'])
                r['method'] = method
                r['display'] = r['name']
                r['actual'] = actual
                protected = crypto_core.is_protected(actual, method)
                r['plain_exists'] = os.path.exists(actual) and not protected
                r['enc_exists'] = protected
                r['encrypted'] = protected
                r['size'] = os.path.getsize(actual) \
                    if os.path.exists(actual) else 0
            return self._send(200, {
                'ok': True, 'rows': rows, 'count': len(rows),
                'match_info': matched,
            })
        finally:
            if tmp and os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except Exception:
                    pass


    def api_run(self):
        data = self._json_body()
        if not RUN_LOCK.acquire(blocking=False):
            return self._send(
                200, {'ok': False, 'error': '已有任务正在运行'})
        try:
            return self._api_run_locked(data)
        except Exception:
            RUN_LOCK.release()
            raise

    def _api_run_locked(self, data):
        password = data.get('password', '') or ''
        files = data.get('files') or []
        if not files:
            RUN_LOCK.release()
            return self._send(200, {'ok': False, 'error': '没有待处理的文件'})
        mode = data.get('mode', 'encrypt') or 'encrypt'
        pwd_mode = data.get('pwd_mode', 'manual') or 'manual'
        if mode == 'encrypt':
            if pwd_mode == 'manual' and not password:
                RUN_LOCK.release()
                return self._send(
                    200, {'ok': False, 'error': '请输入统一加密密码'})
            if pwd_mode == 'single' and not any(
                    (f.get('pwd') or '') for f in files):
                RUN_LOCK.release()
                return self._send(
                    200, {'ok': False, 'error': '请为文件单独设置密码'})
            # random 不需要任何预置密码
        else:
            if not password and not any((f.get('pwd') or '') for f in files):
                RUN_LOCK.release()
                return self._send(200, {
                    'ok': False,
                    'error': '请输入统一密码，或为文件单独输入密码'})
        if mode == 'encrypt':
            try:
                journal_preflight()
            except JournalError as e:
                RUN_LOCK.release()
                return self._send(200, {'ok': False, 'error': str(e)})
        kwargs = dict(
            files=files, mode=mode, password=password,
            suffix=data.get('suffix', '.zip') or '.zip',
            auto_delete=bool(data.get('auto_delete', False)),
            root_dir=data.get('root_dir', '') or '',
            old_prefix=data.get('old_prefix', '') or '',
            new_prefix=data.get('new_prefix', '') or '',
            convert_slash=bool(data.get(
                'convert_slash', sys.platform != 'win32')),
            pwd_mode=pwd_mode,
            reset_keylist=bool(data.get('reset_keylist', True)),
        )
        t = threading.Thread(target=run_task, kwargs=kwargs, daemon=True)
        t.start()
        return self._send(200, {'ok': True})

    def api_import_keylist(self):
        data = self._json_body()
        text = (data.get('content', '') or '').lstrip('\ufeff')
        suffix = data.get('suffix', '.zip') or '.zip'
        convert_slash = bool(data.get('convert_slash', False))
        old_prefix = data.get('old_prefix', '') or ''
        new_prefix = data.get('new_prefix', '') or ''
        root_dir = data.get('root_dir', '') or ''
        is_csv = False
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                raw_items = obj.get('items', [])
            elif isinstance(obj, list):
                raw_items = obj
            else:
                raise ValueError('清单格式不正确')
        except Exception:
            is_csv = True
            raw_items = normalize_csv_rows(text)
        items = []
        for idx, r in enumerate(raw_items, start=1):
            if not isinstance(r, dict):
                continue
            name = str(r.get('name') or '').strip()
            # 密码不做 strip，避免改掉含首尾空格的密码；仅去掉换行
            pwd = str(r.get('password') or r.get('pwd') or '').rstrip('\r\n')
            if not name:
                continue
            plain_path = str(r.get('plain_path') or '').strip()
            enc_path = str(r.get('enc_path') or '').strip()
            raw_path = str(r.get('path') or r.get('full') or '').strip()
            method = normalize_method(r.get('method'), name)

            def mapped(p):
                if not p:
                    return ''
                if root_dir:
                    return os.path.join(root_dir, safe_basename(p))
                return apply_path_mapping(
                    p, old_prefix, new_prefix, convert_slash)

            if not plain_path and raw_path:
                plain_path = raw_path
            plain_mapped = mapped(plain_path)
            enc_mapped = mapped(enc_path)
            if method in ('office', 'inplace'):
                if not enc_mapped:
                    enc_mapped = plain_mapped
                if not plain_mapped:
                    plain_mapped = enc_mapped
            elif method == 'csv':
                if not enc_mapped and plain_mapped:
                    enc_mapped = os.path.splitext(plain_mapped)[0] + '.xlsx'
                if not plain_mapped and enc_mapped:
                    plain_mapped = os.path.splitext(enc_mapped)[0] + '.csv'
            else:
                ext = suffix if method == 'zip' else (
                    '.enc' if suffix == '.zip' else suffix)
                if not enc_mapped and plain_mapped:
                    enc_mapped = plain_mapped + ext
                if not plain_mapped and enc_mapped:
                    plain_mapped = _strip_one_suffix(enc_mapped, ext)
            # 关键修复：给出 encrypted / enc_type / note，前端据此判断待解密。
            # 以文件实际检测为准；检测不到但密文文件存在时，清单记录即为
            # 已加密证据，仍标记待解密（解密时再按实际状态校正方式）。
            target = enc_mapped if os.path.exists(enc_mapped) else plain_mapped
            if target and os.path.exists(target):
                info = crypto_core.detect_file(target)
                if info['encrypted']:
                    encrypted = True
                    enc_type = info['enc_type']
                    note = info['note']
                    if method != 'csv':
                        method = info['method']
                elif os.path.exists(enc_mapped) and method in ('zip', 'enc'):
                    encrypted = True
                    enc_type = 'zip_aes' if method == 'zip' else 'inplace'
                    note = '清单记录为已加密（%s）' % crypto_core.method_label(method)
                else:
                    encrypted = False
                    enc_type = 'none'
                    note = '文件存在但未检测到加密（可能已解密）'
            else:
                encrypted = False
                enc_type = 'none'
                note = '密文文件不存在：%s' % (enc_mapped or plain_mapped)
            try:
                row_no = int(r.get('row', idx))
            except Exception:
                row_no = idx
            items.append({
                'row': row_no, 'name': name, 'full': raw_path,
                'actual': enc_mapped, 'plain_path': plain_mapped,
                'enc_path': enc_mapped, 'method': method, 'pwd': pwd,
                'size': r.get('size', ''), 'time': r.get('time', ''),
                'encrypted': encrypted, 'enc_type': enc_type, 'note': note,
                'enc_exists': bool(enc_mapped) and os.path.exists(enc_mapped),
                'plain_exists': bool(plain_mapped)
                and os.path.exists(plain_mapped) and not encrypted,
            })
        return self._send(200, {
            'ok': True, 'rows': items, 'count': len(items),
            'enc_count': sum(1 for x in items if x['encrypted']),
            'has_paths': any(x.get('enc_path') for x in items),
            'source': 'csv' if is_csv else 'json',
        })

    def api_export_keylist(self):
        with TASK_LOCK:
            items = list(TASK.get('keylist', []))
            TASK['keylist_exported'] = True
        if not items:
            seen = {}
            try:
                for e in journal_entries():
                    if e.get('status') in ('planned', 'done'):
                        seen[(e.get('plain_path'), e.get('enc_path'))] = {
                            'row': e.get('row'), 'name': e.get('name'),
                            'path': e.get('plain_path'),
                            'plain_path': e.get('plain_path'),
                            'enc_path': e.get('enc_path'),
                            'method': e.get('method'),
                            'password': e.get('password'),
                            'size': '', 'time': e.get('time', '')}
                items = list(seen.values())
            except Exception:
                pass
        fmt = self._json_body().get('format', 'json')
        if not items:
            return self._send(200, {
                'ok': False, 'error': '没有可导出的密码清单，请先执行加密'})
        if fmt == 'csv':
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(['序号', '文件名', '加密方式', '密码', '原始完整路径',
                        '本机明文路径', '本机密文路径', '大小(字节)',
                        '加密时间'])
            for it in items:
                w.writerow([
                    it.get('row'), it.get('name'),
                    crypto_core.method_label(it.get('method')),
                    it.get('password'), it.get('path'),
                    it.get('plain_path'), it.get('enc_path'),
                    it.get('size'), it.get('time')])
            return self._send(200, {
                'ok': True, 'format': 'csv',
                'content': '\ufeff' + buf.getvalue(), 'count': len(items)})
        payload = {
            'format': 'benc-keylist-v4',
            'created': datetime.now().isoformat(timespec='seconds'),
            'encoding': 'office=原生打开密码(含XLS/ET) / csv=转XLSX原生密码 / inplace=原地加密（旧版，仅兼容解密） / '
                        'zip=AES-256密码ZIP / enc=旧AES-256-GCM',
            'count': len(items), 'items': items,
        }
        return self._send(200, {
            'ok': True, 'format': 'json',
            'content': json.dumps(payload, ensure_ascii=False, indent=2),
            'count': len(items)})

    def api_check(self):
        data = self._json_body()
        p = data.get('path', '')
        return self._send(200, {
            'ok': True, 'exists': bool(p) and os.path.exists(p)})

    def api_pick_folder(self):
        data = self._json_body()
        folder = native_pick_folder()
        if not folder:
            return self._send(200, {'ok': True, 'cancelled': True, 'rows': []})
        rows = scan_folder(folder, bool(data.get('recursive', True)),
                           bool(data.get('detect', False)))
        return self._send(200, {
            'ok': True, 'folder': folder, 'rows': rows, 'count': len(rows)})

    def api_scan_folder(self):
        data = self._json_body()
        folder = data.get('folder', '') or ''
        rows = scan_folder(folder, bool(data.get('recursive', True)),
                           bool(data.get('detect', False)))
        return self._send(200, {
            'ok': True, 'folder': os.path.abspath(folder),
            'rows': rows, 'count': len(rows)})

    def api_pick_files(self):
        data = self._json_body()
        paths = native_pick_files()
        if not paths:
            return self._send(200, {'ok': True, 'cancelled': True, 'rows': []})
        rows = rows_from_paths(paths, bool(data.get('detect', False)))
        return self._send(200, {'ok': True, 'rows': rows, 'count': len(rows)})

    def api_drop_files(self):
        data = self._json_body()
        files = data.get('files', [])
        if not files:
            return self._send(200, {'ok': False, 'error': '没有收到文件'})
        workdir = os.path.join(
            os.path.expanduser('~'), '批量加密_拖入文件')
        paths = save_dropped(files, workdir)
        rows = rows_from_paths(paths, bool(data.get('detect', False)))
        return self._send(200, {
            'ok': True, 'rows': rows, 'count': len(rows), 'workdir': workdir})

    def api_detect_files(self):
        data = self._json_body()
        files = data.get('files', [])
        paths = data.get('paths', [])
        workdir = ''
        if files:
            workdir = os.path.join(
                os.path.expanduser('~'), '批量解密_拖入文件')
            paths = save_dropped(files, workdir)
        if not paths:
            return self._send(200, {'ok': False, 'error': '没有收到文件'})
        rows = rows_from_paths(paths, detect=True)
        return self._send(200, {
            'ok': True, 'rows': rows, 'count': len(rows),
            'enc_count': sum(1 for r in rows if r.get('encrypted')),
            'workdir': workdir})

    def api_recovery(self):
        self._json_body()
        items = recovery_items()
        return self._send(200, {'ok': True, 'count': len(items),
                                'items': items})

    def api_drop_chunk(self):
        # 大文件分块拖入：前端 4MB 一片，服务端追加写盘，不整文件进内存
        data = self._json_body()
        name = safe_basename(str(data.get('name', '')))
        if not name:
            return self._send(200, {'ok': False, 'error': '文件名为空'})
        workdir = os.path.join(
            os.path.expanduser('~'),
            '批量解密_拖入文件' if data.get('detect') else '批量加密_拖入文件')
        os.makedirs(workdir, exist_ok=True)
        part = os.path.join(workdir, name + '.benc_part')
        index = int(data.get('index', 0) or 0)
        total = int(data.get('total', 1) or 1)
        raw = base64.b64decode(data.get('b64', ''))
        with open(part, 'wb' if index == 0 else 'ab') as f:
            f.write(raw)
        if index + 1 < total:
            return self._send(200, {'ok': True, 'done': False})
        target = os.path.join(workdir, name)
        if os.path.exists(target):
            stem, ext = os.path.splitext(name)
            k = 2
            while os.path.exists(os.path.join(
                    workdir, '%s(%d)%s' % (stem, k, ext))):
                k += 1
            target = os.path.join(workdir, '%s(%d)%s' % (stem, k, ext))
        os.replace(part, target)
        rows = rows_from_paths([target], bool(data.get('detect', False)))
        return self._send(200, {'ok': True, 'done': True, 'rows': rows,
                                'count': len(rows), 'workdir': workdir})

    def api_bye(self):
        global BYE_AT, CLOSING
        self._json_body()
        with HB_LOCK:
            CLOSING = True
            BYE_AT = time.time()
        return self._send(200, {'ok': True})


def shutdown_is_busy(task):
    """运行中的任务或未导出的密码清单均阻止自动退出。"""
    return bool(task.get('running') or (
        task.get('keylist') and not task.get('keylist_exported')))


def shutdown_decision(now, last_ping, closing, bye_at, busy,
                      grace=BYE_GRACE, timeout=HEARTBEAT_TIMEOUT):
    """纯函数：判断看门狗是否应退出，便于覆盖关闭保护边界。"""
    if busy:
        return False
    if closing and now - bye_at > grace and now - last_ping > grace:
        return True
    return now - last_ping > timeout


def watchdog():
    while True:
        time.sleep(2)
        now = time.time()
        with HB_LOCK:
            last, closing, bye_at = LAST_PING, CLOSING, BYE_AT
        with TASK_LOCK:
            busy = shutdown_is_busy(TASK)
        if shutdown_decision(now, last, closing, bye_at, busy):
            break
    print('浏览器已关闭，工具自动退出。')
    server = SERVER_REF.get('server')
    if server is not None:
        threading.Thread(target=server.shutdown, daemon=True).start()


def _run_server():
    port = PORT
    try:
        server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    except OSError:
        # 默认端口被占用时使用系统分配端口，避免误连到其他本地服务。
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        port = server.server_address[1]
    server.daemon_threads = True
    SERVER_REF['server'] = server
    SERVER_REF['port'] = port
    url = 'http://127.0.0.1:%d/' % port
    print('========================================================')
    print('  批量加解密工具 已启动（v%s）' % VERSION)
    print('  开发者：审计部天津分部')
    print('  访问地址：%s' % url)
    print('  本工具完全离线运行，数据不会离开本机。')
    print('  关闭浏览器后工具将自动退出。')
    print('========================================================')
    touch_ping()
    threading.Thread(target=watchdog, daemon=True).start()
    # 先启动轻量 HTTP 服务并立即呈现页面；加密核心导入和恢复扫描并行执行。
    threading.Thread(target=_initialize_runtime, name='crypto-initializer',
                     daemon=True).start()
    threading.Thread(target=_open_local_ui, args=(url,),
                     name='browser-launcher', daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\\n正在退出...')
    finally:
        server.server_close()


def main():
    try:
        _run_server()
    except Exception as exc:
        _startup_log('应用主启动流程异常', exc)
        _notify_startup_error(
            '程序未能正常启动。请将 ~/.batch-crypto/startup.log 提供给技术支持。')
        raise


if __name__ == '__main__':
    main()
