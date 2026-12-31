# -*- coding: utf-8 -*-
"""
批量加密 / 解密工具 - 后端服务（v2）
====================================
纯本地运行，不联网、不上传任何文件数据。
通过本地 HTTP 服务为 Web 界面提供 API。
关闭浏览器标签后，心跳超时自动退出进程。
"""

import os
import sys

# 兼容图形/无控制台模式以及非 UTF-8 默认编码的系统（如部分 Windows 的 cp1252/GBK）
import io
try:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    else:
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
except Exception:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
try:
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    else:
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")
except Exception:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

import json
import base64
import tempfile
import threading
import time
import webbrowser
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
    BASE_DIR = sys._MEIPASS
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import crypto_core

PORT = int(os.environ.get("BENC_PORT", "8765"))
WEB_DIR = os.path.join(BASE_DIR, "web")

# ----------------------------- 全局任务状态 -----------------------------
TASK = {
    "running": False, "finished": False, "mode": None,
    "total": 0, "done": 0, "success": 0, "failed": 0, "skipped": 0,
    "current": "", "logs": [], "stop_requested": False,
    "start_time": None, "end_time": None, "keylist": [], "pwd_mode": "manual",
    "task_id": 0,      # 每次任务递增，前端据此只消费一次完成事件
}
TASK_LOCK = threading.Lock()
LOG_SEQ = 0            # 日志序列号（增量拉取用）
TASK_SEQ = 0           # 任务序列号生成器

# 心跳 / 自动退出
LAST_PING = time.time()
CLOSING = False
BYE_AT = 0.0
SERVER_REF = {"server": None, "port": PORT}
HEARTBEAT_TIMEOUT = int(os.environ.get("BENC_HB_TIMEOUT", "25"))  # 无心跳超过该秒数 → 自动退出（秒）
BYE_GRACE = 6            # 收到关闭信号后的宽限（秒，覆盖刷新场景）
HB_LOCK = threading.Lock()


def touch_ping():
    global LAST_PING
    with HB_LOCK:
        LAST_PING = time.time()


def log(msg, level="info"):
    global LOG_SEQ
    ts = datetime.now().strftime("%H:%M:%S")
    with TASK_LOCK:
        LOG_SEQ += 1
        TASK["logs"].append({"seq": LOG_SEQ, "time": ts, "level": level, "msg": str(msg)})
        if len(TASK["logs"]) > 500:
            TASK["logs"] = TASK["logs"][-500:]
    print(f"[{ts}] [{level}] {msg}")


# ----------------------------- 表格解析 -----------------------------
# 表头关键词：用于按"标题名称"自动识别路径列/文件名列
# 顺序：精确词在前，泛化词在后；匹配时逐列检查，"文件名"优先于"名称"
PATH_KEYWORDS = ("路径", "位置", "目录", "文件夹", "存放", "地址", "所在", "path", "dir", "folder", "location")
NAME_KEYWORDS = ("文件名", "文档名", "文件名称", "名称", "表名", "filename", "file name", "name", "文件")


def _norm_header(v):
    """归一化表头文本用于关键词匹配。"""
    if v is None:
        return ""
    return str(v).strip().lower().replace(" ", "").replace("（", "(").replace("）", ")")


def _match_keyword(headers_norm, keywords, exclude=()):
    """在多列中按关键词找最合适的一列（1基）；返回0表示没找到。"""
    for kw in keywords:
        for i, h in enumerate(headers_norm, start=1):
            if i in exclude:
                continue
            if kw in h:
                return i
    return 0


def detect_columns(ws, header_row):
    """按表头标题自动识别路径列与文件名列（1 基列号）。
    返回 (path_col, name_col, method, headers)。
    header_row 语义：表头所在行号（1 基）。前端"表头行数"填 1 表示第 1 行是表头。
    """
    headers = []
    hr = header_row if header_row >= 1 else 1
    for r_idx, row in enumerate(ws.iter_rows(values_only=True), start=1):
        if r_idx == hr:
            headers = ["" if v is None else str(v).strip() for v in row]
            break
    if not headers:
        first = next(ws.iter_rows(values_only=True), None)
        headers = ["" if v is None else str(v).strip() for v in (first or ())]

    norm = [_norm_header(h) for h in headers]
    # 先找路径列（用路径关键词），再在剩余列里找名称列，避免互相抢占
    path_col = _match_keyword(norm, PATH_KEYWORDS)
    name_col = _match_keyword(norm, NAME_KEYWORDS, exclude=(path_col,) if path_col else ())
    # 若名称列没找到但路径列找到，允许名称列与路径列不同：再看全部列
    if not name_col:
        for i, h in enumerate(norm, start=1):
            if i != path_col and h and ('名' in h or 'name' in h):
                name_col = i
                break

    # 若只有一列被识别：视为"完整路径列"，文件名从路径取
    if path_col and not name_col:
        return path_col, path_col, "fullpath", headers
    if name_col and not path_col:
        return name_col, name_col, "nameonly", headers
    return path_col, name_col, "split", headers


def parse_excel(file_path, path_col, name_col, sheet_index, header_row,
                auto_header=True):
    """读取表格，返回 (rows, col_info)。
    rows: [{row, dir, name, full}]；auto_header=True 时按表头标题自动识别列。
    """
    import openpyxl
    wb = openpyxl.load_workbook(file_path, data_only=True, read_only=True)
    try:
        if sheet_index < 0 or sheet_index >= len(wb.worksheets):
            raise ValueError(f"工作表序号 {sheet_index} 超出范围，共 {len(wb.worksheets)} 个工作表")
        ws = wb.worksheets[sheet_index]

        method = "split"
        headers = []
        col_info = {"auto": False, "path_col": 0, "name_col": 0,
                    "method": "manual", "headers": []}
        if auto_header:
            p, n, method, headers = detect_columns(ws, header_row)
            if p:
                path_col = p
            if n:
                name_col = n
            col_info = {
                "auto": True, "path_col": path_col, "name_col": name_col,
                # 表头没匹配到关键词时使用默认列（I/J）作为兜底
                "method": method if (p or n) else "fallback", "headers": headers,
            }

        rows = []
        for r_idx, row in enumerate(ws.iter_rows(values_only=True), start=1):
            if r_idx <= header_row:
                continue
            dir_val = row[path_col - 1] if path_col and path_col - 1 < len(row) else None
            name_val = row[name_col - 1] if name_col and name_col - 1 < len(row) else None
            if dir_val is None and name_val is None:
                continue
            dir_val = "" if dir_val is None else str(dir_val).strip()
            name_val = "" if name_val is None else str(name_val).strip()
            if not name_val and not dir_val:
                continue

            if method == "fullpath":
                # 单列即完整路径：拆成目录 + 文件名
                full = dir_val or name_val
                name = safe_basename(full)
                directory = full[:len(full) - len(name)].rstrip("\\/")
                rows.append({"row": r_idx, "dir": directory, "name": name, "full": full})
            elif method == "nameonly":
                rows.append({"row": r_idx, "dir": "", "name": name_val, "full": name_val})
            else:
                if not name_val:
                    # 文件名列为空则用路径列 basename
                    name_val = safe_basename(dir_val)
                if not name_val:
                    continue
                # 若路径列本身已是完整文件路径（basename 与文件名一致），不要重复拼接
                if dir_val and safe_basename(dir_val).lower() == name_val.lower():
                    full = dir_val
                    directory = dir_val[:len(dir_val) - len(safe_basename(dir_val))].rstrip("\\/")
                else:
                    full = join_path(dir_val, name_val)
                    directory = dir_val
                rows.append({
                    "row": r_idx, "dir": directory, "name": name_val,
                    "full": full,
                })
        return rows, col_info
    finally:
        wb.close()


def join_path(dir_val, name_val):
    if not dir_val:
        return name_val
    if dir_val.endswith("\\") or dir_val.endswith("/"):
        return dir_val + name_val
    return dir_val + "\\" + name_val


def safe_basename(path):
    """跨平台取文件名：同时识别 Windows 的 \\ 与 Unix 的 /。"""
    return str(path).replace("\\", "/").rstrip("/").split("/")[-1]


def apply_path_mapping(full, old_prefix, new_prefix, convert_slash):
    p = full
    if old_prefix:
        if p.startswith(old_prefix):
            p = new_prefix + p[len(old_prefix):]
        else:
            alt = old_prefix.replace("/", "\\") if "\\" in old_prefix else old_prefix.replace("\\", "/")
            if p.startswith(alt):
                p = new_prefix + p[len(alt):]
    if convert_slash:
        p = p.replace("\\", "/")
    return p


# ----------------------------- 批量任务引擎 -----------------------------
def resolve_method(item, fallback_path=""):
    m = (item.get("method") or "").strip().lower()
    if m in ("office", "inplace", "zip", "enc"):
        return m
    p = item.get("plain_path") or item.get("enc_path") or fallback_path \
        or item.get("actual") or item.get("full") or ""
    return crypto_core.file_kind(p)


def resolve_paths(item, mode, suffix, root_dir, old_prefix, new_prefix, convert_slash, method):
    """计算某项实际路径，返回 (plain_path, enc_path)。"""
    raw_full = item.get("full") or item.get("path") or ""
    actual = item.get("actual") or ""
    stored_plain = item.get("plain_path") or ""
    stored_enc = item.get("enc_path") or ""

    if root_dir:
        mapped = os.path.join(root_dir, safe_basename(raw_full or actual or stored_plain))
    else:
        mapped = apply_path_mapping(actual or raw_full, old_prefix, new_prefix, convert_slash)

    if mode == "encrypt":
        plain_path = actual or stored_plain or (mapped if mapped else raw_full)
    else:
        if stored_plain and os.path.exists(stored_plain):
            plain_path = stored_plain
        elif mapped and os.path.exists(mapped):
            plain_path = mapped
        else:
            plain_path = stored_plain or mapped or raw_full

    if method in ("office", "inplace"):
        enc_path = plain_path
    else:
        ext = suffix or (".zip" if method == "zip" else ".enc")
        if mode == "decrypt" and stored_enc and os.path.exists(stored_enc):
            enc_path = stored_enc
        else:
            enc_path = plain_path + ext
    return plain_path, enc_path


def _encrypt_one(row, name, method, src, dst, file_pwd, raw_full, auto_delete):
    if not os.path.exists(src):
        log(f"第{row}行 跳过：源文件不存在 → {src}", "warn")
        with TASK_LOCK:
            TASK["skipped"] += 1
        return

    # 统一防重复加密：若源文件已是任何形式的密文/密码包，跳过，避免后缀累加
    # （如 报告.pdf.zip 再次加密变成 报告.pdf.zip.zip）
    if crypto_core.is_protected(src, method):
        log(f"第{row}行 跳过：文件已加密/已是密码包，避免重复加密 → {name}", "warn")
        with TASK_LOCK:
            TASK["skipped"] += 1
        return

    size = os.path.getsize(src)
    if method == "office":
        crypto_core.encrypt_office_inplace(src, file_pwd)
        log(f"第{row}行 加密成功（原生打开密码，文件不变）：{name} ({size/1024/1024:.2f}MB)")
        final_plain, final_enc = src, src
    elif method == "inplace":
        crypto_core.encrypt_inplace(src, file_pwd)
        log(f"第{row}行 加密成功（原地加密，打开即乱码，需本工具解密）：{name} ({size/1024/1024:.2f}MB)")
        final_plain, final_enc = src, src
    elif method == "zip":
        if os.path.exists(dst):
            log(f"第{row}行 跳过：目标 zip 已存在 → {os.path.basename(dst)}", "warn")
            with TASK_LOCK:
                TASK["skipped"] += 1
            return
        crypto_core.encrypt_zip(src, dst, file_pwd)
        log(f"第{row}行 加密成功（AES-256 密码包）：{os.path.basename(dst)} ({size/1024/1024:.2f}MB)")
        try:
            os.remove(src)
            log(f"第{row}行 已移除明文原件：{name}")
        except Exception as e:
            log(f"第{row}行 明文移除失败（请手动删除）：{src} · {e}", "warn")
        final_plain, final_enc = src, dst
    else:
        if os.path.exists(dst) and dst != src:
            log(f"第{row}行 跳过：目标已存在 → {os.path.basename(dst)}", "warn")
            with TASK_LOCK:
                TASK["skipped"] += 1
            return
        crypto_core.encrypt_file(src, dst, file_pwd)
        log(f"第{row}行 加密成功（旧格式 .enc）：{name} ({size/1024/1024:.2f}MB)")
        if auto_delete:
            os.remove(src)
            log(f"第{row}行 已删除源文件：{name}")
        final_plain, final_enc = src, dst

    with TASK_LOCK:
        TASK["keylist"].append({
            "row": row, "name": name, "path": raw_full,
            "plain_path": os.path.abspath(final_plain),
            "enc_path": os.path.abspath(final_enc),
            "method": method, "password": file_pwd, "size": size,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        })
        TASK["success"] += 1


def _decrypt_one(row, name, method, plain_path, enc_path, file_pwd, auto_delete):
    if method == "office":
        target = enc_path if os.path.exists(enc_path) else plain_path
        if not os.path.exists(target) or not crypto_core.is_office_encrypted(target):
            log(f"第{row}行 跳过：未找到已加密文档 → {name}", "warn")
            with TASK_LOCK:
                TASK["skipped"] += 1
            return
        size = crypto_core.decrypt_office_inplace(target, file_pwd)
        log(f"第{row}行 解密成功（已移除打开密码）：{name} ({size/1024/1024:.2f}MB)")
        with TASK_LOCK:
            TASK["success"] += 1
        return

    if method == "inplace":
        target = enc_path if os.path.exists(enc_path) else plain_path
        if not os.path.exists(target) or not crypto_core.is_inplace_encrypted(target):
            log(f"第{row}行 跳过：未找到已加密文件 → {name}", "warn")
            with TASK_LOCK:
                TASK["skipped"] += 1
            return
        size = crypto_core.decrypt_inplace(target, file_pwd)
        log(f"第{row}行 解密成功（原地还原，文件名不变）：{name} ({size/1024/1024:.2f}MB)")
        with TASK_LOCK:
            TASK["success"] += 1
        return

    if not os.path.exists(enc_path):
        if os.path.exists(plain_path) and crypto_core.is_encrypted(plain_path):
            enc_path = plain_path
        else:
            log(f"第{row}行 跳过：加密文件不存在 → {enc_path}", "warn")
            with TASK_LOCK:
                TASK["skipped"] += 1
            return

    if method == "zip":
        size = crypto_core.decrypt_zip(enc_path, plain_path, file_pwd)
        log(f"第{row}行 解密成功（密码包复原）：{os.path.basename(plain_path)} ({size/1024/1024:.2f}MB)")
    else:
        size = crypto_core.decrypt_file(enc_path, plain_path, file_pwd)
        log(f"第{row}行 解密成功：{os.path.basename(plain_path)} ({size/1024/1024:.2f}MB)")

    if auto_delete and enc_path != plain_path and os.path.exists(enc_path):
        os.remove(enc_path)
        log(f"第{row}行 已删除密文：{os.path.basename(enc_path)}")
    with TASK_LOCK:
        TASK["success"] += 1


def run_task(files, mode, password, suffix, auto_delete, root_dir,
             old_prefix, new_prefix, convert_slash, pwd_mode="manual",
             reset_keylist=True):
    global TASK_SEQ
    with TASK_LOCK:
        TASK_SEQ += 1
        TASK.update({
            "running": True, "finished": False, "mode": mode,
            "total": len(files), "done": 0, "success": 0, "failed": 0,
            "skipped": 0, "current": "", "logs": [], "stop_requested": False,
            "start_time": datetime.now().isoformat(), "end_time": None,
            "pwd_mode": pwd_mode, "task_id": TASK_SEQ,
        })
        if reset_keylist:
            TASK["keylist"] = []

    mode_cn = "加密" if mode == "encrypt" else "解密"
    log(f"开始批量{mode_cn}，共 {len(files)} 个文件")
    log("规则：xlsx/xlsm/docx/pptx/pdf/xls/doc/ppt/wps/et→原生打开密码；"
        "csv/tsv/txt→原地加密(打开即乱码)；zip/gz/7z/rar等压缩包及其他文件→AES-256密码ZIP")
    if mode == "encrypt":
        log(f"密码模式：{'随机密码（每文件独立）' if pwd_mode == 'random' else '统一/单独密码'}")

    def random_pwd():
        import secrets
        return secrets.token_urlsafe(18)

    for item in files:
        if TASK["stop_requested"]:
            log("用户请求停止任务", "warn")
            break

        row = item.get("row", "?")
        raw_full = item.get("full") or item.get("path") or ""
        name = item.get("name") or safe_basename(raw_full)
        display = item.get("display") or name
        method = resolve_method(item, raw_full or name)
        plain_path, enc_path = resolve_paths(
            item, mode, suffix, root_dir, old_prefix, new_prefix, convert_slash, method)

        # 随机密码模式：强制为每个文件生成全新密码，忽略条目里可能回填的旧密码
        if pwd_mode == "random":
            file_pwd = random_pwd()
        else:
            file_pwd = item.get("pwd") or ""
            if not file_pwd:
                file_pwd = password or ""

        with TASK_LOCK:
            TASK["current"] = f"第{row}行 · {display} · {method}"

        try:
            if mode == "encrypt":
                _encrypt_one(row, name, method, plain_path, enc_path,
                             file_pwd, raw_full, auto_delete)
            else:
                _decrypt_one(row, name, method, plain_path, enc_path,
                             file_pwd, auto_delete)
        except Exception as e:
            log(f"第{row}行 {mode_cn}失败：{e}", "error")
            with TASK_LOCK:
                TASK["failed"] += 1
        finally:
            with TASK_LOCK:
                TASK["done"] += 1

    elapsed = 0
    if TASK["start_time"]:
        try:
            elapsed = (datetime.now() - datetime.fromisoformat(TASK["start_time"])).total_seconds()
        except Exception:
            elapsed = 0
    log(f"批量{mode_cn}完成：成功 {TASK['success']}，失败 {TASK['failed']}，"
        f"跳过 {TASK['skipped']}，耗时 {elapsed:.1f} 秒", "success")

    with TASK_LOCK:
        TASK["running"] = False
        TASK["finished"] = True
        TASK["current"] = ""
        TASK["end_time"] = datetime.now().isoformat()


# ----------------------------- 文件项构造（含智能识别） -----------------------------
def build_row(idx, path, detect=False):
    """由本地真实路径构造文件项。detect=True 时附带加密识别状态。"""
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        return None
    method = crypto_core.file_kind(path)
    row = {
        "row": idx, "name": os.path.basename(path),
        "full": path, "path": path, "actual": path, "display": os.path.basename(path),
        "method": method, "size": os.path.getsize(path),
    }
    if detect:
        info = crypto_core.detect_file(path)
        row.update({
            "encrypted": info["encrypted"], "enc_type": info["enc_type"],
            "note": info["note"],
            "plain_path": path, "enc_path": path,
            "enc_exists": info["encrypted"], "plain_exists": not info["encrypted"],
        })
        # 密码压缩包：密文文件本身就是 .zip，明文输出到同名去后缀
        if info["enc_type"] == "zip_aes":
            stem = path[:-4] if path.lower().endswith(".zip") else path + "_dec"
            row["plain_path"] = stem
            row["enc_path"] = path
        row["method"] = {
            "office": "office", "pdf": "office", "inplace": "inplace",
            "zip_aes": "zip", "none": method,
        }.get(info["enc_type"], method)
    else:
        protected = crypto_core.is_protected(path, method)
        row["plain_exists"] = not protected
        row["enc_exists"] = protected
    return row


def rows_from_paths(paths, detect=False):
    rows = []
    for idx, p in enumerate(paths, start=1):
        r = build_row(idx, p, detect)
        if r:
            rows.append(r)
    return rows


DIALOG_LOCK = threading.Lock()


def native_pick_folder():
    import tkinter as tk
    from tkinter import filedialog
    with DIALOG_LOCK:
        root = tk.Tk(); root.withdraw(); root.attributes("-topmost", True)
        try:
            path = filedialog.askdirectory(title="选择文件夹")
        finally:
            root.destroy()
    return path or ""


def native_pick_files():
    import tkinter as tk
    from tkinter import filedialog
    with DIALOG_LOCK:
        root = tk.Tk(); root.withdraw(); root.attributes("-topmost", True)
        try:
            paths = filedialog.askopenfilenames(title="选择文件（可多选）")
        finally:
            root.destroy()
    return list(paths) if paths else []


def scan_folder(folder, recursive=True, detect=False):
    folder = os.path.abspath(folder)
    if not os.path.isdir(folder):
        raise ValueError("文件夹不存在：" + str(folder))
    rows = []
    idx = 0
    if recursive:
        walker = os.walk(folder)
    else:
        names = os.listdir(folder)
        dirs = [d for d in names if os.path.isdir(os.path.join(folder, d))]
        files = [f for f in names if os.path.isfile(os.path.join(folder, f))]
        walker = [(folder, dirs, files)]

    for root, _dirs, files in walker:
        for name in sorted(files):
            if name.startswith("~$") or name.endswith(".benc_tmp"):
                continue
            low = name.lower()
            if low.startswith("密码清单") or low.startswith("keylist"):
                continue
            full = os.path.join(root, name)
            r = build_row(idx + 1, full, detect)
            if r:
                idx += 1
                r["row"] = idx
                rows.append(r)
    return rows


def save_dropped(files, workdir):
    """保存前端拖拽/选择的文件（base64）到本地工作目录，返回路径列表。"""
    os.makedirs(workdir, exist_ok=True)
    paths = []
    for f in files:
        name = safe_basename(str(f.get("name", "")))
        # 支持 webkitRelativePath（拖入文件夹时保留相对目录）
        rel = str(f.get("rel", "") or "")
        if rel:
            rel = rel.replace("\\", "/").lstrip("/")
        try:
            raw = base64.b64decode(f.get("b64", ""))
        except Exception:
            continue
        if not name:
            continue
        subdir = os.path.dirname(rel) if rel else ""
        target_dir = os.path.join(workdir, subdir) if subdir else workdir
        os.makedirs(target_dir, exist_ok=True)
        target = os.path.join(target_dir, name)
        if os.path.exists(target):
            stem, ext = os.path.splitext(name)
            k = 2
            while os.path.exists(os.path.join(target_dir, f"{stem}({k}){ext}")):
                k += 1
            target = os.path.join(target_dir, f"{stem}({k}){ext}")
        with open(target, "wb") as g:
            g.write(raw)
        paths.append(target)
    return paths


# ----------------------------- CSV 清单表头兼容 -----------------------------
CSV_HEADER_MAP = {
    "序号": "row", "文件名": "name", "加密方式": "method", "密码": "password",
    "原始完整路径": "path", "本机明文路径": "plain_path", "本机密文路径": "enc_path",
    "大小(字节)": "size", "大小（字节）": "size", "加密时间": "time",
}
METHOD_CN_REV = {
    "表格原生密码": "office", "表格密码": "office", "原生打开密码": "office", "pdf原生": "office",
    "原地加密": "inplace", "加密ZIP": "zip", "密码ZIP": "zip", "AES-256密码ZIP": "zip",
    "旧格式": "enc", "旧格式.enc": "enc", "office": "office", "inplace": "inplace",
    "zip": "zip", "enc": "enc",
}


def normalize_csv_rows(text):
    """把中文表头 CSV 归一化为英文键 dict 列表。"""
    import csv, io
    reader = csv.DictReader(io.StringIO(text))
    out = []
    for raw in reader:
        item = {}
        for k, v in raw.items():
            if k is None:
                continue
            key = CSV_HEADER_MAP.get(str(k).strip(), str(k).strip())
            item[key] = v
        # 中文加密方式 → 英文
        m = str(item.get("method", "")).strip().lower()
        item["method"] = METHOD_CN_REV.get(m, m)
        out.append(item)
    return out


# ----------------------------- HTTP 处理 -----------------------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, content_type="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        touch_ping()
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            return self._serve_file(os.path.join(WEB_DIR, "index.html"), "text/html; charset=utf-8")
        elif path == "/style.css":
            return self._serve_file(os.path.join(WEB_DIR, "style.css"), "text/css; charset=utf-8")
        elif path == "/app.js":
            return self._serve_file(os.path.join(WEB_DIR, "app.js"), "application/javascript; charset=utf-8")
        elif path == "/api/progress":
            qs = parse_qs(parsed.query)
            after = int(qs.get("after", ["0"])[0] or 0)
            with TASK_LOCK:
                snapshot = {k: v for k, v in TASK.items() if k != "logs"}
                logs = [l for l in TASK["logs"] if l.get("seq", 0) > after]
            snapshot["logs"] = logs
            snapshot["log_seq"] = LOG_SEQ
            return self._send(200, snapshot)
        elif path == "/api/ping":
            return self._send(200, {"ok": True, "version": "2.8.4"})
        else:
            return self._send(404, {"ok": False, "error": "Not found"})

    def _serve_file(self, file_path, content_type):
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
        except Exception as e:
            self._send(500, {"ok": False, "error": str(e)})

    def do_POST(self):
        touch_ping()
        path = urlparse(self.path).path
        try:
            if path == "/api/parse":
                return self.api_parse()
            elif path == "/api/run":
                return self.api_run()
            elif path == "/api/stop":
                with TASK_LOCK:
                    TASK["stop_requested"] = True
                return self._send(200, {"ok": True})
            elif path == "/api/import_keylist":
                return self.api_import_keylist()
            elif path == "/api/export_keylist":
                return self.api_export_keylist()
            elif path == "/api/pick_folder":
                return self.api_pick_folder()
            elif path == "/api/scan_folder":
                return self.api_scan_folder()
            elif path == "/api/pick_files":
                return self.api_pick_files()
            elif path == "/api/drop_files":
                return self.api_drop_files()
            elif path == "/api/detect_files":
                return self.api_detect_files()
            elif path == "/api/bye":
                return self.api_bye()
            else:
                return self._send(404, {"ok": False, "error": "Not found"})
        except Exception as e:
            return self._send(200, {"ok": False, "error": str(e)})

    def api_parse(self):
        data = self._json_body()
        file_path = data.get("file_path", "")
        b64 = data.get("file_b64", "")
        tmp = None
        if b64:
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".xlsx")
            tmp.write(base64.b64decode(b64)); tmp.close()
            file_path = tmp.name
        try:
            if not file_path or not os.path.exists(file_path):
                raise ValueError("表格文件不存在，请重新选择")
            auto_header = bool(data.get("auto_header", True))
            path_col = int(data.get("path_col", 9))
            name_col = int(data.get("name_col", 10))
            rows, col_info = parse_excel(
                file_path, path_col, name_col,
                int(data.get("sheet_index", 0)), int(data.get("header_row", 1)),
                auto_header=auto_header)
            convert_slash = bool(data.get("convert_slash", sys.platform != "win32"))
            old_prefix = data.get("old_prefix", "") or ""
            new_prefix = data.get("new_prefix", "") or ""
            root_dir = data.get("root_dir", "") or ""
            suffix = data.get("suffix", ".zip") or ""
            for r in rows:
                if root_dir:
                    actual = os.path.join(root_dir, safe_basename(r["full"]))
                else:
                    actual = apply_path_mapping(r["full"], old_prefix, new_prefix, convert_slash)
                method = crypto_core.file_kind(r["name"] or actual)
                r["method"] = method
                r["display"] = r["name"]
                r["actual"] = actual
                if method in ("office", "inplace"):
                    exists = os.path.exists(actual)
                    protected = exists and crypto_core.is_protected(actual, method)
                    r["plain_exists"] = exists and not protected
                    r["enc_exists"] = protected
                else:
                    r["plain_exists"] = os.path.exists(actual)
                    packed = actual + suffix
                    r["enc_exists"] = (os.path.exists(packed) and crypto_core.is_zip_encrypted(packed)) \
                        or crypto_core.is_encrypted(actual)
            return self._send(200, {"ok": True, "rows": rows, "count": len(rows),
                                    "col_info": col_info})
        finally:
            if tmp and os.path.exists(tmp.name):
                try:
                    os.remove(tmp.name)
                except Exception:
                    pass

    def api_run(self):
        data = self._json_body()
        with TASK_LOCK:
            if TASK["running"]:
                return self._send(200, {"ok": False, "error": "已有任务正在运行"})
        password = data.get("password", "")
        files = data.get("files", [])
        if not files:
            return self._send(200, {"ok": False, "error": "没有待处理的文件"})

        mode = data.get("mode", "encrypt")
        pwd_mode = data.get("pwd_mode", "manual")
        if mode == "encrypt":
            all_have_pwd = all(bool(f.get("pwd")) for f in files)
            if not password and pwd_mode != "random" and not all_have_pwd:
                return self._send(200, {"ok": False, "error": "请输入密码，或为文件单独设置密码"})
        else:
            # 解密：统一密码 / 每文件单独密码，二选一
            any_pwd = bool(password) or any(bool(f.get("pwd")) for f in files)
            if not any_pwd:
                return self._send(200, {"ok": False, "error": "请输入统一密码，或为文件单独输入密码"})

        t = threading.Thread(target=run_task, kwargs=dict(
            files=files, mode=mode, password=password,
            suffix=data.get("suffix", ".zip") or "",
            auto_delete=bool(data.get("auto_delete", False)),
            root_dir=data.get("root_dir", "") or "",
            old_prefix=data.get("old_prefix", "") or "",
            new_prefix=data.get("new_prefix", "") or "",
            convert_slash=bool(data.get("convert_slash", sys.platform != "win32")),
            pwd_mode=pwd_mode, reset_keylist=bool(data.get("reset_keylist", True)),
        ), daemon=True)
        t.start()
        return self._send(200, {"ok": True})

    def api_import_keylist(self):
        data = self._json_body()
        text = (data.get("content", "") or "").lstrip("\ufeff")
        suffix = data.get("suffix", ".zip") or ""
        convert_slash = bool(data.get("convert_slash", False))
        old_prefix = data.get("old_prefix", "") or ""
        new_prefix = data.get("new_prefix", "") or ""
        root_dir = data.get("root_dir", "") or ""

        # 先试 JSON，失败按 CSV（兼容中文/英文表头）
        is_csv = False
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                raw_items = obj.get("items", [])
            elif isinstance(obj, list):
                raw_items = obj
            else:
                raise ValueError()
        except Exception:
            is_csv = True
            raw_items = normalize_csv_rows(text)

        items = []
        for idx, r in enumerate(raw_items, start=1):
            if not isinstance(r, dict):
                continue
            name = str(r.get("name") or "").strip()
            pwd = str(r.get("password") or r.get("pwd") or "").strip()
            if not name:
                continue
            plain_path = str(r.get("plain_path") or "").strip()
            enc_path = str(r.get("enc_path") or "").strip()
            raw_path = str(r.get("path") or r.get("full") or "").strip()
            method = str(r.get("method") or "").strip().lower()
            if method not in ("office", "inplace", "zip", "enc"):
                method = crypto_core.file_kind(name)

            if not plain_path and raw_path:
                if root_dir:
                    plain_path = os.path.join(root_dir, safe_basename(raw_path))
                else:
                    plain_path = apply_path_mapping(raw_path, old_prefix, new_prefix, convert_slash)
            if method in ("office", "inplace"):
                enc_path = plain_path
            elif not enc_path and plain_path:
                ext = suffix if method == "zip" else (".enc" if suffix == ".zip" else suffix)
                enc_path = plain_path + ext

            if method == "office":
                enc_exists = crypto_core.is_office_encrypted(plain_path)
            elif method == "inplace":
                enc_exists = crypto_core.is_inplace_encrypted(plain_path)
            else:
                enc_exists = bool(enc_path) and os.path.exists(enc_path)

            # 密码清单是加密后导出的，清单内文件默认都视为"已加密"（解密候选），
            # 不再依赖当前磁盘文件是否存在——换电脑后路径可能失效但仍需解密。
            enc_type_map = {"office": "office", "inplace": "inplace", "zip": "zip_aes", "enc": "inplace"}
            items.append({
                "row": r.get("row", idx), "name": name, "full": raw_path,
                "plain_path": plain_path, "enc_path": enc_path, "method": method,
                "pwd": pwd, "size": r.get("size", ""), "time": r.get("time", ""),
                "encrypted": True, "enc_type": enc_type_map.get(method, "office"),
                "note": "来自密码清单，按路径匹配密码解密",
                "enc_exists": enc_exists, "plain_exists": bool(plain_path) and os.path.exists(plain_path),
            })

        return self._send(200, {
            "ok": True, "rows": items, "count": len(items),
            "has_paths": any(x.get("enc_path") for x in items), "source": "csv" if is_csv else "json",
        })

    def api_export_keylist(self):
        with TASK_LOCK:
            items = list(TASK.get("keylist", []))
        fmt = self._json_body().get("format", "json")
        if not items:
            return self._send(200, {"ok": False, "error": "没有可导出的密码清单，请先执行加密"})
        method_cn = {"office": "原生打开密码", "inplace": "原地加密", "zip": "加密ZIP", "enc": "旧格式"}
        if fmt == "csv":
            import csv, io
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["序号", "文件名", "加密方式", "密码", "原始完整路径", "本机明文路径", "本机密文路径", "大小(字节)", "加密时间"])
            for it in items:
                w.writerow([it.get("row"), it.get("name"), method_cn.get(it.get("method"), it.get("method", "")),
                            it.get("password"), it.get("path"), it.get("plain_path"), it.get("enc_path"),
                            it.get("size"), it.get("time")])
            return self._send(200, {"ok": True, "format": "csv",
                                    "content": "\ufeff" + buf.getvalue(), "count": len(items)})
        payload = {
            "format": "benc-keylist-v4", "created": datetime.now().isoformat(timespec="seconds"),
            "encoding": "office=Office/PDF原生打开密码 / inplace=原地加密(打开即乱码,用本工具解密) / zip=AES-256密码ZIP / enc=旧AES-256-GCM",
            "count": len(items), "items": items,
        }
        return self._send(200, {"ok": True, "format": "json",
                                "content": json.dumps(payload, ensure_ascii=False, indent=2), "count": len(items)})

    def api_pick_folder(self):
        try:
            data = self._json_body()
        except Exception:
            data = {}
        recursive = bool(data.get("recursive", True))
        detect = bool(data.get("detect", False))
        try:
            folder = native_pick_folder()
            if not folder:
                return self._send(200, {"ok": False, "cancelled": True, "error": "已取消选择"})
            rows = scan_folder(folder, recursive, detect)
            return self._send(200, {"ok": True, "folder": folder, "rows": rows, "count": len(rows)})
        except Exception as e:
            return self._send(200, {"ok": False, "error": f"选择文件夹失败：{e}"})

    def api_scan_folder(self):
        data = self._json_body()
        folder = data.get("folder", "") or ""
        recursive = bool(data.get("recursive", True))
        detect = bool(data.get("detect", False))
        if not folder:
            return self._send(200, {"ok": False, "error": "请提供文件夹路径"})
        try:
            rows = scan_folder(folder, recursive, detect)
            return self._send(200, {"ok": True, "folder": folder, "rows": rows, "count": len(rows)})
        except Exception as e:
            return self._send(200, {"ok": False, "error": str(e)})

    def api_pick_files(self):
        detect = bool(self._json_body().get("detect", False))
        try:
            paths = native_pick_files()
            if not paths:
                return self._send(200, {"ok": False, "cancelled": True, "error": "已取消选择"})
            rows = rows_from_paths(paths, detect)
            return self._send(200, {"ok": True, "rows": rows, "count": len(rows)})
        except Exception as e:
            return self._send(200, {"ok": False, "error": f"选择文件失败：{e}"})

    def api_drop_files(self):
        data = self._json_body()
        files = data.get("files", [])
        if not files:
            return self._send(200, {"ok": False, "error": "没有收到文件"})
        workdir = data.get("workdir", "") or os.path.join(os.path.expanduser("~"), "批量加密_拖入文件")
        detect = bool(data.get("detect", False))
        try:
            paths = save_dropped(files, workdir)
        except Exception as e:
            return self._send(200, {"ok": False, "error": f"无法保存文件：{e}"})
        rows = rows_from_paths(paths, detect)
        return self._send(200, {"ok": True, "rows": rows, "count": len(rows), "workdir": workdir})

    def api_detect_files(self):
        """解密页：智能识别拖拽/选择的文件（支持文件夹 webkitRelativePath）。"""
        data = self._json_body()
        files = data.get("files", [])
        paths = data.get("paths", [])
        rows = []
        workdir = ""
        if files:
            workdir = data.get("workdir", "") or os.path.join(os.path.expanduser("~"), "批量解密_拖入文件")
            try:
                paths = save_dropped(files, workdir)
            except Exception as e:
                return self._send(200, {"ok": False, "error": f"保存文件失败：{e}"})
        if not paths:
            return self._send(200, {"ok": False, "error": "没有收到文件"})
        for idx, p in enumerate(paths, start=1):
            r = build_row(idx, p, detect=True)
            if r:
                rows.append(r)
        enc_count = sum(1 for r in rows if r.get("encrypted"))
        return self._send(200, {
            "ok": True, "rows": rows, "count": len(rows),
            "enc_count": enc_count, "workdir": workdir,
        })

    def api_bye(self):
        """浏览器关闭/刷新时通知后端（sendBeacon）。带宽限期，刷新不误杀。"""
        global CLOSING, BYE_AT
        with HB_LOCK:
            CLOSING = True
            BYE_AT = time.time()
        return self._send(200, {"ok": True})


# ----------------------------- 心跳看门狗 -----------------------------
def watchdog():
    """无心跳超时或收到关闭信号后，自动退出进程。"""
    global CLOSING
    while True:
        time.sleep(1)
        now = time.time()
        with HB_LOCK:
            closing, bye_at, last = CLOSING, BYE_AT, LAST_PING
            if closing and last > bye_at:
                # 关闭信号之后又有心跳（刷新场景）→ 取消关闭
                CLOSING = False
                closing = False
        should_exit = False
        if closing and (now - bye_at) >= BYE_GRACE:
            should_exit = True
        elif (not closing) and last > 0 and (now - last) > HEARTBEAT_TIMEOUT:
            should_exit = True
        if should_exit:
            print("浏览器已关闭，正在退出工具…")
            srv = SERVER_REF.get("server")
            try:
                if srv:
                    srv.shutdown()
            except Exception:
                pass
            os._exit(0)


def main():
    port = PORT
    server = None
    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
    server.daemon_threads = True
    SERVER_REF["server"] = server
    SERVER_REF["port"] = port

    url = f"http://127.0.0.1:{port}/"
    print("=" * 56)
    print("  批量加密 / 解密工具 已启动")
    print(f"  访问地址：{url}")
    print("  本工具完全离线运行，数据不会离开本机。")
    print("  关闭浏览器后工具将自动退出。")
    print("=" * 56)

    try:
        webbrowser.open(url)
    except Exception:
        pass

    threading.Thread(target=watchdog, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在退出...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
