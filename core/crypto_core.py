# -*- coding: utf-8 -*-
"""
加密核心模块（v2.1 修复版）
============================
1) office —— 原生"打开密码"：OOXML/PDF 用 msoffcrypto/pypdf；
   老式 XLS/XLT（BIFF8）用 RC4 CryptoAPI 128 位 FilePass，
   Excel/WPS 打开时弹出密码框（v2.1 新增，不再是原地乱码）。
2) inplace —— 旧版原地自包含加密（AES-256-GCM 原地覆盖），
   v2.3.0 起不再产生，仅兼容解密旧密文。
3) zip —— AES-256 密码压缩包，zip 内保留原始文件名；
   解密按 zip 内原始文件名还原，只去掉一层后缀，不叠加。
4) enc —— 旧版自包含 .enc（兼容历史清单）。
自包含格式与旧版一致：[魔数8B][版本1B][迭代4B][盐16B][Nonce12B][密文]
兼容 Python 3.8+。
"""
import hashlib
import io
import os
import re
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b'BENC1F1E'
VERSION = 1
ITERATIONS = 200000
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32

OFFICE_OOXML = {
    '.xlsx', '.xlsm', '.xltx', '.xltm', '.xlsb', '.xlam',
    '.docx', '.docm', '.dotx', '.dotm',
    '.pptx', '.pptm', '.potx', '.potm', '.ppam', '.sldx', '.sldm',
    '.vsdx', '.vsdm',
}
PDF_EXTS = {'.pdf'}
LEGACY_XLS = {'.xls', '.xlt'}
LEGACY_DOCS = {'.doc', '.ppt', '.wps', '.wpt', '.dps'}
ET_EXTS = {'.et', '.ett'}  # WPS 表格：BIFF8 变体，原生打开密码
CSV_EXTS = {'.csv', '.tsv'}
ZIP_CONTAINER_EXTS = {'.zip'}  # jar/war/ear 加密条目后 JVM 无法加载，改为打包密码 zip
INTEXT = {'.csv', '.tsv', '.txt'}
INPLACE_EXTS = LEGACY_DOCS | INTEXT
ARCHIVE_EXTS = {
    '.zip', '.gz', '.tgz', '.tar', '.bz2', '.tbz2', '.xz', '.txz',
    '.7z', '.rar', '.z', '.lz', '.lzma', '.cab', '.iso', '.jar', '.war',
}
# Excel 97-2003（.xls）打开密码最长 15 个字符
XLS_PASSWORD_MAX = 15


def ext_of(path):
    """取小写扩展名，容忍尾随空格/点（自查表里常见）。"""
    name = str(path or '').strip().rstrip('. ')
    return os.path.splitext(name)[1].lower()


def file_kind(path):
    ext = ext_of(path)
    if ext in OFFICE_OOXML or ext in PDF_EXTS:
        return 'office'
    # CSV/TSV 使用 AES ZIP；旧版 XLS/XLT 转为带 Office 打开密码的 XLSX。
    if ext in CSV_EXTS or ext in ET_EXTS:
        return 'zip'
    if ext in LEGACY_XLS:
        return 'office'
    if ext in LEGACY_DOCS and (_sniff_kind(path) == 'zip'
                               or is_office_encrypted(path)):
        # docx/pptx 内容改名的 .doc/.ppt：OOXML 原生打开密码
        return 'office'
    # 其余一切无原生密码的格式（doc/ppt/wps/txt/rtf/odt/图片/7z/rar
    # 等）统一打包为 AES 密码 ZIP：仅凭密码用压缩软件即可打开，
    # 不再产生只能用本工具解密的原地乱码。
    return 'zip'


def method_label(method):
    return {
        'office': '原生打开密码',
        'inplace': '原地加密（旧版）',
        'zip': '加密ZIP',
        'csv': '旧版CSV转XLSX密码',
        'enc': '旧格式',
    }.get(method, method or '')


def is_pdf(path):
    return ext_of(path) in PDF_EXTS


def is_legacy_xls(path):
    return ext_of(path) in LEGACY_XLS


def _atomic_write(path, data):
    tmp = path + '.benc_tmp'
    try:
        with open(tmp, 'wb') as g:
            g.write(data)
            g.flush()
            try:
                os.fsync(g.fileno())
            except Exception:
                pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return len(data)


def _write_with_backup(path, data, verify):
    """写盘前留备份，写后校验；校验失败恢复备份，成功删除备份。"""
    import shutil
    backup = path + '.benc_backup'
    had = os.path.exists(path)
    if had:
        shutil.copy2(path, backup)
    try:
        size = _atomic_write(path, data)
        if verify is not None and not verify(path):
            raise IOError('写盘后校验失败，已恢复原文件')
    except Exception:
        if had and os.path.exists(backup):
            os.replace(backup, path)
        raise
    if os.path.exists(backup):
        try:
            os.remove(backup)
        except Exception:
            pass
    return size

def is_office_encrypted(path):
    if not path or not os.path.exists(path):
        return False
    if is_pdf(path):
        return _is_pdf_encrypted(path)
    if is_legacy_xls(path) or ext_of(path) in ET_EXTS:
        if _xls_has_filepass(path):
            return True
        # xlsx 内容改名的伪 xls/et 加密后是 OOXML 加密容器
        # OOXML 变体 ET 加密后是 OLE 容器（EncryptedPackage 流）
        try:
            import msoffcrypto
            with open(path, 'rb') as f:
                return bool(msoffcrypto.OfficeFile(f).is_encrypted())
        except Exception:
            return False
    try:
        import msoffcrypto
        with open(path, 'rb') as f:
            return bool(msoffcrypto.OfficeFile(f).is_encrypted())
    except Exception:
        return False


def _is_pdf_encrypted(path):
    """稳健识别 PDF 打开密码；解析器异常时检查文件尾部的 trailer /Encrypt。"""
    try:
        from pypdf import PdfReader
        reader = PdfReader(path, strict=False)
        if reader.is_encrypted:
            return True
    except Exception:
        pass
    # PDF 的加密标记位于 trailer/xref stream 附近，通常在文件尾部。
    # 部分由第三方软件生成的 PDF 会触发 pypdf 解析异常，不能因此误报为明文。
    try:
        with open(path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 2 * 1024 * 1024))
            tail = f.read()
        return bool(re.search(rb'/Encrypt\\b', tail))
    except Exception:
        return False


def commit_file(path, data, verify=None):
    """统一写入机制：备份 -> 原子写 -> 校验 -> 失败恢复/成功删备份。"""
    return _write_with_backup(path, data, verify)


def safe_remove(path):
    try:
        if path and os.path.exists(path):
            os.remove(path)
            return True
    except Exception:
        return False
    return False

def available_output_path(path):
    """目标已存在时生成不覆盖原件的解密输出名。"""
    if not os.path.exists(path):
        return path
    stem, ext = os.path.splitext(path)
    candidate = stem + '_解密' + ext
    index = 2
    while os.path.exists(candidate):
        candidate = stem + '_解密%d' % index + ext
        index += 1
    return candidate


def encrypt_office_inplace(path, password, remove_source=True):
    if not password:
        raise ValueError('密码不能为空')
    if is_pdf(path):
        return _encrypt_pdf_inplace(path, password)
    if is_legacy_xls(path):
        kind = _sniff_kind(path)
        if kind == 'ole':
            return encrypt_legacy_xls_as_xlsx(path, password, remove_source)
        if kind == 'text':
            return encrypt_text_table_as_xlsx(path, password, remove_source)
        if kind == 'zip':
            import msoffcrypto
            with open(path, 'rb') as source:
                office = msoffcrypto.OfficeFile(source)
                if office.is_encrypted():
                    raise ValueError('文件已经是加密的 Office 文档')
                encrypted = io.BytesIO()
                office.encrypt(password, encrypted)
            out_path = os.path.splitext(path)[0] + '.xlsx'
            if os.path.exists(out_path):
                raise ValueError('同名 XLSX 已存在：%s' % os.path.basename(out_path))
            check = msoffcrypto.OfficeFile(io.BytesIO(encrypted.getvalue()))
            check.load_key(password=password)
            verified = io.BytesIO()
            check.decrypt(verified)
            import openpyxl
            openpyxl.load_workbook(io.BytesIO(verified.getvalue()), read_only=True).close()
            _atomic_write(out_path, encrypted.getvalue())
            if not is_office_encrypted(out_path):
                try:
                    os.remove(out_path)
                except OSError:
                    pass
                raise IOError('XLSX 加密校验失败，原件已保留')
            if remove_source:
                try:
                    os.remove(path)
                except OSError as exc:
                    try:
                        os.remove(out_path)
                    except OSError:
                        pass
                    raise IOError('无法移除原始 XLS，已撤销加密输出：%s' % exc)
            return ('xlsx', out_path)
        raise ValueError('无法识别该 XLS 文件结构，未修改原文件')
    if ext_of(path) in ET_EXTS:
        kind = _sniff_kind(path)
        if kind == 'ole':
            return encrypt_xls_inplace(path, password)
        if kind == 'text':
            return encrypt_text_table_as_xlsx(path, password, remove_source)
    import msoffcrypto
    with open(path, 'rb') as f:
        office = msoffcrypto.OfficeFile(f)
        if office.is_encrypted():
            raise ValueError('文件已经是加密的 Office 文档')
        buf = io.BytesIO()
        office.encrypt(password, buf)
    return commit_file(path, buf.getvalue(), is_office_encrypted)


def decrypt_office_inplace(path, password, remove_source=True):
    if not password:
        raise ValueError('密码不能为空')
    if is_pdf(path):
        return _decrypt_pdf_inplace(path, password)
    if (is_legacy_xls(path) or ext_of(path) in ET_EXTS) \
            and _ole_has_stream(path, 'Workbook'):
        return decrypt_xls_inplace(path, password)
    # xlsx 内容改名的 .xls/.et 加密后是 OLE 加密容器，走 OOXML 解密
    import msoffcrypto
    with open(path, 'rb') as f:
        office = msoffcrypto.OfficeFile(f)
        office.load_key(password=password)
        buf = io.BytesIO()
        office.decrypt(buf)
    # 由 CSV 转出的 xlsx（带来源标记）：解密后还原为 csv/tsv 格式，
    # 不停留在 xlsx。普通 xlsx 与 ET 等原生格式保持原格式不变。
    if ext_of(path) in ('.xlsx', '.xlsm'):
        xls_ext = _xls_origin_marker(buf.getvalue())
        if xls_ext:
            out_path = os.path.splitext(path)[0] + '.' + xls_ext
            out_path = available_output_path(out_path)
            _xlsx_bytes_to_html_xls(buf.getvalue(), out_path)
            if remove_source:
                os.remove(path)
            return ('xls', out_path)
        marker = _csv_origin_marker(buf.getvalue())
        if marker:
            delimiter, orig_ext, meta = marker
            csv_path = os.path.splitext(path)[0] + '.' + orig_ext
            csv_path = available_output_path(csv_path)
            _xlsx_bytes_to_csv(buf.getvalue(), csv_path, delimiter, meta)
            if remove_source:
                os.remove(path)
            return ('csv', csv_path)
    return _atomic_write(path, buf.getvalue())


def _encrypt_pdf_inplace(path, password):
    from pypdf import PdfReader, PdfWriter
    reader = PdfReader(path)
    if reader.is_encrypted:
        raise ValueError('PDF 已经加密')
    writer = PdfWriter(clone_from=reader)
    writer.encrypt(user_password=password, owner_password=password,
                   algorithm='AES-256')
    buf = io.BytesIO()
    writer.write(buf)
    # 写入前后均验证：防止生成了 PDF 却没有正确写入加密字典。
    encrypted = buf.getvalue()
    check = PdfReader(io.BytesIO(encrypted), strict=False)
    if not check.is_encrypted:
        raise IOError('PDF 加密结果校验失败，原文件未修改')
    check.decrypt(password)
    return commit_file(path, encrypted, _is_pdf_encrypted)


def _decrypt_pdf_inplace(path, password):
    from pypdf import PdfReader, PdfWriter
    reader = PdfReader(path)
    if not reader.is_encrypted:
        raise ValueError('PDF 未加密')
    if reader.decrypt(password) == 0:
        raise ValueError('PDF 密码错误')
    writer = PdfWriter(clone_from=reader)
    buf = io.BytesIO()
    writer.write(buf)
    return _atomic_write(path, buf.getvalue())


# ---------------------------------------------------------------------------
# XLS（BIFF8）原生打开密码：RC4 CryptoAPI 128 位
# 依据 MS-XLS FilePass + MS-OFFCRYPTO。加密范围：Workbook 流中除
# BOF/FilePass/UsrExcl/FileLock/InterfaceHdr/RRDInfo/RRDHead 的记录体、
# 以及 BoundSheet8 前 4 字节（lbPlyPos）外，其余记录体按 1024 字节
# 分块、每块以块号重新派生 RC4 密钥；记录头不加密；密钥流与绝对偏移对齐。
# ---------------------------------------------------------------------------
_BOF = 0x0809
_FILEPASS = 0x002F
_BOUNDSHEET8 = 0x0085
_EXTSST = 0x00FF
_EOF = 0x000A


def _xls_plain_record_ids():
    # BOF=2057 FilePass=47 UsrExcl=404 FileLock=405 InterfaceHdr=225
    # RRDInfo=406 RRDHead=312
    return {2057, 47, 404, 405, 225, 406, 312}


def _rc4(key, data):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
        except Exception:
            from cryptography.hazmat.primitives.ciphers.algorithms import ARC4
        enc = Cipher(ARC4(key), mode=None).encryptor()
        return enc.update(data) + enc.finalize()
    except Exception:
        s = list(range(256))
        j = 0
        kb = list(key)
        for i in range(256):
            j = (j + s[i] + kb[i % len(kb)]) & 0xFF
            s[i], s[j] = s[j], s[i]
        out = bytearray(len(data))
        i = j = 0
        for n, byte in enumerate(data):
            i = (i + 1) & 0xFF
            j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
            out[n] = byte ^ s[(s[i] + s[j]) & 0xFF]
        return bytes(out)


def _rc4_cryptoapi_key(password, salt, key_bits, block):
    h0 = hashlib.sha1(salt + password.encode('utf-16le')).digest()
    hfinal = hashlib.sha1(h0 + struct.pack('<I', block)).digest()
    if key_bits == 40:
        return hfinal[:5] + b'\x00' * 11
    return hfinal[:key_bits // 8]


def _xls_records(stream):
    recs = []
    pos = 0
    n = len(stream)
    while pos + 4 <= n:
        rec_id, size = struct.unpack_from('<HH', stream, pos)
        if pos + 4 + size > n:
            break
        recs.append((pos, rec_id, size, pos + 4))
        pos += 4 + size
    return recs


def _xls_stream_from_data(data):
    import olefile
    ole = olefile.OleFileIO(io.BytesIO(data))
    try:
        for name in ('Workbook', 'Book'):
            if ole.exists(name):
                return ole.openstream(name).read(), name
    finally:
        ole.close()
    raise ValueError('不是有效的 XLS 文件（找不到 Workbook 流）')


def _xls_workbook_stream(path):
    with open(path, 'rb') as f:
        data = f.read()
    stream, name = _xls_stream_from_data(data)
    return data, stream, name


def _xls_has_filepass(path):
    try:
        _data, stream, _name = _xls_workbook_stream(path)
    except Exception:
        return False
    for _pos, rec_id, _size, _poff in _xls_records(stream):
        if rec_id == _FILEPASS:
            return True
        if rec_id == _EOF:
            return False
    return False


def _data_has_filepass(data):
    try:
        import olefile
        ole = olefile.OleFileIO(io.BytesIO(data))
        try:
            stream = None
            for name in ('Workbook', 'Book'):
                if ole.exists(name):
                    stream = ole.openstream(name).read()
                    break
        finally:
            ole.close()
        if stream is None:
            return False
    except Exception:
        return False
    for _pos, rec_id, _size, _poff in _xls_records(stream):
        if rec_id == _FILEPASS:
            return True
        if rec_id == _EOF:
            return False
    return False


def _make_filepass_record(password, salt):
    key_bits = 128
    verifier = os.urandom(16)
    verifier_hash = hashlib.sha1(verifier).digest()
    key0 = _rc4_cryptoapi_key(password, salt, key_bits, 0)
    enc_verifier = _rc4(key0, verifier + verifier_hash)
    csp = 'Microsoft Enhanced Cryptographic Provider v1.0'.encode('utf-16le')
    csp += b'\x00\x00'
    header = struct.pack(
        '<IIIIIIII', 0x04, 0, 0x00006801, 0x00008004, key_bits, 1, 0, 0) + csp
    payload = struct.pack('<HHH', 0x0001, 0x0004, 0x0002)
    payload += struct.pack('<I', 0x04)
    payload += struct.pack('<I', len(header))
    payload += header
    payload += struct.pack('<I', 16)
    payload += salt
    payload += enc_verifier[:16]
    payload += struct.pack('<I', 20)
    payload += enc_verifier[16:]
    return struct.pack('<HH', _FILEPASS, len(payload)) + payload


def _xor_rc4_blocks(buf, start, end, password, salt):
    pos = start
    while pos < end:
        block = pos // 1024
        block_end = min(end, (block + 1) * 1024)
        key = _rc4_cryptoapi_key(password, salt, 128, block)
        keystream = _rc4(key, b'\x00' * 1024)
        base = pos - block * 1024
        for i in range(pos, block_end):
            buf[i] ^= keystream[base + (i - pos)]
        pos = block_end


def encrypt_xls_inplace(path, password):
    """给 .xls/.xlt 加原生打开密码，Excel/WPS 打开时弹出密码框。"""
    if not password:
        raise ValueError('密码不能为空')
    if len(password) > XLS_PASSWORD_MAX:
        raise ValueError(
            'XLS/ET 打开密码最长 %d 个字符，当前 %d 个；'
            '请缩短密码后重试（随机密码模式已自动生成 %d 位）'
            % (XLS_PASSWORD_MAX, len(password), XLS_PASSWORD_MAX))
    data, stream, stream_name = _xls_workbook_stream(path)
    recs = _xls_records(stream)
    if not recs or recs[0][1] != _BOF:
        raise ValueError('不是有效的 XLS 文件（Workbook 流缺少 BOF）')
    for _pos, rec_id, _size, _poff in recs:
        if rec_id == _FILEPASS:
            raise ValueError('XLS 文件已经设置了打开密码')
        if rec_id == _EOF:
            break
    # 去掉流尾零填充（如 xlwt 补齐），使流恰好结束于最后一个 EOF 记录
    logical_end = None
    for pos, rec_id, size, poff in recs:
        if rec_id == _EOF:
            logical_end = pos + 4 + size
    if logical_end and set(stream[logical_end:]) <= {0}:
        stream = stream[:logical_end]
        recs = _xls_records(stream)
    salt = os.urandom(16)
    filepass = _make_filepass_record(password, salt)
    insert_at = recs[0][0] + 4 + recs[0][2]
    shift = len(filepass)
    plain = bytearray(stream[:insert_at] + filepass + stream[insert_at:])
    # 修正 Globals 内的绝对偏移：BoundSheet8.lbPlyPos、ExtSST 字符串偏移
    for pos, rec_id, size, poff in _xls_records(bytes(plain)):
        if rec_id == _EOF:
            break
        if rec_id == _BOUNDSHEET8 and size >= 4:
            val = struct.unpack_from('<I', plain, poff)[0]
            if val >= insert_at:
                struct.pack_into('<I', plain, poff, val + shift)
        elif rec_id == _EXTSST and size >= 2:
            dsst = struct.unpack_from('<H', plain, poff)[0]
            for i in range(dsst):
                off = poff + 2 + i * 8
                if off + 4 > poff + size:
                    break
                val = struct.unpack_from('<I', plain, off)[0]
                if val >= insert_at:
                    struct.pack_into('<I', plain, off, val + shift)
    encrypted = bytearray(plain)
    plain_ids = _xls_plain_record_ids()
    for pos, rec_id, size, poff in _xls_records(bytes(plain)):
        if rec_id in plain_ids:
            continue
        start = poff + 4 if rec_id == _BOUNDSHEET8 else poff
        end = poff + size
        if end > start:
            _xor_rc4_blocks(encrypted, start, end, password, salt)
    new_data = _ole_replace_stream(data, stream_name, bytes(encrypted))
    # 写盘前在内存里完整解密比对，校验不过绝不覆盖原文件
    if not _data_has_filepass(new_data):
        raise IOError('XLS/ET 加密校验失败：未检测到 FilePass，原文件未改动')
    _back, back_stream = _decrypt_xls_bytes(new_data, password)
    if back_stream != stream:
        raise IOError('XLS/ET 加密校验失败：内存解密与原文不一致，'
                      '原文件未改动')
    return _write_with_backup(path, new_data, _xls_has_filepass)


def _rc4_standard_key(password, salt, block):
    h0 = hashlib.md5(password.encode('utf-16le')).digest()
    intermediate = (h0[:5] + salt) * 16
    h1 = hashlib.md5(intermediate).digest()
    hfinal = hashlib.md5(h1[:5] + struct.pack('<I', block)).digest()
    return hfinal[:16]


def _parse_filepass(payload):
    """解析 FilePass 记录体，返回 dict(type/salt/key_bits/verifier...）。"""
    if len(payload) < 2:
        raise ValueError('FilePass 记录损坏')
    enc_type = struct.unpack_from('<H', payload, 0)[0]
    if enc_type == 0:
        return {'type': 'xor'}
    if enc_type != 1 or len(payload) < 6:
        raise ValueError('不支持的 XLS 加密类型：%d' % enc_type)
    v_major, v_minor = struct.unpack_from('<HH', payload, 2)
    rest = payload[6:]
    if v_major == 1 and v_minor == 1:
        if len(rest) < 48:
            raise ValueError('FilePass 记录损坏')
        return {'type': 'rc4', 'salt': rest[:16],
                'enc_verifier': rest[16:32], 'enc_hash': rest[32:48]}
    if v_major in (2, 3, 4) and v_minor == 2:
        if len(rest) < 8:
            raise ValueError('FilePass 记录损坏')
        header_size = struct.unpack_from('<I', rest, 4)[0]
        header = rest[8:8 + header_size]
        if len(header) < 32:
            raise ValueError('FilePass 记录损坏')
        key_bits = struct.unpack_from('<I', header, 16)[0] or 40
        verifier = rest[8 + header_size:]
        if len(verifier) < 4 + 16 + 16 + 4 + 20:
            raise ValueError('FilePass 记录损坏')
        salt = verifier[4:20]
        return {'type': 'rc4_cryptoapi', 'salt': salt, 'key_bits': key_bits,
                'enc_verifier': verifier[20:36],
                'enc_hash': verifier[40:60]}
    raise ValueError('不支持的 XLS 加密版本：%d.%d' % (v_major, v_minor))


def decrypt_xls_inplace(path, password):
    """移除 XLS 打开密码（支持本工具/Excel/WPS 的 RC4 CryptoAPI 与标准 RC4）。"""
    with open(path, 'rb') as f:
        data = f.read()
    new_data, _stream = _decrypt_xls_bytes(data, password, path)
    return _write_with_backup(
        path, new_data, lambda p: not _xls_has_filepass(p))


def _decrypt_xls_bytes(data, password, path=None):
    stream, stream_name = _xls_stream_from_data(data)
    recs = _xls_records(stream)
    filepass = None
    for pos, rec_id, size, poff in recs:
        if rec_id == _FILEPASS:
            filepass = (pos, size, poff)
            break
        if rec_id == _EOF:
            break
    if filepass is None:
        raise ValueError('XLS 未加密')
    fp_pos, fp_size, fp_poff = filepass
    info = _parse_filepass(stream[fp_poff:fp_poff + fp_size])
    if info['type'] == 'xor':
        # XOR 混淆极少见，交给 msoffcrypto
        import msoffcrypto
        office = msoffcrypto.OfficeFile(io.BytesIO(data))
        office.load_key(password=password)
        buf = io.BytesIO()
        office.decrypt(buf)
        out_data = buf.getvalue()
        out_stream, _n = _xls_stream_from_data(out_data)
        return out_data, out_stream
    # 校验密码
    if info['type'] == 'rc4':
        key0 = _rc4_standard_key(password, info['salt'], 0)
        plain_verifier = _rc4(key0, info['enc_verifier'] + info['enc_hash'])
        ok = hashlib.md5(plain_verifier[:16]).digest() == plain_verifier[16:]
    else:
        key0 = _rc4_cryptoapi_key(password, info['salt'], info['key_bits'], 0)
        plain_verifier = _rc4(key0, info['enc_verifier'] + info['enc_hash'])
        ok = hashlib.sha1(plain_verifier[:16]).digest() == plain_verifier[16:36]
    if not ok:
        raise ValueError('XLS 密码错误')
    # 解密记录体（范围与加密相同，密钥流按绝对偏移对齐）
    plain = bytearray(stream)
    plain_ids = _xls_plain_record_ids()
    for pos, rec_id, size, poff in recs:
        if rec_id in plain_ids:
            continue
        start = poff + 4 if rec_id == _BOUNDSHEET8 else poff
        end = poff + size
        pos2 = start
        while pos2 < end:
            block = pos2 // 1024
            block_end = min(end, (block + 1) * 1024)
            if info['type'] == 'rc4':
                key = _rc4_standard_key(password, info['salt'], block)
            else:
                key = _rc4_cryptoapi_key(
                    password, info['salt'], info['key_bits'], block)
            keystream = _rc4(key, b'\x00' * 1024)
            base = pos2 - block * 1024
            for i in range(pos2, block_end):
                plain[i] ^= keystream[base + (i - pos2)]
            pos2 = block_end
    # 删除 FilePass 记录并修正绝对偏移，流尾零填充一并去掉
    shift = 4 + fp_size
    out = bytearray(plain[:fp_pos] + plain[fp_pos + shift:])
    for pos, rec_id, size, poff in _xls_records(bytes(out)):
        if rec_id == _EOF:
            break
        if rec_id == _BOUNDSHEET8 and size >= 4:
            val = struct.unpack_from('<I', out, poff)[0]
            if val >= fp_pos + shift:
                struct.pack_into('<I', out, poff, val - shift)
        elif rec_id == _EXTSST and size >= 2:
            dsst = struct.unpack_from('<H', out, poff)[0]
            for i in range(dsst):
                off = poff + 2 + i * 8
                if off + 4 > poff + size:
                    break
                val = struct.unpack_from('<I', out, off)[0]
                if val >= fp_pos + shift:
                    struct.pack_into('<I', out, off, val - shift)
    logical_end = None
    for pos, rec_id, size, poff in _xls_records(bytes(out)):
        if rec_id == _EOF:
            logical_end = pos + 4 + size
    if logical_end and set(out[logical_end:]) <= {0}:
        out = out[:logical_end]
    new_data = _ole_replace_stream(data, stream_name, bytes(out))
    if _data_has_filepass(new_data):
        raise IOError('XLS/ET 解密校验失败：仍检测到 FilePass，原文件未改动')
    return new_data, bytes(out)


# ---------------------------------------------------------------------------
# OLE 复合文件（CFB）重写：替换一条流并保留其余流/存储。
# olefile 只能同尺寸替换；插入 FilePass 后 Workbook 变长，必须重建容器。
# ---------------------------------------------------------------------------

def _ole_collect(data):
    import olefile
    ole = olefile.OleFileIO(io.BytesIO(data))
    try:
        entries = ole.direntries

        def build(entry_or_sid):
            # 不同 olefile 版本 kids 可能是 sid 整数或目录项对象
            if isinstance(entry_or_sid, int):
                e = entries[entry_or_sid]
            else:
                e = entry_or_sid
            node = {
                'name': e.name,
                'clsid': getattr(e, 'clsid', None),
                'children': [],
                'data': None,
                'is_storage': e.entry_type in (1, 5),
            }
            for kid in (e.kids or []):
                if kid is not None:
                    node['children'].append(build(kid))
            return node

        root = build(0)

        def fill(node, prefix):
            for child in node['children']:
                path = prefix + [child['name']]
                if child['is_storage']:
                    fill(child, path)
                else:
                    child['data'] = ole.openstream(path).read()
        fill(root, [])
        return root
    finally:
        ole.close()


def _ole_replace_stream(data, stream_name, new_stream):
    root = _ole_collect(data)
    found = []

    def walk(node):
        for child in node['children']:
            if not child['is_storage'] and child['name'] == stream_name:
                child['data'] = new_stream
                found.append(child)
            walk(child)
    walk(root)
    if not found:
        raise ValueError('找不到流：' + stream_name)
    return _cfb_build(root)


def _cfb_build(root):
    """把目录树写成 CFB v3（512 字节扇区，64 字节迷你扇区）。"""
    SECTOR = 512
    MINI = 64
    CUTOFF = 4096
    ENDOFCHAIN = 0xFFFFFFFE
    FREESECT = 0xFFFFFFFF
    FATSECT = 0xFFFFFFFD
    DIFSECT = 0xFFFFFFFC
    NOSTREAM = 0xFFFFFFFF

    nodes = []

    def add(node):
        node['_id'] = len(nodes)
        nodes.append(node)
        for c in node['children']:
            add(c)
    add(root)

    def sort_key(node):
        return (len(node['name']), node['name'].upper())

    def build_tree(children):
        if not children:
            return NOSTREAM
        children = sorted(children, key=sort_key)
        mid = len(children) // 2
        node = children[mid]
        node['_left'] = build_tree(children[:mid])
        node['_right'] = build_tree(children[mid + 1:])
        return node['_id']

    # 先初始化，再建目录树；顺序反了会把父级建好的左右指针清掉，
    # 多流文件（如真实 ET 的 Workbook+SummaryInformation+ETExtData）
    # 重建后 olefile/WPS 就找不到 Workbook 流。
    for node in nodes:
        node['_left'] = NOSTREAM
        node['_right'] = NOSTREAM
        node['_child'] = NOSTREAM
        node['_start'] = ENDOFCHAIN
        node['_size'] = 0
    for node in nodes:
        if node['children']:
            node['_child'] = build_tree(node['children'])

    ministream = bytearray()
    minifat = []
    for node in nodes[1:]:
        if node['is_storage']:
            continue
        payload = node['data'] or b''
        node['_size'] = len(payload)
        if 0 < len(payload) < CUTOFF:
            start_mini = len(minifat)
            node['_start'] = start_mini
            padded = payload + b'\x00' * ((-len(payload)) % MINI)
            ministream += padded
            count = len(padded) // MINI
            for i in range(count):
                minifat.append(start_mini + i + 1 if i < count - 1 else ENDOFCHAIN)
    root['_size'] = len(ministream)

    sectors = []
    fat = {}

    def alloc_chain(payload):
        if not payload:
            return ENDOFCHAIN, []
        padded = payload + b'\x00' * ((-len(payload)) % SECTOR)
        first = len(sectors)
        ids = []
        for i in range(0, len(padded), SECTOR):
            sectors.append(bytearray(padded[i:i + SECTOR]))
            ids.append(first + len(ids))
        for i, sid in enumerate(ids):
            fat[sid] = ids[i + 1] if i < len(ids) - 1 else ENDOFCHAIN
        return first, ids

    for node in nodes[1:]:
        if node['is_storage']:
            continue
        payload = node['data'] or b''
        if len(payload) >= CUTOFF:
            node['_start'], _ids = alloc_chain(payload)
    if ministream:
        root['_start'], _ids = alloc_chain(bytes(ministream))
    minifat_payload = b''.join(struct.pack('<I', x) for x in minifat)
    if minifat_payload:
        minifat_first, minifat_ids = alloc_chain(minifat_payload)
        num_minifat = len(minifat_ids)
    else:
        minifat_first, num_minifat = ENDOFCHAIN, 0
    dir_count = (len(nodes) * 128 + SECTOR - 1) // SECTOR
    dir_first = len(sectors)
    dir_ids = []
    for _ in range(dir_count):
        sectors.append(bytearray(SECTOR))
        dir_ids.append(len(sectors) - 1)
    for i, sid in enumerate(dir_ids):
        fat[sid] = dir_ids[i + 1] if i < len(dir_ids) - 1 else ENDOFCHAIN

    num_fat = 1
    num_difat = 0
    while True:
        total = len(sectors) + num_fat
        num_difat = 0
        if num_fat > 109:
            num_difat = (num_fat - 109 + 126) // 127
            total += num_difat
        need_fat = (total + 127) // 128
        if need_fat == num_fat:
            break
        num_fat = need_fat
    fat_ids = []
    for _ in range(num_fat):
        sectors.append(bytearray(SECTOR))
        fat_ids.append(len(sectors) - 1)
        fat[fat_ids[-1]] = FATSECT
    difat_ids = []
    for _ in range(num_difat):
        sectors.append(bytearray(SECTOR))
        difat_ids.append(len(sectors) - 1)
        fat[difat_ids[-1]] = DIFSECT

    fat_entries = [fat.get(i, FREESECT) for i in range(len(sectors))]
    fat_entries += [FREESECT] * (num_fat * 128 - len(fat_entries))
    for idx, sid in enumerate(fat_ids):
        chunk = fat_entries[idx * 128:(idx + 1) * 128]
        sectors[sid][:] = b''.join(struct.pack('<I', x) for x in chunk)
    header_difat = fat_ids[:109]
    header_difat += [FREESECT] * (109 - len(header_difat))
    rest = fat_ids[109:]
    for idx, sid in enumerate(difat_ids):
        chunk = rest[idx * 127:(idx + 1) * 127]
        chunk = chunk + [FREESECT] * (127 - len(chunk))
        nxt = difat_ids[idx + 1] if idx + 1 < len(difat_ids) else ENDOFCHAIN
        sectors[sid][:] = b''.join(struct.pack('<I', x) for x in chunk + [nxt])

    dir_bytes = bytearray()
    for node in nodes:
        name_utf16 = node['name'].encode('utf-16le') + b'\x00\x00'
        if len(name_utf16) > 64:
            raise ValueError('OLE 流名过长：' + node['name'])
        entry = bytearray(128)
        entry[:len(name_utf16)] = name_utf16
        struct.pack_into('<H', entry, 64, len(name_utf16))
        entry[66] = 5 if node is root else (1 if node['is_storage'] else 2)
        entry[67] = 1
        struct.pack_into('<I', entry, 68, node['_left'])
        struct.pack_into('<I', entry, 72, node['_right'])
        struct.pack_into('<I', entry, 76, node['_child'])
        clsid = node.get('clsid')
        if isinstance(clsid, str) and clsid.strip('{}-0'):
            try:
                import uuid as _uuid
                entry[80:96] = _uuid.UUID(clsid).bytes_le
            except Exception:
                pass
        elif isinstance(clsid, (bytes, bytearray)):
            entry[80:96] = (bytes(clsid) + b'\x00' * 16)[:16]
        struct.pack_into('<I', entry, 116, node['_start'])
        struct.pack_into('<Q', entry, 120, node['_size'])
        dir_bytes += entry
    dir_bytes += b'\x00' * ((-len(dir_bytes)) % SECTOR)
    for i, sid in enumerate(dir_ids):
        sectors[sid][:] = dir_bytes[i * SECTOR:(i + 1) * SECTOR]

    header = bytearray(SECTOR)
    header[:8] = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
    struct.pack_into('<H', header, 24, 0x003E)
    struct.pack_into('<H', header, 26, 0x0003)
    struct.pack_into('<H', header, 28, 0xFFFE)
    struct.pack_into('<H', header, 30, 9)
    struct.pack_into('<H', header, 32, 6)
    struct.pack_into('<I', header, 40, 0)
    struct.pack_into('<I', header, 44, num_fat)
    struct.pack_into('<I', header, 48, dir_first)
    struct.pack_into('<I', header, 56, CUTOFF)
    struct.pack_into('<I', header, 60, minifat_first)
    struct.pack_into('<I', header, 64, num_minifat)
    struct.pack_into('<I', header, 68, difat_ids[0] if difat_ids else ENDOFCHAIN)
    struct.pack_into('<I', header, 72, len(difat_ids))
    for i, sid in enumerate(header_difat):
        struct.pack_into('<I', header, 76 + i * 4, sid)
    return bytes(header) + b''.join(bytes(s) for s in sectors)


# ---------------------------------------------------------------------------
# AES-256 密码 ZIP
# ---------------------------------------------------------------------------

def is_zip_encrypted(path):
    if not path or not os.path.exists(path):
        return False
    try:
        import zipfile
        if not zipfile.is_zipfile(path):
            return False
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.flag_bits & 0x1:
                    return True
        return False
    except Exception:
        return False


def zip_inner_names(path):
    try:
        import zipfile
        with zipfile.ZipFile(path) as z:
            return [n for n in z.namelist() if not n.endswith('/')]
    except Exception:
        return []


def _zip_entry_name(info):
    """非 UTF-8 标记的条目名 zipfile 按 cp437 解码，中文 Windows
    压缩包实为 GBK：还原原始字节后按 GB18030 解码。"""
    if info.flag_bits & 0x800:
        return info.filename
    try:
        raw = info.filename.encode('cp437')
    except Exception:
        return info.filename
    try:
        return raw.decode('gb18030')
    except Exception:
        return info.filename


def encrypt_zip(src_path, dst_path, password, cancel_check=None,
                progress_callback=None):
    if not password:
        raise ValueError('密码不能为空')
    import pyzipper
    import hashlib as _hashlib
    arcname = os.path.basename(src_path)
    tmp = dst_path + '.benc_tmp'
    digest = _hashlib.sha256()
    total_size = os.path.getsize(src_path)
    processed = 0
    with open(src_path, 'rb') as source:
        while True:
            _raise_if_cancelled(cancel_check)
            chunk = source.read(1024 * 256)
            if not chunk:
                break
            digest.update(chunk)
            processed += len(chunk)
            if progress_callback is not None:
                progress_callback(processed, total_size)
    expected_digest = digest.digest()
    try:
        with pyzipper.AESZipFile(
                tmp, 'w', compression=pyzipper.ZIP_DEFLATED,
                encryption=pyzipper.WZ_AES) as z:
            z.setpassword(password.encode('utf-8'))
            processed = 0
            with open(src_path, 'rb') as source, z.open(arcname, 'w') as encrypted_dest:
                while True:
                    _raise_if_cancelled(cancel_check)
                    chunk = source.read(1024 * 256)
                    if not chunk:
                        break
                    encrypted_dest.write(chunk)
                    processed += len(chunk)
                    if progress_callback is not None:
                        progress_callback(processed, total_size)
        _raise_if_cancelled(cancel_check)
        # 删除明文源文件前，实际用密码读回 ZIP 条目并逐字节校验。
        check_hash = _hashlib.sha256()
        with pyzipper.AESZipFile(tmp, 'r') as check:
            check.setpassword(password.encode('utf-8'))
            names = [n for n in check.namelist() if not n.endswith('/')]
            if names != [arcname]:
                raise IOError('密码 ZIP 校验失败：内部文件名不一致')
            with check.open(arcname, 'r') as encrypted_source:
                while True:
                    _raise_if_cancelled(cancel_check)
                    chunk = encrypted_source.read(1024 * 256)
                    if not chunk:
                        break
                    check_hash.update(chunk)
        _raise_if_cancelled(cancel_check)
        if check_hash.digest() != expected_digest:
            raise IOError('密码 ZIP 校验失败：解密后的内容与原文件不一致')
        os.replace(tmp, dst_path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    if not is_zip_encrypted(dst_path):
        raise IOError('密码 ZIP 生成后校验失败：未检测到加密标记')
    return os.path.getsize(src_path)


def decrypt_zip(src_path, out_path, password, cancel_check=None,
                progress_callback=None):
    import shutil
    import pyzipper
    parent = os.path.dirname(out_path)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    tmp = out_path + '.benc_tmp'
    try:
        with pyzipper.AESZipFile(src_path) as z:
            z.setpassword(password.encode('utf-8'))
            names = [n for n in z.namelist() if not n.endswith('/')]
            if not names:
                raise ValueError('压缩包内没有文件')
            total_size = max(0, int(z.getinfo(names[0]).file_size))
            processed = 0
            with z.open(names[0]) as src, open(tmp, 'wb') as dst:
                while True:
                    _raise_if_cancelled(cancel_check)
                    chunk = src.read(1024 * 256)
                    if not chunk:
                        break
                    dst.write(chunk)
                    processed += len(chunk)
                    if progress_callback is not None:
                        progress_callback(processed, total_size)
        _raise_if_cancelled(cancel_check)
        os.replace(tmp, out_path)
    except RuntimeError as e:
        raise ValueError('密码错误或压缩包已损坏：%s' % e)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return os.path.getsize(out_path)


# ---------------------------------------------------------------------------
# 自包含 AES-256-GCM（inplace / enc，格式与旧版一致）
# ---------------------------------------------------------------------------

def derive_key(password, salt, iterations=ITERATIONS):
    if not password:
        raise ValueError('口令不能为空')
    return hashlib.pbkdf2_hmac(
        'sha256', password.encode('utf-8'), salt, iterations, KEY_SIZE)


def encrypt_bytes(plain, password):
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plain, None)
    header = MAGIC + bytes([VERSION]) + struct.pack('>I', ITERATIONS)
    return header + salt + nonce + ciphertext


def decrypt_bytes(blob, password):
    head_len = len(MAGIC) + 1 + 4 + SALT_SIZE + NONCE_SIZE
    if len(blob) < head_len or not blob.startswith(MAGIC):
        raise ValueError('不是本工具的加密文件（魔数不匹配）')
    if blob[len(MAGIC)] != VERSION:
        raise ValueError('不支持的加密格式版本：%d' % blob[len(MAGIC)])
    iterations = struct.unpack('>I', blob[9:13])[0]
    salt = blob[13:13 + SALT_SIZE]
    nonce = blob[13 + SALT_SIZE:head_len]
    key = derive_key(password, salt, iterations)
    try:
        return AESGCM(key).decrypt(nonce, blob[head_len:], None)
    except InvalidTag:
        raise ValueError('密码错误或文件已损坏')


def _derive_keys(password, salt, iterations=ITERATIONS):
    import hashlib as _h
    dk = _h.pbkdf2_hmac('sha256', password.encode('utf-8'), salt,
                        iterations, 64)
    return dk[:32], dk[32:]


def _raise_if_cancelled(cancel_check):
    if cancel_check is not None and cancel_check():
        raise InterruptedError('用户已请求停止当前文件处理')


def encrypt_file(src_path, dst_path, password, cancel_check=None,
                 progress_callback=None):
    """流式 AES-256-CTR + HMAC-SHA256（格式 v2），大文件不占内存。
    旧 v1（AES-GCM 整文件）仍可解密。"""
    import hashlib as _h
    import hmac as _hmac
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(16)
    enc_key, mac_key = _derive_keys(password, salt)
    header = MAGIC + bytes([2]) + struct.pack('>I', ITERATIONS) + salt + iv
    mac = _hmac.new(mac_key, header, _h.sha256)
    cipher = Cipher(algorithms.AES(enc_key), modes.CTR(iv))
    enc = cipher.encryptor()
    tmp = dst_path + '.benc_tmp'
    total = 0
    total_size = os.path.getsize(src_path)
    try:
        with open(src_path, 'rb') as fin, open(tmp, 'wb') as fout:
            fout.write(header)
            while True:
                _raise_if_cancelled(cancel_check)
                chunk = fin.read(1024 * 256)
                if not chunk:
                    break
                total += len(chunk)
                ct = enc.update(chunk)
                mac.update(ct)
                fout.write(ct)
                if progress_callback is not None:
                    progress_callback(total, total_size)
            tail = enc.finalize()
            if tail:
                mac.update(tail)
                fout.write(tail)
            fout.write(mac.digest())
        _raise_if_cancelled(cancel_check)
        os.replace(tmp, dst_path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return total


def decrypt_file(src_path, dst_path, password, cancel_check=None,
                 progress_callback=None):
    import hashlib as _h
    import hmac as _hmac
    with open(src_path, 'rb') as f:
        head = f.read(len(MAGIC) + 1)
    if len(head) < len(MAGIC) + 1 or not head.startswith(MAGIC):
        raise ValueError('不是本工具的加密文件（魔数不匹配）')
    version = head[len(MAGIC)]
    parent = os.path.dirname(dst_path)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    if version == 1:
        with open(src_path, 'rb') as f:
            blob = f.read()
        return _atomic_write(dst_path, decrypt_bytes(blob, password))
    if version != 2:
        raise ValueError('不支持的加密格式版本：%d' % version)
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    head_len = len(MAGIC) + 1 + 4 + SALT_SIZE + 16
    size = os.path.getsize(src_path)
    if size < head_len + 32:
        raise ValueError('加密文件已损坏')
    with open(src_path, 'rb') as f:
        header = f.read(head_len)
    iterations = struct.unpack('>I', header[9:13])[0]
    salt = header[13:13 + SALT_SIZE]
    iv = header[13 + SALT_SIZE:head_len]
    enc_key, mac_key = _derive_keys(password, salt, iterations)
    mac = _hmac.new(mac_key, header, _h.sha256)
    cipher = Cipher(algorithms.AES(enc_key), modes.CTR(iv))
    dec = cipher.decryptor()
    tmp = dst_path + '.benc_tmp'
    remaining = size - head_len - 32
    payload_size = remaining
    processed = 0
    try:
        with open(src_path, 'rb') as fin, open(tmp, 'wb') as fout:
            fin.seek(head_len)
            while remaining > 0:
                _raise_if_cancelled(cancel_check)
                chunk = fin.read(min(1024 * 256, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                processed += len(chunk)
                mac.update(chunk)
                fout.write(dec.update(chunk))
                if progress_callback is not None:
                    progress_callback(processed, payload_size)
            fout.write(dec.finalize())
            stored = fin.read(32)
        if not _hmac.compare_digest(mac.digest(), stored):
            raise ValueError('密码错误或文件已损坏')
        _raise_if_cancelled(cancel_check)
        os.replace(tmp, dst_path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return os.path.getsize(dst_path)


def is_encrypted(path):
    if not path or not os.path.exists(path):
        return False
    try:
        with open(path, 'rb') as f:
            return f.read(len(MAGIC)) == MAGIC
    except Exception:
        return False


def encrypt_inplace(path, password):
    """旧版原地加密，勿用于新加密；仅保留兼容。"""
    if not password:
        raise ValueError('密码不能为空')
    if is_encrypted(path):
        raise ValueError('文件已经是本工具加密的密文')
    with open(path, 'rb') as f:
        plain = f.read()
    size = _atomic_write(path, encrypt_bytes(plain, password))
    if not is_encrypted(path):
        raise IOError('原地加密后校验失败：未检测到密文魔数，文件可能被占用')
    return size


def decrypt_inplace(path, password):
    with open(path, 'rb') as f:
        blob = f.read()
    return _atomic_write(path, decrypt_bytes(blob, password))


def is_inplace_encrypted(path):
    return is_encrypted(path)


def detect_file(path):
    name = os.path.basename(path) if path else ''
    size = os.path.getsize(path) if path and os.path.exists(path) else 0
    ext = ext_of(path)
    result = {
        'path': path, 'name': name, 'size': size,
        'method': file_kind(path), 'encrypted': False,
        'enc_type': 'none', 'note': '',
    }
    if not path or not os.path.exists(path):
        result['note'] = '文件不存在'
        return result
    if is_encrypted(path):
        result.update(encrypted=True, enc_type='inplace', method='inplace',
                      note='旧版原地加密（AES-256-GCM），用本工具解密还原')
        return result
    if ext in PDF_EXTS and _is_pdf_encrypted(path):
        result.update(encrypted=True, enc_type='pdf', method='office',
                      note='PDF 原生打开密码，可用密码阅读器打开')
        return result
    if ext in LEGACY_XLS and is_office_encrypted(path):
        result.update(encrypted=True, enc_type='office', method='office',
                      note='XLS 原生打开密码，可用 Excel/WPS 打开')
        return result
    if ext in LEGACY_DOCS and is_office_encrypted(path):
        result.update(encrypted=True, enc_type='office', method='office',
                      note='原生打开密码，可用 Office/WPS 打开')
        return result
    if ext in ET_EXTS and is_office_encrypted(path):
        result.update(encrypted=True, enc_type='office', method='office',
                      note='ET 原生打开密码，可用 WPS 打开')
        return result
    if ext in OFFICE_OOXML and is_office_encrypted(path):
        result.update(encrypted=True, enc_type='office', method='office',
                      note='Office 原生打开密码，可用 Excel/Word/WPS 打开')
        return result
    # 密码 ZIP 不限扩展名（.pdf.zip / .enc 等都识别）
    if is_zip_encrypted(path):
        result.update(encrypted=True, enc_type='zip_aes', method='zip',
                      note='AES-256 密码压缩包')
        return result
    result['note'] = '未检测到加密（明文文件）'
    return result


def is_protected(path, method=None):
    # 与 detect_file 用同一套判定，避免扫描时显示明文、加密时却跳过
    #（如旧版原地加密的 .xls：无 FilePass，但有原地密文魔数）
    if not path or not os.path.exists(path):
        return False
    return bool(detect_file(path)['encrypted'])


# ---------------------------------------------------------------------------
# v2.2：压缩包原地加密 / CSV 转 XLSX 原生密码
# ---------------------------------------------------------------------------

def _is_zip_container(path):
    try:
        with open(path, 'rb') as f:
            return f.read(2) == b'PK'
    except Exception:
        return False


def _ole_has_stream(path, name):
    try:
        import olefile
        if not olefile.isOleFile(path):
            return False
        ole = olefile.OleFileIO(path)
        try:
            return ole.exists(name)
        finally:
            ole.close()
    except Exception:
        return False


def is_archive(path):
    return ext_of(path) in ARCHIVE_EXTS


def is_zip_container_ext(path):
    return ext_of(path) in ZIP_CONTAINER_EXTS


def _rewrite_zip(path, password, encrypt, cancel_check=None,
                 progress_callback=None):
    import shutil
    import zipfile
    import pyzipper
    src_cls = zipfile.ZipFile if encrypt else pyzipper.AESZipFile
    tmp = path + '.benc_tmp'
    count = 0
    try:
        with src_cls(path) as zin:
            if not encrypt:
                zin.setpassword(password.encode('utf-8'))
            comment = zin.comment
            if encrypt:
                zout = pyzipper.AESZipFile(
                    tmp, 'w', compression=pyzipper.ZIP_DEFLATED,
                    encryption=pyzipper.WZ_AES)
                zout.setpassword(password.encode('utf-8'))
                info_cls = pyzipper.AESZipFile.zipinfo_cls
            else:
                zout = zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED)
                info_cls = zipfile.ZipInfo
            with zout:
                zout.comment = comment
                infos = zin.infolist()
                total_size = sum(max(0, int(i.file_size)) for i in infos)
                processed = 0
                for info in infos:
                    _raise_if_cancelled(cancel_check)
                    name = _zip_entry_name(info)
                    zi = info_cls(name, info.date_time)
                    zi.external_attr = info.external_attr
                    zi.create_system = info.create_system
                    zi.compress_type = (zipfile.ZIP_STORED
                                        if name.endswith('/')
                                        else zipfile.ZIP_DEFLATED)
                    if name.endswith('/'):
                        zout.writestr(zi, b'')
                    else:
                        with zin.open(info) as src, \
                                zout.open(zi, 'w') as dst:
                            while True:
                                _raise_if_cancelled(cancel_check)
                                chunk = src.read(1024 * 256)
                                if not chunk:
                                    break
                                dst.write(chunk)
                                processed += len(chunk)
                                if progress_callback is not None:
                                    progress_callback(processed, total_size)
                    count += 1
        _raise_if_cancelled(cancel_check)
        os.replace(tmp, path)
    except RuntimeError as e:
        raise ValueError('密码错误或压缩包已损坏：%s' % e)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return count


def encrypt_zip_inplace(path, password, cancel_check=None,
                        progress_callback=None):
    """给 .zip 本身加 AES 密码：条目原样保留（GBK 条目名转 UTF-8
    标记，不再乱码），文件名不变，压缩软件打开弹密码框。"""
    if not password:
        raise ValueError('密码不能为空')
    if is_zip_encrypted(path):
        raise ValueError('压缩包已经设置了密码')
    count = _rewrite_zip(path, password, True, cancel_check,
                         progress_callback)
    if not is_zip_encrypted(path):
        raise IOError('ZIP 原地加密后校验失败：未检测到加密标记')
    return count


def decrypt_zip_inplace(path, password, cancel_check=None,
                        progress_callback=None):
    """去掉 .zip 本身的密码，条目、注释与文件名不变。"""
    if not password:
        raise ValueError('密码不能为空')
    count = _rewrite_zip(path, password, False, cancel_check,
                         progress_callback)
    if is_zip_encrypted(path):
        raise IOError('ZIP 解密后校验失败：仍检测到加密标记')
    return count

_ILLEGAL_CELL_RE = None


def _clean_cell(value):
    # Excel 工作表不允许的控制字符（如全量表里的 \x00-\x08 等）会让
    # openpyxl 抛 "cannot be used in worksheets"；写入前剔除，
    # 超长单元格截到 Excel 上限 32767 字符。
    global _ILLEGAL_CELL_RE
    if _ILLEGAL_CELL_RE is None:
        import re as _re
        _ILLEGAL_CELL_RE = _re.compile(
            '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
    text = _ILLEGAL_CELL_RE.sub('', str(value))
    return text[:32767]


_ESC_PREFIX = 'BENCESC:'
_OVERFLOW_SHEET = '_benc_overflow'


def _escape_cell(text):
    # Excel 不允许的控制字符与超长文本无法原样存入单元格：
    # 控制字符转义保存，解密时还原，避免静默丢数据。
    if _ILLEGAL_CELL_RE is None:
        _clean_cell('')
    if not _ILLEGAL_CELL_RE.search(text) \
            and not text.startswith(_ESC_PREFIX):
        return text
    out = []
    for ch in text:
        if _ILLEGAL_CELL_RE.match(ch):
            out.append('\\u%04x' % ord(ch))
        elif ch == '\\':
            out.append('\\\\')
        else:
            out.append(ch)
    return _ESC_PREFIX + ''.join(out)


def _unescape_cell(text):
    if not isinstance(text, str) or not text.startswith(_ESC_PREFIX):
        return text
    body = text[len(_ESC_PREFIX):]
    out = []
    i = 0
    while i < len(body):
        if body[i:i+2] == '\\\\':
            out.append('\\'); i += 2
        elif body[i:i+2] == '\\u' and i + 6 <= len(body):
            out.append(chr(int(body[i+2:i+6], 16))); i += 6
        else:
            out.append(body[i]); i += 1
    return ''.join(out)


def _write_sheet_rows(wb, ws, rows, sheet_idx=0):
    """按文本写入（含 = 开头不作公式、尾随空列保留）；
    超 32767 字符的单元格分片存入隐藏表，解密时拼回。"""
    overflow = []
    for r, row in enumerate(rows, 1):
        for c, value in enumerate(row, 1):
            text = _escape_cell(str(value))
            cell = ws.cell(row=r, column=c)
            if len(text) > 32767:
                cell.value = text[:32767]
                rest = text[32767:]
                idx = 0
                while rest:
                    overflow.append([sheet_idx, r, c, idx, rest[:32767]])
                    rest = rest[32767:]; idx += 1
            else:
                cell.value = text
            cell.data_type = 's'
            cell.number_format = '@'
    if overflow:
        if _OVERFLOW_SHEET in wb.sheetnames:
            ows = wb[_OVERFLOW_SHEET]
        else:
            ows = wb.create_sheet(_OVERFLOW_SHEET)
            ows.sheet_state = 'veryHidden'
        for item in overflow:
            ows.append(item)
            ows.cell(row=ows.max_row, column=5).data_type = 's'


def _read_sheet_rows(wb, ws, sheet_idx=0, nrows=None, ncols=None):
    max_r = nrows if nrows is not None else ws.max_row
    max_c = ncols if ncols is not None else ws.max_column
    rows = []
    for r in range(1, max_r + 1):
        row = []
        for c in range(1, max_c + 1):
            v = ws.cell(row=r, column=c).value
            if v is None:
                row.append('')
            elif isinstance(v, float) and v.is_integer():
                row.append(str(int(v)))
            else:
                row.append(_unescape_cell(str(v)))
        rows.append(row)
    if _OVERFLOW_SHEET in wb.sheetnames:
        for item in wb[_OVERFLOW_SHEET].iter_rows(values_only=True):
            if len(item) < 5 or item[0] != sheet_idx:
                continue
            _si, r, c, _idx, chunk = item
            if 1 <= r <= len(rows) and 1 <= c <= len(rows[r-1]):
                rows[r-1][c-1] = rows[r-1][c-1] + str(chunk or '')
    return rows


def _read_csv_rows(path):
    """读 CSV/TSV：编码 UTF-8 优先、GB18030 兜底；分隔符自动探测；
    单元格全部按文本保留（前导零不丢）。"""
    import csv as _csv
    with open(path, 'rb') as f:
        raw = f.read()
    for enc in ('utf-8-sig', 'gb18030'):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode('utf-8', 'replace')
    if ext_of(path) == '.tsv':
        delimiter = '\t'
    else:
        try:
            delimiter = _csv.Sniffer().sniff(
                text[:8192], delimiters=',;\t|').delimiter
        except Exception:
            delimiter = ','
    rows = list(_csv.reader(io.StringIO(text), delimiter=delimiter))
    return rows, delimiter


def _csv_meta(path):
    with open(path, 'rb') as f:
        raw = f.read()
    if raw.startswith(b'\xef\xbb\xbf'):
        enc = 'utf-8-sig'
    else:
        try:
            raw.decode('utf-8'); enc = 'utf-8'
        except UnicodeDecodeError:
            enc = 'gb18030'
    text = raw.decode(enc, 'replace')
    if '\r\n' in text:
        nl = 'crlf'
    elif '\r' in text:
        nl = 'cr'
    else:
        nl = 'lf'
    return enc, nl


def encrypt_csv_as_xlsx(csv_path, xlsx_path, password):
    """CSV 无原生密码格式：转为同名 .xlsx 并加打开密码。
    写盘后在内存解密比对全部单元格，一致才算成功，
    调用方据此才删除原 CSV。"""
    if not password:
        raise ValueError('密码不能为空')
    import openpyxl
    rows, delimiter = _read_csv_rows(csv_path)
    enc, nl = _csv_meta(csv_path)
    ncols = max([len(r) for r in rows], default=0)
    if ncols > 16384:
        raise ValueError('CSV 列数超过 Excel 上限 16384，无法转 XLSX')
    rows = [r + [''] * (ncols - len(r)) for r in rows]
    wb = openpyxl.Workbook()
    delim_name = {',': 'comma', ';': 'semicolon',
                  '\t': 'tab', '|': 'pipe'}.get(delimiter, 'comma')
    wb.properties.keywords = 'BENC_CSV_ORIGIN:%s:%s:%s:%s:%d:%d' % (
        delim_name, ext_of(csv_path).lstrip('.') or 'csv',
        enc, nl, len(rows), ncols)
    wb.properties.category = 'BatchCryptoTool'
    per_sheet = 1000000
    chunks = [rows[i:i + per_sheet]
              for i in range(0, max(len(rows), 1), per_sheet)]
    for idx, chunk in enumerate(chunks):
        ws = wb.active if idx == 0 else wb.create_sheet()
        ws.title = 'Sheet%d' % (idx + 1)
        _write_sheet_rows(wb, ws, chunk, idx)
    buf = io.BytesIO()
    wb.save(buf)
    import msoffcrypto
    office = msoffcrypto.OfficeFile(io.BytesIO(buf.getvalue()))
    out = io.BytesIO()
    office.encrypt(password, out)
    # 删原件前校验：内存解密并逐格比对
    check = msoffcrypto.OfficeFile(io.BytesIO(out.getvalue()))
    check.load_key(password=password)
    plain = io.BytesIO(); check.decrypt(plain)
    wb2 = openpyxl.load_workbook(io.BytesIO(plain.getvalue()))
    got = []
    sheets = [w for w in wb2.worksheets if w.title != _OVERFLOW_SHEET]
    for idx, ws in enumerate(sheets):
        n = len(chunks[idx]) if idx < len(chunks) else None
        got.extend(_read_sheet_rows(wb2, ws, idx, n, ncols))
    if got != rows:
        raise IOError('CSV 转 XLSX 校验失败：数据不一致，已保留原 CSV')
    _atomic_write(xlsx_path, out.getvalue())
    if not is_office_encrypted(xlsx_path):
        raise IOError('CSV 转 XLSX 加密后校验失败')
    return len(rows)


def _csv_origin_marker(xlsx_bytes):
    try:
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), read_only=True)
        kw = wb.properties.keywords or ''
    except Exception:
        return None
    for token in str(kw).replace(';', ' ').split():
        if token.startswith('BENC_CSV_ORIGIN:'):
            parts = token.split(':')
            delim = {'comma': ',', 'semicolon': ';',
                     'tab': '\t', 'pipe': '|'}.get(
                         parts[1] if len(parts) > 1 else '', ',')
            ext = parts[2] if len(parts) > 2 and parts[2] in ('csv', 'tsv') \
                else 'csv'
            meta = {}
            if len(parts) >= 7:
                meta = {'enc': parts[3], 'nl': parts[4],
                        'nrows': int(parts[5]), 'ncols': int(parts[6])}
            return delim, ext, meta
    return None


def _xlsx_bytes_to_csv(xlsx_bytes, csv_path, delimiter=None, meta=None):
    import csv as _csv
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), data_only=True)
    if delimiter is None:
        delimiter = '\t' if ext_of(csv_path) == '.tsv' else ','
    meta = meta or {}
    nl = {'crlf': '\r\n', 'cr': '\r', 'lf': '\n'}.get(
        meta.get('nl'), '\n')
    enc = meta.get('enc') or 'utf-8-sig'
    sheets = [w for w in wb.worksheets if w.title != _OVERFLOW_SHEET]
    all_rows = []
    remaining = meta.get('nrows')
    for idx, ws in enumerate(sheets):
        if remaining is not None:
            n = min(1000000, remaining)
            remaining -= n
        else:
            n = None
        all_rows.extend(_read_sheet_rows(
            wb, ws, idx, n, meta.get('ncols')))
    out = io.StringIO()
    writer = _csv.writer(out, delimiter=delimiter, lineterminator=nl)
    for row in all_rows:
        writer.writerow(row)
    try:
        data = out.getvalue().encode(enc)
    except (LookupError, UnicodeEncodeError):
        data = out.getvalue().encode('utf-8-sig')
    parent = os.path.dirname(csv_path)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    return _atomic_write(csv_path, data)


def decrypt_xlsx_as_csv(xlsx_path, csv_path, password):
    """把本工具旧版由 CSV 转出的加密 .xlsx 还原为 .csv。"""
    if not password:
        raise ValueError('密码不能为空')
    csv_path = available_output_path(csv_path)
    import msoffcrypto
    with open(xlsx_path, 'rb') as f:
        office = msoffcrypto.OfficeFile(f)
        office.load_key(password=password)
        buf = io.BytesIO()
        office.decrypt(buf)
    marker = _csv_origin_marker(buf.getvalue())
    delimiter = marker[0] if marker else None
    meta = marker[2] if marker else None
    return _xlsx_bytes_to_csv(buf.getvalue(), csv_path, delimiter, meta)


# ---------------------------------------------------------------------------
# 伪 XLS/ET：银行系统导出常把 HTML 表格 / XML Spreadsheet / CSV 文本
# 命名为 .xls（不是 OLE2），也有 xlsx 内容改名为 .xls。按内容嗅探处理：
# OLE -> BIFF 原生密码；PK -> OOXML 原生密码原地加密；
# 文本表格 -> 转同名加密 xlsx（带来源标记，解密还原为 .xls HTML 表格）。
# ---------------------------------------------------------------------------

def _sniff_kind(path):
    try:
        with open(path, 'rb') as f:
            head = f.read(8)
    except Exception:
        return 'unknown'
    if head.startswith(b'\xd0\xcf\x11\xe0'):
        return 'ole'
    if head.startswith(b'PK\x03\x04'):
        return 'zip'
    return 'text'


def _parse_html_tables(text):
    from html.parser import HTMLParser

    class TableParser(HTMLParser):
        def __init__(self):
            HTMLParser.__init__(self)
            self.tables = []
            self._table = None
            self._row = None
            self._cell = None

        def handle_starttag(self, tag, attrs):
            if tag == 'table':
                self._table = []
            elif tag == 'tr' and self._table is not None:
                self._row = []
            elif tag in ('td', 'th') and self._row is not None:
                self._cell = []

        def handle_endtag(self, tag):
            if tag == 'table' and self._table is not None:
                if self._table:
                    self.tables.append(self._table)
                self._table = None
            elif tag == 'tr' and self._row is not None:
                if self._table is not None:
                    self._table.append(self._row)
                self._row = None
            elif tag in ('td', 'th') and self._cell is not None:
                if self._row is not None:
                    self._row.append(''.join(self._cell).strip())
                self._cell = None

        def handle_data(self, data):
            if self._cell is not None:
                self._cell.append(data)

    parser = TableParser()
    parser.feed(text)
    return parser.tables


def _parse_spreadsheetml(text):
    import xml.etree.ElementTree as ET
    root = ET.fromstring(text.encode('utf-8'))
    sheets = []
    for ws in root.iter():
        if not ws.tag.endswith('}Worksheet') and ws.tag != 'Worksheet':
            continue
        rows = []
        for row in ws.iter():
            if not (row.tag.endswith('}Row') or row.tag == 'Row'):
                continue
            cells = []
            for cell in row:
                if not (cell.tag.endswith('}Cell') or cell.tag == 'Cell'):
                    continue
                value = ''
                for child in cell:
                    if child.tag.endswith('}Data') or child.tag == 'Data':
                        value = child.text or ''
                cells.append(value)
            rows.append(cells)
        if rows:
            sheets.append(rows)
    return sheets


def _text_table_sheets(path):
    """把文本型伪 xls 解析成 [rows, ...]；解析不出表格则抛错。"""
    with open(path, 'rb') as f:
        raw = f.read()
    for enc in ('utf-8-sig', 'gb18030'):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise ValueError('文件不是 OLE2，也不是可识别的文本表格')
    low = text[:4096].lower()
    if 'urn:schemas-microsoft-com:office:spreadsheet' in low \
            or '<workbook' in low:
        sheets = _parse_spreadsheetml(text)
    elif '<table' in low or '<html' in low:
        sheets = _parse_html_tables(text)
    else:
        rows, _d = _read_csv_rows(path)
        sheets = [rows] if rows else []
    sheets = [s for s in sheets if s]
    if not sheets:
        raise ValueError(
            '文件不是 OLE2 结构，也未解析出表格内容；'
            '请用 WPS 打开后另存为 xlsx 再加密')
    return sheets


def encrypt_legacy_xls_as_xlsx(src_path, password, remove_source=True):
    """将二进制 XLS/XLT 转为 XLSX，并使用 Office 打开密码加密。

    XLS 97-2003 的旧式 FilePass 密码有 15 字符上限，因此新版不再写入
    旧式 XLS 密码，而是转换为 OOXML 后使用 msoffcrypto 加密。
    """
    import xlrd
    import openpyxl
    import msoffcrypto
    if not password:
        raise ValueError('密码不能为空')
    with open(src_path, 'rb') as f:
        raw = f.read()
    book = xlrd.open_workbook(file_contents=raw, formatting_info=False)
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    wb.properties.keywords = 'BENC_XLS_ORIGIN:%s' % (
        ext_of(src_path).lstrip('.') or 'xls')
    wb.properties.category = 'BatchCryptoTool'
    for si in range(book.nsheets):
        src_sheet = book.sheet_by_index(si)
        title = (src_sheet.name or ('Sheet%d' % (si + 1)))[:31]
        # Excel 工作表名称不能包含这些字符，也不能重复。
        title = re.sub(r'[\\/*?:\\[\\]]', '_', title).strip("'") or ('Sheet%d' % (si + 1))
        base, n = title, 1
        while title in wb.sheetnames:
            suffix = '_%d' % n
            title = base[:31-len(suffix)] + suffix
            n += 1
        ws = wb.create_sheet(title)
        for row_idx in range(src_sheet.nrows):
            for col_idx in range(src_sheet.ncols):
                cell = src_sheet.cell(row_idx, col_idx)
                value = cell.value
                if cell.ctype == xlrd.XL_CELL_DATE:
                    value = xlrd.xldate.xldate_as_datetime(value, book.datemode)
                elif cell.ctype == xlrd.XL_CELL_BOOLEAN:
                    value = bool(value)
                elif cell.ctype == xlrd.XL_CELL_ERROR:
                    value = xlrd.error_text_from_code.get(value, '#VALUE!')
                elif cell.ctype in (xlrd.XL_CELL_EMPTY, xlrd.XL_CELL_BLANK):
                    value = None
                ws.cell(row=row_idx + 1, column=col_idx + 1, value=value)
    out_path = os.path.splitext(src_path)[0] + '.xlsx'
    if os.path.exists(out_path):
        raise ValueError('同名 XLSX 已存在：%s' % os.path.basename(out_path))
    plain_buf = io.BytesIO()
    wb.save(plain_buf)
    office = msoffcrypto.OfficeFile(io.BytesIO(plain_buf.getvalue()))
    encrypted = io.BytesIO()
    office.encrypt(password, encrypted)
    check = msoffcrypto.OfficeFile(io.BytesIO(encrypted.getvalue()))
    check.load_key(password=password)
    verified = io.BytesIO()
    check.decrypt(verified)
    # 确认解密结果是可读取的 OOXML 工作簿，再落盘。
    openpyxl.load_workbook(io.BytesIO(verified.getvalue()), read_only=True).close()
    _atomic_write(out_path, encrypted.getvalue())
    if not is_office_encrypted(out_path):
        try:
            os.remove(out_path)
        except OSError:
            pass
        raise IOError('XLS 转 XLSX 加密校验失败，原件已保留')
    if remove_source:
        try:
            os.remove(src_path)
        except OSError as exc:
            try:
                os.remove(out_path)
            except OSError:
                pass
            raise IOError('无法移除原始 XLS，已撤销加密输出：%s' % exc)
    return ('xlsx', out_path)


def encrypt_text_table_as_xlsx(src_path, password, remove_source=True):
    """文本型伪 xls/et -> 同名加密 xlsx，解密还原原扩展名。"""
    import openpyxl
    import msoffcrypto
    sheets = _text_table_sheets(src_path)
    wb = openpyxl.Workbook()
    wb.properties.keywords = 'BENC_XLS_ORIGIN:%s' % (
        ext_of(src_path).lstrip('.') or 'xls')
    wb.properties.category = 'BatchCryptoTool'
    sheets = [[ [str(c) for c in row] for row in rows]
              for rows in sheets]
    for i, rows in enumerate(sheets):
        ws = wb.active if i == 0 else wb.create_sheet()
        ws.title = 'Sheet%d' % (i + 1)
        _write_sheet_rows(wb, ws, rows, i)
    buf = io.BytesIO()
    wb.save(buf)
    office = msoffcrypto.OfficeFile(io.BytesIO(buf.getvalue()))
    out = io.BytesIO()
    office.encrypt(password, out)
    xlsx_path = os.path.splitext(src_path)[0] + '.xlsx'
    if os.path.exists(xlsx_path):
        raise ValueError('同名 XLSX 已存在：%s' % os.path.basename(xlsx_path))
    # 删原件前内存解密逐格比对
    check = msoffcrypto.OfficeFile(io.BytesIO(out.getvalue()))
    check.load_key(password=password)
    plain = io.BytesIO(); check.decrypt(plain)
    wb2 = openpyxl.load_workbook(io.BytesIO(plain.getvalue()))
    got_sheets = [w for w in wb2.worksheets
                  if w.title != _OVERFLOW_SHEET]
    for i, rows in enumerate(sheets):
        ncols = max([len(r) for r in rows], default=0)
        padded = [r + [''] * (ncols - len(r)) for r in rows]
        got = _read_sheet_rows(wb2, got_sheets[i], i, len(rows), ncols)
        if got != padded:
            raise IOError('文本表格转 XLSX 校验失败，已保留原件')
    _atomic_write(xlsx_path, out.getvalue())
    if not is_office_encrypted(xlsx_path):
        raise IOError('文本表格转 XLSX 加密后校验失败')
    if remove_source:
        os.remove(src_path)
    return ('xlsx', xlsx_path)


def _xls_origin_marker(xlsx_bytes):
    try:
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), read_only=True)
        kw = wb.properties.keywords or ''
    except Exception:
        return None
    for token in str(kw).replace(';', ' ').split():
        if token.startswith('BENC_XLS_ORIGIN:'):
            ext = token.split(':', 1)[1]
            return ext if ext in ('xls', 'xlt', 'et', 'ett') else 'xls'
    return None


def _xlsx_bytes_to_html_xls(xlsx_bytes, out_path):
    """还原为 Excel/WPS 可打开的 HTML 表格 .xls。"""
    import html as _html
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), data_only=True)
    parts = ['<html><head><meta charset="utf-8"></head><body>']
    for ws in wb.worksheets:
        parts.append('<table border="1">')
        for row in ws.iter_rows(values_only=True):
            cells = []
            for v in row:
                if v is None:
                    cells.append('')
                elif isinstance(v, float) and v.is_integer():
                    cells.append(str(int(v)))
                else:
                    cells.append(str(v))
            parts.append('<tr>' + ''.join(
                '<td>%s</td>' % _html.escape(c) for c in cells) + '</tr>')
        parts.append('</table>')
    parts.append('</body></html>')
    data = ('\n'.join(parts)).encode('utf-8-sig')
    parent = os.path.dirname(out_path)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    return _atomic_write(out_path, data)


# ---------------------------------------------------------------------------
# gz/bz2/xz/tar 等无原生密码的压缩格式：转为 AES 密码 ZIP（压缩软件
# 打开弹密码框），ZIP 注释里记来源格式，本工具解密时还原原格式。
# 7z/rar 无可用写入库，整体打包为 AES 密码 ZIP（见 app.py）。
# ---------------------------------------------------------------------------
CONVERTIBLE_ARCHIVE_EXTS = {
    '.gz', '.bz2', '.xz', '.lzma', '.tar', '.tgz', '.tbz2', '.txz',
}
_ARCHIVE_MARKER = b'BENC_ARCHIVE_ORIGIN:'


def is_convertible_archive(path):
    return ext_of(path) in CONVERTIBLE_ARCHIVE_EXTS


def _open_single_stream(path, ext):
    if ext == '.gz':
        import gzip
        return gzip.open(path, 'rb')
    if ext == '.bz2':
        import bz2
        return bz2.open(path, 'rb')
    import lzma
    return lzma.open(path, 'rb')


def convert_archive_to_encrypted_zip(src_path, password, remove_source=True):
    """gz/tar 等 -> 同名 AES 密码 .zip，返回 zip 路径并移除原件。"""
    if not password:
        raise ValueError('密码不能为空')
    import shutil
    import pyzipper
    ext = ext_of(src_path)
    zip_path = os.path.splitext(src_path)[0] + '.zip'
    if os.path.exists(zip_path):
        raise ValueError('同名 ZIP 已存在：%s' % os.path.basename(zip_path))
    tmp = zip_path + '.benc_tmp'
    try:
        with pyzipper.AESZipFile(
                tmp, 'w', compression=pyzipper.ZIP_DEFLATED,
                encryption=pyzipper.WZ_AES) as z:
            z.setpassword(password.encode('utf-8'))
            z.comment = _ARCHIVE_MARKER + ext.lstrip('.').encode('ascii')
            if ext in ('.tar', '.tgz', '.tbz2', '.txz'):
                import tarfile
                mode = {'.tar': 'r:', '.tgz': 'r:gz',
                        '.tbz2': 'r:bz2', '.txz': 'r:xz'}[ext]
                import time as _time
                with tarfile.open(src_path, mode) as tar:
                    for member in tar.getmembers():
                        dt = _time.localtime(member.mtime)[:6] \
                            if member.mtime else (1980, 1, 1, 0, 0, 0)
                        if member.isdir():
                            zi = pyzipper.AESZipFile.zipinfo_cls(
                                member.name.rstrip('/') + '/', dt)
                            zi.external_attr = \
                                ((member.mode & 0xFFFF) | 0o40000) << 16
                            zi.create_system = 3
                            z.writestr(zi, b'')
                        elif member.issym() or member.islnk():
                            zi = pyzipper.AESZipFile.zipinfo_cls(
                                member.name, dt)
                            zi.external_attr = 0o120777 << 16
                            zi.create_system = 3
                            z.writestr(zi, member.linkname.encode())
                        elif member.isfile():
                            src = tar.extractfile(member)
                            zi = pyzipper.AESZipFile.zipinfo_cls(
                                member.name, dt)
                            zi.external_attr = \
                                ((member.mode & 0xFFFF) | 0o100000) << 16
                            zi.create_system = 3
                            with z.open(zi, 'w') as dst:
                                shutil.copyfileobj(src, dst, 1024 * 256)
            else:
                inner = os.path.basename(os.path.splitext(src_path)[0])
                zi = pyzipper.AESZipFile.zipinfo_cls(inner)
                zi.external_attr = 0o600 << 16
                with _open_single_stream(src_path, ext) as src, \
                        z.open(zi, 'w') as dst:
                    shutil.copyfileobj(src, dst, 1024 * 256)
        os.replace(tmp, zip_path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    if not is_zip_encrypted(zip_path):
        raise IOError('压缩包转密码 ZIP 后校验失败')
    if remove_source:
        os.remove(src_path)
    return zip_path


def archive_origin_ext(zip_path):
    try:
        import zipfile
        with zipfile.ZipFile(zip_path) as z:
            comment = z.comment or b''
    except Exception:
        return None
    if comment.startswith(_ARCHIVE_MARKER):
        ext = comment[len(_ARCHIVE_MARKER):].decode('ascii', 'ignore')
        if '.' + ext in CONVERTIBLE_ARCHIVE_EXTS:
            return '.' + ext
    return None


def decrypt_archive_zip(zip_path, password, remove_source=True):
    """把本工具由 gz/tar 等转出的密码 ZIP 还原为原格式，返回路径；
    不是来源标记的 ZIP 返回 None。"""
    ext = archive_origin_ext(zip_path)
    if not ext:
        return None
    import shutil
    import pyzipper
    out_path = os.path.splitext(zip_path)[0] + ext
    out_path = available_output_path(out_path)
    tmp = out_path + '.benc_tmp'
    try:
        with pyzipper.AESZipFile(zip_path) as z:
            z.setpassword(password.encode('utf-8'))
            names = z.namelist()
            if ext in ('.tar', '.tgz', '.tbz2', '.txz'):
                import tarfile
                mode = {'.tar': 'w', '.tgz': 'w:gz',
                        '.tbz2': 'w:bz2', '.txz': 'w:xz'}[ext]
                import calendar as _cal
                with tarfile.open(tmp, mode) as tar:
                    for zi in z.infolist():
                        name = zi.filename
                        mode_bits = (zi.external_attr >> 16) & 0xFFFF
                        info = tarfile.TarInfo(name.rstrip('/'))
                        info.mode = mode_bits & 0o7777 or 0o644
                        try:
                            info.mtime = _cal.timegm(
                                tuple(zi.date_time) + (0, 0, 0))
                        except Exception:
                            info.mtime = 0
                        if name.endswith('/'):
                            info.type = tarfile.DIRTYPE
                            tar.addfile(info)
                        elif (mode_bits & 0o170000) == 0o120000:
                            info.type = tarfile.SYMTYPE
                            info.linkname = z.read(name).decode(
                                'utf-8', 'replace')
                            tar.addfile(info)
                        else:
                            info.size = zi.file_size
                            with z.open(name) as src:
                                tar.addfile(info, src)
            else:
                files = [n for n in names if not n.endswith('/')]
                if not files:
                    raise ValueError('压缩包内没有文件')
                if ext == '.gz':
                    import gzip
                    opener = lambda p: gzip.open(p, 'wb')
                elif ext == '.bz2':
                    import bz2
                    opener = lambda p: bz2.open(p, 'wb')
                else:
                    import lzma
                    opener = lambda p: lzma.open(p, 'wb')
                with z.open(files[0]) as src, opener(tmp) as dst:
                    shutil.copyfileobj(src, dst, 1024 * 256)
        os.replace(tmp, out_path)
    except RuntimeError as e:
        raise ValueError('密码错误或压缩包已损坏：%s' % e)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    if remove_source:
        os.remove(zip_path)
    return out_path
