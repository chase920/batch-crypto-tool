# -*- coding: utf-8 -*-
"""
加密核心模块（v2）
==================
按文件类型自动选择加密方式，全部标准、离线、可还原：

1) office —— 原生"打开密码"，在【原文件】上直接加，文件名不变。
   · OOXML（xlsx/xlsm/docx/pptx...）→ msoffcrypto（ECMA-376）
   · PDF                            → pypdf（AES-256 原生打开密码）
   · 老式二进制 doc/ppt/xls/wps/et  → Office 标准 ECMA376 加密容器包装
   用 Excel/Word/WPS 打开时弹出密码输入框。

2) inplace —— 原地自包含加密（无法设原生打开密码的纯文本表格：csv/tsv/txt）
   用 AES-256-GCM 加密后【原地覆盖】原文件，文件名与后缀不变，不产生额外文件。
   加密后不能用 Excel/WPS 直接打开（内容已是密文，打开即乱码/损坏提示），
   需用本工具解密还原。

3) zip —— AES-256 密码压缩包（各类压缩格式 + 其他非表格文件）
   将文件打包为带密码的 .zip（AES-256），明文原件在校验成功后移除。
   覆盖 zip/gz/tar/bz2/xz/7z/rar 等所有"压缩包"及未知类型。

4) enc —— 旧版自包含 .enc 格式（兼容历史清单，AES-256-GCM）

自包含格式（inplace/enc）：
  [魔数 8B][版本 1B][迭代 4B][盐 16B][Nonce 12B][密文+GCM Tag...]
"""

import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b"BENC1F1E"          # 8 字节文件魔数（仅 inplace/enc 方式）
VERSION = 1
ITERATIONS = 200_000          # PBKDF2 迭代次数（安全强度）
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32

# Office 原生打开密码（OOXML，msoffcrypto 可 encrypt）
OFFICE_OOXML = {
    ".xlsx", ".xlsm", ".xltx", ".xltm",
    ".docx", ".docm", ".dotx", ".dotm",
    ".pptx", ".pptm", ".potx", ".potm",
}
# PDF 原生打开密码（pypdf，AES-256）
PDF_EXTS = {".pdf"}
# 老式 OLE2 二进制文档：用 Office 标准 ECMA376 加密容器包装
# （Excel/WPS 打开时弹密码框，解密后还原原始二进制 —— 即 Office "兼容性加密"）
LEGACY_DOCS = {".doc", ".ppt", ".xls", ".xlt", ".xlsb", ".wps", ".et", ".wpt", ".dps"}
# 纯文本/表格类：无原生打开密码 → inplace 原地加密（打开即乱码/损坏）
INTEXT = {".csv", ".tsv", ".txt"}
# 各类压缩格式 → 统一打包为 AES-256 密码 ZIP
ARCHIVE_EXTS = {
    ".zip", ".gz", ".tgz", ".tar", ".bz2", ".tbz2", ".xz", ".txz",
    ".7z", ".rar", ".z", ".lz", ".lzma", ".cab", ".iso", ".jar", ".war",
}


# ============================================================
# 方式判定
# ============================================================
def file_kind(path: str) -> str:
    """根据扩展名判定加密方式：office / inplace / zip。
    - OOXML / PDF / 老式文档 → 原生打开密码（office）
    - 纯文本表格             → 原地自包含加密（inplace，文件名不变）
    - 压缩包 + 其他          → AES-256 密码 ZIP（zip）
    """
    ext = os.path.splitext(path)[1].lower()
    if ext in OFFICE_OOXML or ext in PDF_EXTS or ext in LEGACY_DOCS:
        return "office"
    if ext in INTEXT:
        return "inplace"
    return "zip"


def is_legacy_office(path: str) -> bool:
    """是否为老式二进制 Office 文档（需用 ECMA376 容器包装加密码）。"""
    return os.path.splitext(path)[1].lower() in LEGACY_DOCS


# ============================================================
# 方式一：原生打开密码（Office OOXML + PDF）
# ============================================================
def is_pdf(path: str) -> bool:
    return os.path.splitext(path)[1].lower() in PDF_EXTS


def is_office_encrypted(path: str) -> bool:
    """检测文件是否为带打开密码的文档（OOXML OLE2 容器 / PDF / 老式 OLE2）。"""
    ext = os.path.splitext(path)[1].lower()
    if ext in PDF_EXTS:
        return _is_pdf_encrypted(path)
    try:
        import msoffcrypto
        with open(path, "rb") as f:
            return msoffcrypto.OfficeFile(f).is_encrypted()
    except Exception:
        return False


def _is_pdf_encrypted(path: str) -> bool:
    try:
        from pypdf import PdfReader
        return PdfReader(path).is_encrypted
    except Exception:
        return False


def encrypt_office_inplace(path: str, password: str) -> int:
    """对 OOXML / PDF / 老式二进制文档原地加"打开密码"，文件名/后缀不变。
    返回加密后文件大小。"""
    if not password:
        raise ValueError("密码不能为空")
    if is_pdf(path):
        return _encrypt_pdf_inplace(path, password)
    if is_legacy_office(path):
        return _encrypt_legacy_inplace(path, password)
    import io
    import msoffcrypto
    with open(path, "rb") as f:
        office = msoffcrypto.OfficeFile(f)
        if office.is_encrypted():
            raise ValueError("文件已经是加密的 Office 文档")
        buf = io.BytesIO()
        office.encrypt(password, buf)
    return _atomic_write(path, buf.getvalue())


def _encrypt_legacy_inplace(path: str, password: str) -> int:
    """用 Office 标准 ECMA376 加密容器包装老式二进制文档（xls/doc/ppt/wps/et）。
    Excel/WPS 打开时弹密码框，输入密码后还原原始二进制并正常打开。"""
    import io
    from msoffcrypto.method.ecma376_agile import ECMA376Agile
    if is_office_encrypted(path):
        raise ValueError("文件已经是加密的文档")
    with open(path, "rb") as f:
        raw = f.read()
    blob = ECMA376Agile.encrypt(password, io.BytesIO(raw))
    return _atomic_write(path, blob)


def _encrypt_pdf_inplace(path: str, password: str) -> int:
    """用 pypdf 给 PDF 加 AES-256 打开密码。"""
    from pypdf import PdfReader, PdfWriter
    reader = PdfReader(path)
    if reader.is_encrypted:
        raise ValueError("PDF 已经加密")
    writer = PdfWriter(clone_from=reader)
    writer.encrypt(user_password=password, owner_password=password, algorithm="AES-256")
    import io
    buf = io.BytesIO()
    writer.write(buf)
    return _atomic_write(path, buf.getvalue())


def decrypt_office_inplace(path: str, password: str) -> int:
    """对带打开密码的文档原地解密。返回明文大小。"""
    if is_pdf(path):
        return _decrypt_pdf_inplace(path, password)
    if is_legacy_office(path):
        return _decrypt_legacy_inplace(path, password)
    import io
    import msoffcrypto
    with open(path, "rb") as f:
        office = msoffcrypto.OfficeFile(f)
        office.load_key(password=password)
        buf = io.BytesIO()
        office.decrypt(buf)
    return _atomic_write(path, buf.getvalue())


def _decrypt_legacy_inplace(path: str, password: str) -> int:
    """解密老式文档的 ECMA376 容器，还原原始二进制（绕过 msoffcrypto 的 zip 校验）。"""
    import io
    import olefile
    from msoffcrypto.format.ooxml import OOXMLFile
    from msoffcrypto.method.ecma376_agile import ECMA376Agile
    with open(path, "rb") as f:
        office = OOXMLFile(f)
        if not office.is_encrypted():
            raise ValueError("文件未加密")
        info = office.info
        if office.type != "agile":
            raise ValueError("不支持的加密类型：" + str(office.type))
        # 先校验密码
        verified = ECMA376Agile.verify_password(
            password, info["passwordSalt"], info["passwordHashAlgorithm"],
            info["encryptedVerifierHashInput"], info["encryptedVerifierHashValue"],
            info["spinValue"], info["passwordKeyBits"])
        if not verified:
            raise ValueError("解密失败：密码错误")
        secret_key = ECMA376Agile.makekey_from_password(
            password, info["passwordSalt"], info["passwordHashAlgorithm"],
            info["encryptedKeyValue"], info["spinValue"], info["passwordKeyBits"])
    ole = olefile.OleFileIO(path)
    try:
        pkg = io.BytesIO(ole.openstream("EncryptedPackage").read())
    finally:
        ole.close()
    raw = ECMA376Agile.decrypt(secret_key, info["keyDataSalt"],
                               info["keyDataHashAlgorithm"], pkg)
    return _atomic_write(path, raw)


def _decrypt_pdf_inplace(path: str, password: str) -> int:
    from pypdf import PdfReader, PdfWriter
    reader = PdfReader(path)
    if not reader.is_encrypted:
        raise ValueError("PDF 未加密")
    if reader.decrypt(password) == 0:
        raise ValueError("PDF 密码错误")
    writer = PdfWriter(clone_from=reader)
    import io
    buf = io.BytesIO()
    writer.write(buf)
    return _atomic_write(path, buf.getvalue())


def _atomic_write(path: str, data: bytes) -> int:
    """原子写入：先写临时文件再替换，避免中途失败损坏原文件。"""
    tmp = path + ".benc_tmp"
    try:
        with open(tmp, "wb") as g:
            g.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return len(data)


# ============================================================
# 方式二：AES-256 密码 ZIP（压缩格式 + 其他文件）
# ============================================================
def is_zip_encrypted(path: str) -> bool:
    """检测 zip 是否带密码（AES/传统加密均返回 True）。"""
    try:
        import pyzipper
        with pyzipper.AESZipFile(path) as z:
            for info in z.infolist():
                if info.flag_bits & 0x1:
                    return True
        return False
    except Exception:
        return False


def encrypt_zip(src_path: str, dst_path: str, password: str) -> int:
    """把文件打包为 AES-256 密码 zip。dst_path 通常是 src_path + '.zip'。
    返回明文字节数。zip 内保留原始文件名。"""
    if not password:
        raise ValueError("密码不能为空")
    import pyzipper
    arcname = os.path.basename(src_path)
    tmp = dst_path + ".benc_tmp"
    try:
        with pyzipper.AESZipFile(
            tmp, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as z:
            z.setpassword(password.encode("utf-8"))
            with open(src_path, "rb") as f:
                data = f.read()
            z.writestr(arcname, data)
        os.replace(tmp, dst_path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return len(data)


def decrypt_zip(src_path: str, out_path: str, password: str) -> int:
    """解密 AES-256 密码 zip，把其中文件还原到 out_path。返回明文大小。"""
    import pyzipper
    with pyzipper.AESZipFile(src_path) as z:
        z.setpassword(password.encode("utf-8"))
        names = [n for n in z.namelist() if not n.endswith("/")]
        if not names:
            raise ValueError("压缩包内没有文件")
        data = z.read(names[0])
    parent = os.path.dirname(out_path)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    return _atomic_write(out_path, data)


# ============================================================
# 方式三/四：自包含 AES-256-GCM（inplace 原地 + 旧 enc）
# ============================================================
def derive_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    if not password:
        raise ValueError("口令不能为空")
    import hashlib
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, KEY_SIZE)


def encrypt_bytes(plain: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    aes = AESGCM(key)
    ciphertext = aes.encrypt(nonce, plain, None)
    header = MAGIC + bytes([VERSION]) + struct.pack(">I", ITERATIONS) + salt + nonce
    return header + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    header_len = len(MAGIC) + 1 + 4 + SALT_SIZE + NONCE_SIZE
    if len(blob) < header_len:
        raise ValueError("文件内容过短，不是有效的加密文件")
    if blob[:len(MAGIC)] != MAGIC:
        raise ValueError("文件魔数不匹配，不是本工具加密的文件")
    version = blob[len(MAGIC)]
    if version != VERSION:
        raise ValueError(f"不支持的加密格式版本：{version}")
    pos = len(MAGIC) + 1
    iterations = struct.unpack(">I", blob[pos:pos + 4])[0]
    pos += 4
    salt = blob[pos:pos + SALT_SIZE]
    pos += SALT_SIZE
    nonce = blob[pos:pos + NONCE_SIZE]
    pos += NONCE_SIZE
    ciphertext = blob[pos:]
    key = derive_key(password, salt, iterations)
    aes = AESGCM(key)
    try:
        return aes.decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("解密失败：密码错误，或文件已被篡改")


def encrypt_file(src_path: str, dst_path: str, password: str) -> int:
    """旧版 enc 方式加密文件。"""
    with open(src_path, "rb") as f:
        plain = f.read()
    blob = encrypt_bytes(plain, password)
    with open(dst_path, "wb") as f:
        f.write(blob)
    return len(plain)


def decrypt_file(src_path: str, dst_path: str, password: str) -> int:
    """旧版 enc 方式解密文件。"""
    with open(src_path, "rb") as f:
        blob = f.read()
    plain = decrypt_bytes(blob, password)
    with open(dst_path, "wb") as f:
        f.write(plain)
    return len(plain)


def is_encrypted(path: str) -> bool:
    """检测文件是否为自包含加密格式（inplace 与旧 enc 共用魔数）。"""
    try:
        with open(path, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except Exception:
        return False


def encrypt_inplace(path: str, password: str) -> int:
    """原地加密：把文件内容替换为自包含密文，文件名与后缀不变。"""
    if not password:
        raise ValueError("密码不能为空")
    with open(path, "rb") as f:
        plain = f.read()
    blob = encrypt_bytes(plain, password)
    return _atomic_write(path, blob)


def decrypt_inplace(path: str, password: str) -> int:
    """原地解密：把自包含密文还原为明文，覆盖原文件。"""
    with open(path, "rb") as f:
        blob = f.read()
    plain = decrypt_bytes(blob, password)
    return _atomic_write(path, plain)


def is_inplace_encrypted(path: str) -> bool:
    return is_encrypted(path)


# ============================================================
# 智能识别（解密拖拽/选择文件用）
# ============================================================
def detect_file(path: str) -> dict:
    """智能识别单个文件的加密状态与建议处理方式。
    返回 {path, name, size, method, encrypted, enc_type, note}。
    - enc_type: office / pdf / inplace / zip_aes / none
    """
    name = os.path.basename(path)
    size = os.path.getsize(path) if os.path.exists(path) else 0
    ext = os.path.splitext(path)[1].lower()
    result = {
        "path": path, "name": name, "size": size,
        "method": file_kind(path), "encrypted": False,
        "enc_type": "none", "note": "",
    }
    # 自包含密文（inplace / 旧 enc）——最高优先级，魔数唯一
    if is_encrypted(path):
        result.update(encrypted=True, enc_type="inplace",
                      note="本工具原地加密（AES-256-GCM），用本工具解密还原")
        return result
    # PDF 原生加密
    if ext in PDF_EXTS and _is_pdf_encrypted(path):
        result.update(encrypted=True, enc_type="pdf",
                      note="PDF 原生打开密码（AES-256），可用密码阅读器打开")
        return result
    # Office 原生加密（OOXML + 老式 xls/doc/ppt/wps 的 ECMA376 容器）
    if (ext in OFFICE_OOXML or ext in LEGACY_DOCS) and is_office_encrypted(path):
        result.update(encrypted=True, enc_type="office",
                      note="Office 原生打开密码，可用 Excel/Word/WPS 打开时输密码")
        return result
    # 带密码的 ZIP（含各类压缩包后缀）
    if ext in ARCHIVE_EXTS and is_zip_encrypted(path):
        result.update(encrypted=True, enc_type="zip_aes",
                      note="AES-256 密码压缩包")
        return result
    result["note"] = "未检测到加密（明文文件）"
    return result


# ============================================================
# 通用检测
# ============================================================
def is_protected(path: str, method: str = None) -> bool:
    """检测文件是否已处于加密保护状态。"""
    if not os.path.exists(path):
        return False
    method = method or file_kind(path)
    if method == "office":
        return is_office_encrypted(path)
    if method == "inplace":
        return is_inplace_encrypted(path)
    if method == "zip":
        return is_zip_encrypted(path) or is_encrypted(path)
    if method == "enc":
        return is_encrypted(path)
    return False
