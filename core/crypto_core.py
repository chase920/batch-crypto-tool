# -*- coding: utf-8 -*-
"""
加密核心模块（v3 · 单一加密方式）
================================
新加密全部统一为一种方式，杜绝多方式歧义、格式转置与损坏：

  AES-256 密码 ZIP
  · 所有格式（xlsx/xls/et/csv/tsv/txt/doc/pdf/图片/压缩包等）一律打包为带
    AES-256 打开密码的标准 .zip，压缩包内保留原始文件名与原始字节。
  · 不做任何格式转置（不把 xls 转 xlsx、不把 csv 转 xlsx）。
  · 生成后先以密码回读并逐字节校验 SHA-256，确认压缩包完好可用。
  · 校验通过后由上层强制移除明文原件；移除失败立即回滚删除压缩包并报错，
    绝不出现「明文原件仍在、看起来像没加密」的情况。
  · 凭密码用任意解压软件即可取出原文件，不依赖本工具，也不会出现
    Office/WPS 输入密码后提示「文件损坏」。

解密侧兼容历史密文（仅解密，不再产生）：
  · 旧版 Office/PDF 原生打开密码（ECMA376 Agile / pypdf）
  · 旧版原地 AES-256-GCM（BENC1F1E 魔数）与旧 .enc
  · AES-256 密码 ZIP（当前统一方式）
"""

import hashlib
import io
import os
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b"BENC1F1E"          # 8 字节文件魔数（仅历史 inplace/enc）
VERSION = 1
ITERATIONS = 200_000          # PBKDF2 迭代次数（历史格式）
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32

OFFICE_OOXML = {
    ".xlsx", ".xlsm", ".xltx", ".xltm",
    ".docx", ".docm", ".dotx", ".dotm",
    ".pptx", ".pptm", ".potx", ".potm",
}
PDF_EXTS = {".pdf"}
LEGACY_DOCS = {".doc", ".ppt", ".xls", ".xlt", ".xlsb", ".wps", ".et", ".wpt", ".dps", ".ett"}
INTEXT = {".csv", ".tsv", ".txt"}
ARCHIVE_EXTS = {
    ".zip", ".gz", ".tgz", ".tar", ".bz2", ".tbz2", ".xz", ".txz",
    ".7z", ".rar", ".z", ".lz", ".lzma", ".cab", ".iso", ".jar", ".war",
}
# 兼容历史清单中的方法名；新加密不再使用这些方式
LEGACY_METHODS = ("office", "inplace", "enc")


# ============================================================
# 方式判定：唯一加密方式
# ============================================================
def file_kind(path: str) -> str:
    """所有文件统一返回 'zip'（AES-256 密码 ZIP），不存在多种加密方式。"""
    return "zip"


def is_pdf(path: str) -> bool:
    return os.path.splitext(path)[1].lower() in PDF_EXTS


def is_legacy_office(path: str) -> bool:
    return os.path.splitext(path)[1].lower() in LEGACY_DOCS


# ============================================================
# 唯一加密入口：AES-256 密码 ZIP（生成 + 完整性校验）
# ============================================================
def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def encrypt_zip(src_path: str, dst_path: str, password: str) -> int:
    """把任意文件打包为 AES-256 密码 zip，并以密码回读校验原始字节完全一致。

    dst_path 通常为 src_path + '.zip'；压缩包内保留原始文件名与全部原始字节。
    返回明文字节数。校验失败时删除临时文件并抛错，不留损坏压缩包。
    """
    if not password:
        raise ValueError("密码不能为空")
    if not os.path.isfile(src_path):
        raise FileNotFoundError("源文件不存在：" + src_path)
    if os.path.abspath(src_path) == os.path.abspath(dst_path):
        raise ValueError("压缩包路径不能与源文件相同")

    import pyzipper
    arcname = os.path.basename(src_path)
    src_hash = _sha256_file(src_path)
    plain_size = os.path.getsize(src_path)
    tmp = dst_path + ".benc_tmp"
    try:
        with pyzipper.AESZipFile(
            tmp, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as z:
            z.setpassword(password.encode("utf-8"))
            z.write(src_path, arcname=arcname)
        # 完整性校验：用密码回读，确认 AES 解密与 CRC 均正常且内容逐字节一致
        with pyzipper.AESZipFile(tmp) as z:
            z.setpassword(password.encode("utf-8"))
            names = [n for n in z.namelist() if not n.endswith("/")]
            if len(names) != 1 or os.path.basename(names[0]) != arcname:
                raise IOError("密码包校验失败：条目名称与原件不符")
            h = hashlib.sha256()
            total = 0
            with z.open(names[0]) as g:
                for chunk in iter(lambda: g.read(1024 * 1024), b""):
                    h.update(chunk)
                    total += len(chunk)
            if total != plain_size or h.hexdigest() != src_hash:
                raise IOError("密码包校验失败：内容与原件不一致")
        os.replace(tmp, dst_path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return plain_size


def decrypt_zip(src_path: str, out_path: str, password: str) -> int:
    """解密 AES-256 密码 zip，把其中文件还原到 out_path（保持原始文件名与字节）。"""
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
# 检测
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


def is_encrypted(path: str) -> bool:
    """检测文件是否为历史自包含加密格式（BENC1F1E 魔数）。"""
    try:
        with open(path, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except Exception:
        return False


def is_inplace_encrypted(path: str) -> bool:
    return is_encrypted(path)


def _is_pdf_encrypted(path: str) -> bool:
    try:
        from pypdf import PdfReader
        return PdfReader(path).is_encrypted
    except Exception:
        return False


def is_office_encrypted(path: str) -> bool:
    """检测历史 Office 原生打开密码（OOXML OLE2 / 老式 OLE2 容器）。"""
    try:
        import msoffcrypto
        with open(path, "rb") as f:
            return msoffcrypto.OfficeFile(f).is_encrypted()
    except Exception:
        return False


def is_protected(path: str, method: str = None) -> bool:
    """检测文件是否已处于任何加密/密码保护状态，避免重复加密。"""
    if not os.path.exists(path) or not os.path.isfile(path):
        return False
    if is_encrypted(path):
        return True
    ext = os.path.splitext(path)[1].lower()
    if ext in PDF_EXTS and _is_pdf_encrypted(path):
        return True
    if (ext in OFFICE_OOXML or ext in LEGACY_DOCS) and is_office_encrypted(path):
        return True
    if ext in ARCHIVE_EXTS or ext == ".zip":
        return is_zip_encrypted(path)
    return False


# ============================================================
# 历史密文解密兼容（只读，不再产生此类密文）
# ============================================================
def derive_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    if not password:
        raise ValueError("口令不能为空")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, KEY_SIZE)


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


def decrypt_inplace(path: str, password: str) -> int:
    with open(path, "rb") as f:
        blob = f.read()
    plain = decrypt_bytes(blob, password)
    return _atomic_write(path, plain)


def decrypt_file(src_path: str, dst_path: str, password: str) -> int:
    with open(src_path, "rb") as f:
        blob = f.read()
    plain = decrypt_bytes(blob, password)
    parent = os.path.dirname(dst_path)
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    with open(dst_path, "wb") as f:
        f.write(plain)
    return len(plain)


def decrypt_office_inplace(path: str, password: str) -> int:
    """解密历史 Office 原生打开密码文件（OOXML / PDF / 老式 ECMA376 容器）。"""
    if is_pdf(path):
        return _decrypt_pdf_inplace(path, password)
    if is_legacy_office(path):
        return _decrypt_legacy_inplace(path, password)
    import msoffcrypto
    with open(path, "rb") as f:
        office = msoffcrypto.OfficeFile(f)
        office.load_key(password=password)
        buf = io.BytesIO()
        office.decrypt(buf)
    return _atomic_write(path, buf.getvalue())


def _decrypt_legacy_inplace(path: str, password: str) -> int:
    """解密历史老式文档 ECMA376 容器，还原原始二进制。"""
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
    buf = io.BytesIO()
    writer.write(buf)
    return _atomic_write(path, buf.getvalue())


def _atomic_write(path: str, data: bytes) -> int:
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
# 智能识别（解密拖拽/选择文件用）
# ============================================================
def detect_file(path: str) -> dict:
    """识别单个文件的加密状态；method 恒为唯一加密方式 'zip'。
    返回 {path, name, size, method, encrypted, enc_type, note}。
    enc_type: office / pdf / inplace / zip_aes / none（仅用于历史密文识别）
    """
    name = os.path.basename(path)
    size = os.path.getsize(path) if os.path.exists(path) else 0
    ext = os.path.splitext(path)[1].lower()
    result = {
        "path": path, "name": name, "size": size,
        "method": file_kind(path), "encrypted": False,
        "enc_type": "none", "note": "",
    }
    if is_encrypted(path):
        result.update(encrypted=True, enc_type="inplace",
                      note="历史原地加密（AES-256-GCM），用本工具解密还原")
        return result
    if ext in PDF_EXTS and _is_pdf_encrypted(path):
        result.update(encrypted=True, enc_type="pdf",
                      note="历史 PDF 原生打开密码，用本工具解密移除")
        return result
    if (ext in OFFICE_OOXML or ext in LEGACY_DOCS) and is_office_encrypted(path):
        result.update(encrypted=True, enc_type="office",
                      note="历史 Office 打开密码，用本工具解密移除")
        return result
    if (ext in ARCHIVE_EXTS or ext == ".zip") and is_zip_encrypted(path):
        result.update(encrypted=True, enc_type="zip_aes",
                      note="AES-256 密码 ZIP（当前统一方式），凭密码解压还原")
        return result
    result["note"] = "未检测到加密（明文文件）"
    return result
