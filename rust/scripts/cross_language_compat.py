#!/usr/bin/env python3
"""Bidirectional interoperability test between Python baseline and Rust."""
import hashlib
import hmac
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pyzipper

ROOT = pathlib.Path(__file__).resolve().parents[2]
PASSWORD = "Compat-Pass-2026"
PLAINTEXT = b"Python to Rust compatibility fixture\x00\xff"
MAGIC = b"BENC1F1E"
ITERATIONS = 200_000


def derive(password, salt, length):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS, length)


def make_v1(path):
    salt = bytes(range(16))
    nonce = bytes(range(16, 28))
    key = derive(PASSWORD, salt, 32)
    header = MAGIC + b"\x01" + struct.pack(">I", ITERATIONS) + salt + nonce
    path.write_bytes(header + AESGCM(key).encrypt(nonce, PLAINTEXT, None))


def make_v2(path):
    salt = bytes(range(32, 48))
    iv = bytes(range(48, 64))
    material = derive(PASSWORD, salt, 64)
    header = MAGIC + b"\x02" + struct.pack(">I", ITERATIONS) + salt + iv
    encryptor = Cipher(algorithms.AES(material[:32]), modes.CTR(iv)).encryptor()
    ciphertext = encryptor.update(PLAINTEXT) + encryptor.finalize()
    tag = hmac.new(material[32:], header + ciphertext, hashlib.sha256).digest()
    path.write_bytes(header + ciphertext + tag)


def make_python_aes_zip(path):
    payload = b"csv,amount\r\n001,2\r\nraw,\x00\xff\r\n"
    with pyzipper.AESZipFile(path, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(b"Zip-Password-2026")
        archive.writestr("report.csv", payload)


def verify_rust_aes_zip(path):
    with pyzipper.AESZipFile(path, "r") as archive:
        archive.setpassword(b"Zip-Password-2026")
        names = [name for name in archive.namelist() if not name.endswith("/")]
        if names != ["report.csv"]:
            raise AssertionError("Rust AES ZIP contains unexpected entry names")
        if archive.read("report.csv") != b"csv,amount\r\n001,2\r\nraw,\x00\xff\r\n":
            raise AssertionError("Python could not decrypt Rust AES ZIP bytes")


def decrypt_rust_v2(path):
    blob = path.read_bytes()
    header_len = 8 + 1 + 4 + 16 + 16
    if blob[:8] != MAGIC or blob[8] != 2 or len(blob) < header_len + 32:
        raise AssertionError("Rust output has an invalid BENC1F1E v2 header")
    iterations = struct.unpack(">I", blob[9:13])[0]
    salt = blob[13:29]
    iv = blob[29:45]
    material = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, iterations, 64)
    ciphertext, tag = blob[header_len:-32], blob[-32:]
    expected = hmac.new(material[32:], blob[:header_len] + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise AssertionError("Python rejected Rust HMAC")
    decryptor = Cipher(algorithms.AES(material[:32]), modes.CTR(iv)).decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    if plaintext != PLAINTEXT:
        raise AssertionError("Python decrypted Rust output to unexpected bytes")


def main():
    with tempfile.TemporaryDirectory(prefix="benc-cross-language-") as temp:
        directory = pathlib.Path(temp)
        v1 = directory / "python-v1.enc"
        v2 = directory / "python-v2.enc"
        aes_zip = directory / "python-aes.zip"
        make_v1(v1)
        make_v2(v2)
        make_python_aes_zip(aes_zip)
        env = os.environ.copy()
        env.update({
            "BENC_PYTHON_V1": str(v1),
            "BENC_PYTHON_V2": str(v2),
            "BENC_PYTHON_AESZIP": str(aes_zip),
            "BENC_COMPAT_OUT": str(directory / "rust-output"),
        })
        subprocess.run(
            ["cargo", "test", "--manifest-path", str(ROOT / "rust/Cargo.toml"),
             "--test", "python_compat", "--", "--ignored", "--nocapture"],
            cwd=ROOT, env=env, check=True,
        )
        decrypt_rust_v2(directory / "rust-output" / "rust-v2.enc")
        verify_rust_aes_zip(directory / "rust-output" / "rust-aes.zip")
    print("Python <-> Rust v1/v2 and WinZip AES interoperability: PASS")


if __name__ == "__main__":
    main()
