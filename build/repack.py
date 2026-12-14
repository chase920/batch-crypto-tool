# -*- coding: utf-8 -*-
"""
把修复后的 app.py / core.crypto_core / web 前端 / xlrd 注入原 PyInstaller
单文件包，保留原 bootloader 与全部依赖（UOS 包 Python 3.8、Windows 包 3.11）。

用法:
  python repack.py <原二进制> <目标Python解释器> <源码目录> <xlrd目录> <输出>
"""
import marshal
import os
import struct
import subprocess
import sys
import tempfile
import zlib

COOKIE_MAGIC = b'MEI\014\013\012\013\016'
COOKIE_FORMAT = '!8sIIII64s'
COOKIE_LEN = struct.calcsize(COOKIE_FORMAT)
TOC_FORMAT = '!IIIIBc'
TOC_LEN = struct.calcsize(TOC_FORMAT)
HERE = os.path.dirname(os.path.abspath(__file__))


def compile_with(python, src, filename):
    fd, out = tempfile.mkstemp(suffix='.marshal')
    os.close(fd)
    try:
        subprocess.check_call(
            [python, os.path.join(HERE, 'compile_code.py'), src, filename, out])
        with open(out, 'rb') as f:
            return f.read()
    finally:
        os.remove(out)


def rebuild_pyz(original_pyz, replacements):
    """replacements: {模块名: (类型0/1, marshal字节)}，可新增模块。"""
    toc_offset = struct.unpack('!I', original_pyz[8:12])[0]
    toc = marshal.loads(original_pyz[toc_offset:])
    entries = []
    seen = set()
    for name, (typ, pos, length) in toc:
        if name in replacements:
            typ, marshaled = replacements[name]
            blob = zlib.compress(marshaled)
        else:
            blob = original_pyz[pos:pos + length]
        entries.append((name, typ, blob))
        seen.add(name)
    for name, (typ, marshaled) in replacements.items():
        if name not in seen:
            entries.append((name, typ, zlib.compress(marshaled)))
    out = bytearray(original_pyz[:12])
    new_toc = []
    for name, typ, blob in entries:
        new_toc.append((name, (typ, len(out), len(blob))))
        out += blob
    toc_pos = len(out)
    out += marshal.dumps(new_toc)
    struct.pack_into('!I', out, 8, toc_pos)
    return bytes(out)


def parse_carchive(data):
    cookie_pos = data.rfind(COOKIE_MAGIC)
    if cookie_pos < 0:
        raise ValueError('找不到 PyInstaller cookie')
    magic, pkg_len, toc_off, toc_len, pyver, pylib = struct.unpack_from(
        COOKIE_FORMAT, data, cookie_pos)
    archive_start = cookie_pos + COOKIE_LEN - pkg_len
    toc_data = data[archive_start + toc_off:
                    archive_start + toc_off + toc_len]
    entries = []
    pos = 0
    while pos < len(toc_data):
        entry_len, offset, length, ulength, cflag, typecode = \
            struct.unpack_from(TOC_FORMAT, toc_data, pos)
        name = toc_data[pos + TOC_LEN:pos + entry_len]
        name = name.rstrip(b'\x00').decode('utf-8')
        entries.append({
            'name': name, 'offset': offset, 'length': length,
            'ulength': ulength, 'cflag': cflag,
            'typecode': typecode,
            'blob': data[archive_start + offset:
                         archive_start + offset + length],
        })
        pos += entry_len
    return {
        'bootloader': data[:archive_start],
        'entries': entries, 'pyver': pyver, 'pylib': pylib,
        'tail': data[cookie_pos + COOKIE_LEN:],
    }


def build_carchive(parsed, replacements):
    """replacements: {条目名: 未压缩字节}，按原压缩标记重新压缩。"""
    out = bytearray()
    toc = bytearray()
    for entry in parsed['entries']:
        name = entry['name']
        if name in replacements:
            raw = replacements[name]
            if entry['cflag']:
                blob = zlib.compress(raw)
            else:
                blob = raw
            ulength = len(raw)
        else:
            blob = entry['blob']
            ulength = entry['ulength']
        offset = len(out)
        out += blob
        name_bytes = name.encode('utf-8') + b'\x00'
        entry_len = TOC_LEN + len(name_bytes)
        # TOC 条目长度补齐到 16 的倍数（与 PyInstaller 一致）
        padded = (entry_len + 15) // 16 * 16
        name_bytes += b'\x00' * (padded - entry_len)
        toc += struct.pack(
            TOC_FORMAT, padded, offset, len(blob), ulength,
            entry['cflag'], entry['typecode']) + name_bytes
    toc_offset = len(out)
    out += toc
    pkg_len = len(out) + COOKIE_LEN
    out += struct.pack(COOKIE_FORMAT, COOKIE_MAGIC, pkg_len, toc_offset,
                       len(toc), parsed['pyver'], parsed['pylib'])
    return parsed['bootloader'] + bytes(out) + parsed['tail']


def main():
    original, python, src_dir, xlrd_dir, output = sys.argv[1:6]
    with open(original, 'rb') as f:
        data = f.read()
    parsed = parse_carchive(data)
    names = {e['name'] for e in parsed['entries']}
    sep = '\\' if 'web\\app.js' in names else '/'
    # PYZ：替换 crypto_core，新增 xlrd（.xls 自查表读取）
    pyz_entry = [e for e in parsed['entries'] if e['name'] == 'PYZ-00.pyz'][0]
    pyz_replacements = {
        'core.crypto_core': (0, compile_with(
            python, os.path.join(src_dir, 'core', 'crypto_core.py'),
            'core/crypto_core.py')),
    }
    if xlrd_dir and os.path.isdir(xlrd_dir):
        for fn in sorted(os.listdir(xlrd_dir)):
            if not fn.endswith('.py'):
                continue
            mod = 'xlrd' if fn == '__init__.py' else 'xlrd.' + fn[:-3]
            typ = 1 if fn == '__init__.py' else 0
            pyz_replacements[mod] = (typ, compile_with(
                python, os.path.join(xlrd_dir, fn), 'xlrd/' + fn))
    new_pyz = rebuild_pyz(pyz_entry['blob'], pyz_replacements)
    replacements = {
        'app': compile_with(
            python, os.path.join(src_dir, 'app.py'), 'app.py'),
        'PYZ-00.pyz': new_pyz,
    }
    for fn in ('app.js', 'index.html', 'style.css'):
        with open(os.path.join(src_dir, 'web', fn), 'rb') as f:
            replacements['web' + sep + fn] = f.read()
    result = build_carchive(parsed, replacements)
    with open(output, 'wb') as f:
        f.write(result)
    print('written', output, len(result), 'bytes; pyver', parsed['pyver'])


if __name__ == '__main__':
    main()
