# -*- coding: utf-8 -*-
"""用目标版本 Python 把源码编译为 marshal 代码对象。
用法: python compile_code.py <源码> <代码内文件名> <输出>"""
import marshal
import sys

src, filename, out = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, 'rb') as f:
    code = compile(f.read(), filename, 'exec', dont_inherit=True)
with open(out, 'wb') as f:
    f.write(marshal.dumps(code))
