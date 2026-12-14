# -*- coding: utf-8 -*-
"""六个问题的回归测试。运行：python -m pytest tests/ 或直接 python tests/test_regressions.py"""
import io
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import app  # noqa: E402
from core import crypto_core as cc  # noqa: E402

TMP = tempfile.mkdtemp(prefix='benc-test-')


def write(name, data):
    path = os.path.join(TMP, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = 'wb' if isinstance(data, bytes) else 'w'
    with open(path, mode, encoding=None if mode == 'wb' else 'utf-8') as f:
        f.write(data)
    return path


def run(files, mode, password='', pwd_mode='manual', auto_delete=True):
    app.TASK['keylist'] = []
    app.run_task(files=files, mode=mode, password=password,
                 pwd_mode=pwd_mode, convert_slash=False, auto_delete=auto_delete)
    return app.TASK


def row_for(path, method=None):
    return {'row': 1, 'name': os.path.basename(path), 'full': path,
            'actual': path, 'method': method or cc.file_kind(path)}


def test_csv_becomes_encrypted_xlsx():
    # CSV 无原生密码：转同名 xlsx 加打开密码，解密还原 csv
    p = write('data.csv', 'a,b\n001,2\n')
    t = run([row_for(p)], 'encrypt', 'Test1234')
    assert t['success'] == 1, t['results']
    xlsx = os.path.splitext(p)[0] + '.xlsx'
    assert not os.path.exists(p) and os.path.exists(xlsx)
    assert cc.is_office_encrypted(xlsx)
    item = {'row': 1, 'name': 'data.csv', 'full': p, 'actual': xlsx,
            'plain_path': p, 'enc_path': xlsx, 'method': 'csv'}
    t = run([item], 'decrypt', 'Test1234')
    assert t['success'] == 1, t['results']
    assert open(p, encoding='utf-8-sig').read() == 'a,b\n001,2\n'

def test_xls_native_password():
    import xlwt
    p = os.path.join(TMP, 'book.xls')
    wb = xlwt.Workbook()
    ws = wb.add_sheet('Sheet1')
    ws.write(0, 0, 'hello')
    for i in range(100):
        ws.write(i + 1, 0, 'row-%d' % i)
    wb.save(p)
    assert cc.file_kind(p) == 'office'
    t = run([row_for(p)], 'encrypt', 'Test1234')
    assert t['success'] == 1, t['results']
    info = cc.detect_file(p)
    assert info['encrypted'] and info['enc_type'] == 'office'
    assert not cc.is_encrypted(p)  # 不是原地乱码格式
    # 错误密码应被拒绝
    t = run([row_for(p)], 'decrypt', 'wrong')
    assert t['failed'] == 1
    t = run([row_for(p)], 'decrypt', 'Test1234')
    assert t['success'] == 1 and not cc.detect_file(p)['encrypted']


def test_random_password_ignores_stale():
    p = write('note.txt', 'secret')
    item = row_for(p)
    item['pwd'] = 'OldPassword123'
    t = run([item], 'encrypt', password='OldPassword123', pwd_mode='random')
    assert t['success'] == 1
    generated = t['keylist'][0]['password']
    assert generated != 'OldPassword123' and len(generated) == 24
    t2 = run([row_for(p)], 'decrypt', generated)
    assert t2['success'] == 1


def test_zip_suffix_not_stacked():
    # a.pdf 被打包为 a.pdf.zip，解密应还原 a.pdf 而非 a.pdf.zip
    p = write('doc.pdf', b'%PDF-fake-content')
    dst = p + '.zip'
    cc.encrypt_zip(p, dst, 'pw123456')
    os.remove(p)
    item = {'row': 1, 'name': 'doc.pdf', 'full': p, 'actual': dst,
            'plain_path': p, 'enc_path': dst, 'method': 'zip'}
    t = run([item], 'decrypt', 'pw123456')
    assert t['success'] == 1, t['results']
    assert os.path.exists(p) and open(p, 'rb').read() == b'%PDF-fake-content'
    # a.zip 加密为 a.zip.zip，解密还原 a.zip
    z = write('arc.zip', b'PK-fake')
    cc.encrypt_zip(z, z + '.zip', 'pw123456')
    os.remove(z)
    item = {'row': 1, 'name': 'arc.zip', 'full': z, 'actual': z + '.zip',
            'plain_path': z, 'enc_path': z + '.zip', 'method': 'zip'}
    t = run([item], 'decrypt', 'pw123456')
    assert t['success'] == 1
    assert os.path.exists(z) and not os.path.exists(z + '.zip.zip')


def test_keylist_import_marks_encrypted():
    p = write('list.csv', 'x,y\n3,4\n')
    t = run([row_for(p)], 'encrypt', 'ListPw123')
    assert t['success'] == 1
    items = list(t['keylist'])
    handler = app.Handler.__new__(app.Handler)
    captured = {}
    handler._send = lambda code, body, ct=None: captured.update(body)
    for content in (json.dumps({'items': items}),
                    '序号,文件名,加密方式,密码,原始完整路径,本机明文路径,'
                    '本机密文路径,大小(字节),加密时间\r\n'
                    '1,list.csv,转XLSX原生密码,ListPw123,%s,%s,%s,8,2026-01-01\r\n'
                    % (p, p, os.path.splitext(p)[0] + '.xlsx')):
        handler._json_body = lambda c=content: {'content': c}
        handler.api_import_keylist()
        assert captured['rows'][0]['encrypted'] is True, captured
        assert captured['enc_count'] == 1


def test_table_title_matching():
    import openpyxl
    target = write('sub/report.xlsx', b'fake')
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = '说明'
    ws.append(['随便写点什么'])
    ws2 = wb.create_sheet('清单')
    ws2.append(['自查表标题行'])
    ws2.append(['序号', '备注', '文件名称', '存放路径', '状态'])
    ws2.append([1, 'x', 'report.xlsx', os.path.dirname(target), ''])
    table = os.path.join(TMP, 'check.xlsx')
    wb.save(table)
    # 故意传错的固定列，标题匹配应纠正
    rows, matched = app.parse_excel(table, path_col=9, name_col=10,
                                    sheet_index=0, header_row=1)
    assert matched['mode'] == 'title', matched
    assert matched['sheet'] == '清单'
    assert rows and rows[0]['full'] == target, rows


def test_table_full_path_title():
    import openpyxl
    target = write('full/a.csv', 'a\n')
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(['完整路径'])
    ws.append([target])
    table = os.path.join(TMP, 'full.xlsx')
    wb.save(table)
    rows, matched = app.parse_excel(table, 9, 10, 0, 1)
    assert matched['mode'] == 'title'
    assert rows[0]['name'] == 'a.csv' and rows[0]['full'] == target


def test_folder_random_batch_all_files():
    # 文件夹扫描后随机密码批量加密：全部文件都要处理，
    # 中间混入一个坏条目也不能中断整批
    folder = os.path.join(TMP, 'folder')
    os.makedirs(os.path.join(folder, 'sub'), exist_ok=True)
    for i in range(5):
        with open(os.path.join(folder, 'f%d.txt' % i), 'w') as f:
            f.write('hello %d' % i)
        with open(os.path.join(folder, 'sub', 'd%d.csv' % i), 'w') as f:
            f.write('a,b\n1,2\n')
    rows = app.scan_folder(folder, True, False)
    assert len(rows) == 10, rows
    rows.insert(1, 'bad-item')  # 异常条目：只记失败，不中断整批
    t = run(rows, 'encrypt', pwd_mode='random')
    assert t['success'] == 10, t['results']
    assert t['done'] == 11 and t['failed'] == 1 and t['finished'] is True
    assert len(t['keylist']) == 10
    assert len({k['password'] for k in t['keylist']}) == 10


def test_scan_marks_already_encrypted():
    # 截图场景：文件夹里多数文件此前已加密，只剩一个明文。
    # 扫描时就应标明已加密，批量时跳过并给出原因，而不是看似没处理。
    import openpyxl
    folder = os.path.join(TMP, 'mixed')
    os.makedirs(folder, exist_ok=True)
    plain = os.path.join(folder, 'plain.xlsx')
    wb = openpyxl.Workbook(); wb.active['A1'] = 'hi'; wb.save(plain)
    enc_xlsx = os.path.join(folder, 'enc.xlsx')
    wb.save(enc_xlsx); cc.encrypt_office_inplace(enc_xlsx, 'Pw123456')
    et = os.path.join(folder, 'list.et')
    open(et, 'w').write('x'); cc.encrypt_inplace(et, 'Pw123456')
    zsrc = os.path.join(folder, 'doc.pdf')
    open(zsrc, 'wb').write(b'%PDF-fake')
    cc.encrypt_zip(zsrc, zsrc + '.zip.zip', 'Pw123456'); os.remove(zsrc)
    old_xls = os.path.join(folder, 'old.xls')
    open(old_xls, 'wb').write(b'fake-xls'); cc.encrypt_inplace(old_xls, 'Pw123456')
    rows = app.scan_folder(folder, True, False)
    by_name = {r['name']: r for r in rows}
    assert by_name['plain.xlsx']['encrypted'] is False
    for n in ('enc.xlsx', 'list.et', 'doc.pdf.zip.zip', 'old.xls'):
        assert by_name[n]['encrypted'] is True, (n, by_name[n])
        assert by_name[n]['note']
    t = run(rows, 'encrypt', pwd_mode='random')
    assert t['success'] == 1 and t['skipped'] == 4, t['results']
    assert all(r['message'] == '文件已加密'
               for r in t['results'] if r['status'] == 'skip')


def test_zip_encrypts_inplace_no_wrap():
    # zip 直接在原文件上加密码，不生成 .zip.zip，条目保留
    import zipfile
    p = os.path.join(TMP, 'arc.zip')
    with zipfile.ZipFile(p, 'w') as z:
        z.writestr('a.txt', 'hello')
        z.writestr('sub/b.txt', 'world')
    t = run([row_for(p)], 'encrypt', 'ZipPw123')
    assert t['success'] == 1, t['results']
    assert os.path.exists(p) and not os.path.exists(p + '.zip')
    assert cc.is_zip_encrypted(p)
    assert cc.zip_inner_names(p) == ['a.txt', 'sub/b.txt']
    t = run([row_for(p)], 'decrypt', 'ZipPw123')
    assert t['success'] == 1, t['results']
    assert not cc.is_zip_encrypted(p)
    with zipfile.ZipFile(p) as z:
        assert z.read('a.txt') == b'hello'


def test_other_archive_inplace_same_name():
    # 7z/rar 无可写原生密码：打包 AES 密码 zip，仅凭密码可打开
    p = write('data.7z', b'fake-7z-content')
    t = run([row_for(p)], 'encrypt', 'Pw123456')
    assert t['success'] == 1, t['results']
    assert os.path.exists(p + '.zip') and cc.is_zip_encrypted(p + '.zip')
    t = run([row_for(p + '.zip')], 'decrypt', 'Pw123456')
    assert t['success'] == 1
    assert open(p, 'rb').read() == b'fake-7z-content'


def test_et_native_password():
    # ET（BIFF8 变体）与 XLS 相同原生打开密码，不再乱码
    import xlwt
    p = os.path.join(TMP, 'book.et')
    wb = xlwt.Workbook(); ws = wb.add_sheet('S'); ws.write(0, 0, 'hello')
    wb.save(p)
    assert cc.file_kind(p) == 'office'
    t = run([row_for(p)], 'encrypt', 'Test1234')
    assert t['success'] == 1, t['results']
    info = cc.detect_file(p)
    assert info['encrypted'] and info['enc_type'] == 'office'
    assert not cc.is_encrypted(p)
    t = run([row_for(p)], 'decrypt', 'Test1234')
    assert t['success'] == 1 and not cc.detect_file(p)['encrypted']


def test_et_multistream_native_password():
    # 真实 ET 是多流 OLE（Workbook+SummaryInformation+ETExtData+存储），
    # CFB 重建必须保留全部流，否则找不到 Workbook/FilePass
    import xlwt
    p = os.path.join(TMP, 'multi.et')
    wb = xlwt.Workbook(); ws = wb.add_sheet('Sheet1'); ws.write(0, 0, 'hello')
    wb.save(p)
    root = cc._ole_collect(open(p, 'rb').read())
    for name, data in [('SummaryInformation', b'\x00' * 200),
                       ('DocumentSummaryInformation', b'\x00' * 300),
                       ('ETExtData', b'ETDATA' * 100)]:
        root['children'].append({'name': name, 'clsid': None, 'children': [],
                                 'data': data, 'is_storage': False})
    root['children'].append({
        'name': '_VBA_PROJECT_CUR', 'clsid': None, 'data': None,
        'is_storage': True, 'children': [
            {'name': 'VBA', 'clsid': None, 'data': None, 'is_storage': True,
             'children': [{'name': 'dir', 'clsid': None, 'children': [],
                           'data': b'\x00' * 500, 'is_storage': False}]}]})
    with open(p, 'wb') as f:
        f.write(cc._cfb_build(root))
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    assert cc.detect_file(p)['encrypted']
    t = run([row_for(p)], 'decrypt', '1234')
    assert t['success'] == 1 and not cc.detect_file(p)['encrypted']


def test_csv_scan_decrypt_restores_csv():
    # 文件夹扫描解密（无清单）：csv 转出的 xlsx 凭来源标记还原 csv；
    # 普通 xlsx 解密后仍是 xlsx，格式不变
    p = write('scan.csv', 'a,b\n001,2\n')
    t = run([row_for(p)], 'encrypt', 'Test1234')
    assert t['success'] == 1
    xlsx = os.path.splitext(p)[0] + '.xlsx'
    t = run([row_for(xlsx)], 'decrypt', 'Test1234')  # method=office 扫描行
    assert t['success'] == 1, t['results']
    assert os.path.exists(p) and not os.path.exists(xlsx)
    assert open(p, encoding='utf-8-sig').read() == 'a,b\n001,2\n'
    import openpyxl
    q = os.path.join(TMP, 'plain.xlsx')
    wb = openpyxl.Workbook(); wb.active.append(['x']); wb.save(q)
    t = run([row_for(q)], 'encrypt', 'Test1234')
    assert t['success'] == 1
    t = run([row_for(q)], 'decrypt', 'Test1234')
    assert t['success'] == 1 and os.path.exists(q)
    assert not os.path.exists(os.path.splitext(q)[0] + '.csv')


def test_fake_xls_variants():
    # 银行导出伪 xls：HTML 表格 / XML Spreadsheet / CSV 文本 / xlsx 改名
    html = ('<html><body><table><tr><td>名称</td><td>金额</td></tr>'
            '<tr><td>甲</td><td>001</td></tr></table></body></html>')
    p = write('bank.xls', html)
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    xlsx = os.path.splitext(p)[0] + '.xlsx'
    assert os.path.exists(xlsx) and not os.path.exists(p)
    assert cc.is_office_encrypted(xlsx)
    t = run([row_for(xlsx)], 'decrypt', '1234')
    assert t['success'] == 1 and os.path.exists(p)
    assert '甲' in open(p, encoding='utf-8-sig').read()

    xml = ('<?xml version="1.0"?>'
           '<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"'
           ' xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">'
           '<Worksheet ss:Name="S"><Table><Row><Cell><Data>乙</Data>'
           '</Cell></Row></Table></Worksheet></Workbook>')
    p = write('xml.xls', xml)
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    xlsx = os.path.splitext(p)[0] + '.xlsx'
    t = run([row_for(xlsx)], 'decrypt', '1234')
    assert t['success'] == 1 and '乙' in open(p, encoding='utf-8-sig').read()

    p = write('text.xls', 'a,b\n001,2\n')
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    xlsx = os.path.splitext(p)[0] + '.xlsx'
    t = run([row_for(xlsx)], 'decrypt', '1234')
    assert t['success'] == 1 and os.path.exists(p)

    import openpyxl
    p = os.path.join(TMP, 'renamed.xls')
    wb = openpyxl.Workbook(); wb.active.append(['丙']); wb.save(p)
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    assert os.path.exists(p) and cc.is_office_encrypted(p)
    t = run([row_for(p)], 'decrypt', '1234')
    assert t['success'] == 1 and os.path.exists(p)


def test_csv_illegal_chars_and_gz_native():
    # 全量表 CSV 含控制字符：转 xlsx 前剔除，不再报 cannot be used
    p = write('full.csv', b'name,amt\nSINGAPORE3\x03807169.10,5\n')
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    xlsx = os.path.splitext(p)[0] + '.xlsx'
    t = run([row_for(xlsx)], 'decrypt', '1234')
    assert t['success'] == 1 and os.path.exists(p)

    # gz 无原生密码：转 AES 密码 zip（弹密码框），解密还原 .gz
    import gzip
    p = os.path.join(TMP, 'data.csv.gz')
    with gzip.open(p, 'wb') as f:
        f.write(b'a,b\n1,2\n')
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    zpath = os.path.join(TMP, 'data.csv.zip')
    assert os.path.exists(zpath) and not os.path.exists(p)
    assert cc.is_zip_encrypted(zpath)
    assert cc.zip_inner_names(zpath) == ['data.csv']
    t = run([row_for(zpath)], 'decrypt', '1234')
    assert t['success'] == 1 and os.path.exists(p)
    with gzip.open(p, 'rb') as f:
        assert f.read() == b'a,b\n1,2\n'

    # tar.gz 同理
    import tarfile, io as _io
    p = os.path.join(TMP, 'pack.tgz')
    with tarfile.open(p, 'w:gz') as tar:
        data = b'hello'
        info = tarfile.TarInfo('a.txt'); info.size = len(data)
        tar.addfile(info, _io.BytesIO(data))
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    zpath = os.path.join(TMP, 'pack.zip')
    assert os.path.exists(zpath)
    t = run([row_for(zpath)], 'decrypt', '1234')
    assert t['success'] == 1 and os.path.exists(p)
    with tarfile.open(p, 'r:gz') as tar:
        assert tar.extractfile('a.txt').read() == b'hello'


def test_no_native_password_formats_wrap_zip():
    # doc/txt/图片等无原生密码：打包 AES 密码 zip，不再原地乱码
    for name, data in [('a.doc', b'\xd0\xcf\x11\xe0fake-doc'),
                       ('b.txt', '你好'.encode()),
                       ('c.jpg', b'\xff\xd8\xff\xe0fake-jpg'),
                       ('d.odt', b'PK\x03\x04fake-odt'),
                       ('e.rtf', b'{\\rtf1 hello}')]:
        p = write(name, data)
        t = run([row_for(p)], 'encrypt', '1234')
        assert t['success'] == 1, (name, t['results'])
        assert os.path.exists(p + '.zip')
        assert cc.is_zip_encrypted(p + '.zip')
        assert cc.zip_inner_names(p + '.zip') == [name]
        t = run([row_for(p + '.zip')], 'decrypt', '1234')
        assert t['success'] == 1 and open(p, 'rb').read() == data

    # docx 内容改名的 .doc：OOXML 原生打开密码，格式不变
    import openpyxl as _oxl
    p = os.path.join(TMP, 'renamed.doc')
    _wb = _oxl.Workbook(); _wb.active.append(['x']); _wb.save(p)
    assert cc.file_kind(p) == 'office'
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1, t['results']
    assert os.path.exists(p) and cc.is_office_encrypted(p)
    t = run([row_for(p)], 'decrypt', '1234')
    assert t['success'] == 1 and os.path.exists(p)


def test_csv_fidelity_and_plain_skip():
    # =公式、尾随空列、GBK、CRLF 往返保真
    data = 'a,b,,\r\n="000123",x,,\r\n'.encode('gb18030')
    p = write('fid.csv', data)
    t = run([row_for(p)], 'encrypt', '123456')
    assert t['success'] == 1, t['results']
    xlsx = os.path.splitext(p)[0] + '.xlsx'
    t = run([row_for(xlsx)], 'decrypt', '123456')
    assert t['success'] == 1
    rows = open(p, 'rb').read().decode('gb18030').split('\r\n')
    assert rows[0] == 'a,b,,' and '000123' in rows[1], rows
    # 明文 zip 解密应跳过且不改动
    import zipfile as _zf
    p = os.path.join(TMP, 'plain.zip')
    with _zf.ZipFile(p, 'w') as z:
        z.writestr('a.txt', 'hi'); z.comment = b'keepme'
    before = open(p, 'rb').read()
    t = run([row_for(p)], 'decrypt', '123456')
    assert t['skipped'] == 1 and open(p, 'rb').read() == before
    # auto_delete 关：csv 与 txt 原件保留
    p = write('keep.csv', 'a,b\n1,2\n')
    t = run([row_for(p)], 'encrypt', '123456', auto_delete=False)
    assert t['success'] == 1 and os.path.exists(p)
    p = write('keep.txt', 'hello')
    t = run([row_for(p)], 'encrypt', '123456', auto_delete=False)
    assert t['success'] == 1 and os.path.exists(p)
    assert os.path.exists(p + '.zip')


def test_gbk_zip_names_and_tar_symlink():
    # GBK 条目名原地加密不乱码
    import struct as _st
    name_gbk = '中文文件.txt'.encode('gbk')
    p = os.path.join(TMP, 'gbk.zip')
    import zipfile as _zf
    with _zf.ZipFile(p, 'w') as z:
        z.writestr('placeholder.txt', 'data')
    raw = open(p, 'rb').read().replace(b'placeholder.txt',
                                       name_gbk.ljust(15, b'_'))
    open(p, 'wb').write(raw)
    cc.encrypt_zip_inplace(p, '123456')
    names = cc.zip_inner_names(p)
    assert names and '中文文件' in names[0], names
    cc.decrypt_zip_inplace(p, '123456')
    assert '中文文件' in cc.zip_inner_names(p)[0]
    # tar 符号链接/权限往返
    import tarfile, io as _io
    p = os.path.join(TMP, 'link.tar')
    with tarfile.open(p, 'w') as tar:
        info = tarfile.TarInfo('real.txt')
        info.size = 2; info.mode = 0o640; info.mtime = 1700000000
        tar.addfile(info, _io.BytesIO(b'hi'))
        link = tarfile.TarInfo('link.txt')
        link.type = tarfile.SYMTYPE; link.linkname = 'real.txt'
        tar.addfile(link)
    t = run([row_for(p)], 'encrypt', '123456')
    assert t['success'] == 1, t['results']
    zpath = os.path.join(TMP, 'link.zip')
    t = run([row_for(zpath)], 'decrypt', '123456')
    assert t['success'] == 1 and os.path.exists(p)
    with tarfile.open(p) as tar:
        members = {m.name: m for m in tar.getmembers()}
    assert members['link.txt'].issym()
    assert members['link.txt'].linkname == 'real.txt'
    assert members['real.txt'].mode == 0o640


def test_journal_encrypted_and_recovery():
    # 密码日志加密落盘，明文密码不出现在文件里
    p = write('j.txt', 'hello')
    t = run([row_for(p)], 'encrypt', 'Secret123', pwd_mode='manual')
    assert t['success'] == 1
    raw = open(app.JOURNAL_PATH, encoding='utf-8').read()
    assert 'Secret123' not in raw
    entries = app.journal_entries()
    assert any(e.get('password') == 'Secret123' for e in entries)
    # 恢复：planned 无 done 且密文存在
    enc = p + '.zip'
    app.journal_password({'status': 'planned', 'name': 'j.txt',
                          'plain_path': p, 'enc_path': enc,
                          'password': 'Secret123'})
    assert any(e['enc_path'] == enc for e in app.recovery_items())
    # 日志失败禁止加密
    orig = app.JOURNAL_PATH
    app.JOURNAL_PATH = os.path.join(TMP, 'no-such-dir', 'x', 'j.jsonl')
    # 让目录不可写：指向一个文件当目录
    blocker = write('blocker', 'x')
    app.JOURNAL_PATH = os.path.join(blocker, 'j.jsonl')
    try:
        p2 = write('j2.txt', 'data')
        t = run([row_for(p2)], 'encrypt', 'Secret123')
        assert t['success'] == 0 and os.path.exists(p2)
        assert not os.path.exists(p2 + '.zip')
    finally:
        app.JOURNAL_PATH = orig


def test_streaming_enc_format():
    data = os.urandom(1500000)
    p = write('big.bin', data)
    cc.encrypt_file(p, p + '.enc', '123456')
    cc.decrypt_file(p + '.enc', p + '.out', '123456')
    assert open(p + '.out', 'rb').read() == data
    try:
        cc.decrypt_file(p + '.enc', p + '.bad', 'wrongpass')
        raise AssertionError('wrong password accepted')
    except ValueError:
        pass


if __name__ == '__main__':
    tests = [v for k, v in sorted(globals().items())
             if k.startswith('test_')]
    for fn in tests:
        fn()
        print('PASS', fn.__name__)
    shutil.rmtree(TMP, ignore_errors=True)
    print('ALL %d TESTS PASSED' % len(tests))
