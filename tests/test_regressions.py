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


def test_application_version_matches_v281_release():
    assert app.VERSION == '2.8.1'


def test_page_close_sends_authenticated_keepalive_shutdown_request():
    # sendBeacon 不能附加 X-Benc-Token，会被后端拒绝；卸载请求必须带认证头。
    js_path = os.path.join(app.WEB_DIR, 'app.js')
    with open(js_path, encoding='utf-8') as source:
        js = source.read()
    assert "window.addEventListener('beforeunload'" in js
    assert "fetch('/api/bye'" in js
    assert "headers: authHeaders({ 'Content-Type': 'application/json' })" in js
    assert 'keepalive: true' in js
    assert 'navigator.sendBeacon' not in js



def test_shutdown_decision_respects_grace_and_idle_heartbeat():
    # 主动关闭必须同时满足 bye 与最后心跳宽限期，不能提前退出。
    assert not app.shutdown_decision(105, 90, True, 99, False, grace=6)
    assert app.shutdown_decision(107, 90, True, 99, False, grace=6)
    # 无主动关闭请求时，仍保留心跳超时兜底。
    assert not app.shutdown_decision(179, 90, False, 0, False, timeout=90)
    assert app.shutdown_decision(181, 90, False, 0, False, timeout=90)


def test_shutdown_decision_never_exits_while_task_or_keylist_is_busy():
    # 任务运行中、密码清单尚未导出时，哪怕关闭/心跳超时也不能退出。
    assert not app.shutdown_decision(10000, 0, True, 0, True)
    assert not app.shutdown_decision(10000, 0, False, 0, True)


def test_shutdown_busy_tracks_task_and_unexported_keylist():
    assert app.shutdown_is_busy({'running': True, 'keylist': [],
                                 'keylist_exported': True})
    assert app.shutdown_is_busy({'running': False, 'keylist': [{'password': 'x'}],
                                 'keylist_exported': False})
    assert not app.shutdown_is_busy({'running': False, 'keylist': [],
                                     'keylist_exported': True})
    assert not app.shutdown_is_busy({'running': False, 'keylist': [{'password': 'x'}],
                                     'keylist_exported': True})


def test_api_bye_sets_pending_shutdown_timestamp():
    old_closing, old_bye = app.CLOSING, app.BYE_AT
    try:
        handler = app.Handler.__new__(app.Handler)
        handler._json_body = lambda: {}
        handler._send = lambda code, body: (code, body)
        result = handler.api_bye()
        assert result == (200, {'ok': True})
        assert app.CLOSING is True
        assert app.BYE_AT > 0
    finally:
        app.CLOSING, app.BYE_AT = old_closing, old_bye


def test_page_close_endpoint_requires_valid_token():
    # 模拟实际请求认证入口：缺失/错误令牌拒绝，有效令牌通过。
    handler = app.Handler.__new__(app.Handler)
    class Headers(dict):
        def get(self, key, default=None):
            return super().get(key, default)
    sent = []
    handler._send = lambda code, body: sent.append((code, body))
    handler.headers = Headers({'Host': '127.0.0.1:8765'})
    assert handler._check_request(True) is False
    assert sent[-1][0] == 403
    handler.headers = Headers({'Host': '127.0.0.1:8765',
                                'X-Benc-Token': 'incorrect'})
    assert handler._check_request(True) is False
    assert sent[-1][0] == 403
    handler.headers = Headers({'Host': '127.0.0.1:8765',
                                'X-Benc-Token': app.API_TOKEN})
    assert handler._check_request(True) is True


def test_touch_ping_cancels_pending_close():
    # 刷新/跳转后恢复心跳必须撤销待关闭状态。
    old_ping, old_closing = app.LAST_PING, app.CLOSING
    try:
        app.CLOSING = True
        app.touch_ping()
        assert app.CLOSING is False
        assert app.LAST_PING > 0
    finally:
        app.LAST_PING, app.CLOSING = old_ping, old_closing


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



def test_csv_becomes_encrypted_zip():
    # 新版 CSV 直接封装为 AES-256 ZIP：原件删除、原始字节完全保留。
    p = write('data.csv', 'a,b\n001,2\n')
    original = open(p, 'rb').read()
    t = run([row_for(p)], 'encrypt', 'Test1234')
    zpath = p + '.zip'
    assert t['success'] == 1, t['results']
    assert not os.path.exists(p) and os.path.exists(zpath)
    assert cc.is_zip_encrypted(zpath)
    assert cc.zip_inner_names(zpath) == ['data.csv']
    t = run([row_for(zpath)], 'decrypt', 'Test1234')
    assert t['success'] == 1, t['results']
    assert open(p, 'rb').read() == original
    assert not os.path.exists(zpath)


def test_xls_converts_to_password_xlsx():
    # 真 BIFF XLS 转为 Office 加密 XLSX，密码不受旧 XLS 15 字符限制。
    import xlwt
    p = os.path.join(TMP, 'book.xls')
    wb = xlwt.Workbook()
    ws = wb.add_sheet('Sheet1')
    ws.write(0, 0, 'hello')
    for i in range(100):
        ws.write(i + 1, 0, 'row-%d' % i)
    wb.save(p)
    password = 'Password-without-a-15-character-limit-123456789'
    t = run([row_for(p)], 'encrypt', password)
    xlsx = os.path.join(TMP, 'book.xlsx')
    assert t['success'] == 1, t['results']
    assert not os.path.exists(p) and cc.is_office_encrypted(xlsx)
    t = run([row_for(xlsx)], 'decrypt', password)
    restored = os.path.join(TMP, 'book.xls')
    assert t['success'] == 1, t['results']
    assert os.path.exists(restored) and not cc.is_office_encrypted(restored)
    assert 'hello' in open(restored, encoding='utf-8').read()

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



def test_pdf_native_password_detected_and_repeat_skipped():
    # 真实 PDF 加密后必须立即被扫描识别，重复加密时跳过，解密后恢复明文状态。
    from pypdf import PdfWriter
    p = os.path.join(TMP, 'protected.pdf')
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    with open(p, 'wb') as f:
        writer.write(f)
    cc.encrypt_office_inplace(p, 'PdfPassword123')
    assert cc._is_pdf_encrypted(p)
    detected = cc.detect_file(p)
    assert detected['encrypted'] is True, detected
    t = run([row_for(p)], 'encrypt', 'AnotherPassword123')
    assert t['success'] == 0 and t['skipped'] == 1, t['results']
    t = run([row_for(p)], 'decrypt', 'PdfPassword123')
    assert t['success'] == 1, t['results']
    assert not cc._is_pdf_encrypted(p)
    assert cc.detect_file(p)['encrypted'] is False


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
                    '1,list.csv,zip,ListPw123,%s,%s,%s,8,2026-01-01\r\n'
                    % (p, p, p + '.zip')):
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
    assert rows and os.path.normcase(os.path.normpath(rows[0]['full'])) == \
        os.path.normcase(os.path.normpath(target)), (rows, target)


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
    assert rows[0]['name'] == 'a.csv' and \
        os.path.normcase(os.path.normpath(rows[0]['full'])) == \
        os.path.normcase(os.path.normpath(target)), (rows, target)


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
    # ET 使用 AES-256 ZIP 保留原始文件，不再受旧式 FilePass 密码长度限制。
    import xlwt
    p = os.path.join(TMP, 'book.et')
    wb = xlwt.Workbook(); ws = wb.add_sheet('S'); ws.write(0, 0, 'hello')
    wb.save(p)
    original = open(p, 'rb').read()
    password = 'ET-password-longer-than-fifteen-characters'
    t = run([row_for(p)], 'encrypt', password)
    zpath = p + '.zip'
    assert t['success'] == 1 and not os.path.exists(p)
    assert cc.is_zip_encrypted(zpath) and cc.zip_inner_names(zpath) == ['book.et']
    t = run([row_for(zpath)], 'decrypt', password)
    assert t['success'] == 1 and open(p, 'rb').read() == original


def test_et_multistream_native_password():
    # 多流 OLE ET 也按原始字节封装；加密/解密不得丢失任何流或存储。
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
    original = open(p, 'rb').read()
    password = 'Multi-stream-ET-password-longer-than-15'
    t = run([row_for(p)], 'encrypt', password)
    zpath = p + '.zip'
    assert t['success'] == 1 and not os.path.exists(p)
    assert cc.is_zip_encrypted(zpath)
    t = run([row_for(zpath)], 'decrypt', password)
    assert t['success'] == 1 and open(p, 'rb').read() == original

def test_csv_scan_decrypt_restores_csv():
    # 文件夹扫描到 AES ZIP 后解密，必须原样恢复 CSV，不经过 XLSX 转制。
    p = write('scan.csv', 'a,b\n001,2\n')
    original = open(p, 'rb').read()
    t = run([row_for(p)], 'encrypt', 'Test1234')
    zpath = p + '.zip'
    assert t['success'] == 1 and not os.path.exists(p)
    t = run([row_for(zpath)], 'decrypt', 'Test1234')
    assert t['success'] == 1, t['results']
    assert open(p, 'rb').read() == original
    assert not os.path.exists(zpath)
    import openpyxl
    q = os.path.join(TMP, 'plain.xlsx')
    wb = openpyxl.Workbook(); wb.active.append(['x']); wb.save(q)
    t = run([row_for(q)], 'encrypt', 'Test1234')
    assert t['success'] == 1
    t = run([row_for(q)], 'decrypt', 'Test1234')
    assert t['success'] == 1 and os.path.exists(q)
    assert not cc.is_office_encrypted(q)


def test_legacy_xlsx_decrypt_collision():
    # 兼容旧版 CSV->XLSX 密文：原 CSV 仍存在时，解密输出到“_解密.csv”，不覆盖。
    p = write('legacy.csv', 'a,b\n001,2\n')
    original = open(p, 'rb').read()
    xlsx = os.path.splitext(p)[0] + '.xlsx'
    cc.encrypt_csv_as_xlsx(p, xlsx, 'Long-password-no-limit-123456789')
    assert os.path.exists(p) and cc.is_office_encrypted(xlsx)
    t = run([row_for(xlsx)], 'decrypt', 'Long-password-no-limit-123456789')
    restored = os.path.join(TMP, 'legacy_解密.csv')
    assert t['success'] == 1, t['results']
    assert open(p, 'rb').read() == original
    assert open(restored, 'rb').read() == original

    # ZIP 包解密时若明文原件仍存在，也不能覆盖原件。
    q = write('collision.csv', 'x,y\n3,4\n')
    before = open(q, 'rb').read()
    zpath = q + '.zip'
    cc.encrypt_zip(q, zpath, 'PasswordLongerThanFifteenChars')
    t = run([row_for(zpath)], 'decrypt', 'PasswordLongerThanFifteenChars')
    alternate = os.path.join(TMP, 'collision_解密.csv')
    assert t['success'] == 1, t['results']
    assert open(q, 'rb').read() == before
    assert open(alternate, 'rb').read() == before


def test_fake_xls_variants():
    # 文本型伪 XLS 转 XLSX；XLSX 改扩展名则识别内容并转为标准 XLSX 密文。
    fixtures = [
        ('bank.xls', '<html><body><table><tr><td>名称</td><td>金额</td></tr>'
                     '<tr><td>甲</td><td>001</td></tr></table></body></html>'),
        ('xml.xls', '<?xml version="1.0"?><Workbook><Worksheet><Table>'
                    '<Row><Cell><Data>乙</Data></Cell></Row></Table>'
                    '</Worksheet></Workbook>'),
        ('text.xls', 'a,b\n001,2\n'),
    ]
    import openpyxl
    wb = openpyxl.Workbook(); wb.active.append(['丙'])
    renamed = os.path.join(TMP, 'renamed.xls')
    wb.save(renamed)
    fixtures.append(('renamed.xls', open(renamed, 'rb').read()))
    for name, data in fixtures:
        p = os.path.join(TMP, name)
        if isinstance(data, bytes):
            with open(p, 'wb') as f:
                f.write(data)
        else:
            with open(p, 'w', encoding='utf-8') as f:
                f.write(data)
        t = run([row_for(p)], 'encrypt', 'Password-longer-than-15-characters')
        xlsx = os.path.splitext(p)[0] + '.xlsx'
        assert t['success'] == 1, (name, t['results'])
        assert not os.path.exists(p) and cc.is_office_encrypted(xlsx)
        t = run([row_for(xlsx)], 'decrypt', 'Password-longer-than-15-characters')
        assert t['success'] == 1, (name, t['results'])
        restored_ext = '.xlsx' if isinstance(data, bytes) else '.xls'
        restored = os.path.splitext(p)[0] + restored_ext
        assert os.path.exists(restored), (name, t['results'])

def test_csv_illegal_chars_and_gz_native():
    # 含控制字符的 CSV 也按原始字节加密/解密，不再经 XLSX 清洗或转码。
    raw = b'name,amt\nSINGAPORE3\x03807169.10,5\n'
    p = write('full.csv', raw)
    t = run([row_for(p)], 'encrypt', '1234')
    zpath = p + '.zip'
    assert t['success'] == 1 and not os.path.exists(p)
    t = run([row_for(zpath)], 'decrypt', '1234')
    assert t['success'] == 1 and open(p, 'rb').read() == raw

    # gz 无原生密码：转 AES 密码 zip（弹密码框），解密还原 .gz
    import gzip
    p = os.path.join(TMP, 'data.csv.gz')
    with gzip.open(p, 'wb') as f:
        f.write(b'a,b\n1,2\n')
    t = run([row_for(p)], 'encrypt', '1234')
    assert t['success'] == 1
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
    assert t['success'] == 1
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
    # CSV 公式、尾随空列、GBK、CRLF 均按原始字节无损往返。
    data = 'a,b,,\r\n="000123",x,,\r\n'.encode('gb18030')
    p = write('fid.csv', data)
    t = run([row_for(p)], 'encrypt', '123456')
    zpath = p + '.zip'
    assert t['success'] == 1 and not os.path.exists(p)
    t = run([row_for(zpath)], 'decrypt', '123456')
    assert t['success'] == 1 and open(p, 'rb').read() == data
    # 明文 zip 解密应跳过且不改动
    import zipfile as _zf
    plain_zip = os.path.join(TMP, 'plain.zip')
    with _zf.ZipFile(plain_zip, 'w') as z:
        z.writestr('a.txt', 'hi'); z.comment = b'keepme'
    before = open(plain_zip, 'rb').read()
    t = run([row_for(plain_zip)], 'decrypt', '123456')
    assert t['skipped'] == 1 and open(plain_zip, 'rb').read() == before
    # CSV/XLS 为保证不残留明文，即使关闭通用“删除原件”选项也强制移除。
    p = write('keep.csv', 'a,b\n1,2\n')
    t = run([row_for(p)], 'encrypt', '123456', auto_delete=False)
    assert t['success'] == 1 and not os.path.exists(p)
    assert os.path.exists(p + '.zip')
    # 其他格式仍遵循用户的保留原件设置。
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



def test_stream_encrypt_cancellation_preserves_destination():
    src = write('cancel-source.bin', b'A' * (1024 * 1024 * 2))
    dst = os.path.join(TMP, 'cancel-destination.enc')
    with open(dst, 'wb') as f:
        f.write(b'previous-good-output')
    cancelled = {'value': False}
    def progress(done, total):
        if done:
            cancelled['value'] = True
    try:
        cc.encrypt_file(src, dst, 'CancelTest123',
                        lambda: cancelled['value'], progress)
        assert False, '应在分块边界响应停止'
    except InterruptedError:
        pass
    assert open(dst, 'rb').read() == b'previous-good-output'
    assert not os.path.exists(dst + '.benc_tmp')


def test_zip_inplace_cancellation_keeps_original():
    import zipfile
    path = os.path.join(TMP, 'cancel-archive.zip')
    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('large.bin', b'Z' * (1024 * 1024 * 2))
    original = open(path, 'rb').read()
    cancelled = {'value': False}
    def progress(done, total):
        if done:
            cancelled['value'] = True
    try:
        cc.encrypt_zip_inplace(path, 'CancelTest123',
                               lambda: cancelled['value'], progress)
        assert False, '应在 ZIP 数据块边界响应停止'
    except InterruptedError:
        pass
    assert open(path, 'rb').read() == original
    assert not cc.is_zip_encrypted(path)
    assert not os.path.exists(path + '.benc_tmp')


def test_run_task_always_releases_run_lock_and_finishes_state():
    assert not app.RUN_LOCK.locked()
    app.RUN_LOCK.acquire()
    app.run_task(files=['invalid-item'], mode='encrypt', password='x')
    assert app.TASK['running'] is False
    assert app.TASK['finished'] is True
    assert not app.RUN_LOCK.locked()



# ---------------------------------------------------------------------------
# 紧急稳定性验收：空文件、异常 ZIP、错误密码、写盘失败与大文件
# ---------------------------------------------------------------------------

def test_empty_file_and_unicode_filename_zip_roundtrip():
    p = write('异常场景/空 文件_中文 #1%.csv', b'')
    zpath = p + '.zip'
    assert cc.encrypt_zip(p, zpath, 'EmptyFile123') == 0
    assert cc.is_zip_encrypted(zpath)
    out = os.path.join(TMP, '恢复目录', os.path.basename(p))
    assert cc.decrypt_zip(zpath, out, 'EmptyFile123') == 0
    assert os.path.exists(out) and os.path.getsize(out) == 0


def test_wrong_zip_password_preserves_existing_destination():
    p = write('wrong-password-source.bin', b'confidential payload')
    zpath = p + '.zip'
    cc.encrypt_zip(p, zpath, 'CorrectPassword123')
    out = os.path.join(TMP, 'wrong-password-output.bin')
    sentinel = b'PREVIOUS_VALID_OUTPUT'
    with open(out, 'wb') as f:
        f.write(sentinel)
    failed = False
    try:
        cc.decrypt_zip(zpath, out, 'DefinitelyWrongPassword')
    except Exception:
        failed = True
    assert failed, '错误密码不应解密成功'
    assert open(out, 'rb').read() == sentinel
    assert not os.path.exists(out + '.benc_tmp')


def test_truncated_zip_preserves_destination_and_cleans_temp():
    p = write('truncated.zip', bytes.fromhex('504b0304') + b'broken-central-directory')
    original = open(p, 'rb').read()
    out = os.path.join(TMP, 'truncated-output.bin')
    sentinel = b'KEEP_EXISTING_FILE'
    with open(out, 'wb') as f:
        f.write(sentinel)
    failed = False
    try:
        cc.decrypt_zip(p, out, 'AnyPassword123')
    except Exception:
        failed = True
    assert failed, '损坏 ZIP 不应解密成功'
    assert open(p, 'rb').read() == original
    assert open(out, 'rb').read() == sentinel
    assert not os.path.exists(out + '.benc_tmp')


def test_zip_encrypt_replace_failure_preserves_source_and_target():
    p = write('replace-failure-source.bin', b'important original bytes')
    original = open(p, 'rb').read()
    dst = p + '.zip'
    sentinel = b'PREVIOUS_TARGET_MUST_SURVIVE'
    with open(dst, 'wb') as f:
        f.write(sentinel)
    real_replace = cc.os.replace
    def fail_replace(_src, _dst):
        raise OSError('simulated disk/replace failure')
    cc.os.replace = fail_replace
    try:
        try:
            cc.encrypt_zip(p, dst, 'ReplaceFailure123')
            raise AssertionError('模拟替换失败后不应报告成功')
        except OSError:
            pass
    finally:
        cc.os.replace = real_replace
    assert open(p, 'rb').read() == original
    assert open(dst, 'rb').read() == sentinel
    assert not os.path.exists(dst + '.benc_tmp')


def test_large_aes_zip_roundtrip_integrity():
    data = os.urandom(4 * 1024 * 1024)
    p = write('large-random.bin', data)
    zpath = p + '.zip'
    cc.encrypt_zip(p, zpath, 'LargeFilePassword123')
    out = os.path.join(TMP, 'large-random-restored.bin')
    cc.decrypt_zip(zpath, out, 'LargeFilePassword123')
    import hashlib as _hashlib
    assert _hashlib.sha256(open(out, 'rb').read()).digest() == _hashlib.sha256(data).digest()



def test_pdf_encryption_fallback_when_parser_fails():
    # 解析器遇到损坏/非标准 PDF 时，尾部 /Encrypt 仍必须被识别。
    import pypdf
    encrypted = write('fallback-encrypted.pdf',
                      b'%PDF-1.4\\ntrailer << /Encrypt 42 0 R >>\\n%%EOF')
    plain = write('fallback-plain.pdf',
                  b'%PDF-1.4\\ntrailer << /Root 1 0 R >>\\n%%EOF')
    original_reader = pypdf.PdfReader
    class BrokenReader:
        def __init__(self, *args, **kwargs):
            raise ValueError('simulated parser failure')
    pypdf.PdfReader = BrokenReader
    try:
        assert cc._is_pdf_encrypted(encrypted) is True
        assert cc.is_office_encrypted(encrypted) is True
        assert cc.detect_file(encrypted)['encrypted'] is True
        assert cc._is_pdf_encrypted(plain) is False
        assert cc.detect_file(plain)['encrypted'] is False
    finally:
        pypdf.PdfReader = original_reader




def test_small_ooxml_office_encryption_roundtrip():
    # 生成小于 4 KiB 的合法 XLSX，覆盖 CFB mini-stream 边界。
    import zipfile
    import openpyxl
    from xml.etree import ElementTree as ET
    wb = openpyxl.Workbook()
    wb.active['A1'] = 'mini-stream-boundary'
    raw = io.BytesIO()
    wb.save(raw)
    with zipfile.ZipFile(io.BytesIO(raw.getvalue()), 'r') as src:
        parts = {name: src.read(name) for name in (
            '[Content_Types].xml', '_rels/.rels', 'xl/workbook.xml',
            'xl/_rels/workbook.xml.rels', 'xl/worksheets/sheet1.xml')}
    content_types = ET.fromstring(parts['[Content_Types].xml'])
    for node in list(content_types):
        if node.tag.endswith('Override') and node.attrib.get('PartName') not in (
                '/xl/worksheets/sheet1.xml', '/xl/workbook.xml'):
            content_types.remove(node)
    root_rels = ET.fromstring(parts['_rels/.rels'])
    for node in list(root_rels):
        if not node.attrib.get('Type', '').endswith('/officeDocument'):
            root_rels.remove(node)
    book_rels = ET.fromstring(parts['xl/_rels/workbook.xml.rels'])
    for node in list(book_rels):
        if not node.attrib.get('Type', '').endswith('/worksheet'):
            book_rels.remove(node)
    mini = io.BytesIO()
    with zipfile.ZipFile(mini, 'w', zipfile.ZIP_DEFLATED) as dst:
        # 保留 Content_Types.xml 的默认命名空间形式；
        # msoffcrypto 的 OOXML 检测按 XML tagName == "Types" 判断。
        dst.writestr('[Content_Types].xml', parts['[Content_Types].xml'])
        dst.writestr('_rels/.rels',
                     ET.tostring(root_rels, encoding='utf-8',
                                 xml_declaration=True))
        dst.writestr('xl/workbook.xml', parts['xl/workbook.xml'])
        dst.writestr('xl/_rels/workbook.xml.rels',
                     ET.tostring(book_rels, encoding='utf-8',
                                 xml_declaration=True))
        dst.writestr('xl/worksheets/sheet1.xml',
                     parts['xl/worksheets/sheet1.xml'])
    data = mini.getvalue()
    assert len(data) < 4096, len(data)
    path = write('small-mini-stream.xlsx', data)
    password = 'MiniStreamBoundary123'
    cc.encrypt_office_inplace(path, password)
    assert cc.is_office_encrypted(path)
    cc.decrypt_office_inplace(path, password)
    restored = openpyxl.load_workbook(path, read_only=True)
    try:
        assert restored.active['A1'].value == 'mini-stream-boundary'
    finally:
        restored.close()



def test_zip_slip_entries_are_never_extracted():
    # 即使归档包含 ../ 与绝对路径条目，本工具也只在 ZIP 内重写，不落地解压。
    import zipfile
    path = os.path.join(TMP, 'zip-slip-input.zip')
    outside_name = os.path.basename(TMP) + '_zip_slip_sentinel.txt'
    outside = os.path.join(os.path.dirname(TMP), outside_name)
    if os.path.exists(outside):
        os.remove(outside)
    names = ['../' + outside_name, '/absolute/path.txt',
             'C:/Windows/system.ini', 'normal/../nested.txt']
    with zipfile.ZipFile(path, 'w') as z:
        for name in names:
            z.writestr(name, b'payload')
    cc.encrypt_zip_inplace(path, 'ZipSlipPassword123')
    assert cc.is_zip_encrypted(path)
    cc.decrypt_zip_inplace(path, 'ZipSlipPassword123')
    assert set(cc.zip_inner_names(path)) == set(names)
    assert not os.path.exists(outside)


def test_wrong_password_zip_inplace_preserves_encrypted_archive():
    import zipfile
    path = os.path.join(TMP, 'wrong-password-inplace.zip')
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr('payload.txt', b'protected payload')
    cc.encrypt_zip_inplace(path, 'CorrectInplacePassword123')
    encrypted = open(path, 'rb').read()
    failed = False
    try:
        cc.decrypt_zip_inplace(path, 'WrongInplacePassword123')
    except Exception:
        failed = True
    assert failed, '错误密码不应移除 ZIP 加密'
    assert open(path, 'rb').read() == encrypted
    assert cc.is_zip_encrypted(path)
    assert not os.path.exists(path + '.benc_tmp')


def test_high_compression_ratio_archive_streaming_roundtrip():
    import zipfile
    import hashlib as _hashlib
    payload = b'A' * (8 * 1024 * 1024)
    path = os.path.join(TMP, 'high-ratio.zip')
    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('repetitive.bin', payload)
    cc.encrypt_zip_inplace(path, 'HighRatioPassword123')
    assert cc.is_zip_encrypted(path)
    cc.decrypt_zip_inplace(path, 'HighRatioPassword123')
    with zipfile.ZipFile(path, 'r') as z:
        restored = z.read('repetitive.bin')
    assert len(restored) == len(payload)
    assert _hashlib.sha256(restored).digest() == _hashlib.sha256(payload).digest()



def test_small_aes_zip_hides_plaintext_crc():
    # CVE-2026-44722：AES ZIP 小文件不应在 ZIP 头暴露明文 CRC32。
    import pyzipper
    path = write('low-entropy-small.txt', b'AAAA')
    zpath = path + '.zip'
    password = 'SmallCRCPassword123'
    cc.encrypt_zip(path, zpath, password)
    with pyzipper.AESZipFile(zpath, 'r') as archive:
        info = archive.infolist()[0]
        assert info.CRC == 0, 'AES-256 ZIP 头不应暴露小文件明文 CRC32'
        archive.setpassword(password.encode('utf-8'))
        assert archive.read(info) == b'AAAA'



def test_tar_archive_duplicate_member_names_roundtrip():
    # ZIP 允许重复条目名；必须按 ZipInfo 读取每个独立成员，不能总读到最后一个。
    import tarfile
    path = os.path.join(TMP, 'duplicate-members.tar')
    with tarfile.open(path, 'w') as archive:
        for payload in (b'first-version', b'second-version'):
            info = tarfile.TarInfo('duplicate.txt')
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    password = 'DuplicateMembersPassword123'
    zpath = cc.convert_archive_to_encrypted_zip(
        path, password, remove_source=False)
    restored_path = cc.decrypt_archive_zip(
        zpath, password, remove_source=False)
    assert restored_path
    with tarfile.open(restored_path, 'r') as restored:
        members = restored.getmembers()
        values = [restored.extractfile(member).read() for member in members]
    assert [m.name for m in members] == ['duplicate.txt', 'duplicate.txt']
    assert values == [b'first-version', b'second-version']


def _read_ui_sources():
    with open(os.path.join(app.WEB_DIR, 'index.html'), encoding='utf-8') as source:
        html = source.read()
    with open(os.path.join(app.WEB_DIR, 'app.js'), encoding='utf-8') as source:
        js = source.read()
    return html, js


def test_ui_failed_task_start_restores_action_buttons():
    _, js = _read_ui_sources()
    assert "catch (err) {" in js
    assert "$('encryptBtn').disabled = parsedRows.length === 0" in js
    assert "$('decryptBtn').disabled = decRows.length === 0" in js
    assert "$('stopBtn').style.display = 'none'" in js
    assert "$('decStopBtn').style.display = 'none'" in js


def test_ui_batch_actions_are_gated_until_files_are_loaded():
    html, js = _read_ui_sources()
    assert 'id="encryptBtn" disabled' in html
    assert 'id="decryptBtn" disabled' in html
    assert "$('encryptBtn').disabled = !has" in js
    assert "$('decryptBtn').disabled = decRows.length === 0" in js


def test_ui_file_inputs_are_bound_for_both_workflows():
    html, js = _read_ui_sources()
    for control in ('excelFile', 'multiFiles', 'listFile', 'decMultiFiles', 'decDirInput'):
        assert f'id="{control}"' in html
        assert f"$('{control}')" in js
    assert "bindDropZone(zone" in js
    assert "bindDropZone(dmz" in js


def test_ui_stop_action_requires_confirmation():
    _, js = _read_ui_sources()
    assert "function stopTask()" in js
    assert "showModal('停止任务'" in js
    assert "if (ok) api('/api/stop', {})" in js


def test_ui_mode_tabs_expose_and_update_accessible_selection():
    html, js = _read_ui_sources()
    assert 'role="tablist"' in html
    assert 'id="tabEnc" role="tab" aria-selected="true"' in html
    assert 'id="tabDec" role="tab" aria-selected="false"' in html
    assert 'role="tabpanel" aria-labelledby="tabEnc"' in html
    assert 'role="tabpanel" aria-labelledby="tabDec"' in html
    assert "$('tabEnc').setAttribute('aria-selected', String(isEnc))" in js
    assert "$('tabDec').setAttribute('aria-selected', String(!isEnc))" in js
    assert "$('decPanel').hidden = isEnc" in js
    assert "['ArrowLeft', 'ArrowRight', 'Home', 'End']" in js
    assert "e.target.id === 'tabEnc' ? 'dec' : 'enc'" in js


def test_ui_password_modes_are_keyboard_operable_radio_group():
    html, js = _read_ui_sources()
    assert 'role="radiogroup" aria-label="加密密码模式"' in html
    for control in ('rcManual', 'rcSingle', 'rcRandom'):
        assert f'id="{control}" role="radio"' in html
    assert "group.addEventListener('keydown'" in js
    assert "card.addEventListener('keydown'" in js
    assert "setPwdMode(modes[next])" in js
    assert "card.tabIndex = m === mode ? 0 : -1" in js


def test_ui_source_switches_keep_pressed_state_in_sync():
    html, js = _read_ui_sources()
    assert 'id="srcSwitch" role="group"' in html
    assert 'id="decSrcSwitch" role="group"' in html
    assert 'aria-pressed="true"' in html
    assert "b.setAttribute('aria-pressed', String(selected))" in js
    assert "function setSource(src)" in js
    assert "function setDecSource(src)" in js


def test_ui_confirmation_dialog_supports_focus_return_and_escape():
    html, js = _read_ui_sources()
    assert 'role="dialog" aria-modal="true"' in html
    assert 'aria-labelledby="modalTitle" aria-describedby="modalDesc"' in html
    assert "_modalReturnFocus = document.activeElement" in js
    assert "_modalReturnFocus.focus()" in js
    assert "e.key === 'Escape'" in js
    assert "e.key !== 'Tab'" in js


def test_ui_password_visibility_controls_have_accessible_state():
    html, js = _read_ui_sources()
    assert 'id="eyeBtn" type="button" aria-label="显示加密密码"' in html
    assert 'id="eyeBtnDec" type="button" aria-label="显示解密密码"' in html
    assert "button.setAttribute('aria-pressed', String(visible))" in js
    assert "button.setAttribute('aria-label'" in js


def test_ui_advanced_sections_expose_expanded_state():
    html, js = _read_ui_sources()
    assert 'data-target="advTable" aria-expanded="false" aria-controls="advTable"' in html
    assert 'data-target="advDecPath" aria-expanded="false" aria-controls="advDecPath"' in html
    assert "btn.setAttribute('aria-expanded', String(expanded))" in js


def test_ui_literal_element_references_resolve_in_html():
    import re
    html, js = _read_ui_sources()
    ids = set(re.findall('id="([^"]+)"', html))
    refs = {match[1] for match in re.findall(r"""\$\(\s*(['"])([^'"]+)\1\s*\)""", js)}
    missing = sorted(refs - ids)
    assert not missing, 'UI references missing element IDs: ' + ', '.join(missing)


def test_ui_typography_uses_platform_aware_font_stack_and_consistent_scale():
    with open(os.path.join(app.WEB_DIR, 'style.css'), encoding='utf-8') as source:
        css = source.read()
    assert '"Segoe UI"' in css
    assert '"Microsoft YaHei UI"' in css
    assert '"Noto Sans CJK SC"' in css
    assert '--font-body:16px' in css
    assert '--font-control:15px' in css
    assert 'font-size:var(--font-body)' in css
    assert 'Python 版统一设计规范 · 2026' not in css
    assert '.brand h1 { font-size: var(--font-title)' in css


def test_ui_keeps_classic_visual_identity_without_dense_admin_override():
    with open(os.path.join(app.WEB_DIR, 'style.css'), encoding='utf-8') as source:
        css = source.read()
    assert 'backdrop-filter:saturate(180%) blur(20px)' in css
    assert 'linear-gradient(135deg,var(--red),var(--red-deep))' in css
    assert 'border-radius:20px' in css
    assert '--space-7:48px' in css
    assert ':focus-visible' in css


def test_developer_attribution_is_consistent_across_application_surfaces():
    html, _ = _read_ui_sources()
    with open(os.path.join(os.path.dirname(app.__file__), 'app.py'), encoding='utf-8') as source:
        backend = source.read()
    assert '开发者：审计部天津分部 杨骁</footer>' in html
    assert "print('  开发者：审计部天津分部 杨骁')" in backend
    assert '后端服务（开发者：审计部天津分部 杨骁）' in backend
    root = os.path.dirname(app.__file__)
    for workflow in ('windows-build.yml', 'uos-build.yml'):
        with open(os.path.join(root, '.github', 'workflows', workflow), encoding='utf-8') as source:
            text = source.read()
        assert '审计部天津分部 杨骁' in text


if __name__ == '__main__':
    tests = [v for k, v in sorted(globals().items())
             if k.startswith('test_')]
    for fn in tests:
        fn()
        print('PASS', fn.__name__)
    shutil.rmtree(TMP, ignore_errors=True)
    print('ALL %d TESTS PASSED' % len(tests))
