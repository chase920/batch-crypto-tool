# -*- coding: utf-8 -*-
"""UI startup failure recovery contract tests."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import app  # noqa: E402


def test_single_file_actions_restore_row_state_when_startup_fails():
    with open(os.path.join(app.WEB_DIR, 'app.js'), encoding='utf-8') as source:
        js = source.read()
    assert "try { return await _runTaskInner(mode, list, resetKeylist); }" in js
    assert "return true;\n  } catch (err) {" in js
    assert "return false;\n  }\n}" in js
    assert "const started = await runTask('encrypt', [{ ...r }], false);" in js
    assert "if (!started) {\n    r.status = r.encrypted ? 'skip' : 'wait';" in js
    assert "const started = await runTask('decrypt', [{ ...r, pwd: r.pwd || $('decPwd').value }], false);" in js
    assert "if (!started) {\n    r.status = 'wait';" in js


def test_failed_task_start_returns_ui_to_ready_status():
    with open(os.path.join(app.WEB_DIR, 'app.js'), encoding='utf-8') as source:
        js = source.read()
    assert "setStatus('启动失败', 'ready')" in js
