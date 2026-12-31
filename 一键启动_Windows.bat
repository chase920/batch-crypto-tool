@echo off
chcp 65001 >nul
title 批量加密解密工具
cd /d "%~dp0"

echo ============================================================
echo   批量加密 / 解密工具  启动程序
echo ============================================================
echo.

REM ---- 1. 检测 Python ----
where python >nul 2>nul
if %errorlevel%==0 (
    set PY=python
    goto :found_python
)
where py >nul 2>nul
if %errorlevel%==0 (
    set PY=py
    goto :found_python
)
echo [错误] 未检测到 Python，请先安装 Python 3.8 及以上版本。
echo        下载地址：https://www.python.org/downloads/
echo        安装时请勾选 "Add Python to PATH"。
pause
exit /b 1

:found_python
echo [OK] 已找到 Python：%PY%

REM ---- 2. 检测并安装依赖 ----
echo [信息] 正在检查依赖库…
%PY% -c "import cryptography, openpyxl" >nul 2>nul
if %errorlevel%==0 (
    echo [OK] 依赖库已就绪
    goto :run_app
)
echo [信息] 首次运行，正在安装依赖（仅此一次，需联网）…
%PY% -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
if %errorlevel% neq 0 (
    echo [警告] 镜像源安装失败，尝试默认源…
    %PY% -m pip install -r requirements.txt
)
if %errorlevel% neq 0 (
    echo [错误] 依赖安装失败，请检查网络连接后重试。
    pause
    exit /b 1
)

:run_app
echo [信息] 正在启动工具，浏览器将自动打开…
echo.
echo ============================================================
echo   关闭此窗口即可停止工具
echo ============================================================
echo.
%PY% app.py
pause
