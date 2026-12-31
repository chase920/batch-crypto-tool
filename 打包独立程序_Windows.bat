@echo off
chcp 65001 >nul
title 打包独立程序
cd /d "%~dp0"

echo ============================================================
echo   打包为独立 EXE（无需 Python 即可运行）
echo ============================================================
echo.

where python >nul 2>nul
if errorlevel 1 ( set PY=py ) else ( set PY=python )

%PY% -c "import PyInstaller" >nul 2>nul
if errorlevel 1 (
    echo [信息] 正在安装 PyInstaller…
    %PY% -m pip install pyinstaller -i https://pypi.tuna.tsinghua.edu.cn/simple
)

echo [信息] 正在打包，请稍候（可能需要几分钟）…
%PY% -m PyInstaller --onefile --windowed --name "批量加解密工具" ^
    --add-data "web;web" ^
    --hidden-import cryptography ^
    --hidden-import openpyxl ^
    app.py

echo.
if exist "dist\批量加解密工具.exe" (
    echo [成功] 已生成：dist\批量加解密工具.exe
    echo         此文件可复制到任意 Windows 电脑独立运行，无需安装 Python。
) else (
    echo [失败] 打包未成功，请查看上方错误信息。
)
pause
