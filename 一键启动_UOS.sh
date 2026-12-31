#!/bin/bash
# ============================================================
# 批量加密 / 解密工具 - UOS / Linux 一键启动脚本
# ============================================================
cd "$(dirname "$0")"

echo "============================================================"
echo "  批量加密 / 解密工具  启动程序"
echo "============================================================"
echo ""

# ---- 1. 检测 Python ----
PYTHON=""
for cmd in python3 python; do
    if command -v "$cmd" >/dev/null 2>&1; then
        ver=$("$cmd" -c 'import sys; print(sys.version_info[0]*10+sys.version_info[1])' 2>/dev/null)
        if [ "$ver" -ge 38 ] 2>/dev/null; then
            PYTHON="$cmd"
            break
        fi
    fi
done

if [ -z "$PYTHON" ]; then
    echo "[错误] 未检测到 Python 3.8+，请先安装："
    echo "        UOS 应用商店搜索 'Python3'，或执行："
    echo "        sudo apt install python3 python3-pip"
    read -p "按回车键退出..."
    exit 1
fi
echo "[OK] 已找到 Python：$PYTHON ($($PYTHON --version 2>&1))"

# ---- 2. 检测并安装依赖 ----
echo "[信息] 正在检查依赖库…"
if ! "$PYTHON" -c "import cryptography, openpyxl" >/dev/null 2>&1; then
    echo "[信息] 首次运行，正在安装依赖（仅此一次，需联网）…"
    "$PYTHON" -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple \
        || "$PYTHON" -m pip install -r requirements.txt \
        || { echo "[错误] 依赖安装失败，请检查网络或使用 pip3 手动安装 requirements.txt"; read -p "按回车退出..."; exit 1; }
else
    echo "[OK] 依赖库已就绪"
fi

# ---- 3. 启动 ----
echo "[信息] 正在启动工具，浏览器将自动打开…"
echo ""
echo "============================================================"
echo "  按 Ctrl+C 即可停止工具"
echo "============================================================"
echo ""
"$PYTHON" app.py
