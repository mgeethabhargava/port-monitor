#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

TARGET_PY="port_monitor_gui.py"
VENV_DIR=".venv"

if [ ! -f "$TARGET_PY" ]; then
    echo "Error: $TARGET_PY not found in $SCRIPT_DIR" >&2
    exit 1
fi

echo "[1/4] Updating apt and installing Tkinter + build dependencies..."
sudo apt update
sudo apt install -y python3-tk python3-venv python3-pip binutils

echo "[2/4] Setting up virtual environment ($VENV_DIR)..."
# If an old .venv was moved/broken or had stale paths, recreate it cleanly
if [ -d "$VENV_DIR" ] && [ ! -x "$VENV_DIR/bin/python" ]; then
    echo "Removing broken/stale virtual environment at $VENV_DIR..."
    rm -rf "$VENV_DIR"
fi

if [ ! -d "$VENV_DIR" ]; then
    python3 -m venv "$VENV_DIR"
fi

# Temporarily disable nounset (-u) while sourcing venv activate scripts,
# since older activate/deactivate scripts may read unset variables (e.g., VIRTUAL_ENV_PROMPT).
set +u
# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"
set -u

# Ensure VIRTUAL_ENV points to the current directory if the folder was moved
export VIRTUAL_ENV="$SCRIPT_DIR/$VENV_DIR"

echo "[3/4] Installing psutil and pyinstaller..."
pip install --upgrade pip
pip install psutil pyinstaller

echo "[4/4] Building standalone executable with PyInstaller..."
pyinstaller --onefile --clean "$TARGET_PY"

echo ""
echo "Done! Executable created at: $SCRIPT_DIR/dist/port_monitor_gui"
echo "Run it in a GUI session with: ./dist/port_monitor_gui"
echo "Or from terminal with root:  sudo -E ./dist/port_monitor_gui"
