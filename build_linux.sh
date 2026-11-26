#!/usr/bin/env bash
set -euo pipefail

echo "=== Building PortMonitor (Linux Standalone Binary) ==="

if ! python3 -c "import tkinter" 2>/dev/null; then
    echo "Error: python3-tk is missing. Install it first:"
    echo "  Debian/Ubuntu: sudo apt update && sudo apt install -y python3-tk python3-venv"
    echo "  Fedora:        sudo dnf install -y python3-tkinter"
    echo "  Arch:          sudo pacman -S tk"
    exit 1
fi

python3 -m venv .build_venv
source .build_venv/bin/activate
pip install --upgrade pip psutil pyinstaller

pyinstaller --noconfirm --clean --onefile --windowed --name PortMonitor port_monitor_gui.py

chmod +x dist/PortMonitor
echo ""
echo "SUCCESS! Linux executable created at: dist/PortMonitor"
echo "Run it with: ./dist/PortMonitor"
