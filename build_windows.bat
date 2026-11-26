@echo off
setlocal
echo === Building PortMonitor.exe (Windows Standalone with UAC Admin Manifest) ===
python -m pip install --upgrade pip psutil pyinstaller
if errorlevel 1 (
    echo Failed to install dependencies. Make sure Python is installed and in PATH.
    pause
    exit /b 1
)

python -m PyInstaller --noconfirm --clean --onefile --windowed --uac-admin --name PortMonitor port_monitor_gui.py
if errorlevel 1 (
    echo Build failed!
    pause
    exit /b 1
)

echo.
echo SUCCESS! Executable created at: dist\PortMonitor.exe
pause
