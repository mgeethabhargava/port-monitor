PortMonitor Build Package (Windows .exe & Linux Binary)
======================================================

Why can't one machine compile both binaries directly?
- PyInstaller bundles the OS-native Python interpreter and C extensions:
  * Windows (.exe) MUST be built on a Windows machine.
  * Linux ELF binary MUST be built on a Linux machine.
  (Alternatively, push this folder to GitHub and use the included
   .github/workflows/build.yml to build BOTH automatically in the cloud!)

1. WINDOWS (.exe with automatic UAC Admin prompt):
   - Double-click `build_windows.bat` (or run it in Command Prompt).
   - Output: `dist\PortMonitor.exe`

2. LINUX (Standalone binary with pkexec/sudo root prompt):
   - Run: `chmod +x build_linux.sh && ./build_linux.sh`
   - Output: `dist/PortMonitor`

3. AUTOMATED CLOUD BUILD (GitHub Actions - builds both Windows & Linux):
   - Push this folder to a GitHub repository.
   - Open the "Actions" tab -> "Build Windows & Linux Executables" -> Download artifacts.
