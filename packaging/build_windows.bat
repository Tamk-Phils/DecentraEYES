@echo off
cd /d "%~dp0\.."
pyinstaller --noconfirm --clean packaging\decentraeyes_desktop.spec
pyinstaller --noconfirm --clean packaging\decentraeyes_agent.spec
echo Built Windows executables:
echo   - dist\DecentraEYES.exe
echo   - dist\decentraeyes-connect.exe
