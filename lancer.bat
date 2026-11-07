@echo off
REM Lance UNTECH Total Security depuis le code source, sans service (Python 3.10+ requis)
cd /d "%~dp0"
if not exist .venv (
  py -3 -m venv .venv || goto :nopython
  .venv\Scripts\python -m pip install -r requirements.txt
  .venv\Scripts\python -m pip install -r requirements-optional.txt
)
start "" .venv\Scripts\pythonw.exe untech_app.py
exit /b 0
:nopython
echo Python est introuvable. Installez-le depuis https://www.python.org/downloads/ (cochez "Add python.exe to PATH").
pause
