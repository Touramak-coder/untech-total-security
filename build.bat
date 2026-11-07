@echo off
REM Construit UNTECH Total Security (code natif Nuitka), le verifie, puis cree son installateur.
REM Python 3.12 et Inno Setup 6 sont installes automatiquement (winget) s'ils sont absents.
REM Signature : definir SIGN_PFX (chemin du .pfx) et SIGN_PASSWORD avant de lancer ce script
REM (signtool fait partie du SDK Windows).
setlocal
cd /d "%~dp0"
set VERSION=2.0.0
set "PF86=%ProgramFiles(x86)%"

call :findpython
if defined PY goto :havepython
echo Python 3.12 introuvable : installation avec winget...
winget install -e --id Python.Python.3.12 --silent --accept-package-agreements --accept-source-agreements
call :findpython
if not defined PY goto :nopython
:havepython
echo Python : %PY%

if not exist .venv %PY% -3.12 -m venv .venv
if not exist .venv\Scripts\python.exe goto :err
.venv\Scripts\python -m pip install --upgrade pip >nul
.venv\Scripts\python -m pip install -r requirements.txt -r requirements-build.txt || goto :err
.venv\Scripts\python -m pip install -r requirements-optional.txt || echo YARA indisponible : UNTECH fonctionnera sans ce moteur.
.venv\Scripts\python -m unittest discover -s tests || goto :err

.venv\Scripts\python -m nuitka --standalone --enable-plugin=tk-inter --assume-yes-for-downloads --windows-console-mode=attach --windows-icon-from-ico=assets\untech.ico --company-name=UNTECH --product-name="UNTECH Total Security" --file-version=%VERSION%.0 --product-version=%VERSION%.0 --file-description="UNTECH Total Security" --copyright="UNTECH - Univers Des Nouvelles Technologies" --include-package=untech --include-module=_cffi_backend --include-module=pystray._win32 --nofollow-import-to=tests --nofollow-import-to=gi --nofollow-import-to=pystray._gtk --nofollow-import-to=pystray._appindicator --nofollow-import-to=pystray._darwin --nofollow-import-to=pystray._xorg --output-dir=build --output-filename=UntechTotalSecurity.exe untech_app.py || goto :err

echo.
echo Autodiagnostic de l'executable compile...
start "" /wait build\untech_app.dist\UntechTotalSecurity.exe --self-test --report "%CD%\build\autodiagnostic.txt"
set RC=%ERRORLEVEL%
type build\autodiagnostic.txt
if not "%RC%"=="0" goto :err

if not exist "%SIGN_PFX%" goto :nosign
echo Signature numerique...
signtool sign /f "%SIGN_PFX%" /p "%SIGN_PASSWORD%" /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /d "UNTECH Total Security" build\untech_app.dist\UntechTotalSecurity.exe || goto :err
:nosign

call :findiscc
if defined ISCC goto :haveiscc
echo Inno Setup introuvable : installation avec winget...
winget install -e --id JRSoftware.InnoSetup --silent --accept-package-agreements --accept-source-agreements
call :findiscc
if not defined ISCC goto :noiscc
:haveiscc
if exist "%SIGN_PFX%" goto :isccsign
%ISCC% /DAppVersion=%VERSION% installer\untech.iss || goto :err
goto :isccdone
:isccsign
REM l'installateur et son programme de desinstallation sont signes par Inno Setup
%ISCC% /DAppVersion=%VERSION% /DSIGN "/Suntech=signtool sign /f $q%SIGN_PFX%$q /p %SIGN_PASSWORD% /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /d $qUNTECH Total Security$q $f" installer\untech.iss || goto :err
:isccdone
echo.
echo Termine : dist\UNTECH-Total-Security-%VERSION%-installation.exe
pause
exit /b 0

:noiscc
echo.
echo Executable pret : build\untech_app.dist\UntechTotalSecurity.exe
echo Installateur non cree : installez Inno Setup 6 (https://jrsoftware.org/isdl.php) puis relancez build.bat.
pause
exit /b 0

:findpython
set PY=
py -3.12 --version >nul 2>nul && set PY=py
if defined PY exit /b 0
if exist "%LOCALAPPDATA%\Programs\Python\Launcher\py.exe" set PY="%LOCALAPPDATA%\Programs\Python\Launcher\py.exe"
if defined PY %PY% -3.12 --version >nul 2>nul || set PY=
exit /b 0

:findiscc
set ISCC=
if exist "%PF86%\Inno Setup 6\ISCC.exe" set ISCC="%PF86%\Inno Setup 6\ISCC.exe"
if defined ISCC exit /b 0
if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set ISCC="%ProgramFiles%\Inno Setup 6\ISCC.exe"
if defined ISCC exit /b 0
if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set ISCC="%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
exit /b 0

:nopython
echo Python 3.12 n'a pas pu etre installe. Installez-le depuis https://www.python.org/downloads/ puis relancez build.bat.
:err
echo.
echo ECHEC de la construction.
pause
exit /b 1
