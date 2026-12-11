@echo off
setlocal enabledelayedexpansion

echo === HostArk - Windows EXE Paketleme ===

cd /d "%~dp0\.."

if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Sanal ortam olusturuluyor...
    python -m venv .venv
)

echo [2/3] Bagimliliklar ve PyInstaller yukleniyor...
call .venv\Scripts\pip.exe install --upgrade pip
call .venv\Scripts\pip.exe install -r requirements.txt pyinstaller

echo [3/3] Windows EXE paketi derleniyor...
call .venv\Scripts\pyinstaller.exe --noconfirm --clean build\hostark.spec

if %errorlevel% neq 0 (
    echo [HATA] Paketleme basarisiz oldu.
    exit /b %errorlevel%
)

echo.
echo [TAMAM] Cikti klasoru: dist\HostArk\HostArk.exe
echo Tek dosya (onefile) EXE uretmek icin:
echo   .venv\Scripts\pyinstaller.exe --noconfirm --clean --onefile --windowed --collect-data certifi --collect-submodules keyring.backends --name HostArk main.py
endlocal
