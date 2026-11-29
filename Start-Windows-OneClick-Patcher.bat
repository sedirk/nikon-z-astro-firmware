@echo off
setlocal
cd /d "%~dp0"

set "CS_SRC=%~dp0tools\oneclick\NikonZ6AstroPatcherWin.cs"
set "HTML_APP=%~dp0Nikon-Z6-C380-Astro-OneClick-Patcher.html"
set "CSC64=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
set "CSC32=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
set "CSC="

if exist "%CSC64%" set "CSC=%CSC64%"
if not defined CSC if exist "%CSC32%" set "CSC=%CSC32%"

if defined CSC if exist "%CS_SRC%" (
    set "OUT_DIR=%TEMP%\NikonZ6AstroPatcher_v26"
    if not exist "%TEMP%\NikonZ6AstroPatcher_v26" mkdir "%TEMP%\NikonZ6AstroPatcher_v26" >nul 2>&1
    "%CSC%" /nologo /optimize+ /target:winexe ^
        /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll ^
        /out:"%TEMP%\NikonZ6AstroPatcher_v26\Nikon-Z6-C380-Astro-OneClick-Patcher.exe" ^
        "%CS_SRC%" >nul 2>&1
    if exist "%TEMP%\NikonZ6AstroPatcher_v26\Nikon-Z6-C380-Astro-OneClick-Patcher.exe" (
        start "" "%TEMP%\NikonZ6AstroPatcher_v26\Nikon-Z6-C380-Astro-OneClick-Patcher.exe"
        exit /b 0
    )
)

if exist "%HTML_APP%" (
    start "" "%HTML_APP%"
    exit /b 0
)

echo [ERROR] Missing one-click patcher files. Please re-download from GitHub.
pause
exit /b 1
