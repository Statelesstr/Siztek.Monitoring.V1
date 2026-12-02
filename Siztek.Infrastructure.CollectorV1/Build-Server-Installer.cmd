@echo off
setlocal
pushd "%~dp0" || (echo ERROR: Cannot access script folder. & pause & exit /b 1)
if not exist "Build-Server-Installer.ps1" (
    echo ERROR: Build-Server-Installer.ps1 not found.
    popd
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-Server-Installer.ps1"
set "EXITCODE=%ERRORLEVEL%"
popd
echo.
if "%EXITCODE%"=="0" (
    echo Installer created successfully.
) else (
    echo ERROR: Installer creation failed. Exit code: %EXITCODE%
)
pause
exit /b %EXITCODE%
