@echo off
setlocal
REM Launch the PowerShell script from its own directory, regardless of current directory.
REM ExecutionPolicy Bypass applies only to this PowerShell process.
set "SCRIPT_DIR=%~dp0"
pushd "%SCRIPT_DIR%" || (echo ERROR: Cannot access script folder.& pause & exit /b 1)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%BUILD_PUBLISH_CENTRAL.ps1"
set "EXITCODE=%ERRORLEVEL%"
popd
if not "%EXITCODE%"=="0" (
  echo.
  echo ERROR: Build/publish failed with exit code %EXITCODE%.
) else (
  echo.
  echo Build/publish completed successfully.
)
echo.
pause
exit /b %EXITCODE%
