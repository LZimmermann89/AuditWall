@echo off
REM AuditWall: Setup unter Windows (Doppelklick / cmd)
REM Ruft das PowerShell-Setup (auditwall-setup.ps1) auf und reicht Argumente durch.
setlocal
set "SCRIPT_DIR=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%auditwall-setup.ps1" %*
set "STATUS=%ERRORLEVEL%"
echo.
echo Fenster kann geschlossen werden. (Exit-Code: %STATUS%)
exit /b %STATUS%
