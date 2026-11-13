@echo off
rem Install net_agent (double-click). Asks for administrator rights by itself.
rem Optional: put the monitor IP in monitor.txt (one line) next to this file.
setlocal
>nul 2>&1 net session
if %errorlevel% neq 0 (
  echo Requesting administrator rights...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
rem UTF-8 so that install.log is readable in any editor (the default console code page garbles Japanese text)
chcp 65001 >nul
call :main > "%~dp0install.log" 2>&1
type "%~dp0install.log"
echo.
echo ---- see install.log in this folder if something looks wrong ----
pause
exit /b

:main
set "DEST=%ProgramData%\net_agent"
if not exist "%~dp0net_agent.exe" goto :noexe
if not exist "%DEST%" mkdir "%DEST%"
rem stop an older resident net_agent first (a running exe cannot be overwritten)
schtasks /End /TN net_agent >nul 2>&1
taskkill /f /im net_agent.exe >nul 2>&1
set "TRIES=0"
:trycopy
copy /y "%~dp0net_agent.exe" "%DEST%\net_agent.exe" >nul 2>&1
if not errorlevel 1 goto :copied
set /a TRIES+=1
if %TRIES% geq 6 goto :copyfail
taskkill /f /im net_agent.exe >nul 2>&1
ping -n 3 127.0.0.1 >nul
goto :trycopy
:copied
echo copied net_agent.exe to %DEST%
set "MON="
if exist "%~dp0monitor.txt" set /p MON=<"%~dp0monitor.txt"
if defined MON goto :withmon
echo [1/3] register the scheduled task
"%DEST%\net_agent.exe" --install
echo [2/3] first report now
"%DEST%\net_agent.exe"
goto :check
:withmon
echo [1/3] register the scheduled task (monitor %MON%)
"%DEST%\net_agent.exe" --install --monitor %MON%
echo [2/3] first report now
"%DEST%\net_agent.exe" --monitor %MON%
:check
echo [3/3] task status
schtasks /Query /TN net_agent /FO LIST
exit /b 0
:noexe
echo ERROR: net_agent.exe is not next to install.bat. Unzip the whole folder first.
exit /b 1
:copyfail
echo ERROR: could not copy net_agent.exe to %DEST% (is an older one running?)
exit /b 1
