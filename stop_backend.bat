@echo off
title Stop CIPHER Backend
echo ========================================================
echo Stopping CIPHER backend running on port 8000...
echo ========================================================
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :8000') do (
    echo Terminating PID: %%a
    taskkill /f /pid %%a 2>nul
)
echo.
echo Server on port 8000 stopped successfully.
pause

