@echo off
cd /d "%~dp0"
py -3 app.py
if errorlevel 1 (
  echo.
  echo The application could not start. Install Python 3 from https://python.org
  pause
)
