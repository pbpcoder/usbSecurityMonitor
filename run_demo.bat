@echo off
cd /d "%~dp0"
py -3 app.py --simulate
if errorlevel 1 pause
