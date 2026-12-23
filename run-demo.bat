@echo off
setlocal
cd /d "%~dp0"
docker compose build demo
if errorlevel 1 exit /b 1
docker compose run --rm demo
exit /b %errorlevel%
