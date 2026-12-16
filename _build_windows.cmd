@echo off
cd /d "D:\OneDrive\coding_files\my code\hush"
call _dev_env.cmd
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-windows-installers.ps1
