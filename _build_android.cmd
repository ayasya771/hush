@echo off
cd /d "D:\OneDrive\coding_files\my code\hush"
call _dev_env.cmd
cd android
call gradlew.bat --no-daemon assembleRelease
