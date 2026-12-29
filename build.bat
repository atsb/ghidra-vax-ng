@echo off
REM Self-Contained Build, Test & Package Script for ghidra-vax-ng (Windows)
REM Zero external dependencies beyond JDK + stock Ghidra.
REM Usage: build.bat [all|install|clean]
set "ACTION=%~1"
if "%ACTION%"=="" set "ACTION=all"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build_extension.ps1" -Action "%ACTION%" -GhidraDir "%GHIDRA_INSTALL_DIR%"
exit /b %errorlevel%
