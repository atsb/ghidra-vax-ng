@echo off
setlocal enabledelayedexpansion
REM Definitive VAX Decompiler - One-Command Headless Runner (Windows)
REM Usage:
REM   tools\vax_decompile.bat <path-to-vax-obj-or-binary> [output-dir]
REM
REM Requires GHIDRA_INSTALL_DIR (or auto-detects ghidra_* in Downloads).

set "INPUT=%~1"
if "%INPUT%"=="" (
    echo Usage: %~nx0 ^<input.obj^> [output_dir]
    exit /b 1
)

set "OUTDIR=%~2"
if "%OUTDIR%"=="" set "OUTDIR=vax_output"

if "%GHIDRA_INSTALL_DIR%"=="" (
    for /d %%P in ("%USERPROFILE%\Downloads\ghidra_*") do (
        if exist "%%P\support\analyzeHeadless.bat" set "GHIDRA_INSTALL_DIR=%%P"
        for /d %%D in ("%%P\ghidra_*") do (
            if exist "%%D\support\analyzeHeadless.bat" set "GHIDRA_INSTALL_DIR=%%D"
        )
    )
)

if "%GHIDRA_INSTALL_DIR%"=="" (
    echo ERROR: GHIDRA_INSTALL_DIR not set and no Ghidra installation found.
    exit /b 1
)

set "REPO=%~dp0.."
set "TMPPROJ=%TEMP%\ghidra_vax_proj_%RANDOM%"
mkdir "%TMPPROJ%" 2>nul

echo [ghidra-vax-ng] Input:  %INPUT%
echo [ghidra-vax-ng] Output: %OUTDIR%
echo [ghidra-vax-ng] Ghidra: %GHIDRA_INSTALL_DIR%

call "%GHIDRA_INSTALL_DIR%\support\analyzeHeadless.bat" "%TMPPROJ%" vax_proj ^
    -import "%INPUT%" ^
    -scriptPath "%REPO%\ghidra_scripts" ^
    -postScript ExportVaxComplete.java "%OUTDIR%" ^
    -deleteProject

set "RC=%errorlevel%"
rmdir /S /Q "%TMPPROJ%" 2>nul
exit /b %RC%
