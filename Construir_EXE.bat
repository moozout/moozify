@echo off
title Constructor Moozify.exe
cd /d "%~dp0"
echo Iniciando generador de Moozify.exe...
where py >nul 2>&1
if %errorlevel%==0 (
    py construir_exe.py
    goto :done
)
where python >nul 2>&1
if %errorlevel%==0 (
    python construir_exe.py
    goto :done
)
echo [ERROR] No se encontro Python instalado en esta PC.
:done
echo.
pause
