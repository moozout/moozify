@echo off
title Compilador APK - Moozify
cd /d "%~dp0"
echo Iniciando compilador de Moozify APK...
where py >nul 2>&1
if %errorlevel%==0 (
    py compilar_apk_pc.py
    goto :done
)
where python >nul 2>&1
if %errorlevel%==0 (
    python compilar_apk_pc.py
    goto :done
)
echo [ERROR] No se encontro Python en el PATH de Windows.
echo Asegurate de tener Python instalado y marcado "Add Python to PATH".
:done
echo.
pause
