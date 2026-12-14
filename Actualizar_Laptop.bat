@echo off
title Actualizar la laptop - Moozify
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel%==0 (
    py actualizar_laptop.py
    goto :done
)
python actualizar_laptop.py
:done
echo.
pause
