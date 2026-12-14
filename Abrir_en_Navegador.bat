@echo off
title Moozify (navegador)
cd /d "%~dp0"
echo Moozify se abrira en tu navegador. Deja esta ventana abierta.
where py >nul 2>&1
if %errorlevel%==0 (
    py Moozify.pyw --browser
) else (
    python Moozify.pyw --browser
)
