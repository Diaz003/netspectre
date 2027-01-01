@echo off
rem Doble clic para abrir NetSpectre. Solo hace falta tener Python 3.8 o mas nuevo
title NetSpectre
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
  py netspectre.py %*
  goto fin
)
where python >nul 2>nul
if errorlevel 1 (
  echo Necesitas Python: https://www.python.org/downloads/
  pause
  exit /b 1
)
python netspectre.py %*
:fin
if errorlevel 1 pause
