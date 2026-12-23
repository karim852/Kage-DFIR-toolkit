@echo off
REM Run as administrator.
cd /d "%~dp0"
if not exist .venv\Scripts\activate.bat (
  python -m venv .venv
  if errorlevel 1 goto nopython
)
call .venv\Scripts\activate.bat
REM Install again whenever requirements.txt changes: an environment created by
REM an older version lacks the packages added since.
fc /b requirements.txt .venv\installed.txt >nul 2>&1
if errorlevel 1 (
  python -m pip install -r requirements.txt
  if errorlevel 1 goto nopip
  copy /y requirements.txt .venv\installed.txt >nul
)
REM Kage opens the page itself once it is ready to answer.
python -m dfirconsole --browser
goto :eof

:nopython
echo Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/
pause
exit /b 1

:nopip
echo The packages could not be installed. Check the Internet connection, then start again.
pause
exit /b 1
