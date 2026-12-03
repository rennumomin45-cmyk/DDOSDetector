@echo off
setlocal
cd /d "%~dp0"
echo THREAT-PULSE starting...

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    py -3 -m venv .venv 2>nul || python -m venv .venv
)
call ".venv\Scripts\activate.bat"

echo Installing dependencies...
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 (
    echo Dependency installation failed.
    pause
    exit /b 1
)

if not exist "models\best_model.joblib" (
    echo No saved model found. Training model...
    python -m ml.train
)

start "" cmd /c "timeout /t 3 /nobreak >nul && start http://localhost:8000"
echo Launching server at http://localhost:8000
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
endlocal
