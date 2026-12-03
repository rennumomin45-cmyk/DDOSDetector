#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
echo "THREAT-PULSE starting..."
if [ ! -d ".venv" ]; then
  echo "Creating virtual environment..."
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
echo "Installing dependencies..."
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if [ ! -f "models/best_model.joblib" ]; then
  echo "No saved model found. Training model..."
  python -m ml.train
fi
(sleep 3 && (xdg-open http://localhost:8000 2>/dev/null || open http://localhost:8000 2>/dev/null || true)) &
echo "Launching server at http://localhost:8000"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
