@echo off
title CIPHER Phishing Detection Backend
echo ========================================================
echo Starting CIPHER Phishing Detection FastAPI Engine...
echo Backend URL: http://127.0.0.1:8000
echo Health Check: http://127.0.0.1:8000/api/v1/health
echo Swagger Docs: http://127.0.0.1:8000/docs
echo ========================================================
cd /d "%~dp0backend"
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
pause

