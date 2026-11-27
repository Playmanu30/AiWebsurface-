@echo off
cd /d "%~dp0"
if not exist node_modules call npm ci
rem Make sure .env exists so ARGUS_AI_API_KEY and other settings are loaded.
if not exist .env copy /y .env.example .env >nul
rem Allow scanning any public host the operator authorizes in the UI, even if a
rem stale allowlist is set in this shell. Restrict it here if you want to lock it.
set ARGUS_ALLOWED_TARGETS=*
set ALLOW_PRIVATE_TARGETS=false
call npm run dev
if errorlevel 1 pause
