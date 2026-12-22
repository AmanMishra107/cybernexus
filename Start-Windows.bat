@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>&1
if errorlevel 1 (
 echo Please install Node.js 24 LTS and reopen this file.
 pause
 exit /b 1
)
if not exist node_modules\zod\package.json (
 call npm ci
 if errorlevel 1 goto failed
)
if not exist dist\index.html (
 call npm run build
 if errorlevel 1 goto failed
)
node server/setup.js --interactive
if errorlevel 1 goto failed
echo Copy the activation code above if this is your first sign in.
echo Open http://127.0.0.1:8000/ when the server is ready. Keep this window open.
node server/start.js
:failed
pause
