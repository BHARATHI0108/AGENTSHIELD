$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$pythonExe = "C:\Users\Bharathi LOQ\AppData\Local\Programs\Python\Python310\python.exe"
if (-not (Test-Path $pythonExe)) {
    $pythonExe = "python"
}
Write-Host "Starting AGENTSHIELD FastAPI Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
& $pythonExe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
