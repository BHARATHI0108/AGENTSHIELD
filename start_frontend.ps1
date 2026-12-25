$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "dashboard\react-frontend")
Write-Host "Starting AGENTSHIELD React Dashboard on http://localhost:5173 ..." -ForegroundColor Cyan
npm run dev
