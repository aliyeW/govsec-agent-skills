$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

function Invoke-Python {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ScriptArgs)
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3 @ScriptArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        return
    }
    foreach ($cmd in @("python", "python3")) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($found -and $found.Source -notlike "*\WindowsApps\*" -and (Get-Item $found.Source).Length -gt 0) {
            & $found.Source @ScriptArgs
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            return
        }
    }
    $localPy = Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($localPy) {
        & $localPy.FullName @ScriptArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        return
    }
    throw "Python 3.9+ not found. Install Python 3 and retry."
}

Write-Host "[1/3] Pulling latest GovSec skill & threat intelligence..."
git pull --ff-only origin main
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/3] Validating repository integrity..."
Invoke-Python "scripts/validate_skill.py"

Write-Host "[3/3] Updating local Claude Code, Codex, and Gemini CLI skills..."
Invoke-Python "scripts/install.py" "all"
