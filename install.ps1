# APKScope installer for Windows (PowerShell).
#   irm https://raw.githubusercontent.com/alanjoseph77/APKScope/main/install.ps1 | iex
# Installs the latest release into %USERPROFILE%\.apkscope\app, adds it to your user PATH,
# then runs `apkscope setup` to fetch jadx (and Java if needed). Needs Python 3.11+.
$ErrorActionPreference = "Stop"
$Repo = "alanjoseph77/APKScope"
$Root = if ($env:APKSCOPE_HOME) { $env:APKSCOPE_HOME } else { Join-Path $env:USERPROFILE ".apkscope" }
$AppDir = Join-Path $Root "app"

$py = $null
$pyArgs = @()
foreach ($c in "py -3.13", "py -3.12", "py -3.11", "python") {
    $parts = $c -split " "
    $rest = @($parts | Select-Object -Skip 1)
    try {
        & $parts[0] @rest -c "import sys; sys.exit(sys.version_info < (3, 11))" 2>$null
        if ($LASTEXITCODE -eq 0) { $py = $parts[0]; $pyArgs = $rest; break }
    } catch {}
}
if (-not $py) { throw "APKScope needs Python 3.11 or newer: https://www.python.org/downloads/ (tick 'Add python.exe to PATH')" }

Write-Host "Finding the latest APKScope release..."
$wheel = $null
try {
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "apkscope-installer" }
    $wheel = ($rel.assets | Where-Object { $_.name -like "*.whl" } | Select-Object -First 1).browser_download_url
} catch {}
if (-not $wheel) {
    Write-Host "No release found; installing from the main branch (API only, no dashboard)."
    $wheel = "git+https://github.com/$Repo.git"
}

Write-Host "Installing into $AppDir ..."
& $py @pyArgs -m venv $AppDir
$venvPy = Join-Path $AppDir "Scripts\python.exe"
& $venvPy -m pip install --quiet --upgrade pip
& $venvPy -m pip install --quiet --upgrade $wheel
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

$scripts = Join-Path $AppDir "Scripts"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($userPath -split ";" | Where-Object { $_ -eq $scripts })) {
    [Environment]::SetEnvironmentVariable("Path", "$scripts;$userPath", "User")
    $env:Path = "$scripts;$env:Path"
    Write-Host "Added $scripts to your PATH (open a new terminal to pick it up)."
}

& (Join-Path $scripts "apkscope.exe") setup
Write-Host ""
Write-Host "Done. Run:  apkscope serve   then open http://127.0.0.1:8000"
