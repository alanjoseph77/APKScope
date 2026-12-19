# Install the jadx CLI into .\tools\jadx (or -Dest) on Windows and add it to PATH for this session.
#   powershell -ExecutionPolicy Bypass -File scripts\install_jadx.ps1
param(
    [string]$Version = $(if ($env:JADX_VERSION) { $env:JADX_VERSION } else { "1.5.7" }),
    [string]$Dest = (Join-Path (Get-Location) "tools\jadx")
)
$ErrorActionPreference = "Stop"
$zip = Join-Path $env:TEMP "jadx-$Version.zip"
Invoke-WebRequest -Uri "https://github.com/skylot/jadx/releases/download/v$Version/jadx-$Version.zip" -OutFile $zip
Expand-Archive -Path $zip -DestinationPath $Dest -Force
Remove-Item $zip
$bin = Join-Path $Dest "bin"
$env:Path = "$bin;$env:Path"
Write-Host "jadx $Version installed in $bin (added to PATH for this PowerShell session)."
Write-Host "To make it permanent, set APKSCOPE_JADX_PATH=$bin\jadx.bat or add $bin to your user PATH."
