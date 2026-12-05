# One-click Windows installer for Loom Fabric Enterprise Network App
param(
    [string]$SeedUrl = "",
    [int]$Port = 8087,
    [switch]$NoShortcut
)

$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $RepoDir ".venv"
$PythonExe = Join-Path $VenvDir "Scripts\python.exe"

Write-Host "[Loom App] Installing Loom Fabric Enterprise in $RepoDir..." -ForegroundColor Cyan
if (-not (Test-Path $PythonExe)) {
    python -m venv $VenvDir
}

& $PythonExe -m pip install --upgrade pip
& $PythonExe -m pip install -e $RepoDir

if (-not $NoShortcut) {
    $Desktop = [Environment]::GetFolderPath("Desktop")
    $ShortcutPath = Join-Path $Desktop "Loom Network App.lnk"
    $WshShell = New-Object -ComObject WScript.Shell
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $PythonExe
    $ArgStr = "-m loom_enterprise.app_launcher --port $Port"
    if ($SeedUrl -ne "") {
        $ArgStr += " --join $SeedUrl"
    }
    $Shortcut.Arguments = $ArgStr
    $Shortcut.WorkingDirectory = $RepoDir
    $Shortcut.Description = "Loom Fabric Enterprise Network App"
    $Shortcut.Save()
    Write-Host "[Loom App] Created Desktop shortcut: $ShortcutPath" -ForegroundColor Green
}

Write-Host "[Loom App] Starting app..." -ForegroundColor Green
$LaunchArgs = @("-m", "loom_enterprise.app_launcher", "--port", "$Port")
if ($SeedUrl -ne "") {
    $LaunchArgs += @("--join", $SeedUrl)
}
& $PythonExe @LaunchArgs
