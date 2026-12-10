param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
Push-Location -LiteralPath $repo
try {
    $work = Join-Path $repo '.state/windows-package'
    $stage = Join-Path $work 'stage'
    $dist = Join-Path $work 'dist'
    $zip = Join-Path $work 'sentry-admin.zip'
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $desktop = @('--noconfirm', '--onedir', '--windowed', '--name', 'Sentry Admin',
                 '--workpath', $stage, '--specpath', $work, '--distpath', $dist,
                 '--add-data', "$(Join-Path $repo "docs/ADMIN.md"):docs", '--add-data', "$(Join-Path $repo "dashboards/sentry-network-health.json"):dashboards")
    & $Python -m PyInstaller @desktop admin_desktop.py
    if ($LASTEXITCODE -ne 0) { throw 'Could not build Sentry Admin.' }
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip }
    Compress-Archive -Path (Join-Path $dist 'Sentry Admin\*') -DestinationPath $zip
    $installer = @('--noconfirm', '--onefile', '--windowed', '--name', 'Sentry Admin Setup',
                   '--workpath', $stage, '--specpath', $work, '--distpath', $dist, '--add-data', "$($zip):.")
    & $Python -m PyInstaller @installer windows_installer.py
    if ($LASTEXITCODE -ne 0) { throw 'Could not build Sentry Admin Setup.' }
    Write-Output (Join-Path $dist 'Sentry Admin Setup.exe')
} finally {
    Pop-Location
}
