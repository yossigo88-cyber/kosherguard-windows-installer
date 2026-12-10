# Explicit user-run build, Windows/Python 3.12 only. No policy bypass or admin.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
function Run-Checked {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Build step failed. No release is certified.' }
}
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use a non-administrator session.'
}
$root = $PSScriptRoot
Set-Location -LiteralPath $root
foreach ($name in @('windows_launcher.py', 'selective_device.py', 'backup_format.py',
                    'restore_audit.py', 'experimental_stage.py', 'experimental_setup.py',
                    'trial_ui.py', 'offline_stage.py', 'strict_mbdb.py',
                    'setup_handoff_runner.py', 'native_bridge.py',
                    'requirements-windows.txt', 'test_windows_launcher.py')) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $name) -PathType Leaf)) {
        throw 'Required source or tests missing.'
    }
}
$launcher = Get-Command py.exe -ErrorAction Stop
Run-Checked -Exe $launcher.Source -Arguments @('-3.12', '-I', '-c',
    "import sys,platform; assert sys.version_info[:2]==(3,12) and platform.system()=='Windows'")
$pins = @(Get-Content -LiteralPath (Join-Path $root 'requirements-windows.txt') |
    ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
if (($pins -join "`n") -cne "pymobiledevice3==11.70.0`npyinstaller==6.17.0") {
    throw 'Unexpected requirements. Review build inputs.'
}
# New, project-local build workspace each time: never reuse/delete arbitrary venvs.
$build = Join-Path $root ('.windows-build-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $build | Out-Null
$venv = Join-Path $build 'venv'
Run-Checked -Exe $launcher.Source -Arguments @('-3.12', '-I', '-m', 'venv', $venv)
$python = Join-Path $venv 'Scripts\python.exe'
Run-Checked -Exe $python -Arguments @('-I', '-c',
    "import sys,platform,pathlib; assert sys.version_info[:2]==(3,12) and platform.system()=='Windows'; assert sys.prefix!=sys.base_prefix; assert pathlib.Path(sys.prefix).resolve()==pathlib.Path(sys.argv[1]).resolve()", $venv)
# This installs build dependencies only when the owner explicitly runs this script.
# The direct pins do not constitute a complete hash-locked transitive lockfile.
Run-Checked -Exe $python -Arguments @('-I', '-m', 'pip', '--isolated', 'install',
    '--require-virtualenv', '--disable-pip-version-check', '-r',
    (Join-Path $root 'requirements-windows.txt'))
Run-Checked -Exe $python -Arguments @('-I', '-c',
    "from importlib.metadata import version; assert version('pymobiledevice3')=='11.70.0'; assert version('pyinstaller')=='6.17.0'")
Run-Checked -Exe $python -Arguments @('-E', '-s', '-m', 'unittest', 'discover', '-s', '.', '-p', 'test_*.py', '-v')
Run-Checked -Exe $python -Arguments @('-E', '-s', 'windows_launcher.py', '--self-check')
$out = Join-Path $build 'dist'
$argsList = @('-E', '-s', '-m', 'PyInstaller', '--clean', '--console', '--onedir',
    '--name', 'KosherGuard-Experimental-Setup', '--distpath', $out,
    '--workpath', (Join-Path $build 'work'), '--specpath', $build,
    '--collect-all', 'pymobiledevice3', '--copy-metadata', 'pymobiledevice3',
    '--exclude-module', 'tests', '--exclude-module', 'test',
    '--exclude-module', 'pinned_restore_fixture',
    '--exclude-module', 'pymobiledevice3.tests', '--exclude-module', 'pymobiledevice3.test')
Get-ChildItem -LiteralPath $root -Filter 'test_*.py' -File |
    ForEach-Object { $argsList += @('--exclude-module', $_.BaseName) }
$argsList += 'windows_launcher.py'
Run-Checked -Exe $python -Arguments $argsList
$exe = Join-Path $out 'KosherGuard-Experimental-Setup\KosherGuard-Experimental-Setup.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Expected preview EXE missing.' }
# Static smoke test only, no device check, GUI test, restore, restart or enrollment.
Run-Checked -Exe $exe -Arguments @('--self-check')
$hashes = [ordered]@{}
foreach ($name in @('windows_launcher.py','selective_device.py','backup_format.py',
 'restore_audit.py','experimental_stage.py','experimental_setup.py','trial_ui.py',
 'offline_stage.py','strict_mbdb.py','setup_handoff_runner.py','native_bridge.py',
 'enrollment_contract.py','requirements-windows.txt','build-windows.ps1')) {
    $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path $root $name) -Algorithm SHA256).Hash
}
$info = [ordered]@{
    product = 'KosherGuard Experimental Setup'
    build_utc = [DateTime]::UtcNow.ToString('o')
    source_sha256 = $hashes
    exe_sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    python_series = '3.12'
    pymobiledevice3 = '11.70.0'
    pyinstaller = '6.17.0'
    source_test_command_passed = $true
    packaged_static_selfcheck_passed = $true
    native_device_tests_run = $false
    gui_tested = $false
    installer_ready = $false
    enrollment_proven = $false
    data_retention_proven = $false
}
$info | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $out 'build-info.json') -Encoding UTF8
Write-Host 'Experimental setup package built; static self-check returned successfully.'
Write-Host 'UNVERIFIED trial only. No USB, restore, data-retention, enrollment or GUI test was run.'
Write-Host 'The whole output folder is required, not just its EXE:'
Write-Host $out
