# Thin installer selector; vardrsec.py owns installation behavior.
$PSNativeCommandUseErrorActionPreference = $false
function Usage { Write-Output 'Usage: .\install.ps1 [--full | --mapless] [Python installer arguments]'; Write-Output 'Use .\install.ps1 --register-command to enable vardrsec and vardrrunner for an existing checkout.'; Write-Output 'Full: Map interface + Runner/Gate + database/proxy. Mapless: Runner/Gate CLI only.' }
$mode = $null; $help = $false; $registerOnly = $false; $forward = @()
foreach ($item in $args) {
    switch -CaseSensitive ($item) {
        '--full' { if ($mode -and $mode -ne 'full') { Usage; exit 2 }; $mode = 'full' }
        '--mapless' { if ($mode -and $mode -ne 'mapless') { Usage; exit 2 }; $mode = 'mapless' }
        '--register-command' { $registerOnly = $true }
        '--help' { $help = $true }
        '-h' { $help = $true }
        default { $forward += $item }
    }
}
if ($help) { Usage; exit 0 }
if ($registerOnly -and ($mode -or $forward.Count -gt 0)) { Usage; exit 2 }
if (-not $mode -and -not $registerOnly) {
    if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) { Usage; exit 2 }
    Usage
    $choice = Read-Host 'Choose full or mapless'
    if ($choice -notin @('full', 'mapless')) { [Console]::Error.WriteLine('Choose full or mapless explicitly.'); exit 2 }
    $mode = $choice.ToLowerInvariant()
}
$python = $null
foreach ($name in @('py', 'python', 'python3')) {
    $probe = @(); if ($name -eq 'py') { $probe = @('-3') }
    foreach ($command in @(Get-Command $name -All -CommandType Application -ErrorAction SilentlyContinue)) {
        try {
            $executable = & $command.Source @probe -c 'import sys; print(sys.executable) if sys.version_info >= (3, 10) else sys.exit(1)' 2>$null
        } catch {
            continue
        }
        if ($LASTEXITCODE -eq 0 -and $executable) { $python = $executable; break }
    }
    if ($python) { break }
}
if (-not $python) { [Console]::Error.WriteLine('Python 3.10+ is required; use an existing Python installation.'); exit 2 }
$script = Join-Path $PSScriptRoot 'vardrsec.py'
if (-not (Test-Path -LiteralPath $script -PathType Leaf)) { [Console]::Error.WriteLine('Run this launcher from the VardrSec checkout.'); exit 2 }
if (-not $registerOnly) {
    & $python $script install "--$mode" @forward
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
if ([Environment]::OSVersion.Platform -ne 'Win32NT') {
    if ($registerOnly) { [Console]::Error.WriteLine('This command registration is for Windows PowerShell.'); exit 2 }
    exit 0
}
try {
    & (Join-Path $PSScriptRoot 'powershell_command.ps1') -Action Register -Installation $PSScriptRoot -Python $python -SwitchInstallation:$registerOnly
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    if (-not $registerOnly) { [Console]::Error.WriteLine('Installation succeeded. To retry command setup, run .\install.ps1 --register-command.') }
    exit 1
}
Write-Output 'PowerShell commands ready. Type vardrsec --help or vardrrunner --help.'
exit 0
