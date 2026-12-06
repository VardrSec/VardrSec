# Register the distribution command in the current user's PowerShell module search path.
param(
    [Parameter(Mandatory)][ValidateSet('Register', 'Inspect', 'Remove')][string]$Action,
    [string]$Installation = $PSScriptRoot,
    [string]$Python,
    [string]$ModuleRoot,
    [switch]$SwitchInstallation
)
$ErrorActionPreference = 'Stop'
$owner = (Get-Item -LiteralPath $Installation).FullName
$documents = [Environment]::GetFolderPath('MyDocuments')
$recoverDocuments = -not $ModuleRoot -and -not $documents -and $Action -ne 'Register'
if ($recoverDocuments) {
    # A redirected or temporarily missing Documents directory can make the
    # default known-folder lookup return empty. Recover the configured location
    # without creating it or requiring it to exist.
    $documents = [Environment]::GetFolderPath('MyDocuments', 'DoNotVerify')
}
$roots = @(if ($ModuleRoot) {
    [IO.Path]::GetFullPath($ModuleRoot)
} elseif ($documents) {
    [IO.Path]::Combine($documents, 'WindowsPowerShell\Modules')
    [IO.Path]::Combine($documents, 'PowerShell\Modules')
} elseif ($Action -eq 'Register') {
    throw 'Cannot locate the current user Documents folder for PowerShell modules.'
})
$prefix = '# VardrSec distribution command v1 '
$template = @'
function vardrsec {
    # Read the binding at invocation time. An already-open shell can outlive an uninstall.
    if (-not [IO.File]::Exists($PSCommandPath)) {
        throw 'This VardrSec command has been unregistered.'
    }
    $header = Get-Content -LiteralPath $PSCommandPath -TotalCount 1
    $binding = $header.Substring($header.IndexOf('{')) | ConvertFrom-Json
    $script = Join-Path $binding.installation 'vardrsec.py'
    $forward = @($args)
    if ($forward.Count -gt 0 -and $forward[0] -ceq '-help') { $forward[0] = '--help' }
    if ($PSVersionTable.PSVersion -lt [version]'7.3' -and ($forward -contains '' -or $forward -match '["\s]')) {
        # Old native quoting loses empty strings, literal quotes, and trailing slashes in quoted paths.
        $json = ConvertTo-Json -Compress -InputObject ([string[]](@($script) + $forward))
        $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
        & $binding.python -c 'import base64,json,os,runpy,sys; sys.argv=json.loads(base64.b64decode(sys.argv[1])); sys.path[0]=os.path.dirname(sys.argv[0]); runpy.run_path(sys.argv[0],run_name=__name__)' $payload
    } else {
        $PSNativeCommandArgumentPassing = 'Standard'
        & $binding.python $script @forward
    }
    $global:LASTEXITCODE = $LASTEXITCODE
    if (-not [IO.File]::Exists($PSCommandPath)) { Remove-Module -ModuleInfo $ExecutionContext.SessionState.Module }
}
Export-ModuleMember -Function vardrsec
'@
$template = $template.Replace("`r`n", "`n")
function Get-Binding($path) {
    if (-not [IO.File]::Exists($path)) { return }
    if (((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return }
    $text = [IO.File]::ReadAllText($path)
    $split = $text.IndexOf("`n")
    if ($split -lt 0 -or -not $text.StartsWith($prefix, [StringComparison]::Ordinal)) { return }
    if ($text.Substring($split + 1) -cne $template) { return }
    try { return $text.Substring($prefix.Length, $split - $prefix.Length).TrimEnd("`r") | ConvertFrom-Json } catch { return }
}
$searched = @(([string]$env:PSModulePath).Split([IO.Path]::PathSeparator) | Where-Object { $_ } |
    ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\', '/') })
if ($recoverDocuments) {
    # Include conventional per-user module roots still visible to PowerShell
    # (for example an old OneDrive location). Do not search arbitrary or
    # machine-wide module paths. Get-Binding still verifies exact ownership.
    $profile = [Environment]::GetFolderPath('UserProfile', 'DoNotVerify')
    if ($profile) {
        $profilePrefix = [IO.Path]::GetFullPath($profile).TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
        $roots += @($searched | Where-Object {
            $_.StartsWith($profilePrefix, [StringComparison]::OrdinalIgnoreCase) -and
            $_ -match '[\\/](WindowsPowerShell|PowerShell)[\\/]Modules
if ($Action -eq 'Register') {
    if (-not $visible.Count) { throw 'The current user module directory is missing from PSModulePath.' }
    if (-not $Python -or -not [IO.Path]::IsPathRooted($Python) -or -not [IO.File]::Exists($Python)) {
        throw 'Register requires the absolute path to the selected Python executable.'
    }
    if (-not [IO.File]::Exists((Join-Path $owner 'vardrsec.py'))) { throw 'This folder has no vardrsec.py.' }
}
$registered = $false
$paths = foreach ($root in $roots) {
    # Construct filesystem paths even if a redirected drive is unavailable.
    $directory = [IO.Path]::Combine($root, 'VardrSec')
    $path = [IO.Path]::Combine($directory, 'VardrSec.psm1')
    $item = Get-Item -LiteralPath $directory -Force -ErrorAction SilentlyContinue
    if ($item -and (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        if ($Action -eq 'Register') { throw "The PowerShell module path is already occupied: $directory" }
        continue
    }
    $existing = Get-Binding $path
    if ($existing -and $existing.installation -ieq $owner) { $registered = $true; $path; continue }
    if ($Action -eq 'Register') {
        if ($existing -and $SwitchInstallation) { $path; continue }
        if ($existing) { throw "The vardrsec command belongs to $($existing.installation)." }
        if ($item) { throw "An existing PowerShell module already occupies $directory." }
        $path
    }
}
if ($Action -eq 'Inspect') { if ($registered) { 'registered' } else { 'absent' }; return }
if ($Action -eq 'Remove') {
    foreach ($path in $paths) {
        [IO.File]::Delete($path)
        $directory = [IO.Path]::GetDirectoryName($path)
        if (-not [IO.Directory]::GetFileSystemEntries($directory).Length) { [IO.Directory]::Delete($directory) }
    }
    return
}
foreach ($command in @(Get-Command vardrsec -All -ErrorAction SilentlyContinue)) {
    if (-not $command.Module -or $paths -notcontains $command.Module.Path) {
        throw 'A different command named vardrsec already exists in PowerShell.'
    }
}
$json = @{installation=$owner; python=[IO.Path]::GetFullPath($Python)} | ConvertTo-Json -Compress
foreach ($path in $paths) {
    $binding = Get-Binding $path
    if ($binding -and $binding.installation -ieq $owner -and $binding.python -ieq $Python) { continue }
    $directory = [IO.Path]::GetDirectoryName($path)
    [void][IO.Directory]::CreateDirectory($directory)
    $staging = Join-Path $directory ([IO.Path]::GetRandomFileName())
    try {
        [IO.File]::WriteAllText($staging, $prefix + $json + "`n" + $template, [Text.UTF8Encoding]::new($true))
        if ($binding) { [IO.File]::Replace($staging, $path, [NullString]::Value) }
        else { [IO.File]::Move($staging, $path) }
    } finally { [IO.File]::Delete($staging) }
}
Import-Module (Join-Path $visible[0] 'VardrSec\VardrSec.psm1') -Global -Force

        })
    }
    $roots = @($roots | Sort-Object -Unique)
}
$visible = @($searched | Where-Object { $roots -contains $_ })
if ($Action -eq 'Register') {
    if (-not $visible.Count) { throw 'The current user module directory is missing from PSModulePath.' }
    if (-not $Python -or -not [IO.Path]::IsPathRooted($Python) -or -not [IO.File]::Exists($Python)) {
        throw 'Register requires the absolute path to the selected Python executable.'
    }
    if (-not [IO.File]::Exists((Join-Path $owner 'vardrsec.py'))) { throw 'This folder has no vardrsec.py.' }
}
$registered = $false
$paths = foreach ($root in $roots) {
    $directory = Join-Path $root 'VardrSec'
    $path = Join-Path $directory 'VardrSec.psm1'
    $item = Get-Item -LiteralPath $directory -Force -ErrorAction SilentlyContinue
    if ($item -and (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        if ($Action -eq 'Register') { throw "The PowerShell module path is already occupied: $directory" }
        continue
    }
    $existing = Get-Binding $path
    if ($existing -and $existing.installation -ieq $owner) { $registered = $true; $path; continue }
    if ($Action -eq 'Register') {
        if ($existing -and $SwitchInstallation) { $path; continue }
        if ($existing) { throw "The vardrsec command belongs to $($existing.installation)." }
        if ($item) { throw "An existing PowerShell module already occupies $directory." }
        $path
    }
}
if ($Action -eq 'Inspect') { if ($registered) { 'registered' } else { 'absent' }; return }
if ($Action -eq 'Remove') {
    foreach ($path in $paths) {
        [IO.File]::Delete($path)
        $directory = [IO.Path]::GetDirectoryName($path)
        if (-not [IO.Directory]::GetFileSystemEntries($directory).Length) { [IO.Directory]::Delete($directory) }
    }
    return
}
foreach ($command in @(Get-Command vardrsec -All -ErrorAction SilentlyContinue)) {
    if (-not $command.Module -or $paths -notcontains $command.Module.Path) {
        throw 'A different command named vardrsec already exists in PowerShell.'
    }
}
$json = @{installation=$owner; python=[IO.Path]::GetFullPath($Python)} | ConvertTo-Json -Compress
foreach ($path in $paths) {
    $binding = Get-Binding $path
    if ($binding -and $binding.installation -ieq $owner -and $binding.python -ieq $Python) { continue }
    $directory = [IO.Path]::GetDirectoryName($path)
    [void][IO.Directory]::CreateDirectory($directory)
    $staging = Join-Path $directory ([IO.Path]::GetRandomFileName())
    try {
        [IO.File]::WriteAllText($staging, $prefix + $json + "`n" + $template, [Text.UTF8Encoding]::new($true))
        if ($binding) { [IO.File]::Replace($staging, $path, [NullString]::Value) }
        else { [IO.File]::Move($staging, $path) }
    } finally { [IO.File]::Delete($staging) }
}
Import-Module (Join-Path $visible[0] 'VardrSec\VardrSec.psm1') -Global -Force
