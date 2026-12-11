<#
.SYNOPSIS
    Remove a deployed t28 ASP/ASPX shell with a hash check and safety rails.

.DESCRIPTION
    Dry-run by default: prints the target, hash and size, deletes nothing.
    Add -Apply to actually delete. Optionally verifies the file against the
    SHA-256 values in build.json and recycles an IIS application pool.

    The shell does not create services, scheduled tasks, registry keys or
    startup entries. This script only deletes the file you point it at and,
    optionally, recycles one app pool. It never deletes directories or logs.

.PARAMETER Path
    Full path to the deployed shell file (shell.asp / shell.aspx or a renamed copy).

.PARAMETER Manifest
    Optional path to build.json. When given, the file's SHA-256 must match one
    of the recorded hashes, otherwise deletion is refused unless -Force is used.

.PARAMETER AppPool
    Optional IIS application pool name to recycle after deletion.

.PARAMETER Apply
    Actually delete. Without it the script is a dry run.

.PARAMETER Force
    Allow deletion when the hash does not match the manifest.

.EXAMPLE
    .\uninstall.ps1 -Path 'C:\inetpub\wwwroot\shell.aspx' -Manifest .\build.json

.EXAMPLE
    .\uninstall.ps1 -Path 'C:\inetpub\wwwroot\shell.aspx' -Manifest .\build.json -AppPool 'DefaultAppPool' -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [string]$Manifest = "",

    [string]$AppPool = "",

    [switch]$Apply,

    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Fail([string]$msg) {
    Write-Error $msg
    exit 1
}

function Get-Sha256([string]$file) {
    if (Get-Command Get-FileHash -ErrorAction SilentlyContinue) {
        return (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    # Windows PowerShell 2.0 fallback (no Get-FileHash)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($file)
        try {
            $bytes = $sha.ComputeHash($fs)
            return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
        } finally { $fs.Dispose() }
    } finally { $sha.Dispose() }
}

if (-not (Test-Path -LiteralPath $Path)) {
    Fail "File not found: $Path"
}

$item = Get-Item -LiteralPath $Path
if ($item.PSIsContainer) {
    Fail "Path is a directory. Pass the deployed shell file, not a directory."
}

$full = $item.FullName

# --- safety rails -----------------------------------------------------------
$sysRoot = $env:SystemRoot
if ($sysRoot) {
    $sysPrefix = $sysRoot.TrimEnd('\') + '\'
    if ($full.StartsWith($sysPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "Refusing to operate inside the Windows directory: $full"
    }
}
$root = [System.IO.Path]::GetPathRoot($full)
if ($root -and $full.TrimEnd('\') -eq $root.TrimEnd('\')) {
    Fail "Refusing to operate on a drive root: $full"
}

$hash = Get-Sha256 $full

# --- optional manifest hash check -------------------------------------------
if ($Manifest) {
    if (-not (Test-Path -LiteralPath $Manifest)) {
        Fail "Manifest not found: $Manifest"
    }
    try {
        $m = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Manifest).Path) | ConvertFrom-Json
    } catch {
        Fail "Manifest is not valid JSON: $Manifest"
    }
    $expected = @(
        @($m.asp, $m.aspx) |
            Where-Object { $_ -and $_.sha256 } |
            ForEach-Object { ([string]$_.sha256).ToLowerInvariant() }
    )
    if ($expected.Count -gt 0 -and ($expected -notcontains $hash)) {
        if (-not $Force) {
            Fail ("SHA-256 does not match build.json.`n" +
                  "  file:     $hash`n" +
                  "  expected: $($expected -join ', ')`n" +
                  "Use -Force only if you are sure this is the shell you deployed.")
        }
        Write-Warning "SHA-256 does not match build.json; continuing because -Force was given."
    }
}

Write-Host "Target : $full"
Write-Host "SHA256 : $hash"
Write-Host "Size   : $($item.Length) bytes"
Write-Host "AppPool: $(if ($AppPool) { $AppPool } else { '(not set)' })"

if (-not $Apply) {
    Write-Host ""
    Write-Host "DRY RUN: nothing was deleted. Re-run with -Apply to delete."
    exit 0
}

Remove-Item -LiteralPath $full -Force
if (Test-Path -LiteralPath $full) {
    Fail "Delete failed (file locked?). Recycle the app pool first, then retry."
}
Write-Host "Deleted: $full"

if ($AppPool) {
    $appcmd = Join-Path $env:SystemRoot 'system32\inetsrv\appcmd.exe'
    if (Test-Path -LiteralPath $appcmd) {
        & $appcmd recycle apppool $AppPool | Out-Null
        Write-Host "Recycled app pool: $AppPool"
    } else {
        Write-Warning "appcmd.exe not found; recycle '$AppPool' manually."
    }
}

Write-Host ""
Write-Host 'Verify with: curl -s -o NUL -w "%{http_code}" <shell-url>   (expect 404 or 403)'
Write-Host 'Then check the deployment window for files uploaded through the shell.'
