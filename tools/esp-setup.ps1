<#
.SYNOPSIS
Installs the SEPC hypervisor on the EFI system partition and manages its switches.

.EXAMPLE
.\tools\esp-setup.ps1 -Status
.\tools\esp-setup.ps1 -Install hypervisor\target\x86_64-unknown-uefi\release\thinhv.efi
.\tools\esp-setup.ps1 -AllCores On
.\tools\esp-setup.ps1 -Channel On

Run as administrator. It never touches the Windows boot files or the BCD.
#>
[CmdletBinding()]
param(
    [switch]$Status,
    [string]$Install,
    [ValidateSet('On', 'Off')][string]$AllCores,
    [ValidateSet('On', 'Off')][string]$Channel,
    [string]$EspRoot,
    [string]$KeyFile = "$env:ProgramData\sepc\channel-key.txt"
)
$ErrorActionPreference = 'Stop'

function Get-Sha([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }

function Save-Key([string]$Path) {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $key = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path }
    New-Item -ItemType File -Path $Path | Out-Null
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
    if ($LASTEXITCODE) { throw "cannot restrict access to $Path" }
    [IO.File]::WriteAllText($Path, $key)
    $key
}

$mounted = $false
if (-not $EspRoot) {
    $drives = [IO.DriveInfo]::GetDrives().Name
    $esp = @($drives | Where-Object { Test-Path -LiteralPath "${_}EFI\Microsoft\Boot\bootmgfw.efi" })
    if ($esp.Count -gt 1) { throw "several EFI system partitions are mounted ($esp): choose one with -EspRoot" }
    if ($esp.Count -eq 1) { $EspRoot = $esp[0].TrimEnd('\') }
    else {
        $letter = 'S', 'T', 'U', 'V', 'W', 'X', 'Y' | Where-Object { "${_}:\" -notin $drives } | Select-Object -First 1
        if (-not $letter) { throw 'no free drive letter' }
        $EspRoot = "${letter}:"
        & mountvol.exe $EspRoot /S
        if ($LASTEXITCODE) { throw 'cannot mount the EFI system partition: run as administrator' }
        $mounted = $true
    }
}
try {
    $dir = Join-Path $EspRoot 'EFI\THINHV'
    $efi = Join-Path $dir 'bootx64.efi'
    $marker = Join-Path $dir 'DEV-CHANNEL.ON'
    # SINGLE-CORE.ON alone hides every processor but the first. EXPOSE-5.ON lets Windows see
    # up to 5 more, and only those SEPC has really taken control of.
    $single = Join-Path $dir 'SINGLE-CORE.ON'
    $cores = @('MULTI-CORE.ON', 'MULTI-CORE-ALL.ON', 'EXPOSE-5.ON') | ForEach-Object { Join-Path $dir $_ }

    if ($Install) {
        $source = (Resolve-Path -LiteralPath $Install).Path
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        if (Test-Path -LiteralPath $efi) { Copy-Item -LiteralPath $efi -Destination "$efi.bak" -Force }
        Copy-Item -LiteralPath $source -Destination $efi -Force
        if ((Get-Sha $source) -ne (Get-Sha $efi)) { throw 'the installed file differs from the source' }
        if (-not (Test-Path -LiteralPath $single)) { [IO.File]::WriteAllText($single, '') }
    }
    if ($AllCores -eq 'On') {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        @($single) + $cores | ForEach-Object { [IO.File]::WriteAllText($_, '') }
    }
    if ($AllCores -eq 'Off') {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [IO.File]::WriteAllText($single, '')
        $cores | Where-Object { Test-Path -LiteralPath $_ } | Remove-Item
    }
    if ($Channel -eq 'On') {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [IO.File]::WriteAllText($marker, "hexkey=$(Save-Key $KeyFile)`r`n")
    }
    if ($Channel -eq 'Off') { [IO.File]::WriteAllText($marker, "off`r`n") }

    $on = (Test-Path -LiteralPath $marker) -and ([IO.File]::ReadAllText($marker) -match 'hexkey=[0-9a-f]{64}')
    $sha = $null
    if (Test-Path -LiteralPath $efi) { $sha = Get-Sha $efi }
    [pscustomobject]@{
        Esp       = $EspRoot
        Installed = Test-Path -LiteralPath $efi
        Sha256    = $sha
        AllCores  = @(@($single) + $cores | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 4
        Channel   = $(if ($on) { 'On' } else { 'Off' })
    }
}
finally {
    if ($mounted) { & mountvol.exe $EspRoot /D }
}
