<#
.SYNOPSIS
    Validates all host prerequisites required for a Crossbox DME Windows deployment.
    Read-only. No files are staged, no services are created.

.PARAMETER BundleDir
    Path to the extracted release bundle (must contain crossbox.exe and dme.windows.toml).

.PARAMETER DiskImage
    Full path to the appliance disk image (.qcow2).

.PARAMETER IdentityIso
    Full path to the identity ISO generated from the encrypted enrollment payload.

.PARAMETER QemuPath
    Full path to qemu-system-x86_64.exe. Auto-discovered if omitted.

.PARAMETER TapAdapterName
    Windows network adapter name for TAP/bridge networking.

.EXAMPLE
    .\check-windows-prereqs.ps1 -BundleDir . -DiskImage C:\opt\images\dme-appliance.qcow2 -IdentityIso C:\opt\images\dme-identity.iso
#>
Param(
    [Parameter(Mandatory = $true)]
    [string]$BundleDir,
    [Parameter(Mandatory = $true)]
    [string]$DiskImage,
    [Parameter(Mandatory = $true)]
    [string]$IdentityIso,
    [string]$QemuPath = 'C:\Program Files\qemu\qemu-system-x86_64.exe',
    [string]$TapAdapterName = 'Ethernet TAP'
)

$ErrorActionPreference = 'Stop'

$pass = 0
$fail = 0

function Write-Check {
    param([bool]$Ok, [string]$Label, [string]$Detail = '')
    if ($Ok) {
        Write-Host "  [PASS] $Label" -ForegroundColor Green
        $script:pass++
    } else {
        Write-Host "  [FAIL] $Label" -ForegroundColor Red
        if (-not [string]::IsNullOrEmpty($Detail)) {
            Write-Host "         $Detail" -ForegroundColor Yellow
        }
        $script:fail++
    }
}

function Resolve-QemuBinary([string]$ConfiguredPath) {
    if (Test-Path -LiteralPath $ConfiguredPath) { return $ConfiguredPath }
    $candidates = @(
        'C:\Program Files\qemu\qemu-system-x86_64.exe',
        'C:\Program Files (x86)\qemu\qemu-system-x86_64.exe'
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    $cmd = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and (Test-Path -LiteralPath $cmd.Source)) { return $cmd.Source }
    return $null
}

Write-Host ''
Write-Host '=== Crossbox DME: Windows Prerequisite Check ===' -ForegroundColor Cyan
Write-Host ''

# ── Bundle ────────────────────────────────────────────────────────────────────
Write-Host 'Bundle' -ForegroundColor White

$bundleOk = Test-Path -LiteralPath $BundleDir
Write-Check -Ok $bundleOk -Label "BundleDir exists: $BundleDir" `
    -Detail "Extract the release archive and pass its path as -BundleDir"

if ($bundleOk) {
    $crossboxExe = Join-Path $BundleDir 'crossbox.exe'
    $windowsToml  = Join-Path $BundleDir 'dme.windows.toml'
    Write-Check -Ok (Test-Path -LiteralPath $crossboxExe) `
        -Label "crossbox.exe present in bundle" `
        -Detail "Missing: $crossboxExe. Build with 'cargo build --release --target x86_64-pc-windows-msvc'"
    Write-Check -Ok (Test-Path -LiteralPath $windowsToml) `
        -Label "dme.windows.toml present in bundle" `
        -Detail "Missing: $windowsToml. Copy dme.windows.toml from the repo root into the bundle."
}

Write-Host ''

# ── Disk image ────────────────────────────────────────────────────────────────
Write-Host 'Disk Image' -ForegroundColor White

Write-Check -Ok (Test-Path -LiteralPath $DiskImage) `
    -Label "Disk image exists: $DiskImage" `
    -Detail "Obtain the appliance .qcow2 from the release artefacts and pass -DiskImage 'C:\opt\images\dme-appliance.qcow2'"

Write-Check -Ok (Test-Path -LiteralPath $IdentityIso) `
    -Label "Identity ISO exists: $IdentityIso" `
    -Detail "Generate and transfer dme-identity.iso from the enrollment payload, then pass -IdentityIso 'C:\opt\images\dme-identity.iso'"

Write-Host ''

# ── QEMU ─────────────────────────────────────────────────────────────────────
Write-Host 'QEMU' -ForegroundColor White

$resolvedQemu = Resolve-QemuBinary -ConfiguredPath $QemuPath
$qemuFound    = -not [string]::IsNullOrEmpty($resolvedQemu)

Write-Check -Ok $qemuFound `
    -Label ('QEMU binary: ' + $(if ($qemuFound) { $resolvedQemu } else { 'not found' })) `
-Detail "Install QEMU via: winget install --id SoftwareFreedomConservancy.QEMU -e --source winget  (or chocolatey: choco install qemu)"

if ($qemuFound) {
    $qemuImgPath = Join-Path (Split-Path $resolvedQemu) 'qemu-img.exe'
    Write-Check -Ok (Test-Path -LiteralPath $qemuImgPath) `
        -Label "qemu-img.exe present alongside QEMU binary" `
        -Detail "Expected: $qemuImgPath. Ensure the full QEMU package is installed, not just the system emulator."
}

Write-Host ''

# ── Networking ────────────────────────────────────────────────────────────────
Write-Host 'Networking' -ForegroundColor White

$adapter = Get-NetAdapter -Name $TapAdapterName -ErrorAction SilentlyContinue
Write-Check -Ok ($null -ne $adapter) `
    -Label "TAP adapter '$TapAdapterName' present" `
-Detail "Install OpenVPN TAP driver (or equivalent) and create an adapter named '$TapAdapterName'. See DEPLOYMENT-GUIDE.md section 7."

if ($null -ne $adapter) {
    Write-Check -Ok ($adapter.Status -ne 'Disabled') `
        -Label "TAP adapter '$TapAdapterName' is not disabled" `
        -Detail "Enable the adapter in Network Connections or: Enable-NetAdapter -Name '$TapAdapterName'"
}

Write-Host ''

# ── Summary ───────────────────────────────────────────────────────────────────
$total = $pass + $fail
Write-Host ('-' * 50)
if ($fail -eq 0) {
    Write-Host "  All $total checks passed. Ready to run bootstrap-windows-deploy.ps1." -ForegroundColor Green
} else {
    Write-Host "  $fail of $total check(s) failed. Resolve the items above before running bootstrap." -ForegroundColor Red
}
Write-Host ('-' * 50)
Write-Host ''

exit $(if ($fail -gt 0) { 1 } else { 0 })
