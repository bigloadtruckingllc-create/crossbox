Param(
    [string]$DeployDir = 'C:\opt\dme',
    [string]$ServiceName = 'crossbox-dme',
    [string]$ConfigPath,
    [string]$AuditLogPath
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $DeployDir 'dme.windows.toml'
}
if ([string]::IsNullOrWhiteSpace($AuditLogPath)) {
    $AuditLogPath = Join-Path $DeployDir 'audit\dme-cloud.audit.log'
}

$pass = 0
$fail = 0

function Write-Pass([string]$Label) {
    Write-Host "[PASS] $Label" -ForegroundColor Green
    $script:pass++
}

function Write-Fail([string]$Label) {
    Write-Host "[FAIL] $Label" -ForegroundColor Red
    $script:fail++
}

function Require-File([string]$Path, [string]$Label) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        Write-Pass "$Label ($Path)"
    }
    else {
        Write-Fail "$Label missing ($Path)"
    }
}

Write-Host '=== Crossbox DME Host Verification (Windows) ===' -ForegroundColor Cyan

$crossboxPath = Join-Path $DeployDir 'crossbox.exe'
$diskImagePath = Join-Path $DeployDir 'dme-appliance.qcow2'
$identityIsoPath = Join-Path $DeployDir 'dme-identity.iso'

Require-File -Path $crossboxPath -Label 'crossbox binary'
Require-File -Path $ConfigPath -Label 'config file'
Require-File -Path $diskImagePath -Label 'disk image'
Require-File -Path $identityIsoPath -Label 'identity ISO'
Require-File -Path $AuditLogPath -Label 'audit log'

if ((Test-Path -LiteralPath $crossboxPath -PathType Leaf) -and (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    & $crossboxPath preflight --config $ConfigPath *> $null
    if ($LASTEXITCODE -eq 0) {
        Write-Pass 'preflight command succeeded'
    }
    else {
        Write-Fail "preflight command failed (exit code $LASTEXITCODE)"
    }

    if (Test-Path -LiteralPath $AuditLogPath -PathType Leaf) {
        & $crossboxPath verify-audit-chain --log $AuditLogPath *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Pass 'audit chain integrity verified'
        }
        else {
            Write-Fail "audit chain verification failed (exit code $LASTEXITCODE)"
        }
    }
    else {
        Write-Fail 'cannot verify audit chain because audit log is missing'
    }
}
else {
    Write-Fail 'cannot run crossbox checks due to missing binary/config'
}

if (Test-Path -LiteralPath $AuditLogPath -PathType Leaf) {
    $auditRaw = Get-Content -LiteralPath $AuditLogPath -Raw

    if ($auditRaw -match "`tPREFLIGHT_PASS`t") {
        Write-Pass 'audit contains PREFLIGHT_PASS'
    }
    else {
        Write-Fail 'audit missing PREFLIGHT_PASS'
    }

    if ($auditRaw -match "`tVM_LAUNCH_START`t") {
        Write-Pass 'audit contains VM_LAUNCH_START'
    }
    else {
        Write-Fail 'audit missing VM_LAUNCH_START'
    }
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -eq $svc) {
    Write-Fail "service not found ($ServiceName)"
}
elseif ($svc.Status -eq 'Running') {
    Write-Pass "service is running ($ServiceName)"
}
else {
    Write-Fail "service not running ($ServiceName, current status: $($svc.Status))"
}

Write-Host '---'
Write-Host "PASS: $pass"
Write-Host "FAIL: $fail"

if ($fail -gt 0) {
    exit 1
}

exit 0
