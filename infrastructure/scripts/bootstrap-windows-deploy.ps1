Param(
    [Parameter(Mandatory = $true)]
    [string]$BundleDir,
    [Parameter(Mandatory = $true)]
    [string]$DiskImage,
    [Parameter(Mandatory = $true)]
    [string]$IdentityIso,
    [string]$DeployDir = 'C:\opt\dme',
    [string]$QemuPath = 'C:\Program Files\qemu\qemu-system-x86_64.exe',
    [string]$TapAdapterName = 'Ethernet TAP',
    [string]$ServiceName = 'crossbox-dme',
    [switch]$AutoInstallQemu
)

$ErrorActionPreference = "Stop"

function Write-Step([string]$Message) {
    Write-Host "[deploy] $Message"
}

function Resolve-QemuBinary([string]$ConfiguredPath) {
    if (Test-Path -LiteralPath $ConfiguredPath) {
        return $ConfiguredPath
    }

    $candidates = @(
        "C:\Program Files\qemu\qemu-system-x86_64.exe",
        "C:\Program Files (x86)\qemu\qemu-system-x86_64.exe"
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }

    $qemuCmd = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
    if ($null -ne $qemuCmd -and (Test-Path -LiteralPath $qemuCmd.Source)) {
        return $qemuCmd.Source
    }

    return $null
}

if (-not (Test-Path -LiteralPath $BundleDir)) {
    throw "BundleDir not found: $BundleDir"
}
if (-not (Test-Path -LiteralPath $DiskImage)) {
    throw "DiskImage not found: $DiskImage. Provide the full path to an existing .qcow2 file, e.g. -DiskImage 'C:\opt\images\dme-appliance.qcow2'"
}
if (-not (Test-Path -LiteralPath $IdentityIso)) {
    throw "IdentityIso not found: $IdentityIso. Provide the full path to an existing dme-identity.iso built from the encrypted enrollment payload."
}

$crossbox = Join-Path $BundleDir "crossbox.exe"
$config = Join-Path $BundleDir "dme.windows.toml"
if (-not (Test-Path -LiteralPath $crossbox)) {
    throw "crossbox.exe missing from bundle: $crossbox"
}
if (-not (Test-Path -LiteralPath $config)) {
    throw "dme.windows.toml missing from bundle: $config"
}

$resolvedQemuPath = Resolve-QemuBinary -ConfiguredPath $QemuPath
if ([string]::IsNullOrEmpty($resolvedQemuPath)) {
    if ($AutoInstallQemu) {
        Write-Step 'QEMU not found – installing via winget'
        $winget = Get-Command winget -ErrorAction SilentlyContinue
        if ($null -eq $winget) {
            throw 'winget not found. Install App Installer from the Microsoft Store then rerun, or install QEMU manually.'
        }
        & winget install --id SoftwareFreedomConservancy.QEMU -e --source winget --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE -ne 0) {
            throw "winget install QEMU failed with exit code $LASTEXITCODE. Install QEMU manually then rerun."
        }
        $resolvedQemuPath = Resolve-QemuBinary -ConfiguredPath $QemuPath
        if ([string]::IsNullOrEmpty($resolvedQemuPath)) {
            throw 'QEMU was installed but binary still not found. Pass -QemuPath with the full executable path.'
        }
    } else {
        throw "QEMU binary not found. Checked configured path '$QemuPath', default install paths, and PATH. Install QEMU and pass -QemuPath with the full executable path, e.g. -QemuPath 'C:\Program Files\qemu\qemu-system-x86_64.exe'. Or rerun with -AutoInstallQemu to install via winget automatically."
    }
}
$QemuPath = $resolvedQemuPath

Write-Step "Staging deployment files"
New-Item -ItemType Directory -Path $DeployDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $DeployDir "manifests") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $DeployDir "audit") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $DeployDir "scripts") -Force | Out-Null

Copy-Item -LiteralPath $crossbox -Destination (Join-Path $DeployDir "crossbox.exe") -Force
Copy-Item -LiteralPath $config -Destination (Join-Path $DeployDir "dme.windows.toml") -Force
Copy-Item -LiteralPath $DiskImage -Destination (Join-Path $DeployDir "dme-appliance.qcow2") -Force
Copy-Item -LiteralPath $IdentityIso -Destination (Join-Path $DeployDir "dme-identity.iso") -Force

$manifestsSrc = Join-Path $BundleDir "manifests"
if (Test-Path -LiteralPath $manifestsSrc) {
    Copy-Item -Path (Join-Path $manifestsSrc "*") -Destination (Join-Path $DeployDir "manifests") -Recurse -Force
}

$scriptsSrc = Join-Path $BundleDir "scripts"
if (Test-Path -LiteralPath $scriptsSrc) {
    $verifyHostScript = Join-Path $scriptsSrc "verify-windows-deployment.ps1"
    if (Test-Path -LiteralPath $verifyHostScript) {
        Copy-Item -LiteralPath $verifyHostScript -Destination (Join-Path $DeployDir "scripts\verify-windows-deployment.ps1") -Force
    }

    $verifyCloudScript = Join-Path $scriptsSrc "verify-windows-cloud-readiness.ps1"
    if (Test-Path -LiteralPath $verifyCloudScript) {
        Copy-Item -LiteralPath $verifyCloudScript -Destination (Join-Path $DeployDir "scripts\verify-windows-cloud-readiness.ps1") -Force
    }

    $verifyGateScript = Join-Path $scriptsSrc "verify-windows-deployment-gate.ps1"
    if (Test-Path -LiteralPath $verifyGateScript) {
        Copy-Item -LiteralPath $verifyGateScript -Destination (Join-Path $DeployDir "scripts\verify-windows-deployment-gate.ps1") -Force
    }
}

Write-Step "Validating TAP adapter exists"
$adapter = Get-NetAdapter -Name $TapAdapterName -ErrorAction SilentlyContinue
if ($null -eq $adapter) {
    throw "Required TAP adapter '$TapAdapterName' not found. Configure/install TAP adapter before deployment."
}

Write-Step "Pinning runtime hash in dme.windows.toml"
$qemuHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $QemuPath).Hash.ToLowerInvariant()
$configPath = Join-Path $DeployDir "dme.windows.toml"
$configRaw = Get-Content -LiteralPath $configPath -Raw
$qemuPathToml = ($QemuPath -replace '\\', '/')
$diskPathToml = (($DeployDir -replace '\\', '/') + '/dme-appliance.qcow2')
$identityIsoToml = (($DeployDir -replace '\\', '/') + '/dme-identity.iso')
$configRaw = [regex]::Replace($configRaw, '^binary_path\s*=\s*".*"', ('binary_path = "{0}"' -f $qemuPathToml), [System.Text.RegularExpressions.RegexOptions]::Multiline)
$configRaw = [regex]::Replace($configRaw, '^expected_sha256\s*=\s*".*"', ('expected_sha256 = "{0}"' -f $qemuHash), [System.Text.RegularExpressions.RegexOptions]::Multiline)
$configRaw = [regex]::Replace($configRaw, '^disk_image\s*=\s*".*"', ('disk_image = "{0}"' -f $diskPathToml), [System.Text.RegularExpressions.RegexOptions]::Multiline)
$configRaw = [regex]::Replace($configRaw, '^identity_cdrom\s*=\s*".*"', ('identity_cdrom = "{0}"' -f $identityIsoToml), [System.Text.RegularExpressions.RegexOptions]::Multiline)
$configRaw = [regex]::Replace($configRaw, '^bridge_interface\s*=\s*".*"', ('bridge_interface = "{0}"' -f $TapAdapterName), [System.Text.RegularExpressions.RegexOptions]::Multiline)
Set-Content -LiteralPath $configPath -Value $configRaw -NoNewline

Write-Step "Running preflight"
& (Join-Path $DeployDir "crossbox.exe") preflight --config $configPath
if ($LASTEXITCODE -ne 0) {
    throw "Preflight failed with exit code $LASTEXITCODE"
}

Write-Step "Installing Windows service"
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $svc) {
    sc.exe stop $ServiceName | Out-Null
    Start-Sleep -Seconds 1
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

    $exePath = Join-Path $DeployDir "crossbox.exe"
    $binPath = "`"$exePath`" run-service --config `"$configPath`""
sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= "Crossbox DME Service" | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null
sc.exe start $ServiceName | Out-Null

Write-Step "Deployment complete"
Write-Host "Service: $ServiceName"
Write-Host "Logs: Event Viewer -> Windows Logs -> Application/System"
if (Test-Path -LiteralPath (Join-Path $DeployDir "scripts\verify-windows-deployment.ps1")) {
    Write-Host "Post-boot verifier: powershell -NoProfile -ExecutionPolicy Bypass -File '$DeployDir\scripts\verify-windows-deployment.ps1'"
}
if (Test-Path -LiteralPath (Join-Path $DeployDir "scripts\verify-windows-cloud-readiness.ps1")) {
    Write-Host "Cloud mTLS probe:   powershell -NoProfile -ExecutionPolicy Bypass -File '$DeployDir\scripts\verify-windows-cloud-readiness.ps1'"
}
if (Test-Path -LiteralPath (Join-Path $DeployDir "scripts\verify-windows-deployment-gate.ps1")) {
    Write-Host "Final deploy gate:  powershell -NoProfile -ExecutionPolicy Bypass -File '$DeployDir\scripts\verify-windows-deployment-gate.ps1'"
}
