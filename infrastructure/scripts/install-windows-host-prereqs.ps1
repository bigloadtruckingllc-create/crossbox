$ErrorActionPreference = 'Stop'

# ── QEMU ─────────────────────────────────────────────────────────────────────
Write-Host '[1/2] Installing QEMU via winget...' -ForegroundColor Cyan

$winget = Get-Command winget -ErrorAction SilentlyContinue
if ($null -eq $winget) {
    throw 'winget not found. Install "App Installer" from the Microsoft Store first.'
}

winget install --id SoftwareFreedomConservancy.QEMU -e --source winget --accept-package-agreements --accept-source-agreements
if ($LASTEXITCODE -ne 0) {
    throw "winget install QEMU failed (exit $LASTEXITCODE). Try: choco install qemu"
}

# Refresh PATH so qemu-system-x86_64.exe is findable in this session
$env:Path = [System.Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' +
            [System.Environment]::GetEnvironmentVariable('Path', 'User')

$qemuExe = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
if ($null -eq $qemuExe) {
    # winget installs to a versioned subfolder; search for it
    $found = Get-ChildItem 'C:\Program Files\QEMU' -Filter 'qemu-system-x86_64.exe' -Recurse -ErrorAction SilentlyContinue |
             Select-Object -First 1
    if ($null -eq $found) {
        throw 'QEMU installed but binary not located. Check C:\Program Files\QEMU manually.'
    }
    Write-Host "QEMU installed at: $($found.FullName)" -ForegroundColor Green
} else {
    Write-Host "QEMU installed at: $($qemuExe.Source)" -ForegroundColor Green
}

# ── TAP adapter ───────────────────────────────────────────────────────────────
Write-Host '[2/2] Installing TAP adapter...' -ForegroundColor Cyan

$adapterName = 'Ethernet TAP'

# Check if already present
$existing = Get-NetAdapter -Name $adapterName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    Write-Host "TAP adapter '$adapterName' already present." -ForegroundColor Green
} else {
    # Install OpenVPN which bundles the TAP-Windows6 driver
    winget install --id OpenVPNTechnologies.OpenVPN -e --source winget --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "winget install OpenVPN failed (exit $LASTEXITCODE). Install manually from https://openvpn.net/community-downloads/"
    }

    # Give the driver a moment to register
    Start-Sleep -Seconds 3

    # Find the newly added TAP-Windows adapter (typically named 'OpenVPN TAP-Windows6') and rename
    $tapAdapter = Get-NetAdapter | Where-Object {
        ($_.InterfaceDescription -match 'TAP-Windows' -or $_.Name -match 'OpenVPN TAP') -and $_.Name -ne $adapterName
    } | Select-Object -First 1

    if ($null -ne $tapAdapter) {
        Rename-NetAdapter -Name $tapAdapter.Name -NewName $adapterName
        Write-Host "TAP adapter renamed to '$adapterName'." -ForegroundColor Green
    } else {
        Write-Warning "TAP adapter not found after install. Reboot and rerun, or rename 'OpenVPN TAP-Windows6' to '$adapterName' in Network Connections."
    }
}

Write-Host ''
Write-Host 'Host setup complete. Rerun check-windows-prereqs.ps1 to confirm.' -ForegroundColor Green
