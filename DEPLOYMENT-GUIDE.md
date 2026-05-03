# Crossbox DME: Bare-Metal Deployment Guide

This guide outlines the production procedure for deploying the Crossbox zero-trust appliance onto a physical Linux host inside a clinic environment.

## 1. Artifact Staging
Compile the orchestrator and transfer the required assets to the target host.

```bash
cargo build --release
scp target/release/crossbox dme.linux.toml dme-appliance.qcow2 \
  infrastructure/scripts/install-identity-payload.sh \
  infrastructure/scripts/verify-host-deployment.sh \
  infrastructure/scripts/verify-cloud-readiness.sh \
  infrastructure/scripts/verify-deployment-gate.sh \
  infrastructure/scripts/verify-windows-deployment.ps1 \
  infrastructure/scripts/verify-windows-cloud-readiness.ps1 \
  infrastructure/scripts/verify-windows-deployment-gate.ps1 \
  infrastructure/systemd/crossbox-dme.service \
  user@clinic-host:/tmp/
```

On the target host, move the assets to the persistent application directory:

```bash
sudo mkdir -p /opt/dme
sudo mkdir -p /opt/dme/scripts
sudo mv /tmp/crossbox /tmp/dme.linux.toml /tmp/dme-appliance.qcow2 /opt/dme/
sudo mv /tmp/install-identity-payload.sh /tmp/verify-host-deployment.sh /tmp/verify-cloud-readiness.sh /tmp/verify-deployment-gate.sh /opt/dme/scripts/
sudo chmod +x /opt/dme/crossbox
sudo chmod +x /opt/dme/scripts/install-identity-payload.sh
sudo chmod +x /opt/dme/scripts/verify-host-deployment.sh
sudo chmod +x /opt/dme/scripts/verify-cloud-readiness.sh
sudo chmod +x /opt/dme/scripts/verify-deployment-gate.sh
```

## 2. Host Network Hardening
The appliance requires a direct Layer 2 bridge to the clinic router.

1. Install prerequisites:

```bash
sudo apt-get update
sudo apt-get install -y qemu-system-x86 qemu-utils bridge-utils xorriso
```

2. Configure Netplan, for example at `/etc/netplan/01-netcfg.yaml`:

```yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp3s0:
      dhcp4: false
  bridges:
    br0:
      interfaces: [enp3s0]
      dhcp4: true
```

3. Apply the network configuration:

```bash
sudo netplan apply
```

## 3. QEMU Security And Runtime Pinning
The host must explicitly authorize bridge attachment, and the host hypervisor binary must be hash-pinned to satisfy Crossbox preflight.

```bash
sudo mkdir -p /etc/qemu
echo "allow br0" | sudo tee /etc/qemu/bridge.conf
sudo chmod u+s /usr/lib/qemu/qemu-bridge-helper
```

Pin the host QEMU sha256 into `/opt/dme/dme.linux.toml` before preflight:

```bash
sha256sum /usr/bin/qemu-system-x86_64
```

Replace `runtime.expected_sha256` in `/opt/dme/dme.linux.toml` with the returned 64-character hash.

## 4. Install The Encrypted Identity Payload
Before the guest can authenticate to the cloud, decrypt the enrolled identity payload from the cloud host and convert it into the read-only ISO referenced by `vm.identity_cdrom`.

On your local machine, transfer the encrypted payload to the clinic host:

```bash
scp ./<device-id>-identity.tar.gz.enc user@clinic-host:/tmp/
```

On the clinic host, install it:

```bash
cd /opt/dme
sudo ./scripts/install-identity-payload.sh --payload /tmp/<device-id>-identity.tar.gz.enc
```

This writes:
- `/opt/dme/certs/client.crt`
- `/opt/dme/certs/client.key`
- `/opt/dme/certs/ca.crt`
- `/opt/dme/certs/intermediate_ca.crt`
- `/opt/dme/certs/device_id.txt`
- `/opt/dme/certs/deployment_id.txt`
- `/opt/dme/dme-identity.iso`

The launcher injects `/opt/dme/dme-identity.iso` into the guest as a read-only CDROM so the appliance can import its cloud identity without relying on mutable host path passthrough.

## 5. Preflight Validation
Do not launch until the built-in gate passes.

```bash
cd /opt/dme
sudo ./crossbox preflight --config ./dme.linux.toml
```

A clean exit confirms:
- the config is valid
- `vm.identity_cdrom` is configured and the identity ISO exists on disk
- the host QEMU binary matches the pinned sha256
- `qemu-bridge-helper` exists and has the setuid bit
- `/etc/qemu/bridge.conf` explicitly contains `allow br0`
- the bridged MAC policy resolves safely

## 6. Daemonization With Systemd
Install and enable the service so the appliance survives SSH disconnects and reboots automatically.

```bash
sudo cp infrastructure/systemd/crossbox-dme.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now crossbox-dme.service
```

## 7. Verification
Check service state and logs:

```bash
sudo systemctl status crossbox-dme.service
sudo journalctl -fu crossbox-dme.service
```

Run the strict PASS/FAIL verifier (recommended) after first boot:

```bash
sudo /opt/dme/scripts/verify-host-deployment.sh
```

This verifier fails closed if any required condition is missing:
- staged runtime/config/disk/identity artifacts
- `crossbox preflight` passes
- audit chain integrity verifies
- audit log includes `PREFLIGHT_PASS` and `VM_LAUNCH_START`
- `crossbox-dme.service` is active

Run the cloud acceptance probe (recommended) to verify host identity can complete an mTLS handshake on the cloud 7443 plane:

```bash
sudo /opt/dme/scripts/verify-cloud-readiness.sh
```

The cloud probe exits 0 only when:
- client cert/key/CA files are present
- endpoint URL is present (from `cloud_api_url.txt` or `--cloud-url`)
- mTLS handshake succeeds and cloud returns an HTTP status

Run the single final gate command (recommended for handoff evidence):

```bash
sudo /opt/dme/scripts/verify-deployment-gate.sh
```

This runs both host and cloud verifiers and writes a timestamped report file under `/opt/dme/audit/deployment-gate-<UTC>.txt`.

Then verify the guest imports the identity materials from the read-only ISO and uses them to reach the cloud on port 7443. Only after successful mTLS registration should you point POS clients at the appliance IP from the clinic router DHCP table.

## 8. Windows Host Deployment
Use this path when deploying on top of Windows instead of Linux.

### 7a. Prerequisite Check (run first)

Before staging, run the read-only prereq-check script to confirm all host requirements are met:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\check-windows-prereqs.ps1 `
  -BundleDir . `
  -DiskImage 'C:\opt\images\dme-appliance.qcow2' `
  -IdentityIso 'C:\opt\images\dme-identity.iso' `
  -TapAdapterName 'Ethernet TAP'
```

The script exits 0 if every check passes and 1 if any fail, printing PASS/FAIL for each item:
- BundleDir present and contains `crossbox.exe` and `dme.windows.toml`
- Disk image file exists
- Identity ISO file exists (built from encrypted enrollment payload)
- QEMU binary found (auto-discovers default paths and `$env:PATH`)
- `qemu-img.exe` present alongside QEMU binary
- TAP adapter present and enabled

### 7b. Host Setup

Prerequisites:
- **QEMU** – install via winget: `winget install --id SoftwareFreedomConservancy.QEMU -e --source winget`
- **TAP adapter** – install the OpenVPN TAP driver (or equivalent) and name the adapter to match `-TapAdapterName` (default: `Ethernet TAP`)
- **Disk image** – obtain `dme-appliance.qcow2` from the release artefacts and place it at the path you will pass as `-DiskImage`
- **Identity ISO** – obtain `dme-identity.iso` generated from the encrypted enrollment payload and place it at the path you will pass as `-IdentityIso`
- **Release bundle** – extract the release archive; it must contain `crossbox.exe`, `dme.windows.toml`, and `scripts/`

### 7c. Bootstrap

Run from an **elevated** PowerShell prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap-windows-deploy.ps1 `
  -BundleDir . `
  -DiskImage 'C:\opt\images\dme-appliance.qcow2' `
  -IdentityIso 'C:\opt\images\dme-identity.iso' `
  -DeployDir 'C:\opt\dme' `
  -QemuPath 'C:\Program Files\qemu\qemu-system-x86_64.exe' `
  -TapAdapterName 'Ethernet TAP'
```

Add `-AutoInstallQemu` to let the script install QEMU automatically via `winget` if the binary is not found:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap-windows-deploy.ps1 `
  -BundleDir . `
  -DiskImage 'C:\opt\images\dme-appliance.qcow2' `
  -IdentityIso 'C:\opt\images\dme-identity.iso' `
  -AutoInstallQemu
```

The script stages files (including `dme-identity.iso`), pins `runtime.expected_sha256`, rewrites `vm.identity_cdrom` to `C:/opt/dme/dme-identity.iso`, runs `crossbox preflight`, and installs/starts the Windows service `crossbox-dme`.

When present in the release bundle under `scripts/`, it also stages:
- `C:\opt\dme\scripts\verify-windows-deployment.ps1`
- `C:\opt\dme\scripts\verify-windows-cloud-readiness.ps1`
- `C:\opt\dme\scripts\verify-windows-deployment-gate.ps1`

### 7d. Post-Boot Verification (recommended)

Run from an elevated PowerShell prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-windows-deployment.ps1 `
  -DeployDir 'C:\opt\dme' `
  -ServiceName 'crossbox-dme'
```

The verifier returns exit code 0 only when all checks pass:
- `crossbox.exe`, config, disk image, identity ISO, and audit log are present
- `crossbox preflight` succeeds
- `crossbox verify-audit-chain` succeeds
- audit log contains `PREFLIGHT_PASS` and `VM_LAUNCH_START`
- Windows service is running

### 7e. Cloud mTLS Readiness (recommended)

Run from an elevated PowerShell prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-windows-cloud-readiness.ps1 `
  -CloudUrl 'https://cloud.example.com:7443' `
  -CertsDir 'C:\opt\dme\certs'
```

If `C:\opt\dme\certs\cloud_api_url.txt` exists, `-CloudUrl` can be omitted.

The cloud probe exits 0 only when:
- client cert/key/CA files are present
- mTLS handshake succeeds
- cloud returns an HTTP status code

### 7f. Single Final Gate (recommended)

Run from an elevated PowerShell prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-windows-deployment-gate.ps1 `
  -DeployDir 'C:\opt\dme' `
  -ServiceName 'crossbox-dme'
```

This runs both post-boot and cloud readiness probes and writes a timestamped report under `C:\opt\dme\audit\deployment-gate-<UTC>.txt`.

### Windows Troubleshooting

- `BundleDir not found`: verify `-BundleDir` points to the extracted release folder that contains `crossbox.exe` and `dme.windows.toml`.
- `DiskImage not found`: pass the full path to an existing qcow2 image, for example `-DiskImage 'C:\opt\images\dme-appliance.qcow2'`.
- `IdentityIso not found`: pass the full path to the generated identity ISO, for example `-IdentityIso 'C:\opt\images\dme-identity.iso'`.
- `C:\Program : The term 'C:\Program' is not recognized`: a path with spaces was not quoted. Always wrap spaced paths in single quotes: `-QemuPath 'C:\Program Files\qemu\qemu-system-x86_64.exe'`.
- `QEMU binary not found`: install QEMU (`winget install --id QEMU.QEMU`) then rerun, or add `-AutoInstallQemu` to the bootstrap command.
- `TAP adapter not found`: install the OpenVPN TAP driver and create an adapter whose name matches `-TapAdapterName`.
- Post-boot verifier fails on audit checks: inspect the latest records under `C:\opt\dme\audit\dme-cloud.audit.log` and check service logs in Event Viewer before exposing POS clients.
- Cloud readiness probe fails: verify the enrolled cert set under `C:\opt\dme\certs`, confirm cloud URL/port `7443`, and validate outbound clinic firewall rules to the cloud endpoint.
- Final gate fails: open the generated `deployment-gate-<UTC>.txt` report and remediate the failing subsection before clinic cutover.
