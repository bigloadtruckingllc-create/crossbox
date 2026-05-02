# Crossbox DME: Bare-Metal Deployment Guide

This guide outlines the production procedure for deploying the Crossbox zero-trust appliance onto a physical Linux host inside a clinic environment.

## 1. Artifact Staging
Compile the orchestrator and transfer the required assets to the target host.

```bash
cargo build --release
scp target/release/crossbox dme.linux.toml dme-appliance.qcow2 user@clinic-host:/tmp/
```

On the target host, move the assets to the persistent application directory:

```bash
sudo mkdir -p /opt/dme
sudo mv /tmp/crossbox /tmp/dme.linux.toml /tmp/dme-appliance.qcow2 /opt/dme/
sudo chmod +x /opt/dme/crossbox
```

## 2. Host Network Hardening
The appliance requires a direct Layer 2 bridge to the clinic router.

1. Install prerequisites:

```bash
sudo apt-get update
sudo apt-get install -y qemu-system-x86 qemu-utils bridge-utils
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

## 4. Preflight Validation
Do not launch until the built-in gate passes.

```bash
cd /opt/dme
sudo ./crossbox preflight --config ./dme.linux.toml
```

A clean exit confirms:
- the config is valid
- the host QEMU binary matches the pinned sha256
- `qemu-bridge-helper` exists and has the setuid bit
- `/etc/qemu/bridge.conf` explicitly contains `allow br0`
- the bridged MAC policy resolves safely

## 5. Daemonization With Systemd
Install and enable the service so the appliance survives SSH disconnects and reboots automatically.

```bash
sudo cp infrastructure/systemd/crossbox-dme.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now crossbox-dme.service
```

## 6. Verification
Check service state and logs:

```bash
sudo systemctl status crossbox-dme.service
sudo journalctl -fu crossbox-dme.service
```

Then check the clinic router DHCP table to find the appliance IP address derived from the deterministic bridged MAC, and point the POS client at that address.
