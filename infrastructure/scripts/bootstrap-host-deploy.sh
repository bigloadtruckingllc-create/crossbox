#!/usr/bin/env bash
set -euo pipefail

BUNDLE_DIR=""
DISK_IMAGE=""
DEPLOY_DIR="/opt/dme"
BRIDGE_NAME="br0"
CONFIG_PATH=""

resolve_bundle_script() {
  local name="$1"
  if [[ -f "$BUNDLE_DIR/$name" ]]; then
    printf '%s' "$BUNDLE_DIR/$name"
    return 0
  fi
  if [[ -f "$BUNDLE_DIR/scripts/$name" ]]; then
    printf '%s' "$BUNDLE_DIR/scripts/$name"
    return 0
  fi
  return 1
}

usage() {
  cat <<'USAGE'
Usage:
  sudo bash infrastructure/scripts/bootstrap-host-deploy.sh \
    --bundle-dir /path/to/crossbox-linux \
    --disk-image /path/to/dme-appliance.qcow2 \
    [--deploy-dir /opt/dme] \
    [--bridge-name br0]

What this script does:
  1) Installs host dependencies (qemu-system-x86, qemu-utils, bridge-utils)
  2) Stages crossbox, config, manifests, and disk image into deploy directory
  3) Verifies bridge interface exists and configures qemu bridge ACL/helper permissions
  4) Pins runtime.expected_sha256 to host /usr/bin/qemu-system-x86_64 hash
  5) Runs crossbox preflight gate
  6) Installs and starts systemd service crossbox-dme.service
  7) Prints post-boot verification command for a single PASS/FAIL report
USAGE
}

require_arg() {
  local name="$1"
  local value="$2"
  if [[ -z "$value" ]]; then
    echo "fatal: missing required argument ${name}" >&2
    usage
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle-dir)
      BUNDLE_DIR="$2"
      shift 2
      ;;
    --disk-image)
      DISK_IMAGE="$2"
      shift 2
      ;;
    --deploy-dir)
      DEPLOY_DIR="$2"
      shift 2
      ;;
    --bridge-name)
      BRIDGE_NAME="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "fatal: unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

require_arg "--bundle-dir" "$BUNDLE_DIR"
require_arg "--disk-image" "$DISK_IMAGE"

if [[ "${EUID}" -ne 0 ]]; then
  echo "fatal: run as root (sudo)" >&2
  exit 1
fi

if [[ ! -d "$BUNDLE_DIR" ]]; then
  echo "fatal: bundle directory not found: $BUNDLE_DIR" >&2
  exit 1
fi

if [[ ! -f "$DISK_IMAGE" ]]; then
  echo "fatal: disk image not found: $DISK_IMAGE" >&2
  exit 1
fi

if [[ ! -f "$BUNDLE_DIR/crossbox" ]]; then
  echo "fatal: bundle is missing crossbox binary: $BUNDLE_DIR/crossbox" >&2
  exit 1
fi

if [[ ! -f "$BUNDLE_DIR/dme.linux.toml" ]]; then
  echo "fatal: bundle is missing dme.linux.toml: $BUNDLE_DIR/dme.linux.toml" >&2
  exit 1
fi

if [[ ! -f "$BUNDLE_DIR/crossbox-dme.service" ]]; then
  echo "fatal: bundle is missing service file: $BUNDLE_DIR/crossbox-dme.service" >&2
  exit 1
fi

IDENTITY_INSTALLER_SRC="$(resolve_bundle_script install-identity-payload.sh || true)"
if [[ -z "$IDENTITY_INSTALLER_SRC" ]]; then
  echo "fatal: bundle is missing identity installer (expected at $BUNDLE_DIR/install-identity-payload.sh or $BUNDLE_DIR/scripts/install-identity-payload.sh)" >&2
  exit 1
fi

VERIFY_HOST_SRC="$(resolve_bundle_script verify-host-deployment.sh || true)"
if [[ -z "$VERIFY_HOST_SRC" ]]; then
  echo "warn: bundle is missing verify-host-deployment.sh; post-boot verification script will not be staged" >&2
fi

VERIFY_CLOUD_SRC="$(resolve_bundle_script verify-cloud-readiness.sh || true)"
if [[ -z "$VERIFY_CLOUD_SRC" ]]; then
  echo "warn: bundle is missing verify-cloud-readiness.sh; cloud mTLS readiness probe will not be staged" >&2
fi

VERIFY_GATE_SRC="$(resolve_bundle_script verify-deployment-gate.sh || true)"
if [[ -z "$VERIFY_GATE_SRC" ]]; then
  echo "warn: bundle is missing verify-deployment-gate.sh; unified PASS/FAIL gate will not be staged" >&2
fi

echo "[1/7] Installing host dependencies..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y qemu-system-x86 qemu-utils bridge-utils xorriso

echo "[2/7] Staging deployment files in $DEPLOY_DIR..."
install -d -m 0750 "$DEPLOY_DIR"
install -d -m 0750 "$DEPLOY_DIR/manifests"
install -d -m 0750 "$DEPLOY_DIR/audit"
install -d -m 0750 "$DEPLOY_DIR/scripts"
install -d -m 0700 "$DEPLOY_DIR/certs"

install -m 0750 "$BUNDLE_DIR/crossbox" "$DEPLOY_DIR/crossbox"
install -m 0640 "$BUNDLE_DIR/dme.linux.toml" "$DEPLOY_DIR/dme.linux.toml"
install -m 0750 "$IDENTITY_INSTALLER_SRC" "$DEPLOY_DIR/scripts/install-identity-payload.sh"
if [[ -n "$VERIFY_HOST_SRC" ]]; then
  install -m 0750 "$VERIFY_HOST_SRC" "$DEPLOY_DIR/scripts/verify-host-deployment.sh"
fi
if [[ -n "$VERIFY_CLOUD_SRC" ]]; then
  install -m 0750 "$VERIFY_CLOUD_SRC" "$DEPLOY_DIR/scripts/verify-cloud-readiness.sh"
fi
if [[ -n "$VERIFY_GATE_SRC" ]]; then
  install -m 0750 "$VERIFY_GATE_SRC" "$DEPLOY_DIR/scripts/verify-deployment-gate.sh"
fi
install -m 0644 "$BUNDLE_DIR/crossbox-dme.service" /etc/systemd/system/crossbox-dme.service

if [[ -d "$BUNDLE_DIR/manifests" ]]; then
  cp -f "$BUNDLE_DIR"/manifests/* "$DEPLOY_DIR/manifests/" || true
fi

install -m 0640 "$DISK_IMAGE" "$DEPLOY_DIR/dme-appliance.qcow2"
CONFIG_PATH="$DEPLOY_DIR/dme.linux.toml"

echo "[3/7] Validating bridge interface and configuring qemu bridge ACL..."
if ! ip link show "$BRIDGE_NAME" >/dev/null 2>&1; then
  cat >&2 <<EOF
fatal: bridge interface '$BRIDGE_NAME' does not exist on this host.
Create and activate the bridge first (for example via netplan), then rerun this script.
Required preflight condition: network.bridge_interface = "$BRIDGE_NAME"
EOF
  exit 1
fi

mkdir -p /etc/qemu
printf 'allow %s\n' "$BRIDGE_NAME" > /etc/qemu/bridge.conf

HELPER_PATH=""
if [[ -f /usr/lib/qemu/qemu-bridge-helper ]]; then
  HELPER_PATH="/usr/lib/qemu/qemu-bridge-helper"
elif [[ -f /usr/libexec/qemu-bridge-helper ]]; then
  HELPER_PATH="/usr/libexec/qemu-bridge-helper"
else
  echo "fatal: qemu-bridge-helper not found in /usr/lib/qemu or /usr/libexec" >&2
  exit 1
fi
chmod u+s "$HELPER_PATH"

echo "[4/7] Pinning host QEMU runtime hash in config..."
QEMU_BIN="/usr/bin/qemu-system-x86_64"
if [[ ! -f "$QEMU_BIN" ]]; then
  echo "fatal: required host qemu binary not found: $QEMU_BIN" >&2
  exit 1
fi
QEMU_HASH="$(sha256sum "$QEMU_BIN" | awk '{print $1}')"

# Enforce production runtime + disk + bridged settings in deployed config.
sed -i -E "s|^binary_path = .*|binary_path = \"/usr/bin/qemu-system-x86_64\"|" "$CONFIG_PATH"
sed -i -E "s|^expected_sha256 = .*|expected_sha256 = \"$QEMU_HASH\"|" "$CONFIG_PATH"
sed -i -E "s|^disk_image = .*|disk_image = \"$DEPLOY_DIR/dme-appliance.qcow2\"|" "$CONFIG_PATH"
sed -i -E "s|^identity_cdrom = .*|identity_cdrom = \"$DEPLOY_DIR/dme-identity.iso\"|" "$CONFIG_PATH"
sed -i -E "s|^mode = .*|mode = \"bridged\"|" "$CONFIG_PATH"
sed -i -E "s|^bridge_interface = .*|bridge_interface = \"$BRIDGE_NAME\"|" "$CONFIG_PATH"
sed -i -E "s|^mac_address = .*|mac_address = \"auto\"|" "$CONFIG_PATH"

if [[ ! -f "$DEPLOY_DIR/dme-identity.iso" ]]; then
  cat >&2 <<EOF
fatal: identity ISO not found at $DEPLOY_DIR/dme-identity.iso.
Run the identity installer before preflight:
  cd $DEPLOY_DIR
  sudo ./scripts/install-identity-payload.sh --payload /tmp/<device-id>-identity.tar.gz.enc
EOF
  exit 1
fi

echo "[5/7] Running preflight gate..."
"$DEPLOY_DIR/crossbox" preflight --config "$CONFIG_PATH"

echo "[6/7] Enabling and starting systemd service..."
systemctl daemon-reload
systemctl enable --now crossbox-dme.service

echo "[7/7] Deployment complete. Service status:"
systemctl --no-pager --full status crossbox-dme.service || true

echo
echo "success: deployment completed"
echo "follow logs with: sudo journalctl -fu crossbox-dme.service"
if [[ -f "$DEPLOY_DIR/scripts/verify-host-deployment.sh" ]]; then
  echo "run post-boot verification: sudo $DEPLOY_DIR/scripts/verify-host-deployment.sh"
fi
if [[ -f "$DEPLOY_DIR/scripts/verify-cloud-readiness.sh" ]]; then
  echo "run cloud mTLS probe:      sudo $DEPLOY_DIR/scripts/verify-cloud-readiness.sh"
fi
if [[ -f "$DEPLOY_DIR/scripts/verify-deployment-gate.sh" ]]; then
  echo "run final deploy gate:     sudo $DEPLOY_DIR/scripts/verify-deployment-gate.sh"
fi
