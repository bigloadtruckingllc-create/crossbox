#!/usr/bin/env bash
set -euo pipefail

PAYLOAD=""
DEPLOY_DIR="/opt/dme"
CERTS_DIR="${DEPLOY_DIR}/certs"
IDENTITY_ISO="${DEPLOY_DIR}/dme-identity.iso"
PASSPHRASE="${DME_IDENTITY_PASSPHRASE:-}"

usage() {
  cat <<'USAGE'
Usage:
  sudo bash infrastructure/scripts/install-identity-payload.sh \
    --payload /tmp/<device>-identity.tar.gz.enc \
    [--deploy-dir /opt/dme]

What this script does:
  1) Decrypts the encrypted enrollment payload from the cloud host
  2) Verifies the required identity files are present
  3) Installs them into /opt/dme/certs with strict permissions
  4) Builds /opt/dme/dme-identity.iso as a read-only guest injection image

Passphrase handling:
  - If DME_IDENTITY_PASSPHRASE is set, it is used non-interactively.
  - Otherwise the script prompts securely on stdin.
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
    --payload)
      PAYLOAD="$2"
      shift 2
      ;;
    --deploy-dir)
      DEPLOY_DIR="$2"
      CERTS_DIR="${DEPLOY_DIR}/certs"
      IDENTITY_ISO="${DEPLOY_DIR}/dme-identity.iso"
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

require_arg "--payload" "$PAYLOAD"

if [[ "${EUID}" -ne 0 ]]; then
  echo "fatal: run as root (sudo)" >&2
  exit 1
fi

if [[ ! -f "$PAYLOAD" ]]; then
  echo "fatal: payload not found: $PAYLOAD" >&2
  exit 1
fi

for bin in openssl tar; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "fatal: missing required binary: $bin" >&2
    exit 1
  fi
done

ISO_TOOL=""
for candidate in xorriso genisoimage mkisofs; do
  if command -v "$candidate" >/dev/null 2>&1; then
    ISO_TOOL="$candidate"
    break
  fi
done

if [[ -z "$ISO_TOOL" ]]; then
  echo "fatal: missing ISO builder (install xorriso or genisoimage)" >&2
  exit 1
fi

if [[ -z "$PASSPHRASE" ]]; then
  read -r -s -p "Identity payload passphrase: " PASSPHRASE
  echo
fi

if [[ -z "$PASSPHRASE" ]]; then
  echo "fatal: empty passphrase is not allowed" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/dme-identity-XXXXXXXX)"
cleanup() {
  chmod -R u+w "$TMP_DIR" 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

mkdir -p "$CERTS_DIR"
chmod 700 "$CERTS_DIR"

echo "[1/4] Decrypting payload into staging area..."
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
  -pass "pass:${PASSPHRASE}" \
  -in "$PAYLOAD" \
  | tar -xzf - -C "$TMP_DIR"

for required in client.crt client.key ca.crt intermediate_ca.crt device_id.txt deployment_id.txt; do
  if [[ ! -f "$TMP_DIR/$required" ]]; then
    echo "fatal: payload is missing required file: $required" >&2
    exit 1
  fi
done

echo "[2/4] Installing identity material into $CERTS_DIR..."
install -m 0644 "$TMP_DIR/client.crt" "$CERTS_DIR/client.crt"
install -m 0600 "$TMP_DIR/client.key" "$CERTS_DIR/client.key"
install -m 0644 "$TMP_DIR/ca.crt" "$CERTS_DIR/ca.crt"
install -m 0644 "$TMP_DIR/intermediate_ca.crt" "$CERTS_DIR/intermediate_ca.crt"
install -m 0644 "$TMP_DIR/device_id.txt" "$CERTS_DIR/device_id.txt"
install -m 0644 "$TMP_DIR/deployment_id.txt" "$CERTS_DIR/deployment_id.txt"
if [[ -f "$TMP_DIR/cloud_api_url.txt" ]]; then
  install -m 0644 "$TMP_DIR/cloud_api_url.txt" "$CERTS_DIR/cloud_api_url.txt"
fi

echo "[3/4] Building read-only identity ISO at $IDENTITY_ISO..."
rm -f "$IDENTITY_ISO"
case "$ISO_TOOL" in
  xorriso)
    xorriso -as mkisofs -quiet -V DMEIDENT -o "$IDENTITY_ISO" "$CERTS_DIR"
    ;;
  genisoimage|mkisofs)
    "$ISO_TOOL" -quiet -V DMEIDENT -o "$IDENTITY_ISO" "$CERTS_DIR"
    ;;
esac
chmod 0640 "$IDENTITY_ISO"

echo "[4/4] Verifying payload metadata..."
DEVICE_ID="$(tr -d '[:space:]' < "$CERTS_DIR/device_id.txt")"
DEPLOYMENT_ID="$(tr -d '[:space:]' < "$CERTS_DIR/deployment_id.txt")"
openssl x509 -in "$CERTS_DIR/client.crt" -noout -subject -enddate

echo
echo "success: identity payload installed"
echo "  device_id:     $DEVICE_ID"
echo "  deployment_id: $DEPLOYMENT_ID"
echo "  certs_dir:     $CERTS_DIR"
echo "  identity_iso:  $IDENTITY_ISO"
echo
echo "next: ensure vm.identity_cdrom = \"$IDENTITY_ISO\" is set in ${DEPLOY_DIR}/dme.linux.toml"
echo "then restart the service: sudo systemctl restart crossbox-dme.service"
