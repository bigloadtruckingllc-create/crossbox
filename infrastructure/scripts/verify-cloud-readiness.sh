#!/usr/bin/env bash
set -euo pipefail

CERTS_DIR="/opt/dme/certs"
CLOUD_URL=""
CLIENT_CERT=""
CLIENT_KEY=""
CA_CERT=""
TIMEOUT_SEC="10"

usage() {
  cat <<'USAGE'
Usage:
  sudo bash infrastructure/scripts/verify-cloud-readiness.sh \
    [--cloud-url https://cloud.example.com:7443] \
    [--certs-dir /opt/dme/certs] \
    [--client-cert /opt/dme/certs/client.crt] \
    [--client-key /opt/dme/certs/client.key] \
    [--ca-cert /opt/dme/certs/ca.crt] \
    [--timeout-sec 10]

What this script verifies:
  1) Required identity materials exist on the host
  2) A mutual-TLS handshake to the cloud 7443 plane succeeds
  3) The cloud returns any HTTP response (status code may vary by route/auth)

Exit code:
  0 = cloud mTLS is reachable and accepted
  1 = verification failed
  2 = usage/argument error
USAGE
}

require_arg() {
  local name="$1"
  local value="$2"
  if [[ -z "$value" ]]; then
    echo "fatal: missing required argument ${name}" >&2
    usage
    exit 2
  fi
}

trim() {
  local s="$1"
  s="${s#${s%%[![:space:]]*}}"
  s="${s%${s##*[![:space:]]}}"
  printf '%s' "$s"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cloud-url)
      CLOUD_URL="$2"
      shift 2
      ;;
    --certs-dir)
      CERTS_DIR="$2"
      shift 2
      ;;
    --client-cert)
      CLIENT_CERT="$2"
      shift 2
      ;;
    --client-key)
      CLIENT_KEY="$2"
      shift 2
      ;;
    --ca-cert)
      CA_CERT="$2"
      shift 2
      ;;
    --timeout-sec)
      TIMEOUT_SEC="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "fatal: unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [[ -z "$CLIENT_CERT" ]]; then
  CLIENT_CERT="$CERTS_DIR/client.crt"
fi
if [[ -z "$CLIENT_KEY" ]]; then
  CLIENT_KEY="$CERTS_DIR/client.key"
fi
if [[ -z "$CA_CERT" ]]; then
  CA_CERT="$CERTS_DIR/ca.crt"
fi

if [[ -z "$CLOUD_URL" && -f "$CERTS_DIR/cloud_api_url.txt" ]]; then
  CLOUD_URL="$(trim "$(cat "$CERTS_DIR/cloud_api_url.txt")")"
fi

require_arg "--cloud-url (or $CERTS_DIR/cloud_api_url.txt)" "$CLOUD_URL"

if [[ "$CLOUD_URL" != https://* ]]; then
  echo "fatal: cloud url must start with https:// for mTLS verification: $CLOUD_URL" >&2
  exit 1
fi

for bin in curl openssl; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "fatal: missing required binary: $bin" >&2
    exit 1
  fi
done

for path in "$CLIENT_CERT" "$CLIENT_KEY" "$CA_CERT"; do
  if [[ ! -f "$path" ]]; then
    echo "fatal: required file missing: $path" >&2
    exit 1
  fi
done

if ! [[ "$TIMEOUT_SEC" =~ ^[0-9]+$ ]] || [[ "$TIMEOUT_SEC" -lt 1 ]]; then
  echo "fatal: --timeout-sec must be a positive integer" >&2
  exit 2
fi

echo "=== Crossbox DME Cloud Readiness (Linux) ==="

echo "[1/2] Checking client certificate validity window..."
openssl x509 -in "$CLIENT_CERT" -noout -subject -issuer -enddate

echo "[2/2] Probing cloud mTLS endpoint..."
HTTP_CODE="$({
  curl --silent --show-error \
    --output /dev/null \
    --write-out '%{http_code}' \
    --connect-timeout "$TIMEOUT_SEC" \
    --max-time "$TIMEOUT_SEC" \
    --cert "$CLIENT_CERT" \
    --key "$CLIENT_KEY" \
    --cacert "$CA_CERT" \
    "$CLOUD_URL"
} 2>&1)" || {
  echo "[FAIL] mTLS probe failed"
  echo "detail: $HTTP_CODE"
  exit 1
}

if [[ "$HTTP_CODE" == "000" ]]; then
  echo "[FAIL] mTLS probe returned no HTTP response (000)"
  exit 1
fi

echo "[PASS] Cloud mTLS handshake succeeded"
echo "http_status: $HTTP_CODE"
echo "endpoint:    $CLOUD_URL"
exit 0
