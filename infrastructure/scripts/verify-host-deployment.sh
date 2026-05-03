#!/usr/bin/env bash
set -euo pipefail

DEPLOY_DIR="/opt/dme"
SERVICE_NAME="crossbox-dme.service"
CONFIG_PATH=""
AUDIT_LOG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deploy-dir)
      DEPLOY_DIR="$2"
      shift 2
      ;;
    --service)
      SERVICE_NAME="$2"
      shift 2
      ;;
    --config)
      CONFIG_PATH="$2"
      shift 2
      ;;
    --audit-log)
      AUDIT_LOG="$2"
      shift 2
      ;;
    *)
      echo "[verify] unknown argument: $1" >&2
      echo "usage: $0 [--deploy-dir /opt/dme] [--service crossbox-dme.service] [--config /opt/dme/dme.linux.toml] [--audit-log /opt/dme/audit/dme-cloud.audit.log]" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$CONFIG_PATH" ]]; then
  CONFIG_PATH="$DEPLOY_DIR/dme.linux.toml"
fi

if [[ -z "$AUDIT_LOG" ]]; then
  AUDIT_LOG="$DEPLOY_DIR/audit/dme-cloud.audit.log"
fi

PASS_COUNT=0
FAIL_COUNT=0

pass() {
  echo "[PASS] $1"
  PASS_COUNT=$((PASS_COUNT + 1))
}

fail() {
  echo "[FAIL] $1"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

require_file() {
  local path="$1"
  local label="$2"
  if [[ -f "$path" ]]; then
    pass "$label ($path)"
  else
    fail "$label missing ($path)"
  fi
}

echo "=== Crossbox DME Host Verification (Linux) ==="

require_file "$DEPLOY_DIR/crossbox" "crossbox binary"
require_file "$CONFIG_PATH" "config file"
require_file "$DEPLOY_DIR/dme-appliance.qcow2" "disk image"
require_file "$DEPLOY_DIR/dme-identity.iso" "identity ISO"
require_file "$AUDIT_LOG" "audit log"

if [[ -x "$DEPLOY_DIR/crossbox" && -f "$CONFIG_PATH" ]]; then
  if "$DEPLOY_DIR/crossbox" preflight --config "$CONFIG_PATH" >/dev/null 2>&1; then
    pass "preflight command succeeded"
  else
    fail "preflight command failed"
  fi

  if [[ -f "$AUDIT_LOG" ]] && "$DEPLOY_DIR/crossbox" verify-audit-chain --log "$AUDIT_LOG" >/dev/null 2>&1; then
    pass "audit chain integrity verified"
  else
    fail "audit chain verification failed"
  fi
else
  fail "cannot run crossbox checks due to missing binary/config"
fi

if [[ -f "$AUDIT_LOG" ]]; then
  if grep -q $'\tPREFLIGHT_PASS\t' "$AUDIT_LOG"; then
    pass "audit contains PREFLIGHT_PASS"
  else
    fail "audit missing PREFLIGHT_PASS"
  fi

  if grep -q $'\tVM_LAUNCH_START\t' "$AUDIT_LOG"; then
    pass "audit contains VM_LAUNCH_START"
  else
    fail "audit missing VM_LAUNCH_START"
  fi
fi

if systemctl is-active --quiet "$SERVICE_NAME"; then
  pass "service is active ($SERVICE_NAME)"
else
  fail "service is not active ($SERVICE_NAME)"
fi

echo "---"
echo "PASS: $PASS_COUNT"
echo "FAIL: $FAIL_COUNT"

if [[ "$FAIL_COUNT" -gt 0 ]]; then
  exit 1
fi

exit 0
