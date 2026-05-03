#!/usr/bin/env bash
set -euo pipefail

DEPLOY_DIR="/opt/dme"
REPORT_DIR="${DEPLOY_DIR}/audit"
SERVICE_NAME="crossbox-dme.service"
CLOUD_URL=""

usage() {
  cat <<'USAGE'
Usage:
  sudo bash infrastructure/scripts/verify-deployment-gate.sh \
    [--deploy-dir /opt/dme] \
    [--report-dir /opt/dme/audit] \
    [--service crossbox-dme.service] \
    [--cloud-url https://cloud.example.com:7443]

What this script does:
  1) Runs verify-host-deployment.sh
  2) Runs verify-cloud-readiness.sh
  3) Writes a timestamped PASS/FAIL report artifact

Exit code:
  0 = full gate passed
  1 = one or more checks failed
  2 = usage/argument error
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deploy-dir)
      DEPLOY_DIR="$2"
      shift 2
      ;;
    --report-dir)
      REPORT_DIR="$2"
      shift 2
      ;;
    --service)
      SERVICE_NAME="$2"
      shift 2
      ;;
    --cloud-url)
      CLOUD_URL="$2"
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

HOST_SCRIPT="$DEPLOY_DIR/scripts/verify-host-deployment.sh"
CLOUD_SCRIPT="$DEPLOY_DIR/scripts/verify-cloud-readiness.sh"

if [[ ! -x "$HOST_SCRIPT" ]]; then
  echo "fatal: missing executable $HOST_SCRIPT" >&2
  exit 1
fi
if [[ ! -x "$CLOUD_SCRIPT" ]]; then
  echo "fatal: missing executable $CLOUD_SCRIPT" >&2
  exit 1
fi

mkdir -p "$REPORT_DIR"
TS_UTC="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT_PATH="$REPORT_DIR/deployment-gate-${TS_UTC}.txt"

HOST_RC=0
CLOUD_RC=0

{
  echo "Crossbox DME Deployment Gate Report"
  echo "generated_utc=$TS_UTC"
  echo "deploy_dir=$DEPLOY_DIR"
  echo "service=$SERVICE_NAME"
  if [[ -n "$CLOUD_URL" ]]; then
    echo "cloud_url=$CLOUD_URL"
  fi
  echo
  echo "[host_verification]"
} > "$REPORT_PATH"

if "$HOST_SCRIPT" --deploy-dir "$DEPLOY_DIR" --service "$SERVICE_NAME" >> "$REPORT_PATH" 2>&1; then
  HOST_RC=0
else
  HOST_RC=$?
fi

{
  echo
  echo "[cloud_readiness]"
} >> "$REPORT_PATH"

if [[ -n "$CLOUD_URL" ]]; then
  if "$CLOUD_SCRIPT" --certs-dir "$DEPLOY_DIR/certs" --cloud-url "$CLOUD_URL" >> "$REPORT_PATH" 2>&1; then
    CLOUD_RC=0
  else
    CLOUD_RC=$?
  fi
else
  if "$CLOUD_SCRIPT" --certs-dir "$DEPLOY_DIR/certs" >> "$REPORT_PATH" 2>&1; then
    CLOUD_RC=0
  else
    CLOUD_RC=$?
  fi
fi

STATUS="PASS"
if [[ "$HOST_RC" -ne 0 || "$CLOUD_RC" -ne 0 ]]; then
  STATUS="FAIL"
fi

{
  echo
  echo "[summary]"
  echo "host_rc=$HOST_RC"
  echo "cloud_rc=$CLOUD_RC"
  echo "status=$STATUS"
} >> "$REPORT_PATH"

echo "deployment_gate_status=$STATUS"
echo "report_path=$REPORT_PATH"

if [[ "$STATUS" == "FAIL" ]]; then
  exit 1
fi

exit 0
