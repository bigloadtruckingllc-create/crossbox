Param(
    [string]$CloudUrl,
    [string]$CertsDir = 'C:\opt\dme\certs',
    [string]$ClientCert,
    [string]$ClientKey,
    [string]$CaCert,
    [int]$TimeoutSec = 10
)

$ErrorActionPreference = 'Stop'

function Read-TrimmedFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return ''
    }
    $raw = Get-Content -LiteralPath $Path -Raw
    return $raw.Trim()
}

if ([string]::IsNullOrWhiteSpace($ClientCert)) {
    $ClientCert = Join-Path $CertsDir 'client.crt'
}
if ([string]::IsNullOrWhiteSpace($ClientKey)) {
    $ClientKey = Join-Path $CertsDir 'client.key'
}
if ([string]::IsNullOrWhiteSpace($CaCert)) {
    $CaCert = Join-Path $CertsDir 'ca.crt'
}

if ([string]::IsNullOrWhiteSpace($CloudUrl)) {
    $cloudUrlFile = Join-Path $CertsDir 'cloud_api_url.txt'
    $CloudUrl = Read-TrimmedFile -Path $cloudUrlFile
}

if ([string]::IsNullOrWhiteSpace($CloudUrl)) {
    throw "CloudUrl is required. Pass -CloudUrl or install $CertsDir\cloud_api_url.txt from the enrollment payload."
}
if (-not $CloudUrl.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "CloudUrl must start with https:// for mTLS verification: $CloudUrl"
}
if ($TimeoutSec -lt 1) {
    throw 'TimeoutSec must be >= 1.'
}

foreach ($path in @($ClientCert, $ClientKey, $CaCert)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required file missing: $path"
    }
}

$curl = Get-Command curl.exe -ErrorAction SilentlyContinue
if ($null -eq $curl) {
    throw 'curl.exe not found. Install/enable curl on this host before running cloud readiness verification.'
}

$openssl = Get-Command openssl.exe -ErrorAction SilentlyContinue
if ($null -eq $openssl) {
    throw 'openssl.exe not found. Install OpenSSL before running cloud readiness verification.'
}

Write-Host '=== Crossbox DME Cloud Readiness (Windows) ===' -ForegroundColor Cyan
Write-Host '[1/2] Checking client certificate validity window...' -ForegroundColor White
& $openssl.Source x509 -in $ClientCert -noout -subject -issuer -enddate
if ($LASTEXITCODE -ne 0) {
    throw "openssl x509 failed (exit code $LASTEXITCODE)."
}

Write-Host '[2/2] Probing cloud mTLS endpoint...' -ForegroundColor White
$httpCode = & $curl.Source --silent --show-error --output NUL --write-out "%{http_code}" --connect-timeout $TimeoutSec --max-time $TimeoutSec --cert $ClientCert --key $ClientKey --cacert $CaCert $CloudUrl
if ($LASTEXITCODE -ne 0) {
    throw "mTLS probe failed. curl exit code: $LASTEXITCODE"
}
if ($httpCode -eq '000') {
    throw 'mTLS probe returned no HTTP response (000).'
}

Write-Host '[PASS] Cloud mTLS handshake succeeded' -ForegroundColor Green
Write-Host "http_status: $httpCode"
Write-Host "endpoint:    $CloudUrl"
exit 0
