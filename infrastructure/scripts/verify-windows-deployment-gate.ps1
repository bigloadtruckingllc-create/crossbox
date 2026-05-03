Param(
    [string]$DeployDir = 'C:\opt\dme',
    [string]$ReportDir,
    [string]$ServiceName = 'crossbox-dme',
    [string]$CloudUrl
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ReportDir)) {
    $ReportDir = Join-Path $DeployDir 'audit'
}

$hostScript = Join-Path $DeployDir 'scripts\verify-windows-deployment.ps1'
$cloudScript = Join-Path $DeployDir 'scripts\verify-windows-cloud-readiness.ps1'

if (-not (Test-Path -LiteralPath $hostScript -PathType Leaf)) {
    throw "Missing required script: $hostScript"
}
if (-not (Test-Path -LiteralPath $cloudScript -PathType Leaf)) {
    throw "Missing required script: $cloudScript"
}

New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
$tsUtc = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$reportPath = Join-Path $ReportDir ("deployment-gate-$tsUtc.txt")

$header = @(
    'Crossbox DME Deployment Gate Report',
    "generated_utc=$tsUtc",
    "deploy_dir=$DeployDir",
    "service=$ServiceName"
)
if (-not [string]::IsNullOrWhiteSpace($CloudUrl)) {
    $header += "cloud_url=$CloudUrl"
}
$header += ''
$header += '[host_verification]'
Set-Content -LiteralPath $reportPath -Value $header

$hostRc = 0
$cloudRc = 0

& powershell -NoProfile -ExecutionPolicy Bypass -File $hostScript -DeployDir $DeployDir -ServiceName $ServiceName *>> $reportPath
if ($LASTEXITCODE -ne 0) {
    $hostRc = $LASTEXITCODE
}

Add-Content -LiteralPath $reportPath -Value ''
Add-Content -LiteralPath $reportPath -Value '[cloud_readiness]'

if ([string]::IsNullOrWhiteSpace($CloudUrl)) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $cloudScript -CertsDir (Join-Path $DeployDir 'certs') *>> $reportPath
}
else {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $cloudScript -CloudUrl $CloudUrl -CertsDir (Join-Path $DeployDir 'certs') *>> $reportPath
}
if ($LASTEXITCODE -ne 0) {
    $cloudRc = $LASTEXITCODE
}

$status = 'PASS'
if (($hostRc -ne 0) -or ($cloudRc -ne 0)) {
    $status = 'FAIL'
}

Add-Content -LiteralPath $reportPath -Value ''
Add-Content -LiteralPath $reportPath -Value '[summary]'
Add-Content -LiteralPath $reportPath -Value "host_rc=$hostRc"
Add-Content -LiteralPath $reportPath -Value "cloud_rc=$cloudRc"
Add-Content -LiteralPath $reportPath -Value "status=$status"

Write-Host "deployment_gate_status=$status"
Write-Host "report_path=$reportPath"

if ($status -eq 'FAIL') {
    exit 1
}

exit 0
