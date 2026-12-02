# Run from a regular PowerShell session as the Windows account that will run the sensor.
param([ValidateSet('Enroll','Run','InstallTask')][string]$Action = 'Run')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $root
$python = Join-Path $root '.venv\Scripts\python.exe'
$folder = Join-Path $env:LOCALAPPDATA 'NetSentry'
$credential = Join-Path $folder 'sensor.dpapi'
if ($Action -eq 'Enroll') {
    $code = Read-Host 'One-time enrollment code from Sensors' -AsSecureString
    $header = @{ Authorization = 'Bearer ' + [Net.NetworkCredential]::new('', $code).Password; 'X-NetSentry-Request' = '1' }
    $r = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8765/api/sensor/exchange' -Headers $header -Body '{}' -ContentType 'application/json'
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    ConvertTo-SecureString $r.token -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $credential
    Write-Output 'Sensor enrolled for this Windows account.'
} elseif ($Action -eq 'InstallTask') {
    if (!(Test-Path $credential)) { throw 'Enroll the sensor first.' }
    $exe = (Get-Command powershell.exe).Source
    $run = New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -File "' + $PSCommandPath + '" -Action Run') -WorkingDirectory $root
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName 'NetSentry local sensor' -Action $run -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $user) -Settings $settings -User $user -RunLevel Limited -Force | Out-Null
    Start-ScheduledTask -TaskName 'NetSentry local sensor'
} else {
    $secret = Get-Content -Raw -LiteralPath $credential
    $env:NETSENTRY_SENSOR_TOKEN = [Net.NetworkCredential]::new('',(ConvertTo-SecureString $secret.Trim())).Password
    try { & $python -m scripts.live_sensor; exit $LASTEXITCODE } finally { Remove-Item Env:NETSENTRY_SENSOR_TOKEN -ErrorAction SilentlyContinue }
}
