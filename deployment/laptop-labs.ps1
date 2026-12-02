param([ValidateSet('Install','Run')][string]$Action='Run',
      [string]$InterfaceId, [string]$Network)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Set-Location -LiteralPath $root
$python=Join-Path $root '.venv\Scripts\python.exe'
$folder=Join-Path $env:LOCALAPPDATA 'NetSentry'
$credential=Join-Path $folder 'laptop-labs.dpapi'
if ($Action -eq 'Install') {
    if (!$InterfaceId -or !$Network) {throw 'Specify the authorized interface ID and CIDR.'}
    & $python -c "import ipaddress,sys; from scripts.live_sensor import interfaces; net=ipaddress.ip_network(sys.argv[2]); assert net.is_private and any(i['id']==sys.argv[1] and i['up'] and any(ipaddress.ip_address(a) in net for a in i['addresses']) for i in interfaces()[0])" $InterfaceId $Network
    if ($LASTEXITCODE -ne 0) {throw 'Selected interface or scope is unavailable.'}
    New-Item -ItemType Directory -Force $folder | Out-Null
    if (!(Test-Path $credential)) {
        $bytes=New-Object byte[] 32
        $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
        try {$rng.GetBytes($bytes)} finally {$rng.Dispose()}
        ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $credential
    }
    @{interface=$InterfaceId;network=$Network} | ConvertTo-Json | Set-Content -Encoding UTF8 'var\laptop-labs.enabled'
    $exe=(Get-Command powershell.exe).Source
    $job=New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -File "'+$PSCommandPath+'" -Action Run') -WorkingDirectory $root
    $user=[Security.Principal.WindowsIdentity]::GetCurrent().Name
    $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName 'NetSentry laptop labs' -Action $job -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $user) -Settings $settings -User $user -RunLevel Limited -Force | Out-Null
    Start-ScheduledTask -TaskName 'NetSentry laptop labs'
} else {
    $value=Get-Content -Raw -LiteralPath $credential
    $env:NETSENTRY_LABS_KEY=[Net.NetworkCredential]::new('',(ConvertTo-SecureString $value.Trim())).Password
    try { & $python -m scripts.laptop_labs; exit $LASTEXITCODE } finally {Remove-Item Env:NETSENTRY_LABS_KEY -ErrorAction SilentlyContinue}
}
