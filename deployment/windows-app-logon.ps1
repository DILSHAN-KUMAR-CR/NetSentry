# Register the loopback API and offline worker for this Windows user's next sign-in.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$python=Join-Path $root '.venv\Scripts\python.exe'
$user=[Security.Principal.WindowsIdentity]::GetCurrent().Name
$settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
$tasks=@{'NetSentry loopback API'='-m uvicorn netsentry.main:app --host 127.0.0.1 --port 8765 --no-access-log'; 'NetSentry PCAP worker'='-m netsentry.worker'}
foreach ($name in $tasks.Keys) {
    $action=New-ScheduledTaskAction -Execute $python -Argument $tasks[$name] -WorkingDirectory $root
    Register-ScheduledTask -TaskName $name -Action $action -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $user) -Settings $settings -User $user -RunLevel Limited -Force | Out-Null
}
