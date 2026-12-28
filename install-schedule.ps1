# AI usage collector - Task Scheduler registration
# Runs collect.py every hour and at logon (current user, no admin needed).
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path $here "collect.py"
$python = (Get-Command python).Source
if (-not $python) { throw "python not found in PATH" }
# pythonw.exe runs without a console window (no terminal popup each run).
$pythonw = Join-Path (Split-Path $python) "pythonw.exe"
if (-not (Test-Path $pythonw)) { $pythonw = $python }

$taskName = "AIUsageCollector"

function Test-Registered {
    return [bool](Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)
}

# Remove stale registrations (including the old daily/logon fallback pair).
foreach ($n in @($taskName, "$taskName-Daily", "$taskName-Logon", "$taskName-Hourly")) {
    if (Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue) {
        try { Unregister-ScheduledTask -TaskName $n -Confirm:$false } catch { }
    }
}

$ok = $false
try {
    $action = New-ScheduledTaskAction -Execute $pythonw -Argument "`"$script`"" -WorkingDirectory $here
    $startAt = (Get-Date).Date.AddHours((Get-Date).Hour + 1)
    $triggerHourly = New-ScheduledTaskTrigger -Once -At $startAt `
        -RepetitionInterval (New-TimeSpan -Hours 1) `
        -RepetitionDuration (New-TimeSpan -Days 3650)
    $triggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $taskName -Action $action `
        -Trigger @($triggerHourly, $triggerLogon) -Settings $settings `
        -Principal $principal `
        -Description "Collect Cursor and Typeless usage hourly into C:\ProgramData\ai-usage" -Force | Out-Null
    $ok = Test-Registered
} catch {
    Write-Host "Register-ScheduledTask failed: $($_.Exception.Message)"
    Write-Host "Falling back to schtasks.exe ..."
}

if (-not $ok) {
    $cmd = "`"$pythonw`" `"$script`""
    schtasks.exe /Create /F /TN "$taskName-Hourly" /TR $cmd /SC HOURLY /MO 1 /IT | Out-Null
    schtasks.exe /Create /F /TN "$taskName-Logon" /TR $cmd /SC ONLOGON /IT | Out-Null
    $ok = [bool](Get-ScheduledTask -TaskName "$taskName-Hourly" -ErrorAction SilentlyContinue)
}

if ($ok) {
    Write-Host "Registered OK: $taskName (hourly + logon)"
} else {
    Write-Host "FAILED to register. Please open PowerShell as Administrator and run this script again."
    exit 1
}
