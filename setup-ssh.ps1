# Read-only SSH endpoint for Muse.
# Run from an elevated PowerShell. Safe to run again.
#   .\setup-ssh.ps1
#   .\setup-ssh.ps1 -PublicKey "ssh-ed25519 AAAA... muse"
#   .\setup-ssh.ps1 -PublicKeyFile C:\path\to\muse.pub
#Requires -RunAsAdministrator
param(
    [string]$PublicKey,
    [string]$PublicKeyFile,
    [string]$CollectorUser = "$env:USERDOMAIN\$env:USERNAME"
)

$ErrorActionPreference = "Stop"

$sshUser = "aiusage"
$exportDir = Join-Path $env:ProgramData "ai-usage"
$snapshots = Join-Path $exportDir "snapshots.jsonl"
$sshDir = Join-Path $env:ProgramData "ssh"
$configPath = Join-Path $sshDir "sshd_config"
$keysPath = Join-Path $sshDir "aiusage_authorized_keys"
$tailnet = "100.64.0.0/10"

$systemSid = New-Object Security.Principal.SecurityIdentifier "S-1-5-18"
$adminsSid = New-Object Security.Principal.SecurityIdentifier "S-1-5-32-544"
$collectorSid = (New-Object Security.Principal.NTAccount $CollectorUser).Translate([Security.Principal.SecurityIdentifier])

function ConvertTo-KeyLine([string]$text) {
    $text = $text.Trim()
    if ($text -notmatch '^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) ([A-Za-z0-9+/]+={0,2})( [^\r\n]*)?$') {
        throw "Public key must be a single OpenSSH public key line (ssh-ed25519 AAAA...)."
    }
    return "$($Matches[1]) $($Matches[2]) muse"
}

$keyLine = $null
if ($PublicKeyFile) { $PublicKey = Get-Content -Raw -LiteralPath $PublicKeyFile }
if ($PublicKey) { $keyLine = ConvertTo-KeyLine $PublicKey }

function Set-LockedAcl([string]$path, [object[]]$grants) {
    $isDir = (Get-Item -LiteralPath $path).PSIsContainer
    if ($isDir) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $inherit = [Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    } else {
        $acl = New-Object Security.AccessControl.FileSecurity
        $inherit = [Security.AccessControl.InheritanceFlags]::None
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($adminsSid)
    $all = @(@($systemSid, "FullControl"), @($adminsSid, "FullControl")) + $grants
    foreach ($g in $all) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($g[0], $g[1], $inherit, "None", "Allow")
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $acl
}

# OpenSSH Server
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    $cap = Get-WindowsCapability -Online -Name "OpenSSH.Server*"
    if ($cap.State -ne "Installed") {
        Write-Host "Installing OpenSSH Server ..."
        Add-WindowsCapability -Online -Name $cap.Name | Out-Null
    }
}
$service = Get-CimInstance Win32_Service -Filter "Name='sshd'"
if (-not $service) { throw "sshd service not found after installation." }
$sshd = $service.PathName.Trim('"')
$sshdDir = Split-Path $sshd

# Firewall first, so port 22 is never open outside the tailnet.
$ruleName = "OpenSSH-Server-In-TCP"
if (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue) {
    Set-NetFirewallRule -Name $ruleName -RemoteAddress $tailnet -Profile Any -Enabled True
} else {
    New-NetFirewallRule -Name $ruleName -DisplayName "OpenSSH SSH Server (sshd)" `
        -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow `
        -RemoteAddress $tailnet -Profile Any | Out-Null
}
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True |
    Where-Object { $_.Name -ne $ruleName -and ($_.Name -match 'ssh' -or $_.DisplayName -match 'ssh') } |
    ForEach-Object { Write-Warning "Another inbound SSH rule exists: $($_.DisplayName)" }

# Dedicated standard user
$user = Get-LocalUser -Name $sshUser -ErrorAction SilentlyContinue
if (-not $user) {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = ConvertTo-SecureString ("Aa1!" + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
    $user = New-LocalUser -Name $sshUser -Password $password -PasswordNeverExpires `
        -UserMayNotChangePassword -AccountNeverExpires `
        -Description "Read-only SSH access to AI usage snapshots"
}
$usersGroup = Get-LocalGroup -SID "S-1-5-32-545"
try {
    Add-LocalGroupMember -Group $usersGroup -Member $user
} catch {
    if ($_.FullyQualifiedErrorId -notmatch "MemberExists") { throw }
}

$listKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
if (-not (Test-Path $listKey)) { New-Item -Path $listKey -Force | Out-Null }
New-ItemProperty -Path $listKey -Name $sshUser -Value 0 -PropertyType DWord -Force | Out-Null

# Export directory
if (-not (Test-Path $exportDir)) { New-Item -ItemType Directory -Path $exportDir | Out-Null }
Set-LockedAcl $exportDir @(@($collectorSid, "Modify"), @($user.SID, "ReadAndExecute"))
Get-ChildItem -LiteralPath $exportDir -Force | ForEach-Object { icacls $_.FullName /reset /Q | Out-Null }

# sshd config
if (-not (Test-Path $sshDir)) { New-Item -ItemType Directory -Path $sshDir | Out-Null }
& (Join-Path $sshdDir "ssh-keygen.exe") -A | Out-Null
Get-ChildItem -LiteralPath $sshDir -Filter "ssh_host_*_key" | ForEach-Object { Set-LockedAcl $_.FullName @() }

if ((Test-Path $configPath) -and -not (Test-Path "$configPath.bak")) {
    Copy-Item -LiteralPath $configPath -Destination "$configPath.bak"
}

$keysRef = $keysPath -replace '\\', '/'
$cmd = Join-Path $env:WINDIR "System32\cmd.exe"
$config = @"
Port 22
AddressFamily inet
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AllowUsers $sshUser
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
GatewayPorts no
PermitTunnel no
X11Forwarding no
PermitUserEnvironment no
MaxAuthTries 3
LoginGraceTime 30
AuthorizedKeysFile $keysRef

Match User $sshUser
    AuthorizedKeysFile $keysRef
    ForceCommand $cmd /d /c type $snapshots
    DisableForwarding yes
    PermitTTY no
"@
$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText($configPath, ($config -replace "`r?`n", "`r`n") + "`r`n", $utf8)
Set-LockedAcl $configPath @()

if ($keyLine) {
    $existing = @()
    if (Test-Path $keysPath) { $existing = @(Get-Content -LiteralPath $keysPath | Where-Object { $_ }) }
    $body = ($keyLine -split ' ')[1]
    if (-not ($existing | Where-Object { ($_ -split ' ')[1] -eq $body })) {
        [IO.File]::WriteAllText($keysPath, ((@($existing) + $keyLine) -join "`n") + "`n", $utf8)
    }
    Write-Host "Registered public key."
} elseif (-not (Test-Path $keysPath)) {
    [IO.File]::WriteAllText($keysPath, "", $utf8)
}
Set-LockedAcl $keysPath @(, @($user.SID, "Read"))

& $sshd -t -f $configPath
if ($LASTEXITCODE -ne 0) { throw "sshd_config validation failed." }

Set-Service -Name sshd -StartupType Automatic
Restart-Service -Name sshd

$hostKey = Join-Path $sshDir "ssh_host_ed25519_key.pub"
Write-Host "SSH endpoint ready: $sshUser@<tailscale-ip>"
if (Test-Path $hostKey) {
    Write-Host "Host key:"
    Write-Host (Get-Content -Raw -LiteralPath $hostKey).Trim()
}
if (-not (Get-Content -LiteralPath $keysPath)) {
    Write-Host "No public key registered yet. Run again with -PublicKey."
}
