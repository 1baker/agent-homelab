# Windows-only owner bindings for the reviewed recovery supervisor.
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Restore-WslMirroredConfigBackup.ps1')
. (Join-Path $PSScriptRoot 'Restore-WslMirroredFirewallNative.ps1')

function Get-WslRecoveryHostIdentity {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        [pscustomobject]@{
            Sid = $currentUser.User.Value
            BootUtc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
            Profile = [Environment]::GetFolderPath('UserProfile')
        }
    } finally {
        $currentUser.Dispose()
    }
}

function Invoke-WslRecoveryShutdown {
    $wsl = Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
    & $wsl --shutdown | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw 'WSL shutdown failed or is uncertain'
    }
}

function Get-WslRecoveryDistroBoot {
    param([string]$Distro)

    if ($Distro -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$') {
        throw 'invalid reviewed WSL distribution'
    }
    $wsl = Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
    $lines = @(& $wsl --distribution $Distro --exec /bin/cat /proc/sys/kernel/random/boot_id /proc/uptime)
    if ($LASTEXITCODE -ne 0 -or $lines.Count -ne 2 -or
        $lines[0] -cnotmatch '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$' -or
        $lines[1] -cnotmatch '^([0-9]{1,12}[.][0-9]{2}) [0-9]{1,16}[.][0-9]{2}$') {
        throw 'restarted guest identity is uncertain'
    }
    [pscustomobject]@{ Boot = $lines[0]; Uptime = $Matches[1] }
}

function Assert-WslRecoveryOwner {
    param([System.Collections.IDictionary]$Binding)

    $identity = Get-WslRecoveryHostIdentity
    if ($identity.Sid -cne $Binding.OwnerSid -or $identity.BootUtc -cne $Binding.PostSwitchBootUtc -or
        $identity.BootUtc -ceq $Binding.BaselineBootUtc) {
        throw 'Windows owner or post-switch boot mismatch'
    }
    if ([string]::IsNullOrWhiteSpace($identity.Profile) -or
        $Binding.ConfigPath -ine (Join-Path $identity.Profile '.wslconfig')) {
        throw 'WSL config does not belong to the qualified owner profile'
    }
}

function Test-WslRecoveryRestoredSettings {
    param([System.Collections.IDictionary]$Binding)

    $config = Get-WslRestoreTarget $Binding.ConfigPath $Binding.ConfigTargetPath
    if ((Get-RestoreDigest $config.FullName) -ine $Binding.BackupSha256) {
        return $false
    }
    foreach ($store in @('PersistentStore', 'ActiveStore')) {
        if (-not (Test-WslPolicySnapshot $Binding.FirewallBaseline[$store] (
            Get-WslMirroredFirewallFingerprint -PolicyStore $store
        ))) {
            return $false
        }
    }
    return $true
}

function Invoke-WslMirroredRecoveryOperation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('preflight', 'restore-config', 'restore-firewall', 'verify-settings', 'shutdown-wsl', 'restart-wsl')]
        [string]$Operation,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Binding
    )

    # The caller owns packet validation and the durable rollback reservation.
    Assert-WslRecoveryOwner $Binding
    switch ($Operation) {
        'preflight' {
            Assert-WslConfigRollbackPreflight $Binding.ConfigPath $Binding.ConfigTargetPath $Binding.BackupPath `
                $Binding.CandidateSha256 $Binding.BackupSha256
            Assert-WslMirroredFirewallPreflight $Binding.FirewallBaseline $Binding.FirewallCandidate $Binding.OwnedRules
            return $true
        }
        'restore-config' {
            Assert-WslMirroredFirewallPreflight $Binding.FirewallBaseline $Binding.FirewallCandidate $Binding.OwnedRules
            $arguments = @{
                ConfigPath = $Binding.ConfigPath
                ConfigTargetPath = $Binding.ConfigTargetPath
                BackupPath = $Binding.BackupPath
                ExpectedCandidateSha256 = $Binding.CandidateSha256
                ExpectedBackupSha256 = $Binding.BackupSha256
            }
            $result = Restore-WslMirroredConfigBackup @arguments
            return $result.Status -ceq 'restored'
        }
        'restore-firewall' {
            $arguments = @{
                Baseline = $Binding.FirewallBaseline
                Candidate = $Binding.FirewallCandidate
                OwnedRules = $Binding.OwnedRules
            }
            $result = Restore-WslMirroredFirewallNative @arguments
            return $result.Status -ceq 'restored'
        }
        'verify-settings' {
            return Test-WslRecoveryRestoredSettings $Binding
        }
        'shutdown-wsl' {
            if (-not (Test-WslRecoveryRestoredSettings $Binding)) {
                throw 'refusing WSL shutdown before restored settings match'
            }
            Invoke-WslRecoveryShutdown
            return $true
        }
        'restart-wsl' {
            if (-not (Test-WslRecoveryRestoredSettings $Binding)) {
                throw 'refusing WSL restart before restored settings match'
            }
            return Get-WslRecoveryDistroBoot $Binding.RecoveryDistro
        }
    }
}
