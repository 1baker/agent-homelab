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

    $config = Get-RegularRestoreFile $Binding.ConfigPath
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
        [ValidateSet('restore-config', 'restore-firewall', 'verify-settings', 'shutdown-wsl')]
        [string]$Operation,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Binding
    )

    # The caller owns packet validation and the durable rollback reservation.
    Assert-WslRecoveryOwner $Binding
    switch ($Operation) {
        'restore-config' {
            $arguments = @{
                ConfigPath = $Binding.ConfigPath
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
    }
}
