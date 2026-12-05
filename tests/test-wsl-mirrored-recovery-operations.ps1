# Rehearse owner binding and call ordering without opening the Windows policy.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/Get-WslMirroredRecoveryOperations.ps1')

function Assert-Equal($Actual, $Expected) {
    if ($Actual -cne $Expected) { throw "Expected '$Expected', got '$Actual'" }
}

function Assert-Refuses([scriptblock]$Operation, [string]$Expected) {
    try {
        & $Operation
    } catch {
        Assert-Equal $_.Exception.Message $Expected
        return
    }
    throw 'Expected recovery operation to fail'
}

$profilePath = 'C:\FixtureProfile'
$fixtureConfig = Join-Path $profilePath '.wslconfig'
$identity = @{ Sid = 'S-1-5-21-100'; BootUtc = '2026-01-02T00:00:00.0000000Z'; Profile = $profilePath }
$policy = @{ Inbound = 'Block'; SettingsSha256 = 'a' * 64; Rules = @{} }
$binding = @{
    OwnerSid = $identity.Sid
    BaselineBootUtc = '2026-01-01T00:00:00.0000000Z'
    PostSwitchBootUtc = $identity.BootUtc
    ConfigPath = $fixtureConfig
    ConfigTargetPath = $fixtureConfig
    RecoveryDistro = "FixtureLinux"
    BackupPath = 'C:\FixtureBackup'
    CandidateSha256 = 'b' * 64
    BackupSha256 = 'c' * 64
    FirewallBaseline = @{ ActiveStore = $policy; PersistentStore = $policy }
    FirewallCandidate = @{ ActiveStore = $policy; PersistentStore = $policy }
    OwnedRules = @()
}
$configDigest = $binding.CandidateSha256
$calls = [System.Collections.Generic.List[string]]::new()
$firewallDrift = $false

function Get-WslRecoveryHostIdentity { [pscustomobject]$identity }
function Get-RegularRestoreFile { param($Path); [pscustomobject]@{ FullName = $Path } }
function Get-RestoreDigest { param($Path); if ($Path -eq $binding.BackupPath) { $binding.BackupSha256 } else { $configDigest } }
function Get-WslRestoreTarget { param($AliasPath, $TargetPath); [pscustomobject]@{ FullName = $TargetPath } }
function Get-WslMirroredFirewallFingerprint {
    param($PolicyStore)
    if ($firewallDrift -and $PolicyStore -eq 'PersistentStore') {
        return @{ Inbound = 'Allow'; SettingsSha256 = 'a' * 64; Rules = @{} }
    }
    $policy
}
function Invoke-WslRecoveryShutdown { $calls.Add('shutdown') }
function Get-WslRecoveryDistroBoot {
    param($Distro)
    Assert-Equal $Distro 'FixtureLinux'
    $calls.Add('restart')
    [pscustomobject]@{ Boot = '22222222-2222-4222-8222-222222222222'; Uptime = '0.50' }
}
function Restore-WslMirroredConfigBackup {
    param($ConfigPath, $ConfigTargetPath, $BackupPath, $ExpectedCandidateSha256, $ExpectedBackupSha256)
    Assert-Equal $ConfigPath $fixtureConfig
    Assert-Equal $ExpectedCandidateSha256 ('b' * 64)
    Assert-Equal $ExpectedBackupSha256 ('c' * 64)
    $calls.Add('config')
    [pscustomobject]@{ Status = 'restored' }
}
function Restore-WslMirroredFirewallNative {
    param($Baseline, $Candidate, $OwnedRules)
    Assert-Equal $OwnedRules.Count 0
    $calls.Add('firewall')
    [pscustomobject]@{ Status = 'restored' }
}

$identity.Sid = 'S-1-5-21-101'
Assert-Refuses { Invoke-WslMirroredRecoveryOperation restore-config $binding } 'Windows owner or post-switch boot mismatch'
$identity.Sid = $binding.OwnerSid
$identity.BootUtc = $binding.BaselineBootUtc
Assert-Refuses { Invoke-WslMirroredRecoveryOperation restore-config $binding } 'Windows owner or post-switch boot mismatch'
$identity.BootUtc = $binding.PostSwitchBootUtc
$binding.ConfigPath = 'C:\OtherProfile\.wslconfig'
Assert-Refuses { Invoke-WslMirroredRecoveryOperation restore-config $binding } 'WSL config does not belong to the qualified owner profile'
$binding.ConfigPath = $fixtureConfig
Assert-Refuses { Invoke-WslMirroredRecoveryOperation shutdown-wsl $binding } 'refusing WSL shutdown before restored settings match'
Assert-Equal $calls.Count 0

$firewallDrift = $true
Assert-Refuses { Invoke-WslMirroredRecoveryOperation preflight $binding } 'active rollback input differs from the reviewed candidate'
Assert-Equal $calls.Count 0
$firewallDrift = $false
Assert-Equal (Invoke-WslMirroredRecoveryOperation preflight $binding) $true
Assert-Equal (Invoke-WslMirroredRecoveryOperation restore-config $binding) $true
Assert-Equal (Invoke-WslMirroredRecoveryOperation restore-firewall $binding) $true
$configDigest = $binding.BackupSha256
Assert-Equal (Invoke-WslMirroredRecoveryOperation verify-settings $binding) $true
Assert-Equal (Invoke-WslMirroredRecoveryOperation shutdown-wsl $binding) $true
$witness = Invoke-WslMirroredRecoveryOperation restart-wsl $binding
Assert-Equal $witness.Boot '22222222-2222-4222-8222-222222222222'
Assert-Equal ($calls -join ',') 'config,firewall,shutdown,restart'
Write-Output 'Windows recovery operation fixture passed'
