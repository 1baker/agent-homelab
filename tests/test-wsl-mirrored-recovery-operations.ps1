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
    BackupPath = 'C:\FixtureBackup'
    CandidateSha256 = 'b' * 64
    BackupSha256 = 'c' * 64
    FirewallBaseline = @{ ActiveStore = $policy; PersistentStore = $policy }
    FirewallCandidate = @{ ActiveStore = $policy; PersistentStore = $policy }
    OwnedRules = @()
}
$configDigest = $binding.CandidateSha256
$calls = [System.Collections.Generic.List[string]]::new()

function Get-WslRecoveryHostIdentity { [pscustomobject]$identity }
function Get-RegularRestoreFile { param($Path); [pscustomobject]@{ FullName = $Path } }
function Get-RestoreDigest { param($Path); $configDigest }
function Get-WslMirroredFirewallFingerprint { param($PolicyStore); $policy }
function Invoke-WslRecoveryShutdown { $calls.Add('shutdown') }
function Restore-WslMirroredConfigBackup {
    param($ConfigPath, $BackupPath, $ExpectedCandidateSha256, $ExpectedBackupSha256)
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

Assert-Equal (Invoke-WslMirroredRecoveryOperation restore-config $binding) $true
Assert-Equal (Invoke-WslMirroredRecoveryOperation restore-firewall $binding) $true
$configDigest = $binding.BackupSha256
Assert-Equal (Invoke-WslMirroredRecoveryOperation verify-settings $binding) $true
Assert-Equal (Invoke-WslMirroredRecoveryOperation shutdown-wsl $binding) $true
Assert-Equal ($calls -join ',') 'config,firewall,shutdown'
Write-Output 'Windows recovery operation fixture passed'
