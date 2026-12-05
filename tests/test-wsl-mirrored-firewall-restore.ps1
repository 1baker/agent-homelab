# Fixture-only firewall restoration rehearsal. No operating-system cmdlets.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/Restore-WslMirroredFirewall.ps1')

function Assert-Equal($Actual, $Expected) {
    if ($Actual -cne $Expected) {
        throw "Expected '$Expected', got '$Actual'"
    }
}

function Assert-Refuses([scriptblock]$Operation, [string]$Expected) {
    try {
        & $Operation
    } catch {
        Assert-Equal $_.Exception.Message $Expected
        return
    }
    throw 'Expected firewall rollback to fail'
}

$ownerRule = 'wsl-mirrored-cutover-fixture'
$baseline = @{ Inbound = 'NotConfigured'; SettingsSha256 = 'e' * 64; Rules = @{ 'existing-rule' = 'a' * 64 } }
$candidate = @{ Inbound = 'Block'; SettingsSha256 = 'e' * 64; Rules = @{ 'existing-rule' = 'a' * 64; $ownerRule = 'b' * 64 } }
$current = @{ Inbound = 'Block'; SettingsSha256 = 'e' * 64; Rules = $candidate.Rules.Clone() }
$calls = [System.Collections.Generic.List[string]]::new()
$binding = @{
    Baseline = $baseline
    Candidate = $candidate
    OwnedRules = @($ownerRule)
    ReadPolicy = { $current }
    RemoveOwnedRule = {
        param($Name)
        $calls.Add("remove:$Name")
        $current.Rules.Remove($Name)
    }
    SetInboundDefault = {
        param($Action)
        $calls.Add("inbound:$Action")
        $current.Inbound = $Action
    }
}

$candidate.SettingsSha256 = 'f' * 64
Assert-Refuses { Restore-WslMirroredFirewall @binding } 'candidate modified non-inbound firewall settings'
Assert-Equal $calls.Count 0
$candidate.SettingsSha256 = 'e' * 64

$current.Rules['unexpected'] = 'c' * 64
Assert-Refuses { Restore-WslMirroredFirewall @binding } 'active rollback input differs from the reviewed candidate'
Assert-Equal $calls.Count 0
$current.Rules.Remove('unexpected')

$candidate.Rules['existing-rule'] = 'd' * 64
Assert-Refuses { Restore-WslMirroredFirewall @binding } 'candidate modified a pre-existing firewall rule'
Assert-Equal $calls.Count 0
$candidate.Rules['existing-rule'] = 'a' * 64

$binding.OwnedRules = @('existing-rule')
Assert-Refuses { Restore-WslMirroredFirewall @binding } 'unexpected owned firewall rule'
Assert-Equal $calls.Count 0
$binding.OwnedRules = @($ownerRule)

$broken = $binding.Clone()
$broken.SetInboundDefault = {}
Assert-Refuses { Restore-WslMirroredFirewall @broken } 'firewall rollback readback differs from the baseline'
Assert-Equal ($calls -join ',') "remove:$ownerRule"

$calls.Clear()
$current.Inbound = 'Block'
$current.Rules[$ownerRule] = 'b' * 64
$result = Restore-WslMirroredFirewall @binding
Assert-Equal $result.Status 'restored'
Assert-Equal $result.RemovedOwnedRules 1
Assert-Equal ($calls -join ',') "remove:$ownerRule,inbound:NotConfigured"
Assert-Equal $current.Rules['existing-rule'] ('a' * 64)
$calls.Clear()
$secondRule = 'wsl-mirrored-cutover-fixture-second'
$candidate.Rules[$secondRule] = 'c' * 64
$current.Inbound = 'Block'
$current.Rules = $candidate.Rules.Clone()
$drift = $binding.Clone()
$drift.OwnedRules = @($ownerRule, $secondRule)
$drift.RemoveOwnedRule = {
    param($Name, $Fingerprint)
    Assert-Equal $Fingerprint ('b' * 64)
    $calls.Add("remove:$Name")
    $current.Rules.Remove($Name)
    $current.Rules[$secondRule] = 'f' * 64
}
Assert-Refuses { Restore-WslMirroredFirewall @drift } 'firewall preimage drifted before rule removal'
Assert-Equal ($calls -join ',') "remove:$ownerRule"
Assert-Equal $current.Rules[$secondRule] ('f' * 64)

$calls.Clear()
$candidate.Rules.Remove($secondRule)
$current.Inbound = 'Block'
$current.Rules = $candidate.Rules.Clone()
$drift = $binding.Clone()
$drift.RemoveOwnedRule = {
    param($Name)
    $calls.Add("remove:$Name")
    $current.Rules.Remove($Name)
    $current.Inbound = 'Allow'
}
Assert-Refuses { Restore-WslMirroredFirewall @drift } 'firewall preimage drifted before inbound default restore'
Assert-Equal ($calls -join ',') "remove:$ownerRule"
Assert-Equal $current.Inbound 'Allow'
Write-Output 'Firewall restore fixture passed'
