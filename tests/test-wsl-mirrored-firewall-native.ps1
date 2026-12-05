# Simulated NetSecurity cmdlets. This fixture never opens the real firewall.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/Restore-WslMirroredFirewallNative.ps1')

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
    throw 'Expected native firewall restore to fail'
}

$ruleName = 'wsl-mirrored-cutover-fixture'
$matchCreator = '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'
$exactCreator = $matchCreator
$restoredEffective = $true
$ruleAction = 'Block'
$ruleFields = @{ InstanceID = $ruleName; VMCreatorId = $matchCreator; Action = $ruleAction }
$ruleSha = Get-WslFirewallRuleHash $ruleFields
$before = @{
    PersistentStore = @{ Inbound = 'NotConfigured'; SettingsSha256 = 'a' * 64; Rules = @{} }
    ActiveStore = @{ Inbound = 'Block'; SettingsSha256 = 'a' * 64; Rules = @{ 'managed-rule' = 'b' * 64 } }
}
$after = @{
    PersistentStore = @{ Inbound = 'Block'; SettingsSha256 = 'a' * 64; Rules = @{ $ruleName = $ruleSha } }
    ActiveStore = @{ Inbound = 'Block'; SettingsSha256 = 'a' * 64
                     Rules = @{ 'managed-rule' = 'b' * 64; $ruleName = $ruleSha } }
}
$current = @{
    PersistentStore = @{ Inbound = 'Block'; SettingsSha256 = 'a' * 64; Rules = $after.PersistentStore.Rules.Clone() }
    ActiveStore = @{ Inbound = 'Block'; SettingsSha256 = 'a' * 64; Rules = $after.ActiveStore.Rules.Clone() }
}
$calls = [System.Collections.Generic.List[string]]::new()
$driftDuringFinalSnapshot = $false

function Get-WslMirroredFirewallFingerprint {
    param($PolicyStore)
    $snapshot = $current[$PolicyStore].Clone()
    if ($driftDuringFinalSnapshot -and $PolicyStore -ceq 'PersistentStore' -and $snapshot.Rules.Count -eq 0) {
        $current.PersistentStore.Inbound = 'Allow'
    }
    $snapshot
}

function Get-NetFirewallHyperVVMSetting {
    param($Name, $PolicyStore, $ErrorAction)
    Assert-Equal $Name $matchCreator
    Assert-Equal $PolicyStore 'PersistentStore'
    $defaults = @{ NotConfigured = 0; Allow = 2; Block = 4 }
    [pscustomobject]@{ DefaultInboundAction = $defaults[$current.PersistentStore.Inbound] }
}

function Get-NetFirewallHyperVRule {
    param($PolicyStore, $Name, $ErrorAction)
    Assert-Equal $PolicyStore 'PersistentStore'
    Assert-Equal $Name $ruleName
    [pscustomobject]@{
        InstanceID = $Name
        VMCreatorId = $exactCreator
        CimInstanceProperties = @(
            @{ Name = 'InstanceID'; Value = $Name }
            @{ Name = 'VMCreatorId'; Value = $exactCreator }
            @{ Name = 'Action'; Value = $ruleAction }
        )
    }
}

function Remove-NetFirewallHyperVRule {
    param($InputObject, [switch]$Confirm, $ErrorAction)
    Assert-Equal $InputObject.VMCreatorId $matchCreator
    Assert-Equal $Confirm.IsPresent $false
    $calls.Add("remove:$($InputObject.InstanceID)")
    $current.PersistentStore.Rules.Remove($InputObject.InstanceID)
    if ($restoredEffective) { $current.ActiveStore.Rules.Remove($InputObject.InstanceID) }
}

function Set-NetFirewallHyperVVMSetting {
    param($Name, $DefaultInboundAction, $ErrorAction)
    Assert-Equal $Name $matchCreator
    $calls.Add("inbound:$DefaultInboundAction")
    $current.PersistentStore.Inbound = $DefaultInboundAction
}

$current.ActiveStore.Rules['unexpected'] = 'd' * 64
Assert-Refuses {
    Restore-WslMirroredFirewallNative $before $after @($ruleName)
} 'effective policy differs from the reviewed candidate'
Assert-Equal $calls.Count 0
$current.ActiveStore.Rules.Remove('unexpected')

$exactCreator = '{11111111-1111-1111-1111-111111111111}'
Assert-Refuses {
    Restore-WslMirroredFirewallNative $before $after @($ruleName)
} 'reviewed WSL rule no longer has an exact local identity'
Assert-Equal $calls.Count 0
$exactCreator = $matchCreator

$ruleAction = 'Allow'
Assert-Refuses {
    Restore-WslMirroredFirewallNative $before $after @($ruleName)
} 'reviewed firewall rule fingerprint changed'
Assert-Equal $calls.Count 0
$ruleAction = 'Block'

$restoredEffective = $false
Assert-Refuses {
    Restore-WslMirroredFirewallNative $before $after @($ruleName)
} 'effective firewall rollback readback differs from the baseline'
Assert-Equal ($calls -join ',') "remove:$ruleName,inbound:NotConfigured"

$calls.Clear()
$current.PersistentStore.Inbound = 'Block'
$current.PersistentStore.Rules[$ruleName] = $ruleSha
$restoredEffective = $true
$result = Restore-WslMirroredFirewallNative $before $after @($ruleName)
Assert-Equal $result.Status 'restored'
Assert-Equal ($calls -join ',') "remove:$ruleName,inbound:NotConfigured"
Assert-Equal $current.ActiveStore.Rules['managed-rule'] ('b' * 64)
$calls.Clear()
$current.PersistentStore.Inbound = 'Block'
$current.PersistentStore.Rules[$ruleName] = $ruleSha
$current.ActiveStore.Rules[$ruleName] = $ruleSha
$driftDuringFinalSnapshot = $true
Assert-Refuses {
    Restore-WslMirroredFirewallNative $before $after @($ruleName)
} 'inbound default drifted immediately before restore'
Assert-Equal ($calls -join ',') "remove:$ruleName"
Assert-Equal $current.PersistentStore.Inbound 'Allow'
Write-Output 'Native firewall fixture passed'
