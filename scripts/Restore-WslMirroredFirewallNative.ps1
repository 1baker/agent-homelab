# Windows owner binding. Dot-source it from the reviewed rollback supervisor.
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Get-WslMirroredFirewallFingerprint.ps1')
. (Join-Path $PSScriptRoot 'Restore-WslMirroredFirewall.ps1')

function Get-WslOwnedFirewallRule {
    param([string]$Name, [string]$ExpectedFingerprint)

    $rules = @(Get-NetFirewallHyperVRule -PolicyStore PersistentStore -Name $Name -ErrorAction Stop)
    if ($rules.Count -ne 1 -or $rules[0].InstanceID -ine $Name -or
        $rules[0].VMCreatorId -ine $script:WslCreatorId) {
        throw 'reviewed WSL rule no longer has an exact local identity'
    }
    $fields = Convert-WslFirewallCimRule $rules[0]
    if ((Get-WslFirewallRuleHash $fields) -cne $ExpectedFingerprint) {
        throw 'reviewed firewall rule fingerprint changed'
    }
    return $rules[0]
}

function Assert-WslMirroredFirewallPreflight {
    param($Baseline, $Candidate, $OwnedRules)

    Assert-WslPolicySnapshot $Baseline.ActiveStore
    Assert-WslPolicySnapshot $Candidate.ActiveStore
    if (-not (Test-WslPolicySnapshot $Candidate.ActiveStore (
        Get-WslMirroredFirewallFingerprint -PolicyStore ActiveStore
    ))) {
        throw 'effective policy differs from the reviewed candidate'
    }
    $activeOwned = @($OwnedRules | Where-Object { $Candidate.ActiveStore.Rules.Contains($_) })
    Assert-WslFirewallRollbackPreimage $Baseline.ActiveStore $Candidate.ActiveStore $activeOwned $Candidate.ActiveStore
    Assert-WslFirewallRollbackPreimage $Baseline.PersistentStore $Candidate.PersistentStore $OwnedRules (
        Get-WslMirroredFirewallFingerprint -PolicyStore PersistentStore
    )
    foreach ($name in $OwnedRules) {
        Get-WslOwnedFirewallRule $name $Candidate.PersistentStore.Rules[$name] | Out-Null
    }
}

function Restore-WslMirroredFirewallNative {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Baseline,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Candidate,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$OwnedRules
    )
    Assert-WslMirroredFirewallPreflight $Baseline $Candidate $OwnedRules

    $expectedInboundDefault = @{ NotConfigured = 0; Allow = 2; Block = 4 }[$Candidate.PersistentStore.Inbound]
    $binding = @{
        Baseline = $Baseline.PersistentStore
        Candidate = $Candidate.PersistentStore
        OwnedRules = $OwnedRules
        ReadPolicy = { Get-WslMirroredFirewallFingerprint -PolicyStore PersistentStore }
        RemoveOwnedRule = {
            param($Name, $ExpectedFingerprint)
            $rule = Get-WslOwnedFirewallRule $Name $ExpectedFingerprint
            Remove-NetFirewallHyperVRule -InputObject $rule -Confirm:$false -ErrorAction Stop
        }
        SetInboundDefault = {
            param($Action)
            $settingsReadback = @(Get-NetFirewallHyperVVMSetting -Name $script:WslCreatorId -PolicyStore PersistentStore -ErrorAction Stop)
            if ($settingsReadback.Count -ne 1 -or $null -eq $settingsReadback[0].DefaultInboundAction -or
                [int]$settingsReadback[0].DefaultInboundAction -ne $expectedInboundDefault) {
                throw 'inbound default drifted immediately before restore'
            }
            Set-NetFirewallHyperVVMSetting -Name $script:WslCreatorId -DefaultInboundAction $Action -ErrorAction Stop
        }
    }
    $result = Restore-WslMirroredFirewall @binding
    if (-not (Test-WslPolicySnapshot $Baseline.ActiveStore (
        Get-WslMirroredFirewallFingerprint -PolicyStore ActiveStore
    ))) {
        throw 'effective firewall rollback readback differs from the baseline'
    }
    $result
}
