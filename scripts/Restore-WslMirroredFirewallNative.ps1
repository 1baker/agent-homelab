# Windows owner binding. Dot-source it from the reviewed rollback supervisor.
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Get-WslMirroredFirewallFingerprint.ps1')
. (Join-Path $PSScriptRoot 'Restore-WslMirroredFirewall.ps1')

function Restore-WslMirroredFirewallNative {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Baseline,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Candidate,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$OwnedRules
    )
    Assert-WslPolicySnapshot $Baseline.ActiveStore
    Assert-WslPolicySnapshot $Candidate.ActiveStore
    if (-not (Test-WslPolicySnapshot $Candidate.ActiveStore (
        Get-WslMirroredFirewallFingerprint -PolicyStore ActiveStore
    ))) {
        throw 'effective policy differs from the reviewed candidate'
    }

    $binding = @{
        Baseline = $Baseline.PersistentStore
        Candidate = $Candidate.PersistentStore
        OwnedRules = $OwnedRules
        ReadPolicy = { Get-WslMirroredFirewallFingerprint -PolicyStore PersistentStore }
        RemoveOwnedRule = {
            param($Name)
            $rules = @(Get-NetFirewallHyperVRule -PolicyStore PersistentStore -Name $Name -ErrorAction Stop)
            if ($rules.Count -ne 1 -or $rules[0].InstanceID -ine $Name -or
                $rules[0].VMCreatorId -ine $script:WslCreatorId) {
                throw 'reviewed WSL rule no longer has an exact local identity'
            }
            Remove-NetFirewallHyperVRule -InputObject $rules[0] -Confirm:$false -ErrorAction Stop
        }
        SetInboundDefault = {
            param($Action)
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
