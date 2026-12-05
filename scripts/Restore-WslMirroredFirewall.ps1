# Roll back the reviewed WSL-local delta through the owner supervisor's bindings.
Set-StrictMode -Version Latest

function Assert-WslPolicySnapshot {
    param([System.Collections.IDictionary]$snapshot)
    if ($null -eq $snapshot -or $snapshot.Inbound -cnotin @('NotConfigured', 'Allow', 'Block') -or
        $snapshot.Rules -isnot [System.Collections.IDictionary] -or
        $snapshot.SettingsSha256 -cnotmatch '^[a-f0-9]{64}$') {
        throw 'invalid firewall snapshot'
    }
    foreach ($name in $snapshot.Rules.Keys) {
        if ($name -isnot [string] -or $snapshot.Rules[$name] -cnotmatch '^[a-f0-9]{64}$') {
            throw 'invalid firewall rule fingerprint'
        }
    }
}

function Test-WslPolicySnapshot {
    param(
        [System.Collections.IDictionary]$Expected,
        [System.Collections.IDictionary]$Actual
    )
    Assert-WslPolicySnapshot $Actual
    if ($Expected.Inbound -cne $Actual.Inbound -or $Expected.SettingsSha256 -cne $Actual.SettingsSha256 -or
        $Expected.Rules.Count -ne $Actual.Rules.Count) {
        return $false
    }
    foreach ($name in $Expected.Rules.Keys) {
        if (-not $Actual.Rules.Contains($name) -or $Actual.Rules[$name] -cne $Expected.Rules[$name]) {
            return $false
        }
    }
    return $true
}

function Assert-WslFirewallRollbackPreimage {
    param($Baseline, $Candidate, $OwnedRules, $Actual)

    Assert-WslPolicySnapshot $Baseline
    Assert-WslPolicySnapshot $Candidate
    if ($Candidate.SettingsSha256 -cne $Baseline.SettingsSha256) {
        throw 'candidate modified non-inbound firewall settings'
    }
    $owned = @{}
    foreach ($name in $OwnedRules) {
        if ($name -cnotmatch '^wsl-mirrored-cutover-[a-z0-9-]+$' -or $owned.Contains($name) -or
            $Baseline.Rules.Contains($name) -or -not $Candidate.Rules.Contains($name)) {
            throw 'unexpected owned firewall rule'
        }
        $owned[$name] = $true
    }
    if ($Candidate.Rules.Count -ne ($Baseline.Rules.Count + $owned.Count)) {
        throw 'candidate rule additions do not match the reviewed scope'
    }
    foreach ($name in $Baseline.Rules.Keys) {
        if (-not $Candidate.Rules.Contains($name) -or $Candidate.Rules[$name] -cne $Baseline.Rules[$name]) {
            throw 'candidate modified a pre-existing firewall rule'
        }
    }
    if (-not (Test-WslPolicySnapshot $Candidate $Actual)) {
        throw 'active rollback input differs from the reviewed candidate'
    }
}

function Restore-WslMirroredFirewall {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Baseline,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Candidate,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$OwnedRules,
        [Parameter(Mandatory)][scriptblock]$ReadPolicy,
        [Parameter(Mandatory)][scriptblock]$RemoveOwnedRule,
        [Parameter(Mandatory)][scriptblock]$SetInboundDefault
    )

    Assert-WslFirewallRollbackPreimage $Baseline $Candidate $OwnedRules (& $ReadPolicy)

    $expected = @{ Inbound = $Candidate.Inbound; SettingsSha256 = $Candidate.SettingsSha256; Rules = @{} }
    foreach ($name in $Candidate.Rules.Keys) {
        $expected.Rules[$name] = $Candidate.Rules[$name]
    }
    foreach ($name in $OwnedRules) {
        if (-not (Test-WslPolicySnapshot $expected (& $ReadPolicy))) {
            throw 'firewall preimage drifted before rule removal'
        }
        & $RemoveOwnedRule $name $expected.Rules[$name] | Out-Null
        $expected.Rules.Remove($name)
    }
    if ($Candidate.Inbound -cne $Baseline.Inbound) {
        if (-not (Test-WslPolicySnapshot $expected (& $ReadPolicy))) {
            throw 'firewall preimage drifted before inbound default restore'
        }
        & $SetInboundDefault $Baseline.Inbound | Out-Null
    }

    if (-not (Test-WslPolicySnapshot $Baseline (& $ReadPolicy))) {
        throw 'firewall rollback readback differs from the baseline'
    }
    [pscustomobject]@{ Status = 'restored'; RemovedOwnedRules = $OwnedRules.Count }
}
