# Synthetic properties only. This fixture does not query the host firewall.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/Get-WslMirroredFirewallFingerprint.ps1')

function Assert-Equal($Actual, $Expected) {
    if ($Actual -cne $Expected) { throw "Expected '$Expected', got '$Actual'" }
}

$other = @{ Enabled = 1; AllowHostPolicyMerge = 1 }
$rule = [ordered]@{
    InstanceID = 'fixture-rule'
    VMCreatorId = $script:WslCreatorId
    LocalPorts = @('8081', '8080')
    Action = 2
    EnforcementStatus = 3
}
$first = New-WslFirewallFingerprint -DefaultInboundAction 4 -OtherSettings $other -Rules @($rule)
Assert-Equal $first.Inbound 'Block'
$second = New-WslFirewallFingerprint -DefaultInboundAction 0 -OtherSettings $other -Rules @(
    [ordered]@{
        Action = 2
        EnforcementStatus = 6
        LocalPorts = @('8080', '8081')
        VMCreatorId = $script:WslCreatorId
        InstanceID = 'fixture-rule'
    }
)
Assert-Equal $second.Inbound 'NotConfigured'
Assert-Equal $first.Rules['fixture-rule'] $second.Rules['fixture-rule']
Assert-Equal $first.SettingsSha256 $second.SettingsSha256

$rule.Action = 4
$other.AllowHostPolicyMerge = 0
$changed = New-WslFirewallFingerprint -DefaultInboundAction 4 -OtherSettings $other -Rules @($rule)
Assert-Equal ($changed.Rules['fixture-rule'] -cne $first.Rules['fixture-rule']) $true
Assert-Equal ($changed.SettingsSha256 -cne $first.SettingsSha256) $true

try {
    New-WslFirewallFingerprint -DefaultInboundAction 4 -OtherSettings $other -Rules @($rule, $rule)
    throw 'duplicate rule unexpectedly accepted'
} catch {
    Assert-Equal $_.Exception.Message 'unexpected WSL firewall rule identity'
}
Write-Output 'Firewall fingerprint fixture passed'
