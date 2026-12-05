# Normalize passive WSL Hyper-V policy evidence without writing firewall state.
Set-StrictMode -Version Latest

$script:WslCreatorId = '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'

function Get-WslPolicyHash {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Properties)

    $keys = [string[]]@($Properties.Keys)
    [Array]::Sort($keys, [StringComparer]::Ordinal)
    $canonical = [ordered]@{}
    foreach ($key in $keys) {
        $value = $Properties[$key]
        # WMI exposes the address, port, role and keyword lists as sets.
        if ($null -ne $value -and $key -cin @(
            'LocalAddresses', 'RemoteAddresses', 'LocalPorts', 'RemotePorts', 'PolicyKeywords', 'PolicyRoles'
        )) {
            $value = [string[]]@($value)
            [Array]::Sort($value, [StringComparer]::Ordinal)
        }
        $canonical[$key] = $value
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $canonical -Depth 8 -Compress))
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-WslFirewallRuleHash {
    param([System.Collections.IDictionary]$Rule)

    $config = @{}
    foreach ($key in $rule.Keys) {
        if ($key -cnotin @('EnforcementStatus', 'PortStatuses', 'PolicyStoreSourceType')) {
            $config[$key] = $rule[$key]
        }
    }
    Get-WslPolicyHash $config
}

function Convert-WslFirewallCimRule {
    param($Rule)

    $fields = @{}
    foreach ($property in $Rule.CimInstanceProperties) {
        $fields[$property.Name] = $property.Value
    }
    return $fields
}

function New-WslFirewallFingerprint {
    param(
        [Parameter(Mandatory)][int]$DefaultInboundAction,
        [Parameter(Mandatory)][System.Collections.IDictionary]$OtherSettings,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.IDictionary[]]$Rules
    )
    $inbound = @{ 0 = 'NotConfigured'; 2 = 'Allow'; 4 = 'Block' }
    if (-not $inbound.Contains($DefaultInboundAction)) {
        throw 'unrecognized WSL Hyper-V inbound default'
    }
    $fingerprints = @{}
    foreach ($rule in $Rules) {
        if ($rule.VMCreatorId -ine $script:WslCreatorId -or
            [string]::IsNullOrWhiteSpace($rule.InstanceID) -or $fingerprints.Contains($rule.InstanceID)) {
            throw 'unexpected WSL firewall rule identity'
        }
        $fingerprints[$rule.InstanceID] = Get-WslFirewallRuleHash $rule
    }
    [ordered]@{
        Inbound = $inbound[$DefaultInboundAction]
        SettingsSha256 = Get-WslPolicyHash $OtherSettings
        Rules = $fingerprints
    }
}

function Get-WslMirroredFirewallFingerprint {
    [CmdletBinding()]
    param([ValidateSet('PersistentStore', 'ActiveStore')][string]$PolicyStore = 'PersistentStore')

    $settings = @(Get-NetFirewallHyperVVMSetting -Name $script:WslCreatorId -PolicyStore $PolicyStore -ErrorAction Stop)
    if ($settings.Count -ne 1) {
        throw 'WSL firewall settings missing or ambiguous'
    }
    $otherSettings = @{}
    foreach ($property in $settings[0].CimInstanceProperties) {
        if ($property.Name -cne 'DefaultInboundAction') {
            $otherSettings[$property.Name] = $property.Value
        }
    }

    $rules = @(
        Get-NetFirewallHyperVRule -VMCreatorId $script:WslCreatorId -PolicyStore $PolicyStore -ErrorAction Stop |
            ForEach-Object { Convert-WslFirewallCimRule $_ }
    )
    New-WslFirewallFingerprint -DefaultInboundAction $settings[0].DefaultInboundAction -OtherSettings $otherSettings -Rules $rules
}

if ($MyInvocation.InvocationName -ne '.') {
    [ordered]@{
        PersistentStore = Get-WslMirroredFirewallFingerprint -PolicyStore PersistentStore
        ActiveStore = Get-WslMirroredFirewallFingerprint -PolicyStore ActiveStore
    } | ConvertTo-Json -Depth 5 -Compress
}
