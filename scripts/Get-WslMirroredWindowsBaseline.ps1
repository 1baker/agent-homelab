# Read-only Windows evidence for the WSL cutover. Keep stdout in private custody.
Set-StrictMode -Version Latest

function Get-CaptureSection {
    param([Parameter(Mandatory)][scriptblock]$Query)

    try {
        $data = @(& $Query)
        return [ordered]@{ Status = 'observed'; Items = $data }
    } catch {
        return [ordered]@{ Status = 'unknown'; Items = @() }
    }
}

function Get-PortProxySnapshot {
    $netsh = Join-Path $env:SystemRoot 'System32/netsh.exe'
    $rows = @(& $netsh interface portproxy show all 2>$null)
    if ($LASTEXITCODE -ne 0) {
        throw 'portproxy query failed'
    }
    $rows | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
}

function Get-EndpointSnapshot {
    param([Parameter(Mandatory)][ValidateSet('TCP', 'UDP')][string]$Protocol)

    $names = @{}
    Get-Process -ErrorAction Stop | ForEach-Object {
        $names[[int]$_.Id] = $_.ProcessName
    }
    if ($Protocol -eq 'TCP') {
        $endpoints = Get-NetTCPConnection -State Listen -ErrorAction Stop
    } else {
        $endpoints = Get-NetUDPEndpoint -ErrorAction Stop
    }
    foreach ($endpoint in $endpoints) {
        [pscustomobject]@{
            Address = $endpoint.LocalAddress
            Port = $endpoint.LocalPort
            Owner = $names[[int]$endpoint.OwningProcess]
        }
    }
}

function Get-WslMirroredWindowsBaseline {
    $wslCreator = '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'
    [ordered]@{
        Schema = 1
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Tcp = Get-CaptureSection { Get-EndpointSnapshot -Protocol TCP }
        Udp = Get-CaptureSection { Get-EndpointSnapshot -Protocol UDP }
        PortProxy = Get-CaptureSection { Get-PortProxySnapshot }
        FirewallSettings = Get-CaptureSection {
            $settings = @(Get-NetFirewallHyperVVMSetting -PolicyStore ActiveStore -Name $wslCreator -ErrorAction Stop)
            if ($settings.Count -ne 1) {
                throw 'WSL firewall setting absent or ambiguous'
            }
            $settings | Select-Object Enabled, DefaultInboundAction, DefaultOutboundAction,
                LoopbackEnabled, AllowHostPolicyMerge
        }
        FirewallRules = Get-CaptureSection {
            Get-NetFirewallHyperVRule -PolicyStore ActiveStore -VMCreatorId $wslCreator -ErrorAction Stop |
                Select-Object Name, Enabled, Direction, Action, Protocol, LocalAddresses,
                    RemoteAddresses, LocalPorts, RemotePorts, Profiles
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Get-WslMirroredWindowsBaseline | ConvertTo-Json -Depth 6 -Compress
}
