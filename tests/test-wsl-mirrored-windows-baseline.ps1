# Fixture-only PowerShell rehearsal. Stub every operating-system read.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/Get-WslMirroredWindowsBaseline.ps1')

function Assert-Equal($Actual, $Expected) {
    if ($Actual -cne $Expected) {
        throw "Expected '$Expected', got '$Actual'"
    }
}

function Get-Process {
    param($ErrorAction)
    [pscustomobject]@{ Id = 10; ProcessName = 'fixture-process' }
}

function Get-NetTCPConnection {
    param($State, $ErrorAction)
    Assert-Equal $State 'Listen'
    [pscustomobject]@{ LocalAddress = '192.0.2.10'; LocalPort = 8080; OwningProcess = 10 }
}

function Get-NetUDPEndpoint {
    param($ErrorAction)
    throw 'fixture permission failure'
}

function Get-PortProxySnapshot {}

function Get-NetFirewallHyperVVMSetting {
    param($PolicyStore, $Name, $ErrorAction)
    Assert-Equal $PolicyStore 'ActiveStore'
    [pscustomobject]@{ Enabled = 1; DefaultInboundAction = 4; AllowHostPolicyMerge = 1 }
}

function Get-NetFirewallHyperVRule {
    param($PolicyStore, $VMCreatorId, $ErrorAction)
    Assert-Equal $PolicyStore 'ActiveStore'
    Assert-Equal $VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}'
    [pscustomobject]@{ Name = 'fixture-rule'; Action = 'Block'; LocalPorts = @('8080') }
}

$capture = Get-WslMirroredWindowsBaseline | ConvertTo-Json -Depth 6 | ConvertFrom-Json
Assert-Equal $capture.Schema 1
Assert-Equal $capture.Tcp.Status 'observed'
Assert-Equal $capture.Tcp.Items[0].Owner 'fixture-process'
Assert-Equal $capture.Tcp.Items[0].Port 8080
Assert-Equal $capture.Udp.Status 'unknown'
Assert-Equal $capture.Udp.Items.Count 0
Assert-Equal $capture.PortProxy.Status 'observed'
Assert-Equal $capture.PortProxy.Items.Count 0
Assert-Equal $capture.FirewallSettings.Status 'observed'
Assert-Equal $capture.FirewallSettings.Items[0].DefaultInboundAction 4
Assert-Equal $capture.FirewallRules.Items[0].Name 'fixture-rule'
Write-Output 'Windows baseline fixture passed'
