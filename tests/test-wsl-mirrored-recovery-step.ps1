# Fixture rehearsal with the real Windows operation dispatcher replaced.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/Invoke-WslMirroredRecoveryStep.ps1')

function Invoke-WslMirroredRecoveryOperation {
    param($Operation, $Binding)
    if ($Operation -cne 'verify-settings' -or
        $Binding['ConfigPath'] -cne 'C:\FixtureProfile\.wslconfig' -or
        $Binding['OwnedRules'].Count -ne 0 -or
        $Binding['FirewallBaseline']['PersistentStore']['Inbound'] -cne 'Block') {
        throw 'unexpected test dispatch'
    }
    $true
}

$binding = '{"ConfigPath":"C:\\FixtureProfile\\.wslconfig","OwnedRules":[],"FirewallBaseline":{"PersistentStore":{"Inbound":"Block"}}}'
if (-not (Invoke-WslRecoveryStep -Name 'verify-settings' -Json $binding)) {
    throw 'expected successful fixture readback'
}
Write-Output 'Windows recovery step fixture passed'
