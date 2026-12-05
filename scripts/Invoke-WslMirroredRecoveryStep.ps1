# Fixed operation bridge for a reviewed Windows supervisor. JSON input is private.
[CmdletBinding()]
param(
    [ValidateSet('identify-owner', 'preflight', 'restore-config', 'restore-firewall', 'verify-settings', 'shutdown-wsl', 'restart-wsl')]
    [string]$Operation
)

if ($MyInvocation.InvocationName -ne '.') {
    try {
        # Windows PowerShell can augment PSModulePath while starting. Reset it before cmdlet use.
        $PSModuleAutoLoadingPreference = 'None'
        $moduleRoot = [IO.Path]::Combine($PSHOME, 'Modules')
        $env:PSModulePath = $moduleRoot
        $requiredModules = @('Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'CimCmdlets')
        if ($Operation -cne 'identify-owner') { $requiredModules += 'NetSecurity' }
        foreach ($module in $requiredModules) {
            $manifest = [IO.Path]::Combine($moduleRoot, $module, ($module + '.psd1'))
            Import-Module -Name $manifest -ErrorAction Stop
        }
    } catch {
        [Console]::Out.WriteLine('{"status":"native_module_unavailable"}')
        exit 1
    }
}

Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Get-WslMirroredRecoveryOperations.ps1')

function ConvertTo-WslRecoveryMap {
    param($Value)

    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $result = @{}
        foreach ($property in $Value.PSObject.Properties) {
            $result[$property.Name] = ConvertTo-WslRecoveryMap $property.Value
        }
        return $result
    }
    if ($Value -is [Array]) {
        return ,@($Value | ForEach-Object { ConvertTo-WslRecoveryMap $_ })
    }
    return $Value
}

function Invoke-WslRecoveryStep {
    param([string]$Name, [string]$Json)

    if ([string]::IsNullOrWhiteSpace($Json) -or $Json.Length -gt 131072) {
        throw 'invalid recovery binding length'
    }
    $binding = ConvertTo-WslRecoveryMap (ConvertFrom-Json -InputObject $Json -ErrorAction Stop)
    if ($binding -isnot [System.Collections.IDictionary]) {
        throw 'invalid recovery binding shape'
    }
    return Invoke-WslMirroredRecoveryOperation -Operation $Name -Binding $binding
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($Operation -ceq 'identify-owner') {
            [Console]::Out.WriteLine((Get-WslRecoveryHostIdentity | ConvertTo-Json -Compress))
            exit 0
        }
        $chars = New-Object char[] 131073
        $count = [Console]::In.ReadBlock($chars, 0, $chars.Length)
        $bindingJson = [string]::new($chars, 0, $count)
        $result = Invoke-WslRecoveryStep -Name $Operation -Json $bindingJson
        if ($Operation -ceq 'restart-wsl' -and $result -is [pscustomobject]) {
            [Console]::Out.WriteLine(($result | ConvertTo-Json -Compress))
            exit 0
        }
        if ($result -is [bool] -and $result) {
            [Console]::Out.WriteLine('{"status":"verified"}')
            exit 0
        }
    } catch {
        # Avoid leaking owner paths or policy values into task-facing stderr.
    }
    [Console]::Out.WriteLine('{"status":"operation_failed_or_uncertain"}')
    exit 1
}
