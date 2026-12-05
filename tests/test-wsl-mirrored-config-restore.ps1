# Local disposable file rehearsal. This fixture never locates the real user profile.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/Restore-WslMirroredConfigBackup.ps1')

function Assert-Equal($Actual, $Expected) {
    if ($Actual -cne $Expected) {
        throw "Expected '$Expected', got '$Actual'"
    }
}

function Assert-Refuses([scriptblock]$Operation, [string]$Expected) {
    try {
        & $Operation
    } catch {
        Assert-Equal $_.Exception.Message $Expected
        return
    }
    throw 'Expected the restore to fail'
}

$folder = Join-Path ([IO.Path]::GetTempPath()) ('wsl-restore-fixture-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($folder) | Out-Null
$config = Join-Path $folder '.wslconfig'
$backup = Join-Path $folder 'verified-backup'
$other = Join-Path $folder 'unrelated-config'
try {
    [IO.File]::WriteAllText($config, "[wsl2]`r`nnetworkingMode=mirrored`r`n")
    [IO.File]::WriteAllText($backup, "[wsl2]`r`nnetworkingMode=nat`r`n")
    [IO.File]::WriteAllText($other, 'unrelated content')
    $candidateSha = Get-RestoreDigest $config
    $backupSha = Get-RestoreDigest $backup

    Assert-Refuses {
        Restore-WslMirroredConfigBackup $config $backup $candidateSha ('a' * 64)
    } 'backup digest differs from the reviewed backup'
    Assert-Equal (Get-RestoreDigest $config) $candidateSha

    Assert-Refuses {
        Restore-WslMirroredConfigBackup $config $backup ('b' * 64) $backupSha
    } 'current WSL config differs from the reviewed candidate'
    Assert-Equal (Get-RestoreDigest $config) $candidateSha

    Assert-Refuses {
        Restore-WslMirroredConfigBackup $other $backup $candidateSha $backupSha
    } 'invalid reviewed WSL config path'

    $result = Restore-WslMirroredConfigBackup $config $backup $candidateSha $backupSha
    Assert-Equal $result.Status 'restored'
    Assert-Equal (Get-RestoreDigest $config) $backupSha
    Assert-Equal (Get-RestoreDigest $backup) $backupSha
    Assert-Refuses {
        Restore-WslMirroredConfigBackup $config $backup $candidateSha $backupSha
    } 'current WSL config differs from the reviewed candidate'
    Assert-Equal @(Get-ChildItem -LiteralPath $folder -Filter '.wslconfig-restore-*' -Force).Count 0
    $targetRoot = Join-Path $folder 'target'
    $otherRoot = Join-Path $folder 'different-target'
    [IO.Directory]::CreateDirectory($targetRoot) | Out-Null
    [IO.Directory]::CreateDirectory($otherRoot) | Out-Null
    $target = Join-Path $targetRoot '.wslconfig'
    $otherTarget = Join-Path $otherRoot '.wslconfig'
    try {
        $candidateText = "[wsl2]`r`nnetworkingMode=mirrored`r`n"
        [IO.File]::WriteAllText($target, $candidateText)
        [IO.File]::WriteAllText($otherTarget, $candidateText)
        [IO.File]::Delete($config)
        New-Item -ItemType SymbolicLink -Path $config -Target $target -ErrorAction Stop | Out-Null
        Assert-Refuses {
            Restore-WslMirroredConfigBackup $config $backup $candidateSha $backupSha -ConfigTargetPath $otherTarget
        } 'WSL config alias does not match the reviewed target'
        Assert-Equal (Get-RestoreDigest $target) $candidateSha
        Assert-Equal (Get-RestoreDigest $otherTarget) $candidateSha
        $result = Restore-WslMirroredConfigBackup $config $backup $candidateSha $backupSha -ConfigTargetPath $target
        Assert-Equal $result.Status 'restored'
        Assert-Equal (Get-Item -LiteralPath $config -Force).LinkType 'SymbolicLink'
        Assert-Equal (Get-WslRestoreTarget $config $target).FullName $target
        Assert-Equal (Get-RestoreDigest $target) $backupSha
        Assert-Equal (Get-RestoreDigest $otherTarget) $candidateSha
    } finally {
        [IO.File]::Delete($config)
        [IO.File]::Delete($target)
        [IO.File]::Delete($otherTarget)
        [IO.Directory]::Delete($targetRoot)
        [IO.Directory]::Delete($otherRoot)
    }
    Write-Output 'Config restore fixture passed'
} finally {
    foreach ($file in @($config, $backup, $other)) {
        [IO.File]::Delete($file)
    }
    [IO.Directory]::Delete($folder)
}
