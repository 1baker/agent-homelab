# Windows config-only rollback primitive. Call through the reviewed owner supervisor.
Set-StrictMode -Version Latest

function Get-RegularRestoreFile {
    param([Parameter(Mandatory)][string]$Path)

    $entry = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($entry -isnot [IO.FileInfo] -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'rollback requires a regular file'
    }
    return $entry
}

function Get-RestoreDigest {
    param([Parameter(Mandatory)][string]$Path)

    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
}

function Get-WslRestoreTarget {
    param([string]$AliasPath, [string]$TargetPath)

    foreach ($path in @($AliasPath, $TargetPath)) {
        if ($path -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFullPath($path) -ine $path -or
            [IO.Path]::GetFileName($path) -ine '.wslconfig') {
            throw 'invalid reviewed WSL config path'
        }
        for ($directory = [IO.Path]::GetDirectoryName($path); $directory;
             $directory = [IO.Path]::GetDirectoryName($directory)) {
            $entry = Get-Item -LiteralPath $directory -Force -ErrorAction Stop
            if ($entry -isnot [IO.DirectoryInfo] -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'WSL config parent must be a regular directory'
            }
        }
    }
    if ($AliasPath -ine $TargetPath) {
        $alias = Get-Item -LiteralPath $AliasPath -Force -ErrorAction Stop
        $links = @($alias.Target)
        if ($alias -isnot [IO.FileInfo] -or $alias.LinkType -cne 'SymbolicLink' -or
            $links.Count -ne 1 -or $links[0] -ine $TargetPath) {
            throw 'WSL config alias does not match the reviewed target'
        }
    }
    Get-RegularRestoreFile $TargetPath
}

function Assert-WslConfigRollbackPreflight {
    param([string]$AliasPath, [string]$TargetPath, [string]$BackupPath,
          [string]$ExpectedCandidateSha256, [string]$ExpectedBackupSha256)

    $config = Get-WslRestoreTarget $AliasPath $TargetPath
    $backup = Get-RegularRestoreFile $BackupPath
    if ($config.FullName -ieq $backup.FullName -or $ExpectedCandidateSha256 -ieq $ExpectedBackupSha256) {
        throw 'unexpected rollback file identity or equal digests'
    }
    if ((Get-RestoreDigest $backup.FullName) -ine $ExpectedBackupSha256) {
        throw 'backup digest differs from the reviewed backup'
    }
    if ((Get-RestoreDigest $config.FullName) -ine $ExpectedCandidateSha256) {
        throw 'current WSL config differs from the reviewed candidate'
    }
}

function Restore-WslMirroredConfigBackup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ConfigPath,
        [Parameter(Mandatory)][string]$BackupPath,
        [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedCandidateSha256,
        [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedBackupSha256,
        [string]$ConfigTargetPath
    )

    if (-not $ConfigTargetPath) { $ConfigTargetPath = $ConfigPath }
    Assert-WslConfigRollbackPreflight $ConfigPath $ConfigTargetPath $BackupPath `
        $ExpectedCandidateSha256 $ExpectedBackupSha256
    $config = Get-WslRestoreTarget $ConfigPath $ConfigTargetPath
    $backup = Get-RegularRestoreFile $BackupPath

    $staged = Join-Path $config.DirectoryName ('.wslconfig-restore-' + [Guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::Copy($backup.FullName, $staged, $false)
        if ((Get-RestoreDigest $staged) -ine $ExpectedBackupSha256) {
            throw 'staged backup digest mismatch'
        }
        $config = Get-WslRestoreTarget $ConfigPath $ConfigTargetPath
        if ((Get-RestoreDigest $config.FullName) -ine $ExpectedCandidateSha256) {
            throw 'current WSL config differs from the reviewed candidate'
        }
        [IO.File]::Replace($staged, $config.FullName, [NullString]::Value)
        $restored = Get-WslRestoreTarget $ConfigPath $ConfigTargetPath
        $digest = Get-RestoreDigest $restored.FullName
        if ($digest -ine $ExpectedBackupSha256) {
            throw 'restored WSL config readback mismatch'
        }
        [pscustomobject]@{ Status = 'restored'; Sha256 = $digest.ToLowerInvariant() }
    } finally {
        if ([IO.File]::Exists($staged)) {
            [IO.File]::Delete($staged)
        }
    }
}
