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

function Restore-WslMirroredConfigBackup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ConfigPath,
        [Parameter(Mandatory)][string]$BackupPath,
        [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedCandidateSha256,
        [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedBackupSha256
    )

    $config = Get-RegularRestoreFile $ConfigPath
    $backup = Get-RegularRestoreFile $BackupPath
    if ($config.Name -ine '.wslconfig' -or $config.FullName -ieq $backup.FullName) {
        throw 'unexpected rollback file identity'
    }
    if ($ExpectedCandidateSha256 -ieq $ExpectedBackupSha256) {
        throw 'candidate and backup digests must differ'
    }
    if ((Get-RestoreDigest $backup.FullName) -ine $ExpectedBackupSha256) {
        throw 'backup digest differs from the reviewed backup'
    }

    $staged = Join-Path $config.DirectoryName ('.wslconfig-restore-' + [Guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::Copy($backup.FullName, $staged, $false)
        if ((Get-RestoreDigest $staged) -ine $ExpectedBackupSha256) {
            throw 'staged backup digest mismatch'
        }
        $config = Get-RegularRestoreFile $config.FullName
        if ((Get-RestoreDigest $config.FullName) -ine $ExpectedCandidateSha256) {
            throw 'current WSL config differs from the reviewed candidate'
        }
        [IO.File]::Replace($staged, $config.FullName, [NullString]::Value)
        $restored = Get-RegularRestoreFile $config.FullName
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
