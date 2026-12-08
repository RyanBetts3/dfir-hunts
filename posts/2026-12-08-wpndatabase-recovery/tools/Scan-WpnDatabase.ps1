<#
.SYNOPSIS
    Copies a profile's Windows Notification database (and its WAL/SHM sidecars) and
    byte-scans them for a string, independent of what the live SQL rows show.

.DESCRIPTION
    Clearing a notification deletes its row from wpndatabase.db's tables, but the raw
    content can still be sitting in the main .db file's freed space or in the .db-wal
    sidecar (write-ahead log), depending on checkpoint timing. This searches all three
    files for a marker in ASCII, UTF-16LE and UTF-16BE, and reports byte offsets.

    Read-only: it copies the source files to a working folder before scanning, and never
    writes to the live database.

.PARAMETER Needle
    The string to search for (e.g. part of a toast's text, an app name, a URL fragment).

.PARAMETER ProfilePath
    Path to the user profile to read from. Defaults to the current user's LOCALAPPDATA.
    Point this at a mounted triage copy of another user's profile if needed.

.PARAMETER WorkDir
    Where to copy the database files before scanning. Defaults to a temp folder.

.EXAMPLE
    .\Scan-WpnDatabase.ps1 -Needle "password reset"
#>
param(
    [Parameter(Mandatory = $true)][string]$Needle,
    [string]$ProfilePath = $env:LOCALAPPDATA,
    [string]$WorkDir = (Join-Path $env:TEMP "wpn-scan-$(Get-Date -Format yyyyMMddHHmmss)")
)

$src = Join-Path $ProfilePath "Microsoft\Windows\Notifications"
$dbName = "wpndatabase.db"

if (-not (Test-Path (Join-Path $src $dbName))) {
    Write-Error "Could not find $dbName under $src"
    exit 1
}

New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

$files = @()
foreach ($suffix in @("", "-wal", "-shm")) {
    $name = "$dbName$suffix"
    $sourceFile = Join-Path $src $name
    if (Test-Path $sourceFile) {
        $destFile = Join-Path $WorkDir $name
        Copy-Item $sourceFile $destFile -Force
        $files += $destFile
    }
}

if ($files.Count -eq 0) {
    Write-Error "No database files found to copy."
    exit 1
}

Write-Output "Copied $($files.Count) file(s) to $WorkDir"
Write-Output "Searching for: $Needle"
Write-Output ""

$needleAscii = [System.Text.Encoding]::ASCII.GetBytes($Needle)
$needleUtf16le = [System.Text.Encoding]::Unicode.GetBytes($Needle)
$needleUtf16be = [System.Text.Encoding]::BigEndianUnicode.GetBytes($Needle)
$needles = @(
    @{ Name = "ASCII"; Bytes = $needleAscii },
    @{ Name = "UTF-16LE"; Bytes = $needleUtf16le },
    @{ Name = "UTF-16BE"; Bytes = $needleUtf16be }
)

function Find-AllOffsets {
    param([byte[]]$Haystack, [byte[]]$Pattern)
    $offsets = @()
    $patLen = $Pattern.Length
    if ($patLen -eq 0 -or $Haystack.Length -lt $patLen) { return $offsets }
    for ($i = 0; $i -le $Haystack.Length - $patLen; $i++) {
        $match = $true
        for ($j = 0; $j -lt $patLen; $j++) {
            if ($Haystack[$i + $j] -ne $Pattern[$j]) { $match = $false; break }
        }
        if ($match) { $offsets += $i }
    }
    return $offsets
}

foreach ($file in $files) {
    $bytes = [System.IO.File]::ReadAllBytes($file)
    Write-Output "$([System.IO.Path]::GetFileName($file)) (size=$($bytes.Length)):"
    $totalHits = 0
    foreach ($n in $needles) {
        $offsets = Find-AllOffsets -Haystack $bytes -Pattern $n.Bytes
        if ($offsets.Count -gt 0) {
            Write-Output "  $($n.Name): $($offsets.Count) hit(s) at offset(s) $($offsets -join ', ')"
            $totalHits += $offsets.Count
        }
    }
    if ($totalHits -eq 0) {
        Write-Output "  no hits"
    }
    Write-Output ""
}
