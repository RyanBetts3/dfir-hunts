<#
.SYNOPSIS
    Parse and triage the Windows UFH\SHC key: a per-user record of every shortcut
    placed in the Start Menu, including its target command line and arguments. The
    record is written by Explorer when the .lnk is created and SURVIVES deletion of
    the .lnk, so it can reveal shortcuts (and their command lines) that are no longer
    on disk.

    Key: HKCU\Software\Microsoft\Windows\CurrentVersion\UFH\SHC
    Each value (named 0, 1, 2, ...) is a REG_MULTI_SZ of three strings:
        [0] full .lnk path   [1] target path   [2] arguments

    IMPORTANT: this records PLACEMENT of a Start Menu shortcut and its intended
    command line, NOT that the shortcut was ever launched. Corroborate execution
    with Prefetch, Sysmon/EDR process events, etc.

.PARAMETER KeyPath
    Registry key to read. Defaults to the current user's live key. For another
    loaded user hive pass e.g. 'Registry::HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\UFH\SHC'.

.PARAMETER NtUserDat
    Path to an offline NTUSER.DAT. The hive is loaded read-only under a temporary
    HKU subkey, parsed, and unloaded. Requires rights to run reg.exe load.

.PARAMETER AllUsers
    Enumerate every loaded hive under HKEY_USERS (live triage of all logged-on users).

.PARAMETER AsCsv
    Emit CSV text instead of objects.

.EXAMPLE
    .\Get-ShcEntries.ps1
.EXAMPLE
    .\Get-ShcEntries.ps1 -AllUsers | Where-Object SuspiciousScore -gt 0
.EXAMPLE
    .\Get-ShcEntries.ps1 -NtUserDat D:\C\Users\jsmith\NTUSER.DAT -AsCsv | Set-Content shc.csv

.NOTES
    Author: DFIR hunts collection. Tested on Windows 11 26H2 (build 26300).
    Read-only. No change is made to the live system other than loading/unloading an
    offline hive when -NtUserDat is used.
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(ParameterSetName = 'Live')]  [string] $KeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\UFH\SHC',
    [Parameter(ParameterSetName = 'Offline')][string] $NtUserDat,
    [Parameter(ParameterSetName = 'AllUsers')][switch] $AllUsers,
    [switch] $AsCsv
)

# LOLBins / interpreters an attacker would hide behind a Start Menu shortcut.
$script:Lolbins = @(
    'powershell','pwsh','cmd','mshta','rundll32','regsvr32','wscript','cscript',
    'certutil','bitsadmin','curl','msiexec','installutil','msbuild','regasm','regsvcs',
    'forfiles','wmic','conhost','scriptrunner','hh','ieexec','presentationhost','odbcconf'
)
# Argument patterns worth a closer look.
$script:SuspiciousArgs = @(
    '(?i)\b-enc(odedcommand)?\b','(?i)frombase64','(?i)\biex\b','(?i)invoke-expression',
    '(?i)downloadstring','(?i)downloadfile','(?i)\bhttps?://','(?i)\\\\[^\\]','(?i)-nop(rofile)?\b',
    '(?i)-w(indowstyle)?\s+hidden','(?i)-ep\s+bypass','(?i)bypass','(?i)start-bitstransfer',
    '(?i)new-object\s+net','(?i)\.vbs\b','(?i)\.js\b','(?i)certutil.*-decode'
)

Add-Type -Namespace DFIR -Name RegTime -MemberDefinition @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
public static extern int RegQueryInfoKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle hKey, System.Text.StringBuilder c, System.IntPtr cl,
  System.IntPtr r, System.IntPtr sk, System.IntPtr msk, System.IntPtr mc, System.IntPtr v, System.IntPtr mvn, System.IntPtr mvl, System.IntPtr sd, out long ft);
'@ -ErrorAction SilentlyContinue

function Get-KeyLastWriteUtc {
    param($RegKey)
    try {
        $ft = 0L
        [void][DFIR.RegTime]::RegQueryInfoKey($RegKey.Handle, $null, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero,
            [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$ft)
        [DateTime]::FromFileTimeUtc($ft)
    } catch { $null }
}

function Read-ShcKey {
    param([string]$Path, [string]$UserSid = '')
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $k) { return }
    $lastWrite = Get-KeyLastWriteUtc -RegKey $k
    foreach ($name in ($k.Property | Sort-Object { [int]$_ })) {
        $v = $k.GetValue($name)
        if ($v -isnot [string[]]) { continue }
        $lnk = $v[0]; $target = if ($v.Count -gt 1) { $v[1] } else { '' }; $argStr = if ($v.Count -gt 2) { $v[2] } else { '' }
        $targetLeaf = try { [IO.Path]::GetFileNameWithoutExtension($target).ToLower() } catch { '' }
        $isLolbin = $script:Lolbins -contains $targetLeaf
        $hits = @($script:SuspiciousArgs | Where-Object { $argStr -match $_ })
        $score = [int]$isLolbin + $hits.Count
        [pscustomobject]@{
            UserSid          = $UserSid
            Index            = [int]$name
            Lnk              = $lnk
            LnkExists        = (Test-Path -LiteralPath $lnk)
            Target           = $target
            TargetLeaf       = $targetLeaf
            Arguments        = $argStr
            IsLolbin         = $isLolbin
            SuspiciousArgHits= ($hits -join '; ')
            SuspiciousScore  = $score
            KeyLastWriteUtc  = if ($lastWrite) { $lastWrite.ToString('o') } else { '' }
        }
    }
}

$results = switch ($PSCmdlet.ParameterSetName) {
    'Offline' {
        if (-not (Test-Path -LiteralPath $NtUserDat)) { throw "NTUSER.DAT not found: $NtUserDat" }
        $tmp = 'DFIR_SHC_' + [Guid]::NewGuid().ToString('N')
        & reg.exe load "HKU\$tmp" "$NtUserDat" | Out-Null
        try {
            Read-ShcKey -Path "Registry::HKEY_USERS\$tmp\Software\Microsoft\Windows\CurrentVersion\UFH\SHC" -UserSid "(offline:$([IO.Path]::GetFileName($NtUserDat)))"
        } finally {
            [gc]::Collect(); [gc]::WaitForPendingFinalizers()
            & reg.exe unload "HKU\$tmp" | Out-Null
        }
    }
    'AllUsers' {
        Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^S-1-5-21-' -and $_.PSChildName -notmatch '_Classes$' } |
            ForEach-Object {
                Read-ShcKey -Path "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\UFH\SHC" -UserSid $_.PSChildName
            }
    }
    default { Read-ShcKey -Path $KeyPath -UserSid '(HKCU)' }
}

if ($AsCsv) { $results | ConvertTo-Csv -NoTypeInformation } else { $results }
