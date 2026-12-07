<#
.SYNOPSIS
    Find processes that changed file timestamps, using the kernel file ETW provider.

    Why: Sysmon event 2 only fires when a file's CREATION time changes. A stomp that
    only touches LastWrite/LastAccess/ChangeTime (SetFileTime, .NET, NtSetInformationFile)
    never produces it. The Microsoft-Windows-Kernel-File provider logs every
    SetInformation call (event 17) with InfoClass 4 = FileBasicInformation (the call that
    carries timestamps and attributes), whichever field is changed, with the process ID.

    It does NOT tell you which field or what value, and it also fires for attribute
    changes (hidden/read-only/archive), so treat hits as "look at this process and file",
    not as proof of tampering.

.PARAMETER Capture
    Start an ETW session for -Seconds, then stop it and analyse. Needs an elevated shell.

.PARAMETER EtlPath
    Analyse an existing .etl captured with this provider (or the one -Capture just made).

.PARAMETER PathLike
    Only report files whose path matches this -like pattern (default: everything).
    NOTE: the provider reports DEVICE paths (\Device\HarddiskVolume3\Users\...), not
    drive letters, so write patterns like '*\Users\*' or '*\Temp\*', not 'C:\Users\*'.

.PARAMETER IncludeSystem
    Include System (PID 4) activity. Off by default: PID 4 emits cache-manager and SMB
    noise that drowns out real callers.

.EXAMPLE
    # Elevated: watch for 60 s, then show who touched timestamps under \Users
    .\Get-TimestampChangeEvents.ps1 -Capture -Seconds 60 -PathLike '*\Users\*'
.EXAMPLE
    .\Get-TimestampChangeEvents.ps1 -EtlPath .\kernelfile.etl -PathLike '*\Temp\*'

.NOTES
    Read-only apart from the temporary ETW session (named dfir_tsm). Tested on Windows 11
    26H2. A busy machine produces a large trace quickly: keep -Seconds short.
#>
[CmdletBinding()]
param(
    [switch]$Capture,
    [int]$Seconds = 30,
    [string]$EtlPath,
    [string]$PathLike = '*',
    [switch]$IncludeSystem
)

$provider = '{EDD08927-9CC4-4E65-B970-C2560FB5C289}'   # Microsoft-Windows-Kernel-File

if ($Capture) {
    $id = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
    if (-not $id) { throw 'Run elevated to capture an ETW session.' }
    if (-not $EtlPath) { $EtlPath = Join-Path $env:TEMP ("kernelfile_{0}.etl" -f (Get-Date -Format 'yyyyMMdd_HHmmss')) }
    logman stop dfir_tsm -ets 2>$null | Out-Null
    logman create trace dfir_tsm -p $provider 0xffffffffffffffff 0xff -o $EtlPath -ets | Out-Null
    Write-Host "Capturing for $Seconds s -> $EtlPath"
    Start-Sleep -Seconds $Seconds
    logman stop dfir_tsm -ets | Out-Null
}
if (-not $EtlPath -or -not (Test-Path $EtlPath)) { throw 'Provide -EtlPath (or use -Capture).' }

$classNames = @{ 4 = 'FileBasicInformation' }
$names = @{}                      # FileObject -> name, in event order (pointers get reused)
$hits  = New-Object System.Collections.ArrayList

# Events must be read oldest-first so a Create (12) is seen before the SetInformation (17) on it.
Get-WinEvent -FilterHashtable @{ Path = $EtlPath; Id = 12, 17 } -Oldest -ErrorAction SilentlyContinue | ForEach-Object {
    $x = [xml]$_.ToXml(); $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    if ($_.Id -eq 12) { $names[$d['FileObject']] = $d['FileName']; return }
    if ([int]$d['InfoClass'] -ne 4) { return }
    if (-not $IncludeSystem -and $_.ProcessId -eq 4) { return }
    $file = $names[$d['FileObject']]
    if ($file -and $file -like $PathLike) {
        [void]$hits.Add([pscustomobject]@{
            TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
            Pid     = $_.ProcessId
            File    = $file
            Call    = 'SetInformation / FileBasicInformation'
        })
    }
}
$hits | Group-Object Pid, File | ForEach-Object {
    [pscustomobject]@{ Pid = $_.Group[0].Pid; File = $_.Group[0].File; Calls = $_.Count; FirstUtc = $_.Group[0].TimeUtc }
} | Sort-Object FirstUtc
