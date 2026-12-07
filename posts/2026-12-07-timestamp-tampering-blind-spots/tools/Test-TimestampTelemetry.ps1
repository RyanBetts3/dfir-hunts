# Timestamp-tampering telemetry matrix harness. RUN ELEVATED.
# Benign: touches only dummy files under $env:TEMP\ts-matrix-test (deleted and recreated each run), plus a temporary
# ETW logging session (Microsoft-Windows-Kernel-File) that is stopped at the end.
# For each method it records the UTC window so Sysmon/ETW/USN/$SI-$FN can be matched later.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $Out | Out-Null
Start-Transcript -Path (Join-Path $Out 'harness_transcript.log') -Append | Out-Null

$dir  = Join-Path $env:TEMP 'ts-matrix-test'
if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }   # only ever our own test folder
New-Item -ItemType Directory -Force "$dir\rc_src","$dir\rc_dst","$dir\sub" | Out-Null

Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class NtT {
  [StructLayout(LayoutKind.Sequential)] public struct IO_STATUS_BLOCK { public IntPtr Status; public IntPtr Information; }
  [StructLayout(LayoutKind.Sequential)] public struct FILE_BASIC_INFORMATION {
    public long CreationTime; public long LastAccessTime; public long LastWriteTime; public long ChangeTime; public uint FileAttributes; }
  [DllImport("ntdll.dll")] public static extern int NtSetInformationFile(IntPtr h, out IO_STATUS_BLOCK io, ref FILE_BASIC_INFORMATION info, uint len, int cls);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetFileTime(IntPtr h, IntPtr c, IntPtr a, ref long w);
}
'@

$old = [datetime]'2019-01-01T00:00:00Z'
$log = New-Object System.Collections.ArrayList

function New-Target([string]$name) { $f = Join-Path $dir $name; 'dummy content' | Set-Content $f; Start-Sleep -Milliseconds 400; $f }
function Open-W([string]$f) { [IO.File]::Open($f,'Open','Write','ReadWrite') }
function NtBasic([string]$f,[long]$c,[long]$a,[long]$w,[long]$ch) {
  $fs = Open-W $f
  try {
    $i = New-Object NtT+FILE_BASIC_INFORMATION; $i.CreationTime=$c; $i.LastAccessTime=$a; $i.LastWriteTime=$w; $i.ChangeTime=$ch; $i.FileAttributes=0
    $io = New-Object NtT+IO_STATUS_BLOCK
    $len = [Runtime.InteropServices.Marshal]::SizeOf([type]'NtT+FILE_BASIC_INFORMATION')
    $st = [NtT]::NtSetInformationFile($fs.SafeFileHandle.DangerousGetHandle(), [ref]$io, [ref]$i, [uint32]$len, 4)
    "NtSetInformationFile status=0x{0:X8}" -f $st
  } finally { $fs.Dispose() }
}
function Run-Method([string]$id,[string]$desc,[string]$file,[scriptblock]$act) {
  $s = (Get-Date).ToUniversalTime()
  & $act | Out-String | Add-Content (Join-Path $Out "method_$id.out.txt")
  Start-Sleep -Milliseconds 1500
  $e = (Get-Date).ToUniversalTime()
  fsutil file layout "$file" | Set-Content (Join-Path $Out "layout_$id.txt")
  [void]$log.Add([pscustomobject]@{ Id=$id; Description=$desc; File=$file; StartUtc=$s.ToString('o'); EndUtc=$e.ToString('o') })
}

# --- setup (outside measured windows): old-dated sources for copy methods ---
'src-content' | Set-Content "$dir\rc_src\rc_src_file.txt"
$si = Get-Item "$dir\rc_src\rc_src_file.txt"; $si.CreationTimeUtc=$old; $si.LastWriteTimeUtc=$old; $si.LastAccessTimeUtc=$old
'src-content2' | Set-Content "$dir\cmdcopy_src.txt"
$si = Get-Item "$dir\cmdcopy_src.txt"; $si.CreationTimeUtc=$old; $si.LastWriteTimeUtc=$old; $si.LastAccessTimeUtc=$old

# --- start ETW + note USN position ---
$etl = Join-Path $Out 'kernelfile.etl'
logman stop tsm_kf -ets 2>$null | Out-Null
logman create trace tsm_kf -p '{EDD08927-9CC4-4E65-B970-C2560FB5C289}' 0xffffffffffffffff 0xff -o $etl -ets | Out-Null
$q = (fsutil usn queryjournal C:) -join "`n"
$next = ([regex]::Match($q,'Next Usn\s*:\s*(0x[0-9a-fA-F]+)')).Groups[1].Value
"USN next before run: $next" | Set-Content (Join-Path $Out 'usn_start.txt')
$runStart = (Get-Date).ToUniversalTime().ToString('o'); Start-Sleep 2

try {
  $f = New-Target 'm01_dotnet_creation.txt';   Run-Method 'M01' '.NET CreationTimeUtc only'           $f { $i=Get-Item $f; $i.CreationTimeUtc=$old }
  $f = New-Target 'm02_dotnet_lastwrite.txt';  Run-Method 'M02' '.NET LastWriteTimeUtc only'          $f { $i=Get-Item $f; $i.LastWriteTimeUtc=$old }
  $f = New-Target 'm03_dotnet_lastaccess.txt'; Run-Method 'M03' '.NET LastAccessTimeUtc only'         $f { $i=Get-Item $f; $i.LastAccessTimeUtc=$old }
  $f = New-Target 'm04_dotnet_all3.txt';       Run-Method 'M04' '.NET creation+write+access'          $f { $i=Get-Item $f; $i.CreationTimeUtc=$old; $i.LastWriteTimeUtc=$old; $i.LastAccessTimeUtc=$old }
  $f = New-Target 'm05_setfiletime_write.txt'; Run-Method 'M05' 'kernel32 SetFileTime, LastWrite only' $f { $fs=Open-W $f; try { [long]$w=$old.ToFileTimeUtc(); [void][NtT]::SetFileTime($fs.SafeFileHandle.DangerousGetHandle(),[IntPtr]::Zero,[IntPtr]::Zero,[ref]$w); 'SetFileTime done' } finally { $fs.Dispose() } }
  $f = New-Target 'm06_ntset_write.txt';       Run-Method 'M06' 'NtSetInformationFile FileBasicInformation, LastWrite only' $f { NtBasic $f 0 0 $old.ToFileTimeUtc() 0 }
  $f = New-Target 'm07_ntset_changetime.txt';  Run-Method 'M07' 'NtSetInformationFile FileBasicInformation, ChangeTime only' $f { NtBasic $f 0 0 0 $old.ToFileTimeUtc() }
  $f = "$dir\rc_dst\rc_src_file.txt";          Run-Method 'M08' 'robocopy /COPY:DAT from old-dated source' $f { robocopy "$dir\rc_src" "$dir\rc_dst" rc_src_file.txt /COPY:DAT /NJH /NJS /NP /NFL /NDL }
  $f = "$dir\cmdcopy_dst.txt";                 Run-Method 'M09' 'cmd copy from old-dated source'      $f { cmd /c copy /Y "$dir\cmdcopy_src.txt" "$f" }
  $f = New-Target 'm10_double_stomp.txt';      Run-Method 'M10' 'stomp all 3 (.NET) then move to subdir and back (SI->FN refresh trick)' $f {
      $i=Get-Item $f; $i.CreationTimeUtc=$old; $i.LastWriteTimeUtc=$old; $i.LastAccessTimeUtc=$old
      fsutil file layout "$f" | Set-Content (Join-Path $Out 'layout_M10_before_rename.txt')
      Move-Item $f "$dir\sub\m10_double_stomp.txt"; Move-Item "$dir\sub\m10_double_stomp.txt" $f }
  $f = New-Target 'c1_content_write.txt';      Run-Method 'C1'  'CONTROL: normal content write'       $f { Add-Content $f 'more data' }
  $f = New-Target 'c2_rename_src.txt';         $f2 = "$dir\c2_rename_dst.txt"; Run-Method 'C2' 'CONTROL: plain rename' $f2 { Rename-Item $f 'c2_rename_dst.txt' }
}
finally {
  $runEnd = (Get-Date).ToUniversalTime().ToString('o')
  logman stop tsm_kf -ets | Out-Null
  # USN dump (filter to our test dir files)
  $usn = fsutil usn readjournal C: startusn=$next csv 2>&1
  $usn | Select-String -Pattern 'm0[0-9]_|m10_|c[12]_|rc_src_file|cmdcopy' -SimpleMatch:$false | Set-Content (Join-Path $Out 'usn_filtered.csv')
  ($usn | Select-Object -First 1) | Set-Content (Join-Path $Out 'usn_header.txt')
  $log | ConvertTo-Json -Depth 3 | Set-Content (Join-Path $Out 'methods.json')
  @{ RunStartUtc=$runStart; RunEndUtc=$runEnd; Dir=$dir } | ConvertTo-Json | Set-Content (Join-Path $Out 'run.json')
  Stop-Transcript | Out-Null
}


