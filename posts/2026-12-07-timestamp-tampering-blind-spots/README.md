# Sysmon event 2 only sees one kind of timestomp

*7 December 2026 · Windows 11 26H2 (build 26300) · detection engineering*

If you do detection work on Windows, you've probably leaned on Sysmon event ID 2 ("File
creation time changed") to catch timestomping. Elastic's rules are built around it, and
the event is handy because it logs both the old and the new creation time.

While poking at this I noticed something that bugged me: I backdated a file's
*last write* time, and event 2 never fired. So I did what I always do and tried to
break it properly. I picked ten ways of changing a file's timestamps, ran each one on a
dummy file, and wrote down which log sources noticed.

Short version: Sysmon event 2 caught **4 of the 10**. A kernel ETW event and the USN
journal caught all of them. Details, caveats and a script below.

## What's already known (so I'm not overclaiming)

Before running anything I searched for prior work. Using event 2 for timestomping,
comparing `$STANDARD_INFORMATION` against `$FILE_NAME`, and using USN `BASIC_INFO_CHANGE`
as corroboration are all well covered already. What I **didn't** find was a side-by-side of
*which way of changing a timestamp shows up in which log source*, or anything on last-write
and last-access changes being invisible to event 2. That table is what this post is. It's a
coverage map, not a new artifact.

## The setup

Everything ran in an isolated Windows 11 VM on dummy files, with Sysmon (log everything
config) running. For each method I recorded four things:

- **Sysmon event 2**
- **Kernel-File ETW, event 17** (`SetInformation`). I'd never used this one for
  timestamps. The event has an `InfoClass` field, and class 4 is `FileBasicInformation`,
  which is the call that carries timestamps.
- **USN journal** reason flags (`BASIC_INFO_CHANGE`)
- **The file's `$STANDARD_INFORMATION` times** afterwards, including Change Time

Then I ran the whole thing a second time to check it reproduced. It did, method for
method.

## The results

| Method | Sysmon 2 | Kernel-File 17 | USN | Change Time gives it away? |
|---|---|---|---|---|
| .NET, creation time only | **yes** | yes | yes | yes |
| .NET, last write only | no | yes | yes | yes |
| .NET, last access only | no | yes | yes | yes |
| .NET, all three | **yes** | yes (3 calls) | yes | yes |
| `SetFileTime`, last write only | no | yes | yes | yes |
| `NtSetInformationFile`, last write only | no | yes | yes | yes |
| `NtSetInformationFile`, **Change Time** only | no | yes | yes | **no** (see below) |
| `robocopy /COPY:DAT` from an old file | **yes** (as Robocopy.exe) | yes | yes | carried from source |
| `cmd copy` from an old file | no | yes | yes | carried from source |
| Stomp all three, then move and back | **yes** | yes | yes | not conclusive |
| *Control: ordinary content write* | no | no | no | n/a |
| *Control: plain rename* | no | no | no | n/a |

Same results in both runs.

## What I take from it

**Event 2 is a creation-time detector, not a timestomp detector.** It fired whenever the
creation time changed and never when only last write, last access or change time did.
That matters, because "make the file look old" often just means backdating last write.

**The kernel file ETW event sees all of it.** Event 17 with `InfoClass` 4 fired for every
method, whichever field was touched, and it carries the process ID. It stayed quiet on a
normal content write and a normal rename. If you can consume ETW, that's the signal that
doesn't have the blind spot.

It has its own limits though:

- It tells you *that* a process changed basic file info on a file, not *which* field or
  *what value*.
- From what I read (not something I tested), the same call also fires for attribute
  changes like read-only or hidden, so treat a hit as "look at this process and file".
- It's noisy if you don't filter. In a 27 second trace there were 129 of these across the
  whole machine, 62 of them from the System process. Excluding System helped a lot.
- The path comes back as a device path (`\Device\HarddiskVolume3\...`), not `C:\...`.

**USN `BASIC_INFO_CHANGE` also caught everything**, but it has no process and no field. It
tells you something happened to the file, which is good for confirming after the fact.

**Change Time is a weaker tell than I expected.** Normally the file's Change Time is the
thing that gives a stomp away: you backdate last write, but Change Time says "now".
That held for most methods. Two things break it:

1. `NtSetInformationFile` accepted a backdated Change Time (2019) and the file kept it.
   So you can leave a file whose Change Time is earlier than its own creation time.
2. Both copy tools carried the **source file's Change Time** onto the new file. The
   copies were made around 06:08:23 and still showed a Change Time of 06:08:05, which was
   when I'd stomped the source. So a Change Time older than the file's creation isn't proof
   of malice on its own, because plain copying produces it too.

**Event 2 has a noise problem on top of the blind spot.** In my window it also fired for
Claude's own temp files and for PowerShell's temp files. And `robocopy` triggered it
legitimately, because it sets the new copy's creation time to match the source. Filter by
process and path before alerting on it.

## What I'd do about it

- Keep event 2, but don't treat silence as "no timestomping".
- If you can collect ETW, watch Kernel-File event 17 class 4, exclude System, and scope it
  to paths you care about (user profiles, temp, startup locations). The script below does
  this.
- Use USN as the backstop when you're investigating a specific file.
- Don't lean on a single Change Time check; both the NT API and ordinary copies can
  distort it.

## What I didn't test

- **`$FILE_NAME` timestamps.** The classic way to catch stomping is comparing `$SI` with
  `$FN`. The tool I used (`fsutil file layout`) only showed `$SI`, so I can't say what
  my "stomp then move and back" case did to `$FN`. That needs a raw MFT parser.
- **Other builds.** One Windows 11 26H2 build.
- **Other tools.** I tried APIs and copy utilities, not specific third-party timestomp
  tools. Their behaviour will come down to which API they call, but I haven't run them.
- **EDR sensors.** I only looked at Sysmon, ETW and USN. Your EDR may see more.

## Try it

Both scripts are in [`tools/`](tools/). Run them in a lab, not on something that matters.

- [`Get-TimestampChangeEvents.ps1`](tools/Get-TimestampChangeEvents.ps1) captures (or
  reads) a Kernel-File trace and lists processes that made basic-info changes to files
  matching a path pattern. Elevated shell needed to capture. I tested it against the
  traces from both runs.
- [`Test-TimestampTelemetry.ps1`](tools/Test-TimestampTelemetry.ps1) is the harness I used
  to produce the table: it runs the methods on dummy files in `%TEMP%` and collects the
  ETW trace, the USN records and each file's times. Elevated shell needed.

## ATT&CK

T1070.006 (Indicator Removal: Timestomp).

## How I did this

Everything above is direct observation in an isolated VM with dummy files, run twice. The
experiments and write-up were done with help from Claude, an AI assistant. Anything I
only read about, rather than tested, is marked as such.
