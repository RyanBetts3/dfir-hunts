# The UFH\SHC key: a persistent record of Start Menu shortcuts and their command lines

*Windows 11 forensic artifact — tested on 26H2 (build 26300). Draft for review.*

## TL;DR

`HKCU\Software\Microsoft\Windows\CurrentVersion\UFH\SHC` holds a per-user list of
shortcuts that have been placed in the user's Start Menu. For each one it stores the
**full .lnk path, the target, and the command-line arguments**. Explorer writes the
entry as soon as the shortcut lands on disk, and the entry **survives deletion of the
.lnk and survives a reboot**. That makes it a useful place to recover the command line
of a Start Menu shortcut that an operator dropped and then removed.

Two things to be clear about up front, because they bound what the artifact proves:

- It records **placement**, not execution. The entry appears whether or not the
  shortcut was ever double-clicked. Execution has to come from other evidence
  (Prefetch, process telemetry).
- Shortcuts dropped in the **Startup** folder are *not* recorded (see below), so this
  is not a complete autostart inventory.

## Where it lives and what it stores

Key: `HKCU\Software\Microsoft\Windows\CurrentVersion\UFH\SHC`
(in `NTUSER.DAT`: `Software\Microsoft\Windows\CurrentVersion\UFH\SHC`)

Each value is named with an integer (`0`, `1`, `2`, …) and is a `REG_MULTI_SZ` of
three strings:

| Position | Meaning |
|---|---|
| `[0]` | full path to the `.lnk` |
| `[1]` | target path |
| `[2]` | arguments (empty if none) |

Example value:

```
2  REG_MULTI_SZ
   C:\Users\research\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\DFIR SHC Test2.lnk
   C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
   -NoProfile -Command "Write-Output dfir-modified"
```

There is **no per-value timestamp**. The only clock is the key's `LastWriteTime`, which
reflects the most recent add/remove.

## How it is written

The writer is `Explorer.EXE`. On the test VM, Sysmon event ID 13 (registry value set)
showed `Explorer.EXE` writing the next-numbered value about 2.6 seconds after a `.lnk`
was created under the Start Menu (event ID 11, file create). This reproduced on every
shortcut created.

Because the writer is Explorer, the Sysmon write event is not useful for recovering the
*content*: for a `REG_MULTI_SZ` the event's `Details` field is just `Binary Data`.

## What I tested, and what it does

All of the following were reproduced on the test VM.

**Creation and argument capture.** Creating a `.lnk` anywhere under
`…\Start Menu\Programs\` (including subfolders) adds a value with the target and full
arguments. Verified with multiple shortcuts carrying `cmd`, `powershell` and `notepad`
targets.

**Survives deletion of the .lnk.** After deleting the shortcut, its SHC value remains.
In the current test hive, value `0` still describes a shortcut (`notepad` →
`dummy_shc.txt`) whose `.lnk` no longer exists on disk. This is the core IR value: the
command line outlives the file.

**Keeps a history of changes.** Modifying a shortcut's arguments in place adds a **new**
value; the old value (with the old arguments) stays. Renaming the `.lnk` likewise adds a
new value and keeps the old one. So the key accumulates a small history of argument and
name changes.

**Startup folder is excluded.** A `.lnk` placed in
`…\Start Menu\Programs\Startup\` is **not** recorded, even though `Startup` is a
subfolder of `Programs` and ordinary subfolders *are* recorded. Re-verified with a paired
test: a control shortcut in `Programs\` was written to SHC while a shortcut created in
`Programs\Startup\` at the same time (both confirmed present on disk) was not. Treat SHC
as a Start-Menu-placement record, not an autostart inventory.

**`.url` files are excluded.** Only `.lnk` shortcuts are recorded.

**Overwrite quirk after a shell restart.** The first new entry written after Explorer
(re)starts overwrites the highest-numbered existing value instead of appending; later
entries append normally. Reproduced three times (two Explorer restarts and one
reboot/logon). The practical consequence: the newest entry from before a restart can be
lost once another shortcut is added, so treat the value numbers as approximate order,
not a complete append-only log.

**Survives reboot/logon.** Entries created before a reboot were intact after the next
logon.

## Open questions (stated plainly)

- **Clearing / expiry.** On the test VM the key was empty on one date despite entries
  having existed a week earlier, and reboot/logon does not clear it. The leading
  hypothesis is age-based expiry (on the order of a week, like the Start Menu's
  "Recently added" list), but the clearing event has **not** been observed directly.
  This is being re-tested on a fixed future date; until then, do not assume indefinite
  retention.
- **Single build.** All results are from one Windows 11 26H2 build. Behaviour on other
  builds is untested.
- **All-users Start Menu.** Whether a shortcut in the machine-wide Start Menu
  (`C:\ProgramData\…`) produces a per-user SHC entry was not tested here.

## Hunting it

This repo ships three ways to work the artifact; all are read-only triage:

- **`Get-ShcEntries.ps1`** — live response. Parses the current user, all loaded user
  hives (`-AllUsers`), or an offline `NTUSER.DAT` (`-NtUserDat`). It resolves whether
  each `.lnk` still exists, flags LOLBin targets (powershell, cmd, mshta, rundll32,
  regsvr32, wscript/cscript, certutil, bitsadmin, …) and flags suspicious argument
  patterns (encoded commands, `IEX`, `DownloadString`, URLs, hidden windows, …).
- **Velociraptor artifact** (`Custom.Windows.Registry.UFHSHC`) — parses the `REG_MULTI_SZ`
  content across every user's hive, live or from a mounted image, with the same LOLBin /
  suspicious-argument enrichment. Velociraptor reads the value content directly, so this
  is the best option for recovering targets and arguments at scale.
- **Offline** — any registry parser (Registry Explorer, RECmd) will show the
  `REG_MULTI_SZ` values from a dead `NTUSER.DAT`.

The hunting idea is not "SHC changed" (Explorer changes it constantly and legitimately).
It is: **read the SHC contents and look for Start Menu shortcuts that point at a LOLBin or
carry suspicious arguments — especially ones whose `.lnk` is already gone.**

## Detection

Real-time EDR detection is limited by the fact that the value content is a
`REG_MULTI_SZ` that neither Sysmon event 13 nor (reliably) Defender's
`DeviceRegistryEvents` exposes. Two things are still worth alerting on:

- **A non-Explorer process writing `UFH\SHC`** — Explorer is the only normal writer, so
  another process touching this key suggests forged shortcut history or tampering /
  removal of entries. A Sigma rule (`shc_nonexplorer_write.sigma.yml`) and a KQL query
  cover this.
- **Scoping** — use registry-write telemetry to find which hosts/users have SHC activity,
  then collect those hosts and run the content parser.

## MITRE ATT&CK

- **T1547.009** — Boot or Logon Autostart Execution: Shortcut Modification (partial; note
  the Startup exclusion).
- **T1204.002** — User Execution: Malicious File (shortcuts).
- **T1070.004** — Indicator Removal: File Deletion (SHC can expose deleted shortcuts).
- **T1218 / T1059.001** — captures LOLBin and PowerShell arguments carried in shortcuts.

## Prior art and honesty note

Forum threads (Forensic Focus, "SHC entries from user hives") note that entries appear
when apps add Start Menu shortcuts, but do not establish the writer, the argument
capture, retention after deletion, the Startup exclusion, or the restart overwrite
behaviour. I did not find a formal write-up of those specifics. That is an assessment
from searching, not proof of novelty — if you know of prior documentation, please open
an issue so it can be credited.

Everything above is from direct observation on one lab VM except where marked as an
open question or an inference.
