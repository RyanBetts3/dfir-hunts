# Windows remembers the shortcuts you delete

*7 December 2026 · Windows 11 26H2 (build 26300) · registry forensics*

I was poking around a fresh Windows 11 VM, watching what the OS writes to disk when
I do small, boring things. One of them stood out: drop a shortcut into the Start Menu
and, a couple of seconds later, a registry key I'd never paid attention to quietly
gains a new value. It contains the shortcut's path, its target, **and the full command
line it would run**. Then I deleted the shortcut. The registry entry stayed.

This post is about that key, what it does, what I could and couldn't prove about it,
and a few scripts if you want to look at your own machine.

## The key

```
HKCU\Software\Microsoft\Windows\CurrentVersion\UFH\SHC
```

(in `NTUSER.DAT`: `Software\Microsoft\Windows\CurrentVersion\UFH\SHC`)

Each value is named with a number (`0`, `1`, `2`, ...) and holds a `REG_MULTI_SZ` with
three strings:

| Position | What it is |
|---|---|
| `[0]` | full path of the `.lnk` |
| `[1]` | target path |
| `[2]` | arguments (empty if none) |

Here's a real one from my VM:

```
2  REG_MULTI_SZ
   C:\Users\research\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\DFIR SHC Test2.lnk
   C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
   -NoProfile -Command "Write-Output dfir-modified"
```

There's no timestamp on individual values. The only clock is the key's own
last-write time, which moves whenever an entry is added or removed.

## Who writes it

`Explorer.EXE`. I watched it with Sysmon: about 2.6 seconds after a `.lnk` was created
under the user's Start Menu, Explorer wrote the next-numbered value (event ID 13 right
after the file-create, event ID 11). It did this for every shortcut I made.

A small annoyance for anyone hoping to detect this live: for a `REG_MULTI_SZ`, the
Sysmon event just says `Binary Data`. You see *that* a value was written, not *what's in
it*.

## What I tried

I ran each of these more than once on the same VM.

**Make a shortcut, any shortcut.** Anything under `...\Start Menu\Programs\`, subfolders
included, gets recorded with its arguments. I tried `cmd`, `powershell` and `notepad`
targets.

**Delete the shortcut.** The value stays. Right now my hive still has an entry for a
`notepad` shortcut whose `.lnk` doesn't exist anymore. That's the interesting bit: the
command line outlives the file.

**Edit the shortcut.** Change a shortcut's arguments in place and you get a *new* value;
the old one, with the old arguments, stays. Rename the `.lnk` and the same thing
happens. So the key slowly builds a little history of what a shortcut used to do.

**Reboot.** Entries made before a reboot were still there after logging back in.

**Put the shortcut in `Startup`.** Not recorded. I ran this as a paired test: one
shortcut in `Programs\`, one in `Programs\Startup\`, created at the same moment, both
confirmed present on disk. Only the first one showed up. `Startup` is a subfolder of
`Programs` and other subfolders *are* recorded, so it's being special-cased. This
matters, because it means the key is **not** an inventory of autostart shortcuts.

**Use a `.url` file instead of a `.lnk`.** Not recorded either.

**Restart Explorer.** This one's a quirk. After the shell (re)starts, the first new entry
overwrites the highest-numbered existing value instead of being appended. Later ones
append normally. I saw it three times: two Explorer restarts and one real reboot and
logon. So the newest entry from before a restart can get clobbered. Treat the numbers
as rough order, not a perfect log.

## What it does *not* tell you

Worth saying plainly, because it's easy to over-read this.

- **It isn't proof of execution.** The entry appears when the shortcut is *placed*,
  whether or not anyone ever clicked it. For "did it run?" you still need Prefetch,
  process logs, and friends.
- **It isn't a persistence inventory.** Because `Startup` is excluded, a shortcut dropped
  there leaves no trace in this key.
- **It needs Explorer.** The writer is Explorer, so it's recorded as that user's shell
  sees the file land.

What it *is* good for: recovering the intended command line of a Start Menu shortcut
that someone dropped and then deleted. A shortcut pointing at `powershell -enc ...` or
`mshta https://...` that's gone from disk can still be sitting here.

## Things I haven't figured out

- **How long entries last.** In an earlier session on this same VM, the key held five
  entries; eleven days later it was empty, even though a reboot doesn't clear it. My
  working guess is some kind of age-based expiry, around a week, similar to the Start
  menu's "Recently added" list. But I haven't *seen* the clearing happen, so that's a
  hypothesis. I'm re-checking on a fixed date and will update this post with what I find.
- **Other builds.** Everything here is one Windows 11 26H2 build.
- **The machine-wide Start Menu** (`C:\ProgramData\...`). I didn't test whether a shortcut
  there leaves a per-user entry.

## Try it on your own machine

All of these only read; nothing is modified. They live in [`tools/`](tools/).

- [`Get-ShcEntries.ps1`](tools/Get-ShcEntries.ps1) reads the key for the current user,
  every loaded user hive (`-AllUsers`), or an offline `NTUSER.DAT` (`-NtUserDat`). It
  tells you whether each `.lnk` still exists, and flags targets like `powershell`, `cmd`,
  `mshta`, `rundll32` and suspicious-looking arguments. This is the one I actually ran
  and tested.
- [`Custom.Windows.Registry.UFHSHC.yaml`](tools/Custom.Windows.Registry.UFHSHC.yaml) is
  the same idea as a Velociraptor artifact, for reading the values across many hosts.
- [`shc_nonexplorer_write.sigma.yml`](tools/shc_nonexplorer_write.sigma.yml) and
  [`shc_hunt.kql`](tools/shc_hunt.kql) alert on anything *other than Explorer* writing
  to this key, which would suggest someone forging or scrubbing shortcut history.
- [`sample_output.csv`](tools/sample_output.csv) shows what the parser's output looks
  like.

A caveat on those last three: I wrote the Velociraptor, Sigma and KQL versions from what I
observed, but I don't have a Velociraptor server or an EDR in my lab, so I haven't run
them. Treat them as starting points and test them in your own environment.

The thing I'd look for: a shortcut that points at a LOLBin, carries odd arguments, and no
longer exists on disk.

## ATT&CK mapping, loosely

T1547.009 (Shortcut Modification, partially, given the `Startup` gap), T1204.002 (User
Execution: Malicious File), T1070.004 (File Deletion, since this exposes deleted
shortcuts), and T1218 / T1059.001 for the LOLBin and PowerShell arguments it captures.

## Has anyone written this up?

I looked. A couple of Forensic Focus forum threads
([example](https://www.forensicfocus.com/forums/general/shc-entries-from-user-hives/))
mention that entries show up when apps add Start Menu shortcuts, but I couldn't find
anything covering the writer, the captured arguments, persistence after deletion, the
`Startup` exclusion, or the restart overwrite. That's a statement about what my searches
found, not proof nobody has noticed. If you know of prior work, please open an issue and
I'll credit it.

## How I did this

Everything above comes from direct observation in an isolated Windows 11 VM with Sysmon
logging, using dummy files and benign shortcuts only. The experiments and write-up were
done with help from Claude, an AI assistant. Anything I couldn't reproduce or only
inferred is marked as such.
