# ufh-shc — Start Menu shortcut command-line records

`HKCU\Software\Microsoft\Windows\CurrentVersion\UFH\SHC` is a per-user list of shortcuts
placed in the Start Menu. For each one Explorer records the **`.lnk` path, the target,
and the arguments**, as a `REG_MULTI_SZ` of `[lnk, target, args]`. The entry is written
when the shortcut lands on disk and **survives deletion of the `.lnk` and a reboot**, so
it can recover the command line of a Start Menu shortcut that was dropped and removed.

Records **placement, not execution.** Corroborate execution elsewhere (Prefetch, process
telemetry). Shortcuts in the **Startup** subfolder and `.url` files are **not** recorded.

Full write-up: [`../../articles/ufh-shc-start-menu-shortcut-trace.md`](../../articles/ufh-shc-start-menu-shortcut-trace.md).

## Files

| File | Use |
|---|---|
| `Get-ShcEntries.ps1` | Live / all-users / offline parser with LOLBin + suspicious-arg flagging |
| `Custom.Windows.Registry.UFHSHC.yaml` | Velociraptor artifact (reads value content across hives) |
| `shc_nonexplorer_write.sigma.yml` | Sigma: alert when a non-Explorer process writes SHC (tamper/forge) |
| `shc_hunt.kql` | Defender advanced-hunting queries (tamper + scoping) |

## Quick start

```powershell
# Current user, flag anything interesting
.\Get-ShcEntries.ps1 | Where-Object SuspiciousScore -gt 0 | Format-Table Index,LnkExists,Target,Arguments

# Every loaded user hive on a live host
.\Get-ShcEntries.ps1 -AllUsers

# An offline hive from an image
.\Get-ShcEntries.ps1 -NtUserDat D:\Users\jsmith\NTUSER.DAT -AsCsv | Set-Content jsmith_shc.csv
```

Velociraptor:

```
velociraptor artifacts collect Custom.Windows.Registry.UFHSHC --args SuspiciousOnly=Y
```

## Output fields

`UserSid, Index, Lnk, LnkExists, Target, TargetLeaf, Arguments, IsLolbin,
SuspiciousArgHits, SuspiciousScore, KeyLastWriteUtc`

`LnkExists = False` with a LOLBin target and non-trivial arguments is the combination
worth a close look: a Start Menu shortcut that launched a LOLBin and has since been
removed from disk, but whose command line is still recorded here.

## Validation status

- `Get-ShcEntries.ps1` — **run and verified** on the lab VM (Win11 26H2): correctly parses
  live entries, resolves `LnkExists`, and flags LOLBin targets.
- Sigma / KQL / Velociraptor — authored from the observed behaviour for portability, but
  **not executed** in the lab (no Velociraptor server / EDR present). Validate them in
  your own tooling before relying on them. Field names follow current Sysmon,
  Defender `DeviceRegistryEvents`, and Velociraptor `read_reg_key` conventions.

## Caveats

- **No per-value timestamp.** Only the key's `LastWriteTime` (most recent add/remove).
- **Order is approximate.** After an Explorer restart the first new entry overwrites the
  highest-numbered value; treat indices as rough order, not an append-only log.
- **Retention is not fully characterized.** Entries survive reboot but appear to clear
  after roughly a week on the tested build; this is still being confirmed. Don't assume
  indefinite retention.
- **One build** (Win11 26H2, build 26300). Verify on your targets.
- **No real-time content detection.** The `REG_MULTI_SZ` value is not exposed by Sysmon
  event 13 (`Binary Data`) or reliably by Defender telemetry; recover content with the
  parser/Velociraptor, and use the Sigma/KQL for tamper detection and scoping.
