# Clearing a Windows notification doesn't actually remove it

*7 December 2026 · Windows 11 26H2 (build 26300) · DFIR*

Windows keeps every toast notification in a little SQLite database:
`wpndatabase.db`, in `%LOCALAPPDATA%\Microsoft\Windows\Notifications\`. It's a known artifact,
tools already parse it for IR. What I wanted to know is what happens to the *content* once
someone clears a notification, or hits "Clear all" in Action Center. The database says it's
gone. The file disagrees.

## What's already known

Velociraptor has `Windows.Forensics.NotificationsDatabase`, and Dissect has a
`notifications.wpndatabase` parser. Both read the **live** rows with SQL: app, text, timestamps.
I couldn't find anyone checking what's left behind once a row is deleted. That's the gap this
fills: a behaviour, not a new artifact.

## What I found

Tested with disposable test toasts sent straight from PowerShell (no app install needed — the
built-in PowerShell AppId can send its own toasts), each with a unique marker string in the body,
reproduced twice.

**1. "Clear" is a real SQL delete, no soft-delete flag.** After removing a notification
(`ToastNotificationManager.History.Remove(...)`, same call the OS uses for a user clearing it),
the row is gone from *every* table in the database — I checked the whole schema, there's no
hidden "deleted" column quietly keeping it around.

**2. The bytes aren't gone.** A plain byte scan of the database file — no SQL, just looking for
the marker text — still found the full notification content: the toast text, its tag, its group,
sitting intact in the file after the row had vanished from every query.

**3. It can be in the main file or in the WAL.** `wpndatabase.db` runs in WAL journal mode, which
means there's a second file (`-wal`) holding not-yet-committed changes. Right after sending a
test toast, the new row only existed in `-wal` — the main `.db` hadn't caught up yet. After
removing it, the main `.db` had been checkpointed and the leftover bytes were sitting there
instead, at the exact same file offset both times I tested. Either way, the content was
somewhere recoverable in that folder.

**4. This means clearing notifications doesn't reliably destroy the evidence.** If you're
looking at what alerts or messages a user (or malware) generated and they've been "cleared,"
SQL-only parsing of this database will tell you nothing. A raw scan of `wpndatabase.db` and
`wpndatabase.db-wal` for strings can still turn something up.

## How you'd use it

- Parse `wpndatabase.db` normally first for whatever's still live.
- Then run `strings` (or the script below) over `wpndatabase.db` **and** `wpndatabase.db-wal`
  looking for anything relevant — app names, URLs, keywords — even if the live table looks
  empty or unrelated. Deleted notification text can still turn up as a raw string hit.
- A hit means the content existed at some point and was deleted; it doesn't tell you exactly
  when it was shown or cleared without corroborating something else (file timestamps, other
  logs).

## What I didn't test

- How long the leftover bytes actually survive before the page gets reused — this looked like
  it depends on how busy the database is (OneDrive, Defender, and other apps all write to it).
- Bulk "Clear all" from Action Center specifically, versus clearing one notification at a time.
- Behaviour after a reboot or a `WpnService` restart.
- Real installed apps (I used the built-in PowerShell AppId to avoid installing anything) —
  worth checking whether app-registered notifications behave the same way.

## Try it

[`tools/Scan-WpnDatabase.ps1`](tools/Scan-WpnDatabase.ps1) copies `wpndatabase.db` and its
`-wal`/`-shm` sidecars from a target profile (read-only, never touches the live files) and
searches them for a string you give it, in ASCII, UTF-16LE and UTF-16BE, reporting hit offsets
in each file. Point it at a live profile or an extracted triage copy.

## How I did this

Observed on an isolated lab VM using disposable test toasts with unique marker strings, no real
user data involved, reproduced twice. The experiments and write-up were done with help from
Claude, an AI assistant.
