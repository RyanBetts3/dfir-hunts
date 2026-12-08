# lab-notes

Personal research notes from poking at Windows in a lab VM: small experiments, things
that turned out to be interesting, and things that turned out to be dead ends.

I'm mostly interested in what Windows quietly leaves behind. Each post says what I
tried, what I actually observed, what I'm only guessing at, and what's still open. Where
a post comes with scripts you can run yourself, they sit next to it.

## Posts

| Date | Post | In one line |
|---|---|---|
| 2026-12-07 | [Windows remembers the shortcuts you delete](posts/2026-12-07-start-menu-shortcut-trace/) | A registry key records the command line of every Start Menu shortcut, and keeps it after the shortcut is deleted. |
| 2026-12-07 | [Sysmon event 2 only sees one kind of timestomp](posts/2026-12-07-timestamp-tampering-blind-spots/) | Ten ways of changing a file's timestamps, and which log sources noticed: Sysmon 4 of 10, kernel ETW and USN all 10. |
| 2026-12-07 | [PowerShell keeps a list of your modules](posts/2026-12-07-powershell-module-analysis-cache/) | A default-on cache records module paths and command names, and keeps them after the module is deleted. |
| 2026-12-07 | [Clearing a Windows notification doesn't actually remove it](posts/2026-12-07-wpndatabase-recovery/) | The notification database deletes the row from SQL, but the raw text survives in the file or its WAL. |

## How things are laid out

```
posts/
  YYYY-MM-DD-short-title/
    README.md        the post
    tools/           scripts and detection content for that post
```

## A note on method

Experiments run in an isolated VM with dummy data and benign stand-ins only. I try to be
explicit about what was observed versus inferred, and about what has been tested on a
single build. If something here is wrong, or someone documented it first, please open an
issue.

## License

MIT. See [LICENSE](LICENSE). Scripts are for authorized, defensive and educational use;
try them in a lab first.


