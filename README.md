# DFIR Hunts

A small, practical collection of Windows DFIR **hunts** — each one packaged so you can
drop it straight into your own stack. Every hunt ships, where it makes sense:

- a **live-response / parsing script** (PowerShell),
- **detection content** in portable formats (Sigma, KQL, Velociraptor),
- a **write-up** explaining the artifact, what it proves, and — importantly — what it
  does *not* prove.

The goal is honest, reproducible tradecraft: each hunt says how it was tested, on what
build, and lists its open questions and limitations rather than overclaiming.

## Layout

```
articles/                 long-form write-ups
hunts/
  <hunt-name>/
    README.md             what it is, usage, limitations
    *.ps1                 collection / parsing (read-only)
    *.sigma.yml           Sigma detection
    *.kql                 Defender / Sentinel hunting
    *.yaml                Velociraptor artifact
```

## Hunts

| Hunt | Artifact | What it gives you | Status |
|---|---|---|---|
| [`ufh-shc`](hunts/ufh-shc/) | `HKCU\...\UFH\SHC` | Command lines of Start Menu shortcuts, kept after the `.lnk` is deleted | Tested on Win11 26H2; one open retention question |

## Using these

All parsing scripts are **read-only** triage. The PowerShell tools run under
`-ExecutionPolicy Bypass` without installing anything; the Velociraptor artifacts are
`Custom.*` so they drop into a Velociraptor server or run via `velociraptor artifacts
collect`. Detection content is a starting point — tune the allow-lists and thresholds to
your environment before deploying.

## Contributing / correcting

Each write-up marks what is observed vs inferred and what is still open. If you have prior
documentation for an artifact described here, or a build where the behaviour differs,
please open an issue so it can be credited or corrected.

## License

See [LICENSE](LICENSE).

## Disclaimer

For authorized defensive and investigative use. Test in a lab before using in
production. No warranty.
