# IFDA — IoT Firmware Deep Analysis

> English | [简体中文](README.zh-CN.md)

Automated reverse engineering and vulnerability discovery for IoT firmware
binaries. This repository implements the **analysis core** described in
[`firmware-analysis-requirements.md`](firmware-analysis-requirements.md).

> **Defensive / authorized use only.** Analyze firmware you own or are
> authorized to assess. See requirements §1.3.

## Screenshots

The web UI ships with the Go service layer (`service/`) and is bilingual
throughout — every screen below exists in both English and Chinese.

| Dashboard | Findings |
|---|---|
| [![Dashboard — severity and vulnerability-class breakdown](docs/screenshots/dashboard-en.png)](docs/screenshots/dashboard-en.png) | [![Findings list with severity, class and confidence filters](docs/screenshots/findings-en.png)](docs/screenshots/findings-en.png) |
| Per-scan totals, severity histogram and a breakdown by vulnerability class. | Filter by severity, class, triage state, confidence or free text; export the filtered set as CSV/JSON. |

| Binaries | Sign-in |
|---|---|
| [![Binaries table showing arch, libc and exploit mitigations](docs/screenshots/binaries-en.png)](docs/screenshots/binaries-en.png) | [![Sign-in screen](docs/screenshots/login-en.png)](docs/screenshots/login-en.png) |
| Every ELF with its architecture, libc and mitigation posture (NX / canary / RELRO / PIE / FORTIFY), plus function, warning, CVE and string counts. | Session auth with a captcha; theme and language are selectable before signing in. |

The Chinese UI is shown in
[`dashboard-zh.png`](docs/screenshots/dashboard-zh.png) and
[`login-zh.png`](docs/screenshots/login-zh.png).

| Dependency graph | Dependency graph (large firmware) |
|---|---|
| [![Force-directed dependency graph of binaries, shared libraries and config files](docs/screenshots/depgraph-overview-en.png)](docs/screenshots/depgraph-overview-en.png) | [![Dependency graph capped at 1,500 best-connected nodes on a large firmware image](docs/screenshots/depgraph-large-en.png)](docs/screenshots/depgraph-large-en.png) |
| Binaries, shared libraries and config files as a force-directed graph, centered on the firmware root. | Large firmware caps the graph at the best-connected nodes so the layout stays responsive. |

| Graph search + focus | Graph detail panel |
|---|---|
| [![Searching for a binary and focusing its one-hop neighborhood](docs/screenshots/depgraph-focus-en.png)](docs/screenshots/depgraph-focus-en.png) | [![Detail panel listing a node's dependencies, dependents and config references](docs/screenshots/depgraph-detail-en.png)](docs/screenshots/depgraph-detail-en.png) |
| Searching focuses a node and everything one edge away; the rest of the graph dims out of the way. | The detail panel lists every one-hop neighbor grouped as depends on / depended on by / reads / read by / contains / located in, each with its real path. |

**Function call graph.** Per binary, not per firmware — open it from
**Inventory → Binaries**, the **Fns** column: click a binary's function
count there (it's a link whenever the binary has any recognized
functions) to open its call graph. Large binaries are capped at the
best-connected functions, same reasoning as the dependency graph above;
the search box finds any function by name (even ones trimmed from the
graph) and focuses it plus everything it calls.

| Call graph overview | Searching for a function |
|---|---|
| [![Call graph for a real-world binary with thousands of functions, capped at the best-connected ones](docs/screenshots/callgraph-overview-en.png)](docs/screenshots/callgraph-overview-en.png) | [![Searching the call graph for "main"](docs/screenshots/callgraph-search-en.png)](docs/screenshots/callgraph-search-en.png) |
| A large real binary's call graph — thousands of functions, laid out force-directed like the dependency graph. | The search box matches on name and lists every hit, including functions outside the capped/rendered set. |

| Focused function detail |
|---|
| [![main() focused, with its outgoing calls listed in the detail panel](docs/screenshots/callgraph-focus-en.png)](docs/screenshots/callgraph-focus-en.png) |
| Focusing `main` highlights everything it calls and lists each one in the detail panel — here, a Qt application's entry point constructing its app object, loading, then tearing down on exit. |

| Components, with every linked CVE |
|---|
| The Components view lists every detected third-party library and version (SBOM-style) with every CVE matched against it, linked out to the CVE database tab. **These are cve-bin-tool's version-based matches — a CVE listed here is not confirmed to actually affect this build; verify each one manually before acting on it.** |
| [![Component list, part 1 — each detected third-party library/version with every CVE linked to it](docs/screenshots/components-cves-1-en.png)](docs/screenshots/components-cves-1-en.png) |
| [![Component list, part 2](docs/screenshots/components-cves-2-en.png)](docs/screenshots/components-cves-2-en.png) |
| [![Component list, part 3](docs/screenshots/components-cves-3-en.png)](docs/screenshots/components-cves-3-en.png) |

## Iteration 1 scope

Per the agreed plan, the first iteration delivers **binary reverse engineering
(FR-RE)** and **vulnerability discovery (FR-VUL)**. It assumes ingestion and
extraction (FR-ING / FR-EXT) have already produced files on disk — point it at a
single ELF or an extracted firmware tree.

Engines wrap existing tooling: **capstone** (multiarch disassembly, works for
MIPS/ARM regardless of host), **pyelftools** + **binutils** (ELF parsing,
mitigations). A heavier taint engine (angr) is an optional future drop-in behind
the same interface.

## Architecture

```
        ┌───────────────────────────── Python analysis core (this repo) ──────┐
 extr.  │ loader/      re/            vuln/           inventory/ scripts/ fs/  │
 arts ──┼► load_elf ─► disassemble ─► dangerous_funcs ► secrets  shell    hard-│─► JSON /
 (FR-   │ (arch,       mitigations    taint (src→sink)  + rules/ (cmd-    ening │   Markdown
  EXT)  │  imports,    call-graph     cve correlation   signatures injection)  │   + SBOM
        │  strings)    xrefs          cross-binary +    + entropy             │   (CycloneDX)
        │                             prioritize/triage                       │
        └─────────────────────────────────────────────────────────────────────┘
                         ▲
                         │ exec `ifda.cli analyze --progress` per job
            Go service / orchestration layer (service/)  ← queue, workers,
            REST API (FR-INT-1), dedup cache, web UI with live progress
```

The Python core is a library + CLI. The **hybrid architecture** chosen for the
project puts batch/corpus orchestration, the REST API (FR-INT-1), queueing
(FR-ING-4), and a web UI in a separate **Go service layer** (`service/`, built)
that drives this core one job at a time via the CLI. The JSON model
(`ifda/model.py`) is the contract between the two; the core streams
`@@IFDA@@<json>` progress events so the service shows live task progress. See
[`service/README.md`](service/README.md) to build and run it.

## Tech stack

**Analysis core (Python 3.10+)**
- [`capstone`](https://www.capstone-engine.org/) — multiarch disassembly (x86/x86_64, ARM, ARM Thumb-2, AArch64, MIPS LE/BE)
- [`pyelftools`](https://github.com/eliben/pyelftools) — ELF parsing and mitigation detection (NX/canary/RELRO/PIE/FORTIFY), no external `binutils` process needed
- [`cve-bin-tool`](https://github.com/intel/cve-bin-tool) — required dependency for FR-VUL-1's broad CVE correlation (NVD/OSV/RedHat/GitLab Advisory/Curl, 350+ components)
- [`yara-python`](https://github.com/VirusTotal/yara-python) (optional) — externalized YARA signature-rule bridge
- [`angr`](https://angr.io/) (optional, future) — heavier taint/symbolic-execution engine, planned drop-in behind the existing taint interfaces

**Service layer (Go 1.22+)**
- Standard library only, zero third-party Go dependencies — the enhanced `net/http` `ServeMux` (method + path-parameter routing), a hand-rolled PBKDF2 (`crypto/hmac` + `crypto/sha256`) for password hashing, `image`/`image/png` for the login CAPTCHA
- Server-Sent Events (no polling, no WebSocket dependency) for live job progress

**Web UI**
- [Alpine.js](https://alpinejs.dev/) 3.14.1 (vendored locally, no build step, works air-gapped)
- Plain CSS with custom-property theming (7 built-in themes, light/dark aware)

**Optional enrichment**
- [Ghidra](https://ghidra-sre.org/) (headless mode) — decompiled pseudocode enrichment for findings
- [BinDiff](https://github.com/google/bindiff) + [BinExport](https://github.com/google/binexport) (optional, needs Ghidra above) — structural, name-independent function matching between two binaries (e.g. the same component across two compare-scan jobs), so a renamed or stripped function is still recognized instead of showing up as "removed + added"; see [BinDiff structural function matching](#bindiff-structural-function-matching-optional) below

**Firmware identification & extraction (FR-ING/FR-EXT)**
- [**moria**](https://github.com/nmatt0/moria) — C++20, MIT. Bundled as a git submodule at
  [`moria/`](moria) and pinned to a known commit. Identifies structures inside a raw image
  (filesystems, kernels, bootloaders, archives) with byte offsets and confidence scores, and
  unpacks them recursively without root. `-j` gives JSON, which is what [`ifda/ingest`](ifda/ingest)
  parses into the region list the "extract" job kind returns.
  Build it with [`scripts/build-moria.sh`](scripts/build-moria.sh); the binary is self-contained
  (signature sets are embedded at build time). Resolution order is `$IFDA_MORIA`, then the
  in-tree build, then `moria` on `PATH` — so a checkout runs the commit it pinned rather than
  whatever the host happens to have installed.

## References & acknowledgements

- [**EMBA**](https://github.com/e-m-b-a/emba) — the open-source IoT firmware analyzer whose
  approach to CVE correlation and sensitive-data hunting shaped several design decisions here.
  IFDA follows EMBA's lead in delegating broad CVE correlation to `cve-bin-tool` rather than
  maintaining a hand-curated CVE list, and its `config/` signature files (`deep_key_search.cfg`,
  `password_regex.cfg`, the `*_files.cfg` sensitive-path lists) informed both the sensitive-string
  keyword dictionary and a PEM-key detection gap this project fixed. Thanks to the EMBA team for
  the prior art.
- [**cve-bin-tool**](https://github.com/intel/cve-bin-tool) (an OpenSSF project) — the actual
  engine behind FR-VUL-1's broad CVE coverage, and the same tool EMBA itself wraps for CVE
  correlation.
- [**moria**](https://github.com/nmatt0/moria) — the extraction engine behind FR-ING/FR-EXT,
  bundled as a submodule (see above). Thanks to its author for a tool that is a single
  dependency-free binary, which is what makes an air-gapped extract path practical here.
- [**unblob**](https://github.com/onekey-sec/unblob) (OneKey, MIT) — evaluated as the extraction
  engine and **not** integrated. It covers more formats than moria (78+ against roughly 25) and
  has a Python API that would sit naturally beside this codebase, but the Python package alone
  does not extract anything: it shells out to a large set of external extractors, two of which
  (`sasquatch` for SquashFS, and a patched `e2fsprogs`) are OneKey-maintained forks distributed
  as their own `.deb` files rather than distro packages. That turns "install the analyzer" into
  "install the analyzer plus a third-party package repository", which does not fit the
  air-gapped, single-binary posture the rest of the optional tooling here follows. It remains
  the better choice for an exotic or heavily-nested image; `$IFDA_MORIA` is not a general
  extractor switch, so wiring unblob in would mean a second backend behind
  [`ifda/ingest`](ifda/ingest)'s region-list contract, which is deliberately left open.

## Platform support

ifda runs on **Linux and macOS** (Apple Silicon and Intel). Analysis happens on
your machine, not on the firmware's target CPU: **capstone** disassembles
MIPS/ARM/etc. regardless of the host architecture, so no cross-compilers or
emulation are needed just to analyze a foreign-arch firmware. The Go service
layer builds natively on both platforms — it uses a pure-Go SQLite driver
(`modernc.org/sqlite`, no cgo), so `go build` needs no C toolchain and produces
a self-contained binary. Scan job control (pause / resume / cancel) uses POSIX
process groups, which work the same on Linux and macOS (Darwin).

Windows is not targeted; use WSL2 there.

## Install

> Full step-by-step environment setup (Go upgrade, cross-compilers, Ghidra + JDK
> pitfalls, verification) is in [`ENVIRONMENT.md`](ENVIRONMENT.md).
> **On macOS, see the [dedicated macOS guide](#running-on-macos) below.**

```bash
# Python analysis core
apt-get install -y python3-capstone python3-pyelftools   # or: pip install -e .
pip install cve-bin-tool   # required: FR-VUL-1 broad CVE coverage (NVD/OSV/RedHat/GitLab/Curl)
pip install yara-python    # optional: enables the YARA stage if data/yara/*.yar exist

# Go service layer (optional — only if you want the REST API + web UI)
cd service && go build -o ifda-service .                # Go 1.22+

# Firmware extraction (optional — only for the "extract" job kind).
# moria ships as a submodule, so a fresh clone wants --recurse-submodules:
git submodule update --init moria
scripts/build-moria.sh    # needs cmake + a C++20 compiler
```

### Running on macOS

The commands above assume Debian/Ubuntu. On macOS the only differences are the
package manager and the Ghidra/JDK install; everything else is identical.

```bash
# 1. Toolchain via Homebrew (https://brew.sh)
brew install python@3.12 go            # Go 1.22+ for the service layer

# 2. Python analysis core — capstone/pyelftools ship arm64 + x86_64 wheels,
#    so pip works the same on Apple Silicon and Intel. A venv is recommended
#    so it doesn't touch the system/brew Python.
python3 -m venv .venv && source .venv/bin/activate
pip install -e .            # pulls in capstone + pyelftools
pip install cve-bin-tool    # required: broad CVE coverage
pip install yara-python     # optional: YARA stage

# 3. Go service layer (optional — REST API + web UI). Pure-Go SQLite means no
#    Xcode/CGO is required; it builds and runs natively on arm64 and Intel.
cd service && go build -o ifda-service . && cd ..

# 4. Ghidra pseudocode enrichment (optional; the --decompile flag / service
#    enrichment). Needs a JDK 17+ and Ghidra on PATH or at GHIDRA_HOME.
brew install --cask ghidra          # also pulls a JDK; or: brew install openjdk@17
export GHIDRA_HOME="$(brew --prefix)/opt/ghidra/libexec"   # adjust to your install
```

Then run exactly as on Linux — the CLI and service invocations in **Usage**
below are platform-independent:

```bash
# CLI
python3 -m ifda.cli analyze /path/to/extracted_rootfs --json report.json

# Service (REST API + web UI at http://localhost:8080)
cd service && ./ifda-service -addr :8080
```

macOS-specific notes:

- **Gatekeeper**: a Homebrew-installed Ghidra is already trusted; only a
  manually-downloaded Ghidra.app may need one right-click → Open, or
  `xattr -dr com.apple.quarantine /path/to/ghidra`.
- **Extraction tools** (binwalk, unsquashfs, etc.) are ingestion-side and out of
  this repo's scope, but install cleanly via `brew install binwalk squashfs`
  when you need to unpack an image before pointing ifda at the extracted tree.
- **File permissions / hardening checks** read standard Unix modes, which macOS
  provides — the `weak_permissions` findings (world-readable `/etc/shadow`,
  SSH host keys, etc.) work identically.

`cve-bin-tool` maintains its own local CVE database (NVD + OSV + RedHat + GitLab
Advisory + Curl, ~1GB+); the first scan on a machine downloads/updates it, so
expect that run to be slow and to need network access. Without it, `analyze()`
still runs but CVE correlation falls back to the small curated
`data/vuln_db.json` and the report carries a visible warning about the missing
dependency (NFR-USE-1 — one missing piece degrades, it doesn't crash the job).

#### Updating the CVE database

The first scan's auto-download above is a cold NVD sync via cve-bin-tool's
own API, which can take hours. For anything faster or recurring, use the two
helper scripts in `scripts/`:

```bash
# One-time full backfill, in minutes instead of hours: pulls a prebuilt NVD
# snapshot from a GitHub mirror (fkie-cad/nvd-json-data-feeds) instead of
# NVD's own (slow, inconsistently-throttled) live API.
python3 scripts/bootstrap_nvd_cache.py

# Ongoing incremental refresh (NVD/OSV/RedHat/GitLab Advisory/Curl) — safe to
# run as often as you like, and to put on a cron schedule:
python3 scripts/sync_vuln_db.py                 # sync now
python3 scripts/sync_vuln_db.py --mode daily    # skip if already synced <24h ago
```

If `cve-bin-tool` isn't importable under the Python these scripts run with
(e.g. it's only installed in a venv), point `IFDA_CVE_BIN_TOOL_PYTHON` at an
interpreter that has it and the scripts will re-exec themselves under it.

### cve-bin-tool parallel sharding

`cve-bin-tool`'s own scan loop is single-threaded — it runs its 350+ component
checkers against every file in the target tree in one plain `for` loop, no
matter how many cores the host has. On a firmware image with thousands of
binaries (not unusual — a real car infotainment image can carry 3000+) that
loop is the single largest cost in the whole `analyze()` call. Since
cve-bin-tool exposes no thread/process option to fix this from the outside,
`ifda/vuln/cve_bin_tool.py` works around it by **sharding the input**: instead
of one `cve-bin-tool` invocation over the whole tree, it runs one independent,
unmodified invocation per top-level subdirectory, in parallel (capped at 8
concurrent subprocesses regardless of core count — each one opens its own
handle onto the multi-GB local CVE database, so going wider than that buys no
further speedup once the per-file checker loop itself stops being the limit).
Shards never overlap and cve-bin-tool identifies component versions per file
with no cross-file state, so this only changes wall-clock time — the actual
findings/components reported are identical with or without sharding (verified
on real firmware: 1,650 findings either way on a ~3,500-binary image, same
multiset of product/version/CVE/location tuples).

This is **on by default**. Set `IFDA_DISABLE_CVE_BIN_TOOL_SHARDING=1` to turn
it off and fall back to a single subprocess over the whole tree:

```bash
export IFDA_DISABLE_CVE_BIN_TOOL_SHARDING=1
python3 -m ifda.cli analyze /path/to/extracted_rootfs --json report.json
```

The web UI's submit form has the same toggle per job ("Sharded CVE scan"
checkbox, on by default) so one firmware tree can opt out without flipping
the env var for every other job the service is running — it's also exposed
as `--disable-cve-bin-tool-sharding` on the CLI and `disable_cve_sharding`
in the `POST /api/jobs` body. While a sharded scan runs, the job detail view
shows a "shard N/M done" sub-progress bar for the cve-scan stage, the same
way it already does for disassemble/decompile.

**When to leave it on (the common case)**: any firmware tree whose binaries
are distributed across several top-level subdirectories reasonably evenly —
`usr`, `lib`, `bin`, `etc`, `opt`, and so on each holding a meaningful share.
Measured on one such subtree (367 binaries across 8 subdirectories): 156s →
44s, a ~3.5x speedup, for identical results.

**When to turn it off**: a firmware tree whose *root* directory directly
holds one or more large standalone archive files that aren't inside any
top-level subdirectory — some vendor firmware images package optional/large
components this way (a separately-mountable squashfs blob dropped next to
the regular directory tree, meant to be loop-mounted at boot rather than
merged into the main rootfs image). Sharding puts every such root-level file
into a single "root's own direct files" shard alongside the others, but
cve-bin-tool's own archive extraction still unpacks and deep-scans each one
there — a cost the sharding split has no visibility into, since it only
looks at top-level *subdirectory* names, not file sizes or archive
internals. That one shard can then become a new bottleneck big enough to
erase the speedup sharding was supposed to provide, or even make the whole
scan slower than not sharding at all: measured on a real ~3,500-binary
firmware image whose root directory carried several such archives (one
alone was a 162MB squashfs blob), sharding made the full scan ~8% *slower*
(1041s → 1124s) than turning it off, despite the same image's `usr` subtree
in isolation sharding 3.5x faster. If you don't know whether your targets
look like this, the only reliable way to tell is to try both and compare —
there's no cheap signal available upfront (total tree size and binary count
don't distinguish "many evenly-spread binaries" from "one huge archive plus
a few binaries").

### BinDiff structural function matching (optional)

Compare-scan's function-diff (added/removed/modified/unchanged) normally matches
by function *name*, so a renamed function — or any function in a stripped
binary, which has no names at all — shows up as one removed + one added
instead of modified. `ifda bindiff` (CLI) and `POST /api/compare/binary-diff`
(service) are a separate, on-demand, structural alternative for one binary
pair at a time: they match by call-graph/flow-graph shape via Ghidra +
[BinExport](https://github.com/google/binexport) + [BinDiff](https://github.com/google/bindiff),
not by symbol names, so two stripped binaries with zero name overlap still
match correctly. This needs the Ghidra install above, plus two more pieces:

```bash
# 1. BinDiff itself (the diff engine CLI) — Linux:
wget https://github.com/google/bindiff/releases/latest/download/bindiff_8_amd64.deb
sudo apt-get install -y ./bindiff_8_amd64.deb

# 2. BinExport (the Ghidra extension that feeds BinDiff) — download the zip
#    matching your OS from https://github.com/google/binexport/releases/latest
#    and unzip it into Ghidra's Extensions directory:
unzip BinExport-Linux.zip -d "$GHIDRA_HOME/Ghidra/Extensions/"
```

On macOS, grab `BinDiff8.dmg` from the same
[BinDiff releases page](https://github.com/google/bindiff/releases/latest) and
install it as usual, and `BinExport-macOS.zip` from the
[BinExport releases page](https://github.com/google/binexport/releases/latest)
into `"$GHIDRA_HOME/Ghidra/Extensions/"`. The `.dmg` isn't notarized the way a
Homebrew cask is, so Gatekeeper may need the same treatment as a manually
downloaded Ghidra.app (right-click → Open, or `xattr -dr com.apple.quarantine`
on the installed app) — and since BinDiff doesn't publish which Mac
architectures each release covers, confirm it actually launches on Apple
Silicon before relying on it (Rosetta 2 covers an Intel-only build either way).

Two things worth knowing before you rely on this:

- **Version check is a plain string compare.** BinExport's release is tagged
  for a specific Ghidra version (e.g. `v12-20240417-ghidra_11.0.3`); if your
  Ghidra is a different point release, Ghidra will refuse to load the
  extension until you edit the version number in its unzipped
  `extension.properties` to match your actual Ghidra version — there's no
  compatibility issue being papered over, Ghidra just doesn't know the two
  are close enough unless told.
- **A bundled-library version clash can break export.** If Ghidra's own
  `Framework-AsyncComm` module ships a different `protobuf-java` version than
  the one BinExport's extension bundles, loading BinExport inside Ghidra's
  headless process throws `IllegalAccessError: ... LazyStringArrayList.emptyList()`
  before anything exports. `ifda/re/bindiff.py`'s `_run_export` works around
  this itself on every call (locates the conflicting jar, moves it aside for
  the duration of the export, puts it back after) rather than requiring a
  permanent change to the shared Ghidra install — if you'd rather fix it once
  and for all, the permanent version is deleting (or renaming) that older
  `protobuf-java-*.jar` under `Framework-AsyncComm/lib/` yourself.

Both tools degrade gracefully like every other optional piece here:
`bindiff_available()` is the gate, and a missing/broken install just means
`ifda bindiff`/`/api/compare/binary-diff` report unavailable rather than
crashing anything else.

```bash
# CLI: structural diff of one binary pair, JSON to stdout (or --json out.json)
python3 -m ifda.cli bindiff /path/to/a.elf /path/to/b.elf

# Service: same thing for two already-scanned jobs, by their extracted path
curl -X POST http://localhost:8080/api/compare/binary-diff \
  -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  -d '{"job_a":"job-3-...", "job_b":"job-5-...", "path_a":"/extracted/a/usr/bin/foo", "path_b":"/extracted/b/usr/bin/foo"}'
```

## Usage

There are two ways to run ifda: the **CLI** (single run, scriptable) and the
**service** (queue + REST API + web UI with live progress).

### A. CLI — one-shot analysis

```bash
# Analyze a binary or an extracted tree; JSON to stdout by default.
python3 -m ifda.cli analyze /path/to/extracted_rootfs --json report.json --md report.md

# Emit a CycloneDX SBOM alongside the report.
python3 -m ifda.cli analyze ./rootfs --json report.json --sbom sbom.json

# Stream machine-readable progress events on stderr (used by the service).
python3 -m ifda.cli analyze ./rootfs --json report.json --progress

# Enrich findings with Ghidra decompiled pseudocode (opt-in; needs Ghidra,
# set GHIDRA_HOME or install to /opt/ghidra). Slow; degrades to no-op if absent.
python3 -m ifda.cli analyze ./rootfs --md report.md --decompile

# Triage a finding; persists across re-scans (FR-VUL-8).
python3 -m ifda.cli triage triage.json <finding_id> false_positive
python3 -m ifda.cli analyze ./rootfs --triage triage.json   # muted findings dropped
```

`analyze` accepts a single ELF or a directory (an extracted firmware tree). It
walks the tree once and runs every stage: per-binary RE/vuln, cross-binary
taint, secrets + signature rules + entropy, shell and PHP/Python/Lua script
injection, and filesystem hardening.

### B. Service — queue, REST API, and web UI

```bash
cd service
go build -o ifda-service .                 # Go 1.22+, first time only
./ifda-service -addr :8080 -core ..        # -core = repo dir (auto-detected if omitted)
# open http://localhost:8080
```

Flags: `-addr`, `-core`, `-workers` (default 2), `-queue`, `-data` (triage state
+ uploads dir; default `$TMPDIR/ifda-service`), `-auth` (default `true`),
`-user`/`-pass` (seed an account on first run only — doesn't overwrite a
password already changed via the web UI; add `-reset-pass` to force it). See
[`service/README.md`](service/README.md) for the full explanation.

**Web UI** (Alpine.js, embedded — no build step, works air-gapped): submit a
server path *or* upload a file, then watch live SSE progress and explore:

- **Dashboard** — finding/critical/high/binary/CVE cards, severity and
  vuln-class distribution bars, component/config-file/certificate counts
  (click-through), a BusyBox overview card row, and a network-services/
  open-ports card.
- **Findings** — filter by severity toggles, vuln class, triage state, confidence
  threshold, and full-text search; sort by severity/confidence; expand for
  evidence, taint path, and Ghidra pseudocode; **triage inline** (confirm /
  false-positive / accept-risk / reset).
- **Binaries** — per-binary arch, libc, mitigation chips (NX/Canary/RELRO/PIE/
  FORTIFY, color-coded), function count, CVEs (server-side paginated).
- **Files** — full non-ELF file listing, filterable by kind (binary/script/
  **config**/symlink/other); click a row to expand a syntax-highlighted
  source preview inline.
- **BusyBox** — compiled-in vs. reference-list "crippled" applets, extra
  bin/sbin executables at any tree depth, `/etc/init.d` script source, and
  every `.../udev/rules.d/*.rules` file's source (RUN+= hotplug hooks,
  device-node MODE= overrides).
- **Network Services** — statically identified services (name/category/
  banner-derived version/port/port-source/binary path), filterable by
  category with keyword search.
- **CVE Database** — browse the tool's actual CVE coverage (cve-bin-tool's
  broad set + the curated offline fallback) independent of any scan; CVE
  numbers throughout the UI link out to the matching NVD page.
- **Sensitive-string dictionary** — standalone page to add/remove/reset the
  keyword dictionary used for secret matching, no scan required.
- **Compare** — diff findings/files/strings between two scans (added/
  removed/unchanged).
- **Export** — download JSON / Markdown / SBOM.
- **User center** — change password, log out.

REST endpoints (full table in [`service/README.md`](service/README.md)):

```bash
# enqueue a job (returns {"id": ...}); dedup cache returns cached unchanged targets
curl -XPOST localhost:8080/api/jobs -H 'Content-Type: application/json' \
     -d '{"target":"/path/to/extracted_rootfs"}'

curl -N  localhost:8080/api/jobs/<id>/events             # live progress (SSE, no polling)
curl     localhost:8080/api/jobs/<id>/report             # findings JSON (triage overlaid)
curl     "localhost:8080/api/jobs/<id>/report?format=md" # or format=sbom; add &download=1

# triage a finding — persisted by fingerprint, survives restarts & re-scans (FR-VUL-8)
curl -XPOST localhost:8080/api/jobs/<id>/triage -H 'Content-Type: application/json' \
     -d '{"finding_id":"<finding_id>","state":"false_positive"}'

# upload an artifact server-side, then submit the returned path as a target
curl -F "file=@firmware.bin" localhost:8080/api/upload   # -> {"target": "...", "name": ...}
```

Triage states: `new | confirmed | false_positive | accepted_risk`. Re-submitting
an unchanged target returns a cached result.

### C. AI-assisted report analysis (optional)

A static scan of a real firmware image easily produces tens of thousands of
findings — most of them `strcpy`/`system` call sites with no proven input path.
Reading that by hand is where the time goes. The service can hand a completed
scan to an LLM that works through the findings *with tools*: it pulls evidence
and pseudocode for the calls that look real, reads the init scripts and BusyBox
applets to see what actually runs at boot, checks which services are network-
reachable, and then writes up what's worth chasing and what's noise. In
practice this cuts the false-positive triage down a lot and gets you to the
handful of genuinely exploitable issues faster than scrolling the findings list.

Set it up in the web UI under **AI settings**: add a provider (custom Host URL,
API key, model), pick OpenAI-compatible or Anthropic protocol, and run the
analysis from a finished scan's **AI Analysis** tab. Keys are encrypted at rest;
results stream live and are saved to the database.

It works with any OpenAI-compatible or Anthropic-protocol endpoint. If you can't
reach the official APIs directly (common in mainland China) or just want cheaper
access, a relay gateway works well — I run this against **Claude** (Opus /
Sonnet) through [aihuangniu](https://sub2.aihuangniu.com/register?aff=W5J4XDFDEZZU),
which is the gateway these AI features were tested on. Claude models in
particular do a noticeably better job of grounding the analysis in the actual
call sites instead of hand-waving. Any gateway that speaks the OpenAI or
Anthropic wire format will do — the link is just the one I've been using.

### D. Reading scans from an external MCP client (optional)

Completed scans can also be read by any MCP client (Claude Code, Claude
Desktop, or anything else that speaks Streamable HTTP MCP) over a single
`POST /api/mcp` endpoint — read-only, and scoped to jobs that have already
finished: listing jobs, searching findings, reading init scripts/BusyBox
audits, and walking the dependency graph. It's a companion to AI-assisted
analysis above, not a replacement: that runs a one-shot agent loop against a
provider configured inside IFDA, while MCP lets an external client you
already use (one without shell/API access of its own) pull the same data
into its own conversation on demand.

Generate a token on the same **AI settings** page, below the provider list,
under **MCP connection** — the panel gives you the server URL and a
ready-to-paste client config snippet with the token already filled in. See
[`mcp-usage-guide.md`](mcp-usage-guide.md) for the full tool list, usage
examples, and troubleshooting.

### Output

| Format | How | Contents |
|---|---|---|
| JSON | `--json` / `GET …/report` | full structured report (the integration contract) |
| Markdown | `--md` | executive summary + per-finding detail |
| CycloneDX SBOM | `--sbom` | components + detected CVEs (Dependency-Track ready) |

## What's implemented

| Requirement | Status | Where |
|---|---|---|
| FR-RE-1 Disassembly (multiarch) | ✅ | `re/disasm.py` (capstone) |
| FR-RE-3 CFG / call graph / fn boundaries | ✅ (symbol + linear fallback) | `re/disasm.py` |
| Import call resolution | ✅ x86/x86_64 + ARM/AArch64 (PLT) + MIPS (GOT/`jalr $t9`) | `re/disasm.py` |
| ARM/Thumb-2 + interworking veneers | ✅ (mapping-symbol mode switch, veneer follow) | `re/disasm.py` |
| FR-INV-4 Embedded secrets/credentials | ✅ (keys, hashes, hardcoded creds/tokens, entropy fallback) | `inventory/secrets.py` |
| FR-INT-3 Externalized signature rules (YARA-style) | ✅ (updatable JSON rule library; optional yara-python bridge) | `rules/engine.py`, `data/secret_rules.json` |
| FR-INV-3 Script analysis (shell/CGI cmd-injection) | ✅ (taint-tiered) | `scripts/shell.py` |
| FR-INV-3 Script analysis (PHP/Python/Lua injection) | ✅ (cmd/code/file-incl/deserialization) | `scripts/langs.py` |
| FS hardening (setuid, world-writable, weak perms, init) | ✅ | `fs/hardening.py` |
| FR-RE-5 Mitigations (NX/canary/RELRO/PIE/fortify) | ✅ | `re/mitigations.py` |
| FR-RE-6 Cross-references (call sites, strings) | ✅ (call/import xrefs) | `re/disasm.py` |
| FR-RE-7 Scriptable API | ✅ (library + CLI) | `pipeline.py`, `cli.py` |
| FR-RE-2 Decompiled pseudocode | ✅ (opt-in Ghidra headless; enriches findings) | `re/decompile.py` |
| FR-VUL-1 Known-CVE correlation | ✅ curated offline DB + required `cve-bin-tool` (NVD/OSV/RedHat/GitLab/Curl, 350+ components); kernel version (own detector, not cve-bin-tool's checker) also correlated | `vuln/cve.py`, `vuln/cve_bin_tool.py`, `data/vuln_db.json` |
| FR-VUL-2 Dangerous-function detection | ✅ | `vuln/dangerous_funcs.py` |
| FR-VUL-3 Taint / reachability | ✅ (call-graph heuristic) | `vuln/taint.py` |
| FR-VUL-4 Vuln-class coverage | ◑ overflow/cmdi/code-inj/file-incl/deserialization/fmt/weak-crypto/path-traversal/auth-logic | `vuln/catalog.py`, `vuln/auth_weak.py`, `scripts/langs.py` |
| FR-VUL-5 Cross-binary analysis | ✅ (global call graph, CGI→lib) | `vuln/crossbinary.py` |
| FR-VUL-7 Prioritization + evidence | ✅ | `vuln/findings.py`, `model.py` |
| FR-VUL-8 Triage state persistence | ✅ | `vuln/findings.py` |
| FR-VUL-6 Emulated/dynamic validation | ⬜ planned (optional, sandboxed) | — |
| FR-REP-1 JSON + Markdown output | ✅ | `report/` |
| FR-REP-2 SBOM (CycloneDX 1.5) | ✅ (SPDX TODO) | `report/sbom.py` |
| FR-INT-1 REST API + queue + web UI (dashboard, filtering, triage, SSE) | ✅ (Go service layer, Alpine.js) | `service/` |
| FR-ING-4 Batch submission + dedup cache | ✅ (workers + path-mtime cache) | `service/job.go` |
| Config-file classification & content hardening audit | ✅ (kind classification; content rule for telnet/anonymous-FTP/debug/SNMP-default-community/TLS-verify-off/WPS/UPnP) | `inventory/firmware_meta.py`, `vuln/config_audit.py` |
| BusyBox applet audit | ✅ (compiled vs. reference-list diff, extra bin/sbin executables, init.d dump, udev rules.d dump) | `inventory/busybox_audit.py` |
| Certificate detection | ✅ (per-certificate RSA/non-RSA counts via `cryptography`, bundle/chain-aware) | `inventory/secrets.py` |
| Network service identification | ✅ (static-only; banner-derived versions, UCI/inetd/init.d-flag/default port inference) | `inventory/service_id.py` |
| Stripped-binary function-boundary recovery | ✅ (direct-call + prologue discovery, ARM/Thumb auto-detection) | `re/disasm.py` |

Legend: ✅ done · ◑ partial · ⬜ not started

## Accuracy posture

Decompilation-free static analysis is heuristic (requirements §5). Findings carry
**confidence** scores; precise call-site detections (0.8) rank above
import-presence (0.4) and call-graph taint reachability (0.5). Taint findings are
explicitly candidate paths for analyst validation, not proven exploits.

## Tests

```bash
python3 -m pytest tests/ -q
```

25 passed, 2 skipped with cross-compilers + Ghidra installed (the skips are
opt-in live tests — see `ENVIRONMENT.md`). They build real cross-compiled
samples (x86_64, MIPS LE/BE, ARM, ARM Thumb-2, AArch64) and cover: the seeded
command-injection acceptance case (source→sink path to `system()`), per-arch
import-call resolution and cross-binary RCE, mitigation detection, CVE
correlation — both the curated offline DB (including not flagging patched
versions) and `cve-bin-tool`'s entry parsing — embedded secrets (externalized
signature rules + entropy fallback, with redaction), shell/CGI command
injection, PHP/Python/Lua injection (cmd/code/file-inclusion/deserialization),
filesystem hardening, CycloneDX SBOM, prioritization ordering, and triage
persistence.

## Changelog

Full technical detail (root causes, before/after numbers, test counts) is in
[`PROGRESS.md`](PROGRESS.md)'s 变更记录 (Chinese). Feature-level summary:

- **v4.3** — Web UI information architecture, list density and text contrast: the header
  fits one line and pins the open report's image instead of a tagline; eleven top-level tabs
  become five (Services was clipped and AI analysis off-screen at 1600px); the dashboard
  leads with a severity bar that counts all five levels; findings are grouped by component
  with large groups collapsed, so a run of forty-eight consecutive CVEs is one line; the
  binaries table has fixed 46px rows and six fixed hardening slots, with MD5 still shown in
  full; and `--muted` was raised to clear 4.5:1 contrast in every theme. `web/index.html`
  only — rebuild the binary, the frontend is embedded.
- **v4.2** — Firmware identification and extraction (FR-ING/FR-EXT) via
  [moria](https://github.com/nmatt0/moria): a new "extract" job kind unpacks a raw firmware
  image into candidate filesystem regions (moria is an optional external tool, same
  graceful-degradation posture as Ghidra/cve-bin-tool). Picking which region to actually analyze
  is left to a human — real multi-partition firmware routinely has more than one filesystem
  region, and guessing wrong would silently analyze the wrong bank.
- **v4.1** — Rootfs directory-composition chart on the dashboard (CUDA/CPU-
  rendered, in-wedge + leader-line labels), compare-scan function-level diff
  (mnemonic-fingerprint matching, not full BinDiff-style structural matching),
  a fixed scan-progress percentage (was non-monotonic and squeezed Ghidra
  decompile progress into a fixed 3-point range), a live per-scan
  architecture-distribution chart, and a re-scan button that bypasses the
  dedup cache.
- **v4.0** — AI analysis reliability + cross-platform docs. Interrupted
  provider streams (no `[DONE]`/`finish_reason` or `message_stop`/`stop_reason`)
  are now reported as interrupted, keeping the partial output, instead of being
  stored as a finished analysis ending mid-sentence. Fixes one scan's AI page
  showing another scan's cached analysis (stale frontend view state on job
  switch). Documents Linux + macOS support (Apple Silicon and Intel) with a
  macOS setup guide.
- **v3.9** — Live feedback while an AI analysis runs: a persistent status
  strip (pulse, phase label, elapsed clock, hairline sweep), a blinking caret
  on the streaming text, follow-the-tail output that yields to manual
  scrolling, and `prefers-reduced-motion` support. Fixes a progress indicator
  that vanished on the first token, leaving long pauses indistinguishable from
  a finished analysis.
- **v3.8** — AI-assisted analysis of scan results with a tool-calling agent.
  Per-provider config (custom Host URL, key, model, OpenAI-compatible or
  Anthropic protocol, max_tokens) with API keys encrypted at rest and a
  rotation command. NDJSON streaming with partial-content persistence. The
  model pulls scan data on demand — findings detail with evidence and
  pseudocode, init.d scripts, BusyBox audit, network services — instead of
  being fed a fixed sample, with automatic fallback for gateways lacking tool
  support. Finding selection collapses near-identical clusters and allocates
  round-robin across vulnerability classes so one CVE flood can't crowd out
  every other class.
- **v3.7** — Kernel-version CVE correlation using our own kernel detector
  (cve-bin-tool's own checker fails on Ubuntu-style compiler strings). Fixed
  an 8MB scan cap that silently missed kernel banners past that offset on
  real 35MB images. Dirty Pipe is expressed as three branch-precise version
  ranges so already-backported branches aren't misflagged.
- **v3.6** — FR-VUL-4 coverage: path traversal (reusing the existing taint
  engine with fopen/open/unlink/remove sinks) and auth-logic weakness
  (non-constant-time credential comparison in auth-named functions).
  Integer-overflow-into-alloc deliberately skipped as too noisy without
  argument-level analysis.
- **v3.5** — Static network service identification (WEB/SSH/FTP/Telnet/gSOAP/
  DNS/SNMP/UPnP/WiFi-management daemons); versions read only from embedded
  banner strings, never guessed; ports inferred from UCI config → inetd.conf
  → init.d launch flags → known defaults. New "Network Services" tab +
  dashboard service/port-count cards. Fixed duplicate service counting from
  same-named config/init.d files vs. the real ELF binary.
- **v3.4** — Real certificate detection (RSA vs. non-RSA per certificate,
  bundle/chain-aware, via the `cryptography` library instead of a PEM-header
  guess). Dashboard gains component/config-file/certificate counts and a
  BusyBox overview card row.
- **v3.3** — Fixed a v3.2 regression where config files silently lost their
  click-to-preview affordance. Binaries/Scripts tabs moved from `?all=1`
  bulk loads to real server-side pagination.
- **v3.2** — New "config" file classification (extension/basename/UCI-path/
  content-sniff) with a server-side Files-tab Kind filter. New
  `config_audit.py` content-hardening rule (telnet, anonymous FTP, debug
  mode, default SNMP community strings, disabled TLS verification, WPS,
  UPnP left enabled). CVE numbers throughout the UI now link to NVD.
  Zero-dependency syntax highlighting for file/BusyBox previews. Fixed
  compare-scan silently reporting "0 added / all removed" instead of a
  clear error on a failed report fetch.
- **v3.0** — Stripped-ELF function-boundary recovery (direct-call + prologue
  discovery, ARM/Thumb auto-detection). CVE sync reliability fixes
  (upstream `cve-bin-tool` bug patches, NVD GitHub-mirror bootstrap
  script). Findings/binaries/scripts/components migrated from one JSON
  blob per job to SQLite with server-side pagination, fixing both a UI
  crash on large scans and a hidden export-truncation bug. New BusyBox
  applet audit tab (compiled vs. reference-list diff). Fixed a severe
  compare-scan accuracy bug caused by absolute-path fingerprint matching.
  Fixed the dedup cache silently serving pre-upgrade reports after an
  analyzer version bump.
- **v2.0** — Bilingual docs (this `README.zh-CN.md`), a Tech stack section,
  and a References & acknowledgements section (crediting EMBA and
  cve-bin-tool).
- **v1.0** — Initial release: multi-arch disassembly & import-call
  resolution (x86/x86_64, ARM, ARM Thumb-2, AArch64, MIPS LE/BE),
  vulnerability discovery (dangerous functions, taint/reachability,
  cross-binary taint, CVE correlation, CycloneDX SBOM, prioritization +
  triage persistence), embedded-secrets and script-injection detection,
  filesystem hardening, optional Ghidra decompilation, and the Go service
  layer + Alpine.js web UI.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).

Apache-2.0 rather than MIT for two reasons that matter to a dual-use analysis tool: it
grants patent rights explicitly, and it requires anyone redistributing a modified version
to say so, which keeps a fork that changes detection behaviour distinguishable from this one.

Third-party components keep their own licenses:

| Component | License | How it is used |
|---|---|---|
| [moria](https://github.com/nmatt0/moria) | MIT | Git submodule under [`moria/`](moria); its own `LICENSE` governs it. Invoked as a subprocess. |
| [cve-bin-tool](https://github.com/intel/cve-bin-tool) | GPL-3.0 | Invoked as a subprocess only, never imported (`shutil.which` + `subprocess.run` in `ifda/vuln/cve_bin_tool.py`). Running a GPL program from a separate process does not make this project a derivative work of it, which is what leaves this license choice open. |
| [Ghidra](https://ghidra-sre.org/) | Apache-2.0 | Optional; invoked as a subprocess in headless mode. |
| [Alpine.js](https://alpinejs.dev/) | MIT | Vendored at `service/web/vendor/alpine.min.js`, served as-is. |
| capstone, pyelftools, modernc.org/sqlite | BSD | Imported as libraries; all permissive and Apache-2.0 compatible. |

If you redistribute a build, ship `LICENSE` with it, and keep the vendored Alpine.js and
submodule license files intact.

## Next iterations

- Replace heuristic taint with angr behind the existing `detect_taint_paths` /
  `detect_cross_binary_taint` interfaces.
- FR-VUL-4: integer-overflow-into-alloc/copy detection (skipped so far — a
  naive "tainted size reaches malloc/realloc" sink would be too noisy given
  how ubiquitous allocation is; needs real argument-level analysis, e.g. spot
  a multiply feeding the size operand, not just reachability).
- FR-VUL-6 optional sandboxed emulation to confirm reachability, and true
  dynamic network-service probing (distinct from the static, signature-based
  service identification already shipped — see `inventory/service_id.py`).
- FR-REP-2 SPDX output alongside CycloneDX.
- Service layer: unify job-queue storage (`service/job.go`, per-job JSON
  files) with the report store (`service/reportdb.go`, SQLite) onto one
  backend. Auth (pbkdf2 + per-account lockout + login CAPTCHA, `service/auth.go`
  + `service/captcha.go`) and persistent report storage are already built.

Call resolution for x86/x86_64, ARM, ARM Thumb-2, AArch64, and MIPS LE/BE is
all in place.
