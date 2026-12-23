"""Runtime patches for cve-bin-tool 3.4 bugs in OSV_Source
(data_sources/osv_source.py) that between them mean a full OSV sync never
actually completes on an ordinary network (confirmed independently on two
machines -- see the "CVE 同步管线：问题与修复" doc from the parallel
session's investigation).

1. fetch_cves() opens its aiohttp session with no explicit timeout, so it
   gets aiohttp's module-level DEFAULT_TIMEOUT = ClientTimeout(total=300) --
   a hard 5-minute cap on the *whole* download, not just a read stall. A
   full sync fetches ~100 ecosystems' "all.zip" files concurrently, which
   routinely takes longer than that end-to-end, especially through a proxy,
   so the whole fetch_cves() call raises asyncio.TimeoutError every single
   run. That exception is caught by get_cve_data()'s own try/except (which
   logs "Unable to fetch OSV CVEs, skipping OSV." at ERROR and returns empty
   data), so the symptom looks like a silent no-op rather than a crash --
   confirmed by timing it: it always failed at almost exactly 5:00 elapsed.
   Fix: override the module-level DEFAULT_TIMEOUT aiohttp.ClientSession()
   falls back to when no explicit timeout is given, dropping the overall
   cap but keeping per-read/connect stall timeouts -- matches what a human
   running `curl` through the same network would tolerate. This affects
   every cve-bin-tool data source that doesn't pass its own timeout
   (NVD/EPSS/etc already pass their own), not just OSV.

2. format_data() assumes every OSV entry's severity/affected-package data is
   present and well-formed (e.g. unconditionally reads package["name"] and
   indexes severity[0] after only checking "CVSS_V3" is *some* entry's
   type). A single malformed/incomplete entry anywhere in the (literally
   millions of) OSV records raises, which -- being outside fetch_cves()'s
   own try/except -- is NOT caught by get_cve_data(), and propagates up
   through CVEDB.get_data()'s asyncio.gather(), aborting the *entire*
   database refresh (the "Rolling back the cache to its previous state"
   message is this: CVEDB's own crash-safety net discarding all progress,
   NVD/GAD/RedHat included, from that run). Fix: call the original
   format_data() one entry at a time and skip (logging) whichever ones
   raise, instead of reimplementing its parsing logic.

3. parse_filename() (only reached in incremental mode) assumes every
   `gsutil ls -l` output line splits into a 2-column (timestamp, path)
   shape; a non-data line (e.g. the trailing "TOTAL:" summary row gsutil
   prints) doesn't, and str[-2] on a short list is an IndexError that
   again isn't caught anywhere. Fix: treat an unparseable line as "not a
   new file" instead of raising.

4. A first run that fails partway (e.g. hits bug 1 before this patch is
   applied) leaves an empty ~/.cache/cve-bin-tool/osv/ directory behind.
   fetch_cves() only forces a full download when that directory doesn't
   exist yet; finding it already there (even empty) can route a later run
   down the incremental path, which only looks for *changed* files and so
   never backfills the historical data that was never downloaded. Fix:
   before syncing, remove the osv/ cache directory if it exists and is
   still empty, so fetch_cves() takes its normal "no data yet" branch.

Imported for its side effect by sync_vuln_db.py, alongside _nvd_patch --
patches the installed package at runtime rather than editing it on disk, so
`pip install`/`conda update` of cve-bin-tool is unaffected.
"""
from __future__ import annotations

import datetime
from pathlib import Path

import aiohttp.client
from cve_bin_tool.data_sources import DISK_LOCATION_DEFAULT, osv_source
from cve_bin_tool.log import LOGGER

_SOURCE_LOGGER = LOGGER.getChild("CVEDB")

# Bug 1: drop the overall cap, keep stall timeouts -- see module docstring.
aiohttp.client.DEFAULT_TIMEOUT = aiohttp.ClientTimeout(
    total=None, sock_connect=60, sock_read=300
)

# Bug 4: a leftover empty osv/ dir from an earlier failed run would
# otherwise make fetch_cves() wrongly take the incremental path.
_osv_cache_dir = Path(DISK_LOCATION_DEFAULT) / "osv"
if _osv_cache_dir.is_dir() and not any(_osv_cache_dir.iterdir()):
    _osv_cache_dir.rmdir()


def _parse_filename_safe(self, str):
    """Bug-fixed copy of OSV_Source.parse_filename (see module docstring,
    bug 3): an unparseable line means "not a new file", not a crash."""
    try:
        str = str.split("  ")
        filename = str[-1]

        if "zip" in filename:
            return None, None

        filename = filename.split("/")[-1] + "json"
        timestamp = datetime.datetime.strptime(str[-2], "%Y-%m-%dT%H:%M:%SZ")

        return filename, timestamp
    except (IndexError, ValueError) as e:
        _SOURCE_LOGGER.debug(f"OSV: skipping unparseable gsutil listing line: {e}")
        return None, None


_orig_format_data = osv_source.OSV_Source.format_data


def _format_data_safe(self, all_cve_entries):
    """Isolates each entry through the *original* format_data() (see module
    docstring, bug 2): a malformed entry is logged and skipped instead of
    aborting the whole sync (and with it, every other data source's
    progress this run)."""
    severity_data = []
    affected_data = []
    skipped = 0

    for entry in all_cve_entries:
        try:
            sev, aff = _orig_format_data(self, [entry])
            severity_data.extend(sev)
            affected_data.extend(aff)
        except Exception as e:
            skipped += 1
            cve_id = entry.get("id", "?") if isinstance(entry, dict) else "?"
            _SOURCE_LOGGER.debug(f"OSV: skipping malformed entry {cve_id}: {e}")

    if skipped:
        _SOURCE_LOGGER.info(f"OSV: skipped {skipped} malformed entries")

    return severity_data, affected_data


osv_source.OSV_Source.parse_filename = _parse_filename_safe
osv_source.OSV_Source.format_data = _format_data_safe
