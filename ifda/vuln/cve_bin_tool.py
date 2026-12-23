"""FR-VUL-1 (broad coverage): correlates the whole target tree against
cve-bin-tool's aggregated NVD/OSV/RedHat/GitLab-Advisory/Curl feeds.

This is a required dependency (see README.md/ENVIRONMENT.md) providing the
broad, EMBA-equivalent CVE coverage (350+ component checkers) that the small
curated `data/vuln_db.json` (cve.py's `correlate_cves`) never aimed to be. It
is a *tree-level* pass — cve-bin-tool ships its own checkers and version
sniffers and manages its own local CVE database, so running it per file
would be redundant and slow. On a large tree it still runs as more than one
subprocess, sharded by top-level subdirectory to work around cve-bin-tool's
own single-threaded scan loop (see _run below) — never per binary. Set
IFDA_DISABLE_CVE_BIN_TOOL_SHARDING=1 to fall back to one subprocess for the
whole tree (see _sharding_enabled and README.md for when that's the better
choice).

It supplements rather than replaces `cve.py`'s fast, offline, deterministic
`correlate_cves()`, which stays in place for the unit test suite (no network
or multi-GB database needed) and for components outside cve-bin-tool's
checker set (e.g. uclibc).

If cve-bin-tool is missing (it is a required dependency but the analysis
pipeline still degrades to a *visible warning* rather than crashing the whole
job per NFR-USE-1 — a stale/offline machine shouldn't lose every other
finding) `cve_bin_tool_available()` returns False and callers should surface
that prominently rather than silently continuing as if nothing were missing.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile

from ..model import ComponentInfo, Evidence, Finding, Severity

RULE = "cve-bin-tool"

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.MEDIUM,  # unrated CVEs default to medium rather than being hidden
}

# cve-bin-tool remarks that mean "not actually a live issue here" when they
# show up unprompted (normally set via --triage-input-file, but some data
# sources annotate them directly).
_SKIP_REMARKS = {"FalsePositive", "NotAffected", "Mitigated"}

# First run per machine downloads/updates a multi-GB CVE database (NVD + OSV +
# RedHat + GitLab Advisory + Curl); subsequent runs just query the local cache.
_DEFAULT_TIMEOUT = 1800

# Cap on parallel cve-bin-tool subprocesses when sharding a scan (see _run).
# Not just "however many shards we have": each subprocess opens its own
# handle onto the same multi-GB local CVE database, so letting shard count
# track a many-core box 1:1 would mean dozens of processes doing that at
# once for no further speedup once cve-bin-tool's own per-file checker loop
# (the actual bottleneck, see _run) stops being the limiting factor.
_MAX_SHARD_WORKERS = 8


def _sharding_enabled(disable_override: bool | None = None) -> bool:
    # IFDA_DISABLE_CVE_BIN_TOOL_SHARDING=1 falls back to one cve-bin-tool
    # subprocess for the whole tree, same as before this module sharded by
    # top-level subdirectory. On by default because sharding only changes
    # wall-clock time, never results (see _run's docstring) -- but it isn't
    # a free win on every firmware tree: one measured on real data is a
    # tree whose root directory holds large standalone archive files
    # (vendor-specific "mount this extra squashfs blob at boot" packaging)
    # that aren't under any top-level subdirectory, so they all land in one
    # shard together and cve-bin-tool's own archive extraction unpacks and
    # deep-scans them there -- a cost sharding-by-subdirectory never
    # accounted for, so that one shard becomes a new bottleneck the split
    # was supposed to remove. See README.md's "cve-bin-tool parallel
    # sharding" section for when to flip this off.
    #
    # `disable_override` lets a caller (the web service, per scan request)
    # take precedence over the process-wide env var without having to
    # mutate os.environ for one job among others running concurrently;
    # None (the CLI's default) falls back to the env var as before.
    if disable_override is not None:
        return not disable_override
    return os.environ.get("IFDA_DISABLE_CVE_BIN_TOOL_SHARDING") != "1"


def cve_bin_tool_available() -> bool:
    # IFDA_DISABLE_CVE_BIN_TOOL lets the unit test suite opt out of shelling
    # out to the real binary + multi-GB CVE database for every seeded fixture
    # (tests/conftest.py sets it); scan_target's own entry-parsing logic is
    # covered by a fixture-driven test instead, mirroring how the live Ghidra
    # test is opt-in via IFDA_GHIDRA_TEST rather than always-on.
    if os.environ.get("IFDA_DISABLE_CVE_BIN_TOOL") == "1":
        return False
    return shutil.which("cve-bin-tool") is not None


def list_checkers() -> list[str]:
    """Component checker names cve-bin-tool ships (350+), for display only.

    Returns [] if cve-bin-tool isn't installed rather than raising, so callers
    (e.g. the `ifda vulndb` CLI surface) can report availability + coverage in
    one shot without a separate try/except at every call site.
    """
    try:
        from cve_bin_tool.checkers import BUILTIN_CHECKERS
    except ImportError:
        return []
    return sorted(BUILTIN_CHECKERS.keys())


_SOURCE_LABELS = {
    "NVD": "NVD", "OSV": "OSV", "REDHAT": "RedHat", "GAD": "GitLab Advisory",
    "CURL": "Curl", "PURL2CPE": "PURL2CPE", "EPSS": "EPSS", "RSD": "RSD",
}


def db_stats() -> dict[str, int]:
    """Live per-data-source CVE entry counts from the local synced database
    (e.g. {"NVD": 287543, "RedHat": 23779, ...}).

    This is what actually answers "how many CVEs does this cover" — the
    number is typically in the tens/hundreds of thousands per source, which
    is why the web UI shows these counts rather than trying to render every
    individual CVE as a browsable table row. Returns {} if cve-bin-tool isn't
    installed or the local database hasn't been synced yet.
    """
    try:
        from cve_bin_tool.output_engine.json_output import db_entries_count
    except ImportError:
        return {}
    try:
        raw = db_entries_count()
    except Exception:
        return {}
    return {_SOURCE_LABELS.get(k, k): v for k, v in raw.items()}


def _cve_db_connection():
    """A read-only sqlite3 connection to the local cve-bin-tool database, or
    None if cve-bin-tool isn't installed or the database hasn't been synced
    yet (same availability contract as db_stats())."""
    import sqlite3

    try:
        from cve_bin_tool.cvedb import CVEDB
    except ImportError:
        return None
    dbpath = CVEDB().dbpath
    if not dbpath.exists():
        return None
    conn = sqlite3.connect(f"file:{dbpath}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


_CVE_ID_RE = None  # set on first use, see search_cve()
_CVE_BARE_ID_RE = None  # "2021-44228" with the "CVE-" prefix left off


def search_cve(query: str, limit: int = 50) -> dict:
    """Look up CVEs in the local synced database by exact/prefix CVE number
    (e.g. "CVE-2021-44228", "CVE-2021-4422", or the bare "2021-44228" with
    the "CVE-" prefix left off) or, failing that, a keyword substring match
    against the description.

    The bare-number case matters: without it, a query like "2026-98232"
    doesn't match the `^CVE-...` exact-id pattern, so it falls through to
    the keyword path and does a `description LIKE '%2026-98232%'` -- which
    can surface an unrelated advisory that merely *mentions* that CVE
    number in its own text (e.g. a distro advisory cross-referencing it)
    instead of the CVE itself, with no indication anything went wrong.

    One CVE can have a row per data_source (NVD/OSV/...) with slightly
    different descriptions/scores; rows are merged into one result per CVE
    number, keeping the highest score and listing every source that has it.
    Returns {"results": [...], "truncated": bool} — empty results (not an
    error) if cve-bin-tool isn't installed/synced, so callers can render
    "no matches" the same way for both cases.
    """
    global _CVE_ID_RE, _CVE_BARE_ID_RE
    if _CVE_ID_RE is None:
        import re

        _CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
        _CVE_BARE_ID_RE = re.compile(r"^\d{4}-\d+$")

    conn = _cve_db_connection()
    if conn is None:
        return {"results": [], "truncated": False}

    q = query.strip()
    if not q:
        return {"results": [], "truncated": False}

    cur = conn.cursor()
    exact_id = q if _CVE_ID_RE.match(q) else (
        f"CVE-{q}" if _CVE_BARE_ID_RE.match(q) else None
    )
    rows = []
    if exact_id is not None:
        cur.execute(
            "SELECT cve_number, severity, score, cvss_version, cvss_vector, "
            "data_source, last_modified, description FROM cve_severity "
            "WHERE cve_number = ? COLLATE NOCASE ORDER BY cve_number",
            (exact_id,),
        )
        rows = cur.fetchall()

    if not rows:
        # Either not shaped like a CVE id, or a well-formed id that just
        # isn't in the database -- try it as a keyword either way.
        like = f"%{q}%"
        cur.execute(
            "SELECT cve_number, severity, score, cvss_version, cvss_vector, "
            "data_source, last_modified, description FROM cve_severity "
            "WHERE cve_number LIKE ? COLLATE NOCASE OR description LIKE ? COLLATE NOCASE "
            "ORDER BY score DESC LIMIT ?",
            (f"{q}%", like, limit * 4),  # over-fetch: several rows merge into one CVE
        )
        rows = cur.fetchall()
    conn.close()

    merged: dict[str, dict] = {}
    for row in rows:
        cve_num = row["cve_number"]
        entry = merged.setdefault(
            cve_num,
            {
                "cve_number": cve_num,
                "severity": "unknown",
                "score": None,
                "cvss_version": None,
                "cvss_vector": None,
                "description": "",
                "sources": [],
                "last_modified": row["last_modified"],
            },
        )
        entry["sources"].append(row["data_source"])
        score = row["score"]
        try:
            score = float(score)
        except (TypeError, ValueError):
            score = None
        if score is not None and (entry["score"] is None or score > entry["score"]):
            entry["score"] = score
            entry["severity"] = row["severity"]
            entry["cvss_version"] = row["cvss_version"]
            entry["cvss_vector"] = row["cvss_vector"]
        if not entry["description"] or entry["description"] == "unknown":
            desc = row["description"]
            if desc and desc != "unknown":
                entry["description"] = desc

    results = sorted(
        merged.values(), key=lambda e: (e["score"] or -1), reverse=True
    )[:limit]
    return {"results": results, "truncated": len(merged) > limit}


def search_by_component(
    product: str, version: str = "", vendor: str = "", limit: int = 200
) -> dict:
    """Find CVEs affecting a component, optionally narrowed to one version,
    using the same cve_range matching cve-bin-tool's own scanner uses
    (exact `version` rows, plus version-range rows compared with
    cve-bin-tool's own Version class so "2.4.3 < 2.4.10" etc. is handled
    correctly rather than as a naive string compare).

    `vendor` is optional — most components only ever appear under one
    vendor in the data, so leaving it blank matches any. Returns the same
    {"results": [...], "truncated": bool} shape as search_cve(), one entry
    per matched CVE number (merged across data sources).
    """
    conn = _cve_db_connection()
    if conn is None:
        return {"results": [], "truncated": False}

    product = product.strip()
    if not product:
        return {"results": [], "truncated": False}
    vendor = vendor.strip()

    cur = conn.cursor()
    vendor_clause = "AND vendor LIKE ? COLLATE NOCASE" if vendor else ""
    params: list[str] = [f"%{product}%"]
    if vendor:
        params.append(f"%{vendor}%")

    cur.execute(
        f"SELECT DISTINCT cve_number, vendor, product, version, "
        f"versionStartIncluding, versionStartExcluding, "
        f"versionEndIncluding, versionEndExcluding "
        f"FROM cve_range WHERE product LIKE ? COLLATE NOCASE {vendor_clause}",
        params,
    )
    range_rows = cur.fetchall()

    cve_numbers: set[str] = set()
    if version.strip():
        try:
            from cve_bin_tool.version_compare import Version
        except ImportError:
            conn.close()
            return {"results": [], "truncated": False}

        parsed_version = Version(version.strip())
        RANGE_UNSET = ""
        for row in range_rows:
            if row["version"] not in ("", "*", None) and row["version"] == version.strip():
                cve_numbers.add(row["cve_number"])
                continue
            if row["version"] not in ("*", None):
                continue  # a specific, non-matching version -- not a range row

            start_inc = row["versionStartIncluding"]
            start_exc = row["versionStartExcluding"]
            end_inc = row["versionEndIncluding"]
            end_exc = row["versionEndExcluding"]

            passes_start = (
                (start_inc not in (RANGE_UNSET, None) and parsed_version >= Version(start_inc))
                or (start_exc not in (RANGE_UNSET, None) and parsed_version > Version(start_exc))
                or (start_inc in (RANGE_UNSET, None) and start_exc in (RANGE_UNSET, None))
            )
            passes_end = (
                (end_inc not in (RANGE_UNSET, None) and parsed_version <= Version(end_inc))
                or (end_exc not in (RANGE_UNSET, None) and parsed_version < Version(end_exc))
                or (end_inc in (RANGE_UNSET, None) and end_exc in (RANGE_UNSET, None))
            )
            if passes_start and passes_end:
                cve_numbers.add(row["cve_number"])
    else:
        cve_numbers = {row["cve_number"] for row in range_rows}

    if not cve_numbers:
        conn.close()
        return {"results": [], "truncated": False}

    truncated = len(cve_numbers) > limit
    numbers = list(cve_numbers)[:limit]
    placeholders = ",".join("?" * len(numbers))
    cur.execute(
        f"SELECT cve_number, severity, score, cvss_version, cvss_vector, "
        f"data_source, last_modified, description FROM cve_severity "
        f"WHERE cve_number IN ({placeholders})",
        numbers,
    )
    sev_rows = cur.fetchall()
    conn.close()

    merged: dict[str, dict] = {}
    for row in sev_rows:
        cve_num = row["cve_number"]
        entry = merged.setdefault(
            cve_num,
            {
                "cve_number": cve_num,
                "severity": "unknown",
                "score": None,
                "cvss_version": None,
                "cvss_vector": None,
                "description": "",
                "sources": [],
                "last_modified": row["last_modified"],
            },
        )
        entry["sources"].append(row["data_source"])
        score = row["score"]
        try:
            score = float(score)
        except (TypeError, ValueError):
            score = None
        if score is not None and (entry["score"] is None or score > entry["score"]):
            entry["score"] = score
            entry["severity"] = row["severity"]
            entry["cvss_version"] = row["cvss_version"]
            entry["cvss_vector"] = row["cvss_vector"]
        if not entry["description"] or entry["description"] == "unknown":
            desc = row["description"]
            if desc and desc != "unknown":
                entry["description"] = desc

    # Some matched numbers may have no cve_severity row at all (rare, but
    # cve_range rows aren't guaranteed to have a sibling severity row for
    # every source) -- still surface them, just without severity detail.
    for cve_num in numbers:
        merged.setdefault(
            cve_num,
            {
                "cve_number": cve_num, "severity": "unknown", "score": None,
                "cvss_version": None, "cvss_vector": None, "description": "",
                "sources": [], "last_modified": None,
            },
        )

    results = sorted(merged.values(), key=lambda e: (e["score"] or -1), reverse=True)
    return {"results": results, "truncated": truncated}


def _run_one(target: str, timeout: int, exclude: list[str] | None = None) -> list[dict]:
    """Run exactly one cve-bin-tool subprocess over `target`. See _run for
    the sharding that calls this more than once per scan_target() call."""
    with tempfile.TemporaryDirectory(prefix="ifda-cvebin-") as tmp:
        out_file = os.path.join(tmp, "report.json")
        # Invoked via `python -c` (importing _nvd_patch for its side effect)
        # rather than the `cve-bin-tool` console script directly, so the NVD
        # dashboard-403 crash fix in _nvd_patch.py applies without touching
        # the installed cve-bin-tool package on disk. `-n api2` is the
        # maintained NVD API path; the default `json-mirror` depends on a
        # third-party mirror with no uptime guarantee.
        cmd = [
            sys.executable, "-c",
            "import ifda.vuln._nvd_patch; from cve_bin_tool.cli import main; import sys; sys.exit(main())",
            "-f", "json", "--detailed", "-o", out_file,
            "-u", "daily", "-n", "api2", "--disable-version-check",
        ]
        if exclude:
            # Used when this shard is the tree root itself, scanned only for
            # its own direct files while every subdirectory is covered by a
            # sibling shard (see _run) — without this it would re-walk and
            # re-report everything those shards already found.
            cmd += ["-e", ",".join(exclude)]
        cmd.append(target)
        # Deliberately no -q: in cve-bin-tool 3.4, -q suppresses the JSON
        # report write itself (not just console logging), silently leaving
        # out_file missing. We capture_output below so this doesn't leak to
        # our own stdout/stderr anyway. Also note cve-bin-tool's own exit
        # code is 1 whenever it finds *any* CVE (a CI-friendly "fail the
        # build" convention) — success is judged by out_file existing, not
        # by the return code.
        try:
            subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
        except (subprocess.TimeoutExpired, OSError):
            return []
        if not os.path.isfile(out_file):
            return []
        try:
            with open(out_file) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return []


def _run(target: str, timeout: int, progress=None,
         disable_sharding: bool | None = None) -> list[dict]:
    """Scan `target`, sharding across its top-level subdirectories and
    running one cve-bin-tool subprocess per shard in parallel.

    cve-bin-tool's own scan loop (version_scanner.py's recursive_scan ->
    scan_file -> run_checkers) is a plain single-threaded `for` over every
    file in the tree, running all 350+ component checkers against each one
    in turn — it never touches more than one core no matter how many a
    machine has. On a tree with thousands of binaries (a real firmware
    image can easily have 3000+) that loop is the dominant cost of the
    whole analyze() call, and cve-bin-tool exposes no thread/process option
    to fix it from the outside.

    Rather than patch cve-bin-tool's internals (fragile across upstream
    version bumps, and this is a vendored dependency, not our code), this
    splits the *input* instead: one unmodified cve-bin-tool invocation per
    top-level subdirectory, run concurrently. Each shard is independent —
    cve-bin-tool identifies component versions per file, there's no
    cross-file state a split could corrupt — so this changes wall-clock
    time, not results, as long as shards never overlap (see the `-e`
    exclude on the root shard below, which keeps it from re-walking
    subdirectories already covered by their own shard).

    `progress`, if given, is called as `progress(done, total)` once per
    completed shard so a caller (pipeline.analyze's `emit`) can surface
    sharded-scan progress instead of the whole call looking like one opaque
    blocking step. `disable_sharding` overrides the env var for this call
    only (see `_sharding_enabled`).
    """
    if not os.path.isdir(target) or not _sharding_enabled(disable_sharding):
        return _run_one(target, timeout)

    try:
        entries = list(os.scandir(target))
    except OSError:
        return _run_one(target, timeout)
    subdirs = [e.name for e in entries if e.is_dir(follow_symlinks=False)]
    has_files = any(not e.is_dir(follow_symlinks=False) for e in entries)

    if len(subdirs) < 2:
        # Nothing worth splitting -- a flat directory of files, or just one
        # subdirectory -- so the single-process path is both simpler and
        # exactly as fast.
        return _run_one(target, timeout)

    shards: list[tuple[str, list[str] | None]] = [
        (os.path.join(target, d), None) for d in subdirs
    ]
    if has_files:
        shards.append((target, subdirs))

    results: list[dict] = []
    # A component cve-bin-tool can't pin to a specific file (it reports
    # these with location "NotFound" -- seen in practice for e.g. a
    # version string it recognizes without a matching binary signature)
    # gets detected independently by every shard that happens to contain
    # whatever triggered it, so without this the same (product, version,
    # cve) would come back once per matching shard instead of once overall
    # -- exactly the duplicate-finding-id failure mode Finding.fingerprint()
    # warns about in model.py, since two such entries carry identical
    # product/version/cve/location and so hash to the same id.
    seen: set[tuple[str, str, str, str]] = set()
    max_workers = min(_MAX_SHARD_WORKERS, os.cpu_count() or 1, len(shards))
    total_shards = len(shards)
    done_shards = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [
            pool.submit(_run_one, shard_target, timeout, exclude)
            for shard_target, exclude in shards
        ]
        for fut in concurrent.futures.as_completed(futures):
            done_shards += 1
            if progress:
                try:
                    progress(done_shards, total_shards)
                except Exception:
                    pass
            try:
                shard_entries = fut.result()
            except Exception:
                # One shard's subprocess misbehaving shouldn't sink CVEs
                # found by the others -- same "never raises, degrades to
                # fewer results" contract _run_one already keeps on its own.
                continue
            for e in shard_entries:
                key = (
                    e.get("product", ""), e.get("version", ""),
                    e.get("cve_number", ""), e.get("location", ""),
                )
                if key in seen:
                    continue
                seen.add(key)
                results.append(e)
    return results


def scan_target(target: str, timeout: int = _DEFAULT_TIMEOUT, progress=None,
                 disable_sharding: bool | None = None) -> tuple[list[Finding], list[ComponentInfo]]:
    """Scan `target` with cve-bin-tool. Returns (findings, components).

    Empty on any failure (missing binary, timeout, bad output) — the caller
    decides whether/how to warn; this never raises. `progress`/`disable_sharding`
    are passed straight through to `_run` -- see its docstring.
    """
    if not cve_bin_tool_available():
        return [], []
    try:
        entries = _run(target, timeout, progress=progress, disable_sharding=disable_sharding)
    except Exception:
        return [], []

    findings: list[Finding] = []
    comps: dict[tuple[str, str], ComponentInfo] = {}
    for e in entries:
        product, version = e.get("product", ""), e.get("version", "")
        if not product or not version:
            continue
        if e.get("remarks") in _SKIP_REMARKS:
            continue
        key = (product, version)
        comp = comps.setdefault(key, ComponentInfo(name=product, version=version))
        location = e.get("location", "") or target
        if location not in comp.binaries:
            comp.binaries.append(location)

        cve = e.get("cve_number", "")
        if not cve:
            continue
        sev = _SEVERITY_MAP.get((e.get("severity") or "UNKNOWN").upper(), Severity.MEDIUM)
        f = Finding(
            id="",
            title=f"{product} {version}: {cve}",
            vuln_class="known_cve",
            severity=sev,
            confidence=0.7,
            component=f"{product}@{version}",
            rule=RULE,
            description=e.get("description", "") or e.get("comments", ""),
            remediation=f"Upgrade {product} to a fixed release.",
            cve_ids=[cve],
            evidence=[Evidence(binary=location)],
        )
        f.id = f.fingerprint()
        findings.append(f)

    return findings, list(comps.values())
