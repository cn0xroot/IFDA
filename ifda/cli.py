"""CLI entrypoint (FR-RE-7 scriptable surface / FR-INT-1 precursor).

    ifda analyze <path> [--json out.json] [--md out.md] [--chart out.png] [--triage triage.json]
    ifda chart <slices.json> <out.png>
    ifda extract <image> --out <dir>
    ifda triage <triage.json> <finding_id> <state>
    ifda bindiff <binary_a> <binary_b> [--json out.json]
    ifda binary-compare <path_a> <path_b>
"""

from __future__ import annotations

import argparse
import json
import sys

from .pipeline import analyze
from .report import write_json, render_markdown, render_cyclonedx, render_dir_pie_chart, render_pie_chart
from .report.json_report import to_json_str
from .model import TriageState
from .vuln import TriageStore
from .vuln.cve import load_db
from .vuln.cve_bin_tool import (
    cve_bin_tool_available, list_checkers, db_stats, search_cve, search_by_component,
)
from .ingest import identify_and_extract
from .re.bindiff import diff_binaries


def _cmd_analyze(args) -> int:
    progress = None
    if args.progress:
        # Machine-readable progress for the service layer: one JSON object per
        # line on stderr, prefixed so it is trivially separable from other logs.
        def progress(ev):
            sys.stderr.write("@@IFDA@@" + json.dumps(ev) + "\n")
            sys.stderr.flush()

    report = analyze(args.target, triage_path=args.triage, progress=progress,
                     decompile=args.decompile, max_disasm_mb=args.max_disasm_mb,
                     disable_cve_bin_tool_sharding=args.disable_cve_bin_tool_sharding)

    if args.chart:
        # Runs before write_json below so the renderer actually used ("cuda"
        # or "cpu") is captured in the JSON report too.
        report.dir_chart_renderer = render_dir_pie_chart(report.dir_breakdown, args.chart)

    if args.json:
        write_json(report, args.json)
    if args.md:
        with open(args.md, "w") as fh:
            fh.write(render_markdown(report))
    if args.sbom:
        with open(args.sbom, "w") as fh:
            fh.write(render_cyclonedx(report))

    if not args.json and not args.md and not args.sbom:
        # Default: JSON to stdout for piping / API parity.
        print(to_json_str(report))
    else:
        crit = sum(1 for f in report.findings if f.severity.value in ("critical", "high"))
        print(
            f"Analyzed {len(report.binaries)} binaries, "
            f"{len(report.findings)} findings ({crit} high/critical).",
            file=sys.stderr,
        )
    return 0


def _cmd_chart(args) -> int:
    """Renders an arbitrary named-slice pie chart (compare-scan function-diff
    counts, or anything else outside a full `analyze` run) -- CUDA if a
    device is available, CPU otherwise. See ifda/report/piechart.py."""
    with open(args.slices) as fh:
        slices = json.load(fh)
    renderer = render_pie_chart(slices, args.out)
    print(json.dumps({"renderer": renderer}))
    return 0


def _cmd_extract(args) -> int:
    """FR-ING/FR-EXT: identifies and extracts a raw firmware image via
    `moria` (see ifda/ingest). Deliberately does not pick "the" rootfs among
    however many filesystem regions it finds -- that's a human call, made by
    resubmitting one of the reported region paths as either another
    `extract` (if it's still packed) or an `analyze` target (if it's a real
    directory tree) via the service layer, not automated here."""
    def emit(stage: str, pct: int, detail: str = "") -> None:
        if args.progress:
            sys.stderr.write("@@IFDA@@" + json.dumps({"stage": stage, "pct": pct, "detail": detail}) + "\n")
            sys.stderr.flush()

    emit("identify", 10, f"running moria against {args.target}")
    result = identify_and_extract(args.target, args.out)
    emit("done", 100, f"{len(result.get('regions', []))} region(s) found")

    if args.json:
        with open(args.json, "w") as fh:
            json.dump(result, fh, indent=2)
    else:
        print(json.dumps(result, indent=2))

    if result.get("error"):
        print(f"extract failed: {result['error']}", file=sys.stderr)
        return 1
    usable = sum(1 for r in result["regions"] if r["usable"])
    print(f"Found {len(result['regions'])} region(s), {usable} extracted successfully.", file=sys.stderr)
    return 0


def _cmd_triage(args) -> int:
    store = TriageStore(args.store)
    store.set(args.finding_id, TriageState(args.state))
    print(f"Set {args.finding_id} -> {args.state}")
    return 0


def _cmd_vulndb(args) -> int:
    """Report what the CVE-correlation stages actually cover: the small
    curated fallback DB (offline, always available) plus cve-bin-tool's much
    broader checker set (FR-VUL-1), if installed. Consumed by the Go
    service's GET /api/vulndb so the web UI doesn't imply coverage is only
    the curated DB's handful of components."""
    checkers = list_checkers()
    counts = db_stats()
    doc = {
        "curated": load_db(),
        "cve_bin_tool": {
            "available": cve_bin_tool_available(),
            "checkers": checkers,
            "checker_count": len(checkers),
            "data_sources": ["NVD", "OSV", "RedHat", "GitLab Advisory", "Curl"],
            "cve_counts": counts,
            "cve_count_total": sum(counts.values()),
        },
    }
    print(json.dumps(doc))
    return 0


def _cmd_vulndb_search(args) -> int:
    """Look up CVEs in the local synced database by CVE number or keyword.
    Consumed by the Go service's GET /api/vulndb/search for the web UI's
    CVE-database search box."""
    print(json.dumps(search_cve(args.query, limit=args.limit)))
    return 0


def _cmd_vulndb_component(args) -> int:
    """Find CVEs affecting a component (optionally at one version).
    Consumed by the Go service's GET /api/vulndb/component for the web
    UI's "search by component/version" box."""
    print(json.dumps(search_by_component(
        args.product, version=args.version or "", vendor=args.vendor or "",
        limit=args.limit,
    )))
    return 0


def _cmd_bindiff(args) -> int:
    """FR-INV follow-up: BinDiff-style structural function matching between
    two binaries (ifda/re/bindiff.py), for the Go service's compare-scan
    "deep dive on one binary" step -- shelled out to the same way chart/
    vulndb are, since this needs the Python-side Ghidra/BinDiff wrapper, not
    anything Go can do on its own."""
    # diff_binaries() never raises -- {"available": False, "reason": ...} is
    # its normal, fully-described outcome for a missing dependency or a
    # failed export/diff, same contract as every other optional-dependency
    # result elsewhere in this file (_cmd_analyze's --decompile, etc). Exit
    # 0 whenever that JSON made it to stdout, same as every other subcommand
    # below: the caller (service/bindiff.go) reads `available`/`reason` out
    # of the body, not the exit code, and a nonzero exit here used to make
    # it discard that body entirely and report a bare "exit status 1".
    result = diff_binaries(args.binary_a, args.binary_b)
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(result, fh)
    else:
        print(json.dumps(result))
    return 0


def _cmd_binary_compare(args) -> int:
    """Compare-scan's other "deep dive" entry point: unlike getBinaryDiff
    (which needs two *completed scan jobs* to validate against before it
    will shell out to `ifda bindiff`), this is for a person who just has
    two binary paths on disk and wants file info + a string diff without
    ever having run analyze() on either one. Reuses the same ELF-loader
    helpers analyze() itself uses (ifda/loader/elf.py's file_hashes/
    extract_strings) rather than re-deriving hashes or string extraction,
    but deliberately stops there -- added/removed-string diffing and
    sensitive-keyword matching are the Go service's job (reportdb.go's
    CompareJobs already does both, keyed off a client-supplied keyword
    list; duplicating that here in Python would be two copies to keep in
    sync). Structural BinDiff matching, if the caller wants it, is a
    separate on-demand step through the existing /api/compare/binary-diff
    endpoint (service/bindiff.go) -- one BinDiff pass is a Ghidra analysis
    plus two BinExport exports plus the diff itself, which can take
    minutes, so it stays a deliberate second click rather than bundled
    into this fast path."""
    import os
    from .loader.elf import file_hashes, extract_strings

    def file_info(path: str):
        if not os.path.isfile(path):
            return None
        sha256, md5 = file_hashes(path)
        with open(path, "rb") as fh:
            data = fh.read()
        return {
            "path": path, "size": os.path.getsize(path),
            "sha256": sha256, "md5": md5,
            "strings": extract_strings(data),
        }

    a = file_info(args.path_a)
    b = file_info(args.path_b)
    if a is None or b is None:
        missing = args.path_a if a is None else args.path_b
        print(json.dumps({"error": f"not a file: {missing}"}))
        return 1
    print(json.dumps({"fileA": a, "fileB": b}))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ifda", description="Firmware RE + vuln analysis core")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyze a binary or extracted tree")
    a.add_argument("target")
    a.add_argument("--json", help="write JSON report to this path")
    a.add_argument("--md", help="write Markdown report to this path")
    a.add_argument("--sbom", help="write CycloneDX SBOM JSON to this path")
    a.add_argument("--chart", help="write rootfs directory-composition pie chart PNG to this path")
    a.add_argument("--triage", help="triage state JSON (read + apply)")
    a.add_argument("--progress", action="store_true",
                   help="emit @@IFDA@@<json> progress events on stderr")
    a.add_argument("--decompile", action="store_true",
                   help="enrich findings with Ghidra pseudocode (slow; needs Ghidra)")
    a.add_argument("--disable-cve-bin-tool-sharding", action="store_true", default=None,
                   help="scan the whole target as one cve-bin-tool subprocess instead of "
                        "sharding by top-level subdirectory (overrides "
                        "IFDA_DISABLE_CVE_BIN_TOOL_SHARDING for this run; omitting this flag "
                        "falls back to that env var, same as before it existed; see README.md's "
                        "\"cve-bin-tool parallel sharding\" section)")
    a.add_argument("--max-disasm-mb", type=int, default=None,
                   help="skip full disassembly for any file over this size in MiB "
                        "(default: 64; CVE/import/secret-based detection still runs on it)")
    a.set_defaults(func=_cmd_analyze)

    c = sub.add_parser("chart", help="render a named-slice pie chart PNG (CUDA if available, CPU otherwise)")
    c.add_argument("slices", help="JSON file: [{\"name\": ..., \"value\": ...}, ...]")
    c.add_argument("out", help="output PNG path")
    c.set_defaults(func=_cmd_chart)

    x = sub.add_parser("extract", help="identify + extract a firmware image via moria (FR-ING/FR-EXT)")
    x.add_argument("target", help="raw firmware image (single file) to identify/extract")
    x.add_argument("--out", required=True, help="directory to extract into")
    x.add_argument("--json", help="write result JSON to this path (default: stdout)")
    x.add_argument("--progress", action="store_true",
                   help="emit @@IFDA@@<json> progress events on stderr")
    x.set_defaults(func=_cmd_extract)

    t = sub.add_parser("triage", help="set triage state for a finding")
    t.add_argument("store", help="triage state JSON file")
    t.add_argument("finding_id")
    t.add_argument("state", choices=[s.value for s in TriageState])
    t.set_defaults(func=_cmd_triage)

    v = sub.add_parser("vulndb", help="report CVE-correlation coverage (curated DB + cve-bin-tool)")
    v.set_defaults(func=_cmd_vulndb)

    vs = sub.add_parser("vulndb-search", help="look up CVEs by CVE number or keyword")
    vs.add_argument("--query", required=True)
    vs.add_argument("--limit", type=int, default=50)
    vs.set_defaults(func=_cmd_vulndb_search)

    vc = sub.add_parser("vulndb-component", help="find CVEs affecting a component, optionally at one version")
    vc.add_argument("--product", required=True)
    vc.add_argument("--version", default="")
    vc.add_argument("--vendor", default="")
    vc.add_argument("--limit", type=int, default=200)
    vc.set_defaults(func=_cmd_vulndb_component)

    bd = sub.add_parser("bindiff", help="BinDiff-style structural function match between two binaries")
    bd.add_argument("binary_a")
    bd.add_argument("binary_b")
    bd.add_argument("--json", help="write result JSON to this path (default: stdout)")
    bd.set_defaults(func=_cmd_bindiff)

    bc = sub.add_parser("binary-compare", help="file info + extracted strings for two arbitrary binaries (no scan job needed)")
    bc.add_argument("path_a")
    bc.add_argument("path_b")
    bc.set_defaults(func=_cmd_binary_compare)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
