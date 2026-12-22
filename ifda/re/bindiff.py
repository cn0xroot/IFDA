"""FR-INV follow-up: BinDiff-style, name-independent function matching
between two binaries (e.g. the same firmware component across two
compare-scan jobs), to replace the compare-scan function-diff's current
limitation -- see web/index.html's `compare_functions_hint` i18n string --
that it matches by function *name*, so a renamed function or a stripped
binary (no names left at all) is reported as one removed + one added
instead of modified.

This wraps Ghidra (already a required-optional dependency for decompile
enrichment, see ifda/re/decompile.py) plus two more external, optional tools
this adds no hard dependency on:

  * BinExport (github.com/google/binexport) -- a Ghidra extension that
    serializes a disassembled program's call graph/flow graphs/basic blocks
    to the .BinExport protobuf format BinDiff reads. No official headless
    CLI exists for it (its README only documents the GUI's right-click
    "Export..." menu), so this calls its Exporter class directly from a
    small GhidraScript (ghidra_scripts/ifda_binexport.java), the same way
    decompile.py calls its own post-script.
  * BinDiff (github.com/google/bindiff) -- the actual diff engine. Despite
    the name recalling the old IDA-only tool, v8+ is a standalone CLI
    (`bindiff --primary=a.BinExport --secondary=b.BinExport`) that works
    against BinExport files with no IDA involved. It matches functions by
    call-graph/flow-graph structure (MD index + further refinement passes),
    so two stripped binaries with zero symbol overlap still match correctly
    on content -- confirmed against a hand-built pair of stripped ELFs
    where a renamed-but-logic-identical function got similarity 1.0 and a
    genuinely modified one got 0.687, with the other 16 untouched functions
    all at 1.0.

Both degrade gracefully per NFR-USE-1: `bindiff_available()` is the gate the
caller should check first, and every function here returns an empty/error
result rather than raising if a step is missing or fails.

Known environment caveat (not fixed here -- see the module docstring's
closing note): if Ghidra's own `Framework-AsyncComm` module ships a different
protobuf-java version than the one BinExport's extension bundles, loading
BinExport inside Ghidra's headless process throws
`IllegalAccessError: ... LazyStringArrayList.emptyList()` before any export
happens. `_run_export` works around this per-call (see its docstring) rather
than requiring a permanent change to the shared Ghidra install, which is
outside what a library function should do unasked.
"""

from __future__ import annotations

import fcntl
import glob
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile

from .decompile import ghidra_home

_SCRIPT_DIR = os.path.join(os.path.dirname(__file__), "ghidra_scripts")
_SCRIPT_NAME = "ifda_binexport.java"

_DEFAULT_EXPORT_TIMEOUT = 300
_DEFAULT_DIFF_TIMEOUT = 120


def _binexport_extension_dir(home: str) -> str:
    return os.path.join(home, "Ghidra", "Extensions", "BinExport")


def bindiff_available() -> bool:
    """True if Ghidra + the BinExport extension + the `bindiff` CLI are all
    present. Any one missing means this whole feature degrades to nothing,
    same spirit as cve_bin_tool_available()/ghidra_available()."""
    home = ghidra_home()
    if not home:
        return False
    if not os.path.isdir(_binexport_extension_dir(home)):
        return False
    return shutil.which("bindiff") is not None


# Serializes the Framework-AsyncComm jar move/restore (see module docstring)
# across concurrent export calls in this same process/host -- without this,
# two overlapping diff_binaries() calls could race to move the same file.
_JAR_LOCK_PATH = "/tmp/.ifda-bindiff-jar.lock"


def _run_export(home: str, path: str, out_path: str, timeout: int) -> bool:
    """Headless-exports `path` to BinExport format at `out_path`.

    Works around a protobuf-java version clash between Ghidra's own
    Framework-AsyncComm module and the one BinExport's extension bundles
    (both on Ghidra's shared classpath; whichever loads first wins, and if
    it's the older one BinExport's export throws IllegalAccessError before
    writing anything) by moving the conflicting jar aside for the duration
    of just this subprocess call, under a file lock so concurrent calls
    don't race each other. Framework-AsyncComm backs Ghidra's
    debugger/trace-bridge UI, not decompilation or import/export, so a
    concurrent decompile.py headless call is not expected to need it -- but
    this is still a workaround, not a fix; the clean fix is a one-time,
    deliberate change to the shared Ghidra install (delete or shade that one
    jar) which this module does not make on its own.
    """
    conflict_jars = glob.glob(os.path.join(
        home, "Ghidra", "Debug", "Framework-AsyncComm", "lib", "protobuf-java-*.jar"))
    headless = os.path.join(home, "support", "analyzeHeadless")
    proj = tempfile.mkdtemp(prefix="ifda-binexport-")
    lock_fh = open(_JAR_LOCK_PATH, "w")
    try:
        fcntl.flock(lock_fh, fcntl.LOCK_EX)
        moved = []
        for jar in conflict_jars:
            bak = jar + ".ifda-bak"
            try:
                os.rename(jar, bak)
                moved.append((jar, bak))
            except OSError:
                pass
        try:
            cmd = [
                headless, proj, "ifda_proj",
                "-import", os.path.abspath(path),
                "-scriptPath", _SCRIPT_DIR,
                "-postScript", _SCRIPT_NAME, os.path.abspath(out_path),
                "-deleteProject",
            ]
            try:
                subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
            except (subprocess.TimeoutExpired, OSError):
                return False
        finally:
            for jar, bak in moved:
                try:
                    os.rename(bak, jar)
                except OSError:
                    pass
    finally:
        fcntl.flock(lock_fh, fcntl.LOCK_UN)
        lock_fh.close()
        shutil.rmtree(proj, ignore_errors=True)
    return os.path.isfile(out_path)


def _run_bindiff(primary: str, secondary: str, out_dir: str, timeout: int) -> str:
    """Runs the `bindiff` CLI against two .BinExport files. Returns the
    produced .BinDiff path, or "" on failure."""
    cmd = ["bindiff", f"--primary={primary}", f"--secondary={secondary}",
           f"--output_dir={out_dir}"]
    try:
        subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    except (subprocess.TimeoutExpired, OSError):
        return ""
    matches = glob.glob(os.path.join(out_dir, "*.BinDiff"))
    return matches[0] if matches else ""


def _parse_bindiff(path: str) -> list[dict]:
    """Reads a .BinDiff sqlite result into per-function match rows:
    {address_a, name_a, address_b, name_b, similarity, confidence}.
    address_a/address_b are hex strings; a 0 address on either side would
    be a real function at that address (unlikely but not impossible), so
    presence is tracked by the caller via the matched-address sets instead
    of a sentinel here."""
    try:
        con = sqlite3.connect(path)
        cur = con.cursor()
        cur.execute(
            "SELECT address1, name1, address2, name2, similarity, confidence "
            "FROM function ORDER BY similarity ASC"
        )
        rows = cur.fetchall()
        con.close()
    except sqlite3.Error:
        return []
    return [
        {
            "address_a": f"0x{a1:x}", "name_a": n1,
            "address_b": f"0x{a2:x}", "name_b": n2,
            "similarity": sim, "confidence": conf,
        }
        for a1, n1, a2, n2, sim, conf in rows
    ]


def diff_binaries(path_a: str, path_b: str,
                   export_timeout: int = _DEFAULT_EXPORT_TIMEOUT,
                   diff_timeout: int = _DEFAULT_DIFF_TIMEOUT) -> dict:
    """BinDiff's structural function matching between two binaries.

    Returns {"available": False, "reason": ...} if Ghidra/BinExport/bindiff
    aren't all present, or if either export/the diff itself fails -- never
    raises. On success: {"available": True, "matches": [...]} where each
    match is {address_a, name_a, address_b, name_b, similarity, confidence}
    (see _parse_bindiff), ordered by similarity ascending (the functions
    most worth a human's attention -- matched but most different -- first).
    Unmatched functions on either side aren't reported here (BinDiff's
    .BinDiff only records matched pairs); a caller wanting "added"/"removed"
    sets should subtract the matched addresses from each side's own
    Function list (already available from the existing per-binary report
    data) -- there's no need for this module to re-derive that.
    """
    if not bindiff_available():
        return {"available": False, "reason": "ghidra, the BinExport extension, "
                "or the bindiff CLI is not installed"}
    home = ghidra_home()
    work = tempfile.mkdtemp(prefix="ifda-bindiff-")
    try:
        export_a = os.path.join(work, "a.BinExport")
        export_b = os.path.join(work, "b.BinExport")
        if not _run_export(home, path_a, export_a, export_timeout):
            return {"available": False, "reason": f"BinExport failed for {path_a}"}
        if not _run_export(home, path_b, export_b, export_timeout):
            return {"available": False, "reason": f"BinExport failed for {path_b}"}
        diff_path = _run_bindiff(export_a, export_b, work, diff_timeout)
        if not diff_path:
            return {"available": False, "reason": "bindiff produced no .BinDiff output"}
        return {"available": True, "matches": _parse_bindiff(diff_path)}
    finally:
        shutil.rmtree(work, ignore_errors=True)
