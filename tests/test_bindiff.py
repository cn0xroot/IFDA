"""Tests for ifda/re/bindiff.py (FR-INV follow-up: BinDiff-style structural
function matching, see that module's docstring for why)."""

import json
import os
import shutil
import sqlite3
import subprocess

import pytest

from ifda.re.bindiff import bindiff_available, diff_binaries, _parse_bindiff


def test_degrades_without_bindiff(monkeypatch):
    """NFR-USE-1: missing Ghidra/BinExport/bindiff -> a clear unavailable
    result, never an exception."""
    import ifda.re.bindiff as bd

    monkeypatch.setattr(bd, "bindiff_available", lambda: False)
    result = diff_binaries("/nonexistent/a", "/nonexistent/b")
    assert result == {"available": False,
                       "reason": "ghidra, the BinExport extension, or the bindiff CLI is not installed"}


def test_parse_bindiff_reads_function_table(tmp_path):
    """_parse_bindiff against a hand-built sqlite file with the real
    .BinDiff schema's `function` table -- doesn't need bindiff installed,
    just needs the column shape right."""
    db_path = tmp_path / "x.BinDiff"
    con = sqlite3.connect(db_path)
    con.execute(
        "CREATE TABLE function (id INTEGER, address1 INTEGER, name1 TEXT, "
        "address2 INTEGER, name2 TEXT, similarity REAL, confidence REAL)"
    )
    con.execute(
        "INSERT INTO function VALUES (1, 4096, 'foo', 4096, 'bar', 0.42, 0.9)"
    )
    con.execute(
        "INSERT INTO function VALUES (2, 8192, 'baz', 8192, 'baz', 1.0, 0.99)"
    )
    con.commit()
    con.close()

    rows = _parse_bindiff(str(db_path))
    assert rows[0] == {"address_a": "0x1000", "name_a": "foo", "address_b": "0x1000",
                        "name_b": "bar", "similarity": 0.42, "confidence": 0.9}
    assert rows[1]["similarity"] == 1.0
    # Ascending similarity -- the most-different matched pair first.
    assert rows[0]["similarity"] < rows[1]["similarity"]


def test_parse_bindiff_missing_file_returns_empty():
    assert _parse_bindiff("/nonexistent/x.BinDiff") == []


@pytest.mark.skipif(
    os.environ.get("IFDA_GHIDRA_TEST") != "1",
    reason="live Ghidra + BinExport + bindiff is slow; set IFDA_GHIDRA_TEST=1 to run",
)
def test_diff_binaries_live_matches_renamed_and_flags_modified(tmp_path):
    """Opt-in, real end-to-end: two independently compiled, fully *stripped*
    ELF binaries -- one function renamed but logically identical, one
    function with a real logic change -- get every function matched by
    structure alone (impossible by name, since both are stripped), with the
    modified function's similarity clearly the lowest of the set. This is
    the concrete case the Go-side compare-scan's name-based matching gets
    wrong (see web/index.html's compare_functions_hint)."""
    if not (bindiff_available() and shutil.which("gcc")):
        pytest.skip("ghidra, BinExport, bindiff, or gcc unavailable")

    src_v1 = tmp_path / "v1.c"
    src_v1.write_text(
        "#include <string.h>\n#include <stdio.h>\n"
        "int compute_checksum(const char *s){int sum=0;"
        "for(int i=0;s[i];i++)sum+=s[i]*(i+1);return sum;}\n"
        "int helper_add(int a,int b){return a+b;}\n"
        "int main(int argc,char**argv){const char*m=\"hello world\";"
        "int c=compute_checksum(m);int h=helper_add(c,(int)strlen(m));"
        "printf(\"%d %d\\n\",c,h);return 0;}\n"
    )
    src_v2 = tmp_path / "v2.c"
    src_v2.write_text(
        src_v1.read_text()
        .replace("compute_checksum", "calc_hash")
        .replace("return a+b;", "return a+b+1;")  # real logic change
    )

    bin_v1, bin_v2 = tmp_path / "v1", tmp_path / "v2"
    for src, out in ((src_v1, bin_v1), (src_v2, bin_v2)):
        subprocess.run(["gcc", "-O0", "-g", "-fno-pie", "-no-pie", "-o", str(out), str(src)],
                        check=True)
        subprocess.run(["strip", str(out)], check=True)

    result = diff_binaries(str(bin_v1), str(bin_v2))
    assert result["available"] is True
    matches = result["matches"]
    assert len(matches) >= 15  # every real function in this tiny program, matched

    sims = sorted(m["similarity"] for m in matches)
    # The one genuinely modified function (helper_add's extra +1) stands out
    # as the clear minimum; everything else -- including the renamed but
    # logically-unchanged compute_checksum/calc_hash -- matches at or near 1.0.
    assert sims[0] < 0.9
    assert all(s == 1.0 for s in sims[1:])
