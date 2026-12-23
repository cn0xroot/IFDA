#!/usr/bin/env python3
"""One-off batched importer for OSV CVE data that has already been
downloaded and extracted to ~/.cache/cve-bin-tool/osv/ (cve-bin-tool's own
OSV_Source.fetch_cves() did that part successfully -- see ifda/vuln/
_osv_patch.py for the aiohttp-timeout fix that made the download itself
possible).

Why this script exists: cve-bin-tool 3.4's own populate_db() reads every
one of OSV's ~2.7 million per-CVE JSON files into memory at once
(update_cve_entries()), formats all of them at once, and only then inserts
-- so the whole multi-GB working set has to fit in RAM simultaneously.
Confirmed by direct observation on this machine (30GB RAM): the process's
RSS climbed past 24GB and was SIGKILLed by the kernel OOM killer. Since the
download/extraction is already done and persisted to disk, there's no need
to redo it -- only the read+format+insert step needs to happen in batches
small enough that each batch's memory is freed before the next one starts.

Usage:
    python3 scripts/osv_import_batched.py [--batch-size 20000]

Safe to re-run: INSERT ... ON CONFLICT DO NOTHING semantics come from
cve-bin-tool's own populate_severity()/populate_affected(), unchanged here.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import ifda.vuln._osv_patch  # noqa: F401 -- format_data's per-entry isolation
from cve_bin_tool.cvedb import CVEDB
from cve_bin_tool.data_sources import DISK_LOCATION_DEFAULT, osv_source


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--batch-size", type=int, default=20000)
    args = parser.parse_args()

    osv_path = Path(DISK_LOCATION_DEFAULT) / "osv"
    if not osv_path.is_dir():
        sys.exit(f"错误: {osv_path} 不存在,先跑一次 OSV 同步让它下载/解压数据")

    files = [p for p in osv_path.iterdir() if p.is_file()]
    print(f"[osv_import_batched] {osv_path} 下共 {len(files)} 个 JSON 文件")
    if not files:
        sys.exit("错误: osv/ 目录是空的,没有数据可导入")

    db = CVEDB()
    db.init_database()
    db.populate_metrics()
    cursor = db.db_open_and_get_cursor()

    src = osv_source.OSV_Source()  # only used for its (patched) format_data()

    total_severity = 0
    total_affected = 0
    read_errors = 0
    t0 = time.monotonic()
    n_batches = (len(files) + args.batch_size - 1) // args.batch_size

    for batch_idx in range(n_batches):
        batch_files = files[batch_idx * args.batch_size : (batch_idx + 1) * args.batch_size]
        entries = []
        for f in batch_files:
            try:
                with open(f, encoding="utf-8") as fh:
                    entries.append(json.load(fh))
            except Exception as e:
                read_errors += 1
                print(f"  [skip] 读取失败 {f.name}: {e}")

        severity_data, affected_data = src.format_data(entries)

        if severity_data:
            db.populate_severity(severity_data, cursor, data_source="OSV")
            db.populate_cve_metrics(severity_data, cursor)
        if affected_data:
            db.populate_affected(affected_data, cursor, data_source="OSV")
        db.connection.commit()

        total_severity += len(severity_data)
        total_affected += len(affected_data)
        entries.clear()
        severity_data = affected_data = None

        elapsed = time.monotonic() - t0
        print(
            f"[osv_import_batched] 批次 {batch_idx + 1}/{n_batches}: "
            f"累计 severity={total_severity} affected={total_affected} "
            f"({elapsed:.0f}s)"
        )

    db.db_close()
    elapsed = time.monotonic() - t0
    print(
        f"[osv_import_batched] 完成: {total_severity} 条 severity, "
        f"{total_affected} 条 affected, {read_errors} 个文件读取失败, "
        f"用时 {elapsed:.0f}s"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
