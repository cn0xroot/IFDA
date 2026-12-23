#!/usr/bin/env python3
"""Sync cve-bin-tool's local CVE database (NVD + OSV + RedHat + GitLab
Advisory + Curl) to the latest available data.

This is the *ongoing* counterpart to `bootstrap_nvd_cache.py` (which does a
one-shot full NVD backfill from a GitHub mirror because a cold NVD API sync
can take the better part of a day). Once the cache has anything in it, this
script just drives cve-bin-tool's own `-u now` update path, which is
incremental by source: NVD is queried with a `lastModStartDate` since the
cache's last successful sync (so a few-months-stale cache only pulls the
CVEs modified in that window, not a full re-download); OSV/RedHat/GAD/Curl
refresh themselves the way cve-bin-tool's own sources do. There is no
separate diffing logic here to maintain -- this script is a thin, repeatable
wrapper around that existing incremental behaviour, safe to re-run (e.g. from
cron) as often as you like.

If the NVD table is still empty (a genuinely fresh machine), this
automatically runs `bootstrap_nvd_cache.py` first, since a live incremental
sync has nothing to be incremental *against* yet.

Usage:
    python3 scripts/sync_vuln_db.py              # incremental sync (-u now)
    python3 scripts/sync_vuln_db.py --mode daily # skip if synced <24h ago
    python3 scripts/sync_vuln_db.py --bootstrap  # force a full NVD backfill first

cve-bin-tool has no apt package, so it can't go on the bare system `python3`
without hitting PEP 668's externally-managed-environment guard (see
ENVIRONMENT.md section 2). Production works around this with a `.venv`
(repo root, `--system-site-packages`) that `service/start.sh` puts first on
PATH, so this script tries that venv's python if the one it was launched
with can't `import cve_bin_tool` -- checking $IFDA_CVE_BIN_TOOL_PYTHON first,
then that venv -- and re-execs itself under whichever one works.
"""
from __future__ import annotations

import datetime
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

_FALLBACK_PYTHONS = [
    os.environ.get("IFDA_CVE_BIN_TOOL_PYTHON"),
    str(REPO_ROOT / ".venv" / "bin" / "python3"),  # what service/start.sh puts on PATH
]


def _can_import_cve_bin_tool(python: str) -> bool:
    try:
        return subprocess.run(
            [python, "-c", "import cve_bin_tool"], capture_output=True, timeout=30
        ).returncode == 0
    except OSError:
        return False


def _reexec_with_working_interpreter() -> None:
    if _can_import_cve_bin_tool(sys.executable):
        return
    for candidate in _FALLBACK_PYTHONS:
        if candidate and Path(candidate).is_file() and _can_import_cve_bin_tool(candidate):
            print(
                f"[sync_vuln_db] {sys.executable} 下没有 cve_bin_tool,改用 {candidate} 重新执行",
                file=sys.stderr,
            )
            # OSV's source shells out to `gsutil` via plain PATH lookup; that
            # interpreter's own bin/ dir (where gsutil lives alongside it in
            # a conda env) is usually not on PATH by itself -- only
            # condabin/ is -- so make sure it is, or the sync dies with
            # FileNotFoundError('gsutil') deep inside asyncio.gather() and
            # takes every other data source down with it.
            bindir = str(Path(candidate).resolve().parent)
            os.environ["PATH"] = bindir + os.pathsep + os.environ.get("PATH", "")
            os.execv(candidate, [candidate, str(Path(__file__).resolve()), *sys.argv[1:]])
    sys.exit(
        "错误: 找不到任何能 `import cve_bin_tool` 的 python 解释器。\n"
        "cve-bin-tool 没有 apt 包,需要 pip 装;在这台机器的 externally-managed\n"
        "系统 python3 上安装的注意事项见 ENVIRONMENT.md 第 2 节的\"坑\"。\n"
        "也可以设 IFDA_CVE_BIN_TOOL_PYTHON=/path/to/python3 指向一个已经装好\n"
        "cve-bin-tool 的解释器。"
    )


_reexec_with_working_interpreter()

sys.path.insert(0, str(REPO_ROOT))
import ifda.vuln._nvd_patch  # noqa: F401 -- side-effect patch, see that module
import ifda.vuln._osv_patch  # noqa: F401 -- side-effect patch, see that module
import ifda.vuln._epss_patch  # noqa: F401 -- side-effect patch, see that module
from cve_bin_tool.cli import main as cve_bin_tool_main
from cve_bin_tool.cvedb import CVEDB
from ifda.vuln.cve_bin_tool import db_stats


def _fmt_ts(ts: float | None) -> str:
    if not ts:
        return "(从未同步)"
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _run_bootstrap() -> None:
    print("[sync_vuln_db] NVD 本地库为空,先跑一次 bootstrap_nvd_cache.py 做全量回填 ...")
    script = REPO_ROOT / "scripts" / "bootstrap_nvd_cache.py"
    subprocess.run([sys.executable, str(script)], check=True)


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--mode", choices=["now", "daily"], default="now",
        help="cve-bin-tool 的 -u 模式: now=强制增量检查更新, daily=24小时内更新过就跳过(默认 now)",
    )
    parser.add_argument(
        "--bootstrap", action="store_true",
        help="强制先跑一次 bootstrap_nvd_cache.py 做 NVD 全量回填"
             "(平时增量同步不需要; NVD 库为空时会自动触发,不用手动加这个)",
    )
    args = parser.parse_args()

    db = CVEDB()
    before_stats = db_stats()
    print(f"[sync_vuln_db] 同步前: last update = {_fmt_ts(db.get_db_update_date())}")
    print(f"[sync_vuln_db] 同步前条目数: {before_stats or '(空)'}")

    if args.bootstrap or not before_stats.get("NVD"):
        _run_bootstrap()

    print(f"[sync_vuln_db] 开始增量同步 (cve-bin-tool -u {args.mode} -n api2) ...")
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="ifda-vulndb-sync-") as tmp:
        out_file = os.path.join(tmp, "report.json")
        old_argv = sys.argv
        sys.argv = [
            "cve-bin-tool",
            "-u", args.mode, "-n", "api2", "--disable-version-check",
            "-f", "json", "-o", out_file,
            "/bin/true",  # no-op scan target; we only care about the DB sync side effect
        ]
        try:
            rc = cve_bin_tool_main()
        except SystemExit as e:
            rc = e.code
        finally:
            sys.argv = old_argv
    elapsed = time.monotonic() - t0

    db = CVEDB()  # reopen so get_db_update_date() reflects the sync that just ran
    after_stats = db_stats()
    print(f"[sync_vuln_db] 同步完成,用时 {elapsed:.0f}s,cve-bin-tool exit={rc}"
          "(它发现任何 CVE 时也会返回非 0,不代表同步失败)")
    print(f"[sync_vuln_db] 同步后: last update = {_fmt_ts(db.get_db_update_date())}")
    for src in sorted(set(before_stats) | set(after_stats)):
        b, a = before_stats.get(src, 0), after_stats.get(src, 0)
        print(f"  {src:16s} {b:>8d} -> {a:>8d}  ({'+' if a - b >= 0 else ''}{a - b})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
