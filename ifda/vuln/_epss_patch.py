"""Runtime patch for a cve-bin-tool 3.4 bug: Epss_Source.get_cve_data()
(data_sources/epss_source.py) calls `self.update_epss()` with no arguments,
but update_epss(self, cursor) requires one -- a `cursor` to look up EPSS's
row in the `metrics` lookup table. That TypeError is always raised, and is
always caught by get_cve_data()'s own try/except (logs "Unable to fetch
EPSS, skipping EPSS." at ERROR), so EPSS silently never syncs on any
machine running this version, regardless of network conditions (confirmed
independently on two machines).

Fix: open our own cursor onto the CVE database and pass it through, exactly
as update_epss() expects. If the `metrics` table doesn't exist yet (a
brand-new, not-yet-initialized database), this raises inside the same
try/except as before and degrades the same way upstream already does
(skip EPSS for this run) -- it only fixes the ordinary case where the table
exists but no cursor was ever supplied.

Imported for its side effect by sync_vuln_db.py, alongside _nvd_patch and
_osv_patch -- patches the installed package at runtime rather than editing
it on disk, so `pip install`/`conda update` of cve-bin-tool is unaffected.
"""
from __future__ import annotations

import sqlite3

from cve_bin_tool.cvedb import CVEDB
from cve_bin_tool.data_sources import epss_source


async def _get_cve_data_with_cursor(self):
    conn = sqlite3.connect(CVEDB().dbpath)
    try:
        try:
            await self.update_epss(conn.cursor())
        except Exception as e:
            self.LOGGER.debug(f"Error while fetching EPSS data: {e}")
            self.LOGGER.error("Unable to fetch EPSS, skipping EPSS.")
    finally:
        conn.close()

    return self.epss_data, self.SOURCE


epss_source.Epss_Source.get_cve_data = _get_cve_data_with_cursor
