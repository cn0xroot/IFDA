package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// getBinaryDiff is compare-scan's per-binary "deep dive": the existing
// CompareJobs functionDiff (reportdb.go) matches functions across two jobs
// by *name* (see web/index.html's compare_functions_hint), which misses a
// renamed function or anything in a stripped binary entirely. This shells
// out to `python3 -m ifda.cli bindiff` (ifda/re/bindiff.py), which matches
// by call-graph/flow-graph structure via Ghidra + BinExport + BinDiff --
// unlike getBinary/getCallGraph, which only need each job's already-stored
// SQLite report, this needs the *original binary bytes* on disk at the path
// each job recorded, so it degrades to a clear error (not a crash) if
// either job's extract tree has since been cleaned up.
//
// Deliberately a standalone, on-demand endpoint rather than a step inside
// CompareJobs: Ghidra's own analysis pass plus BinExport/BinDiff can take
// anywhere from seconds to several minutes for one binary, so running it
// against every binary pair in a full compare would make an ordinary
// compare-scan unusably slow. The browser calls this only for the one
// binary a person picked to look at closer.
//
// job_a/job_b are optional: compareBinaries (binarycompare.go) reuses this
// same endpoint for its "BinDiff" deep-dive button, where there is no scan
// job on either side at all, just two paths a person typed in -- so when
// both are empty this skips the completed-job check entirely and goes
// straight to the two paths. Providing only one of the two is rejected
// rather than silently treated as "no job", since that's more likely a
// caller bug than an intentional mixed case.
func (a *API) getBinaryDiff(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JobA  string `json:"job_a"`
		JobB  string `json:"job_b"`
		PathA string `json:"path_a"`
		PathB string `json:"path_b"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.PathA == "" || req.PathB == "" {
		writeErr(w, http.StatusBadRequest, "path_a and path_b are required")
		return
	}
	if (req.JobA == "") != (req.JobB == "") {
		writeErr(w, http.StatusBadRequest, "job_a and job_b must be both set or both empty")
		return
	}
	if req.JobA != "" {
		jobA, ok := a.store.Get(req.JobA)
		if !ok {
			writeErr(w, http.StatusNotFound, "job_a not found")
			return
		}
		jobB, ok := a.store.Get(req.JobB)
		if !ok {
			writeErr(w, http.StatusNotFound, "job_b not found")
			return
		}
		if jobA.Status != StatusCompleted || jobB.Status != StatusCompleted {
			writeErr(w, http.StatusConflict, "both jobs must be completed")
			return
		}
	}
	notFoundHint := ""
	if req.JobA != "" {
		notFoundHint = " (the job's extracted tree may have been cleaned up)"
	}
	if _, err := os.Stat(req.PathA); err != nil {
		writeErr(w, http.StatusGone, "path_a is not on disk"+notFoundHint+": "+req.PathA)
		return
	}
	if _, err := os.Stat(req.PathB); err != nil {
		writeErr(w, http.StatusGone, "path_b is not on disk"+notFoundHint+": "+req.PathB)
		return
	}

	// Ghidra's own auto-analysis plus two BinExport exports plus the actual
	// diff can legitimately take minutes on a large binary -- see
	// ifda/re/bindiff.py's _DEFAULT_EXPORT_TIMEOUT/_DEFAULT_DIFF_TIMEOUT,
	// which this outer bound must stay comfortably above.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-m", "ifda.cli", "bindiff", req.PathA, req.PathB)
	cmd.Dir = a.coreDir
	out, err := cmd.Output()
	if err != nil {
		// _cmd_bindiff (ifda/cli.py) always exits 0 and prints its
		// {"available": false, "reason": ...} JSON on a handled failure, so
		// reaching here means python3/the ifda module itself didn't run at
		// all -- stderr (which exec.Cmd.Output populates on *exec.ExitError)
		// has the actual traceback; err.Error() alone is just "exit status N".
		msg := err.Error()
		if ee, ok := err.(*exec.ExitError); ok {
			if stderr := strings.TrimSpace(string(ee.Stderr)); stderr != "" {
				msg = stderr
			}
		}
		writeErr(w, http.StatusInternalServerError, "bindiff failed: "+msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}
