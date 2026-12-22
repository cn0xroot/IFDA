package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// binaryCompareFile mirrors one of `ifda binary-compare`'s "fileA"/"fileB"
// JSON objects (ifda/cli.py's _cmd_binary_compare).
type binaryCompareFile struct {
	Path    string   `json:"path"`
	Size    int64    `json:"size"`
	SHA256  string   `json:"sha256"`
	MD5     string   `json:"md5"`
	Strings []string `json:"strings"`
}

// buildBinaryCompareResult turns two files' hash/string info into the same
// shape CompareJobs (reportdb.go) returns for its string/sensitive-string
// diff, so the Web UI can render both with the same markup. Split out from
// compareBinaries so the diff/keyword-matching logic is unit-testable
// without shelling out to Python.
func buildBinaryCompareResult(fileA, fileB binaryCompareFile, sensitiveKW []string) map[string]any {
	strsA := make(map[string]struct{}, len(fileA.Strings))
	for _, s := range fileA.Strings {
		strsA[s] = struct{}{}
	}
	strsB := make(map[string]struct{}, len(fileB.Strings))
	for _, s := range fileB.Strings {
		strsB[s] = struct{}{}
	}
	stringsAdded := make([]string, 0)
	stringsRemoved := make([]string, 0)
	for s := range strsB {
		if _, ok := strsA[s]; !ok {
			stringsAdded = append(stringsAdded, s)
		}
	}
	for s := range strsA {
		if _, ok := strsB[s]; !ok {
			stringsRemoved = append(stringsRemoved, s)
		}
	}
	sort.Strings(stringsAdded)
	sort.Strings(stringsRemoved)
	addedTotal, removedTotal := len(stringsAdded), len(stringsRemoved)
	if len(stringsAdded) > compareStrCap {
		stringsAdded = stringsAdded[:compareStrCap]
	}
	if len(stringsRemoved) > compareStrCap {
		stringsRemoved = stringsRemoved[:compareStrCap]
	}

	// Same keyword-matching logic as CompareJobs' sensitive string diff
	// (reportdb.go), kept in sync by hand since it's a few lines, not
	// factored into a shared helper -- CompareJobs' version also needs the
	// pre-cap full string sets, while this one only has the capped lists to
	// match against (a sensitive string beyond compareStrCap is already not
	// being shown to the user as an added/removed string at all, so there'd
	// be nothing for a match on it to point to).
	kws := make([]string, 0, len(sensitiveKW))
	for _, k := range sensitiveKW {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			kws = append(kws, k)
		}
	}
	matchSensitive := func(list []string) []string {
		out := make([]string, 0)
		for _, s := range list {
			low := strings.ToLower(s)
			for _, k := range kws {
				if strings.Contains(low, k) {
					out = append(out, s)
					break
				}
			}
		}
		return out
	}

	return map[string]any{
		"fileA": map[string]any{
			"path": fileA.Path, "size": fileA.Size,
			"md5": fileA.MD5, "sha256": fileA.SHA256,
		},
		"fileB": map[string]any{
			"path": fileB.Path, "size": fileB.Size,
			"md5": fileB.MD5, "sha256": fileB.SHA256,
		},
		"identical":           fileA.MD5 == fileB.MD5,
		"stringsAdded":        stringsAdded,
		"stringsAddedTotal":   addedTotal,
		"stringsRemoved":      stringsRemoved,
		"stringsRemovedTotal": removedTotal,
		"sensitiveAdded":      matchSensitive(stringsAdded),
		"sensitiveRemoved":    matchSensitive(stringsRemoved),
	}
}

// compareBinaries is compare-scan's other entry point into "diff two
// binaries": unlike CompareJobs (reportdb.go), which needs two completed
// scan jobs to pull file lists/strings out of their already-stored SQLite
// reports, this is for someone who just has two arbitrary binary paths on
// disk and wants a quick diff without ever running analyze() on either one.
//
// Fast path only: file size/hash plus an added/removed string diff (and
// the same client-supplied sensitive-keyword matching CompareJobs already
// does), computed by shelling out to `python3 -m ifda.cli binary-compare`
// for the hashing/string-extraction (ifda/loader/elf.py's own helpers, not
// reimplemented here). Structural BinDiff matching is deliberately a
// separate, on-demand step through the existing /api/compare/binary-diff
// endpoint (bindiff.go's getBinaryDiff, which accepts job_a/job_b as
// optional for exactly this caller) -- one BinDiff pass can take minutes,
// so it stays a second click, same as it already is from the Function
// Diff table in a job-vs-job compare.
func (a *API) compareBinaries(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PathA             string   `json:"path_a"`
		PathB             string   `json:"path_b"`
		SensitiveKeywords []string `json:"sensitive_keywords"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.PathA == "" || req.PathB == "" {
		writeErr(w, http.StatusBadRequest, "path_a and path_b are required")
		return
	}
	if _, err := os.Stat(req.PathA); err != nil {
		writeErr(w, http.StatusNotFound, "path_a not found on disk: "+req.PathA)
		return
	}
	if _, err := os.Stat(req.PathB); err != nil {
		writeErr(w, http.StatusNotFound, "path_b not found on disk: "+req.PathB)
		return
	}

	// Hashing + extracting strings from two arbitrary files is seconds at
	// most (nothing here runs Ghidra), unlike getBinaryDiff's 10-minute
	// bound for an actual BinDiff pass.
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-m", "ifda.cli", "binary-compare", req.PathA, req.PathB)
	cmd.Dir = a.coreDir
	out, err := cmd.Output()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "binary-compare failed: "+err.Error())
		return
	}

	var parsed struct {
		Error string            `json:"error"`
		FileA binaryCompareFile `json:"fileA"`
		FileB binaryCompareFile `json:"fileB"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		writeErr(w, http.StatusInternalServerError, "bad binary-compare output: "+err.Error())
		return
	}
	if parsed.Error != "" {
		writeErr(w, http.StatusBadRequest, parsed.Error)
		return
	}

	writeJSON(w, http.StatusOK, buildBinaryCompareResult(parsed.FileA, parsed.FileB, req.SensitiveKeywords))
}
