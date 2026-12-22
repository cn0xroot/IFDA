package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGetBinaryDiffMissingFields(t *testing.T) {
	api, _, _ := newTestAPI(t)
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-diff",
		strings.NewReader(`{"job_a":"x"}`))
	w := httptest.NewRecorder()
	api.getBinaryDiff(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d; body=%s", w.Code, http.StatusBadRequest, w.Body.String())
	}
}

func TestGetBinaryDiffJobNotFound(t *testing.T) {
	api, store, _ := newTestAPI(t)
	jobA := store.Create("/bin/ls", false, false)
	store.update(jobA.ID, func(j *Job) { j.Status = StatusCompleted })

	body := `{"job_a":"` + jobA.ID + `","job_b":"does-not-exist","path_a":"/bin/ls","path_b":"/bin/ls"}`
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-diff", strings.NewReader(body))
	w := httptest.NewRecorder()
	api.getBinaryDiff(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d; body=%s", w.Code, http.StatusNotFound, w.Body.String())
	}
}

func TestGetBinaryDiffJobNotCompleted(t *testing.T) {
	api, store, _ := newTestAPI(t)
	jobA := store.Create("/bin/ls", false, false)
	store.update(jobA.ID, func(j *Job) { j.Status = StatusCompleted })
	jobB := store.Create("/bin/ls", false, false) // left queued

	body := `{"job_a":"` + jobA.ID + `","job_b":"` + jobB.ID + `","path_a":"/bin/ls","path_b":"/bin/ls"}`
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-diff", strings.NewReader(body))
	w := httptest.NewRecorder()
	api.getBinaryDiff(w, req)
	if w.Code != http.StatusConflict {
		t.Errorf("status = %d, want %d; body=%s", w.Code, http.StatusConflict, w.Body.String())
	}
}

func TestGetBinaryDiffPathGone(t *testing.T) {
	api, store, _ := newTestAPI(t)
	jobA := store.Create("/bin/ls", false, false)
	store.update(jobA.ID, func(j *Job) { j.Status = StatusCompleted })
	jobB := store.Create("/bin/ls", false, false)
	store.update(jobB.ID, func(j *Job) { j.Status = StatusCompleted })

	body := `{"job_a":"` + jobA.ID + `","job_b":"` + jobB.ID + `","path_a":"/nonexistent/a","path_b":"/bin/ls"}`
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-diff", strings.NewReader(body))
	w := httptest.NewRecorder()
	api.getBinaryDiff(w, req)
	if w.Code != http.StatusGone {
		t.Errorf("status = %d, want %d; body=%s", w.Code, http.StatusGone, w.Body.String())
	}
}

func TestGetBinaryDiffMixedJobFields(t *testing.T) {
	api, _, _ := newTestAPI(t)
	body := `{"job_a":"x","path_a":"/bin/ls","path_b":"/bin/ls"}`
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-diff", strings.NewReader(body))
	w := httptest.NewRecorder()
	api.getBinaryDiff(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d; body=%s", w.Code, http.StatusBadRequest, w.Body.String())
	}
}

// No job_a/job_b at all (compareBinaries' use case, binarycompare.go) skips
// the completed-job check entirely and goes straight to the two paths.
func TestGetBinaryDiffNoJobsAttemptsSubprocess(t *testing.T) {
	api, _, _ := newTestAPI(t)
	real := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(real, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"path_a":"` + real + `","path_b":"` + real + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-diff", strings.NewReader(body))
	w := httptest.NewRecorder()
	api.getBinaryDiff(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d (coreDir has no ifda package in this test); body=%s",
			w.Code, http.StatusInternalServerError, w.Body.String())
	}
}

// With both jobs completed and both paths real files, the handler shells
// out to `python3 -m ifda.cli bindiff`; newTestAPI's coreDir is a bare
// temp dir with no ifda package in it, so this can't reach a real success
// response here (that path is covered by ifda/re/bindiff.py's own test
// suite, including a live end-to-end run gated by IFDA_GHIDRA_TEST=1) --
// this just confirms the handler gets as far as actually invoking the
// subprocess and reports its failure as a clean 500, not a panic/hang.
func TestGetBinaryDiffAttemptsSubprocess(t *testing.T) {
	api, store, _ := newTestAPI(t)
	jobA := store.Create("/bin/ls", false, false)
	store.update(jobA.ID, func(j *Job) { j.Status = StatusCompleted })
	jobB := store.Create("/bin/ls", false, false)
	store.update(jobB.ID, func(j *Job) { j.Status = StatusCompleted })

	real := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(real, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}

	body := `{"job_a":"` + jobA.ID + `","job_b":"` + jobB.ID + `","path_a":"` + real + `","path_b":"` + real + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-diff", strings.NewReader(body))
	w := httptest.NewRecorder()
	api.getBinaryDiff(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d (coreDir has no ifda package in this test); body=%s",
			w.Code, http.StatusInternalServerError, w.Body.String())
	}
}
