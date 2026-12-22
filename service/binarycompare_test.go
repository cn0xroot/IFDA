package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestBuildBinaryCompareResult(t *testing.T) {
	fileA := binaryCompareFile{
		Path: "/a", Size: 10, SHA256: "shaA", MD5: "md5A",
		Strings: []string{"common", "only-in-a", "password=hunter2"},
	}
	fileB := binaryCompareFile{
		Path: "/b", Size: 12, SHA256: "shaB", MD5: "md5B",
		Strings: []string{"common", "only-in-b", "api_key=xyz"},
	}
	result := buildBinaryCompareResult(fileA, fileB, []string{"password", "api_key"})

	if result["identical"] != false {
		t.Errorf("identical = %v, want false (different md5s)", result["identical"])
	}
	added := result["stringsAdded"].([]string)
	sort.Strings(added)
	if !reflect.DeepEqual(added, []string{"api_key=xyz", "only-in-b"}) {
		t.Errorf("stringsAdded = %v", added)
	}
	removed := result["stringsRemoved"].([]string)
	sort.Strings(removed)
	if !reflect.DeepEqual(removed, []string{"only-in-a", "password=hunter2"}) {
		t.Errorf("stringsRemoved = %v", removed)
	}
	sensAdded := result["sensitiveAdded"].([]string)
	if !reflect.DeepEqual(sensAdded, []string{"api_key=xyz"}) {
		t.Errorf("sensitiveAdded = %v, want [api_key=xyz]", sensAdded)
	}
	sensRemoved := result["sensitiveRemoved"].([]string)
	if !reflect.DeepEqual(sensRemoved, []string{"password=hunter2"}) {
		t.Errorf("sensitiveRemoved = %v, want [password=hunter2]", sensRemoved)
	}
}

func TestBuildBinaryCompareResultIdenticalFiles(t *testing.T) {
	fileA := binaryCompareFile{Path: "/a", MD5: "same", Strings: []string{"x"}}
	fileB := binaryCompareFile{Path: "/b", MD5: "same", Strings: []string{"x"}}
	result := buildBinaryCompareResult(fileA, fileB, nil)
	if result["identical"] != true {
		t.Errorf("identical = %v, want true", result["identical"])
	}
	if n := result["stringsAddedTotal"].(int); n != 0 {
		t.Errorf("stringsAddedTotal = %d, want 0", n)
	}
	if n := result["stringsRemovedTotal"].(int); n != 0 {
		t.Errorf("stringsRemovedTotal = %d, want 0", n)
	}
}

func TestCompareBinariesMissingFields(t *testing.T) {
	api, _, _ := newTestAPI(t)
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-pair", strings.NewReader(`{"path_a":"/bin/ls"}`))
	w := httptest.NewRecorder()
	api.compareBinaries(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d; body=%s", w.Code, http.StatusBadRequest, w.Body.String())
	}
}

func TestCompareBinariesPathNotFound(t *testing.T) {
	api, _, _ := newTestAPI(t)
	body := `{"path_a":"/nonexistent/a","path_b":"/bin/ls"}`
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-pair", strings.NewReader(body))
	w := httptest.NewRecorder()
	api.compareBinaries(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d; body=%s", w.Code, http.StatusNotFound, w.Body.String())
	}
}

// Unlike getBinaryDiff's bindiff subprocess (which needs a real Ghidra +
// BinExport + bindiff install and fails on these two throwaway fixture
// files' non-ELF content, see bindiff_test.go's
// TestGetBinaryDiffAttemptsSubprocess), `ifda binary-compare` only hashes
// bytes and extracts printable strings -- no external tool, no format
// requirement -- so this end-to-end test actually succeeds against the
// real `ifda` package on PATH, exercising the real Go<->Python JSON
// handoff rather than mocking it.
func TestCompareBinariesEndToEnd(t *testing.T) {
	api, _, _ := newTestAPI(t)
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.bin")
	pathB := filepath.Join(dir, "b.bin")
	if err := os.WriteFile(pathA, []byte("hello only-in-a password=hunter2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathB, []byte("hello only-in-b api_key=xyz"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := `{"path_a":"` + pathA + `","path_b":"` + pathB + `","sensitive_keywords":["password","api_key"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/compare/binary-pair", strings.NewReader(body))
	w := httptest.NewRecorder()
	api.compareBinaries(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatalf("bad JSON response: %v; body=%s", err, w.Body.String())
	}
	if result["identical"] != false {
		t.Errorf("identical = %v, want false", result["identical"])
	}
	fileA := result["fileA"].(map[string]any)
	if fileA["path"] != pathA {
		t.Errorf("fileA.path = %v, want %s", fileA["path"], pathA)
	}
	sensAdded := result["sensitiveAdded"].([]any)
	if len(sensAdded) != 1 || !strings.Contains(sensAdded[0].(string), "api_key") {
		t.Errorf("sensitiveAdded = %v, want one api_key entry", sensAdded)
	}
	sensRemoved := result["sensitiveRemoved"].([]any)
	if len(sensRemoved) != 1 || !strings.Contains(sensRemoved[0].(string), "password") {
		t.Errorf("sensitiveRemoved = %v, want one password entry", sensRemoved)
	}
}
