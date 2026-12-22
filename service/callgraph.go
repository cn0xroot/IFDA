package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
)

// Function-level call graph (FR-RE-3, binary detail "调用图" button).
//
// ifda/re/disasm.py's disassemble() already builds this for every ELF in
// the normal (non -decompile) analysis pass -- Function{name, address, size,
// calls, callees_imported, fingerprint}, capped at 4000 functions per
// binary -- and it rides along unchanged in the binary's own report blob in
// the `binaries` SQLite table (see GetBinary). Nothing upstream needs to
// change: this just reshapes that already-stored `functions` array into the
// same {nodes, edges, truncated} shape ifda/report/depgraph.py's dependency
// graph uses, so the frontend's force-graph renderer (service/web/index.html,
// createForceGraphSim) can be reused as-is for a second, per-binary view.
//
// Two node kinds: "function" (defined in this binary) and "imported" (an
// external symbol it calls into -- a leaf, by construction it never has
// outgoing edges of its own). calls lists resolved callee *names*, a mix of
// local function names and imported symbol names with no tag telling them
// apart except callees_imported (the subset that are imported); a name not
// in that subset is looked up against this binary's own function names, and
// only falls back to an "imported"-styled external node if it matches
// neither (e.g. a callee beyond the 4000-function cap).
const callGraphMaxNodes = 1500

type callGraphFunction struct {
	Name            string   `json:"name"`
	Address         int64    `json:"address"`
	Size            int64    `json:"size"`
	Calls           []string `json:"calls"`
	CalleesImported []string `json:"callees_imported"`
}

type callGraphNode struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"` // "function" | "imported"
	Label   string `json:"label"`
	Address string `json:"address,omitempty"`
	Size    int64  `json:"size,omitempty"`
	Degree  int    `json:"degree"`
}

type callGraphEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type callGraphData struct {
	Nodes     []callGraphNode `json:"nodes"`
	Edges     []callGraphEdge `json:"edges"`
	Truncated bool            `json:"truncated"`
}

// buildCallGraph reshapes one binary's `functions` array (part of the JSON
// blob GetBinary returns) into a call graph, truncating to callGraphMaxNodes
// by degree (most-connected functions kept, same tie-breaking spirit as
// ifda/report/depgraph.py's own node cap) when the binary's function count
// plus its distinct imported callees would otherwise exceed it.
func buildCallGraph(binaryJSON []byte) (callGraphData, error) {
	var parsed struct {
		Functions []callGraphFunction `json:"functions"`
	}
	if err := json.Unmarshal(binaryJSON, &parsed); err != nil {
		return callGraphData{}, err
	}

	nodes := make([]callGraphNode, 0, len(parsed.Functions))
	idByName := make(map[string]string, len(parsed.Functions))
	for _, fn := range parsed.Functions {
		id := fmt.Sprintf("0x%x", fn.Address)
		idByName[fn.Name] = id
		nodes = append(nodes, callGraphNode{
			ID: id, Kind: "function", Label: fn.Name,
			Address: fmt.Sprintf("0x%x", fn.Address), Size: fn.Size,
		})
	}
	nodeIdx := make(map[string]int, len(nodes))
	for i, n := range nodes {
		nodeIdx[n.ID] = i
	}

	importedSet := make(map[string]bool)
	for _, fn := range parsed.Functions {
		for _, c := range fn.CalleesImported {
			importedSet[c] = true
		}
	}

	var edges []callGraphEdge
	seenEdge := make(map[[2]string]bool)
	addImportedNode := func(name string) string {
		id, ok := idByName[name]
		if ok {
			return id
		}
		id = "ext:" + name
		idByName[name] = id
		nodeIdx[id] = len(nodes)
		nodes = append(nodes, callGraphNode{ID: id, Kind: "imported", Label: name})
		return id
	}

	for _, fn := range parsed.Functions {
		srcID := idByName[fn.Name]
		for _, callee := range fn.Calls {
			if callee == "" {
				continue
			}
			var targetID string
			if id, ok := idByName[callee]; ok && !importedSet[callee] {
				targetID = id
			} else {
				targetID = addImportedNode(callee)
			}
			key := [2]string{srcID, targetID}
			if seenEdge[key] {
				continue
			}
			seenEdge[key] = true
			edges = append(edges, callGraphEdge{Source: srcID, Target: targetID})
			nodes[nodeIdx[srcID]].Degree++
			nodes[nodeIdx[targetID]].Degree++
		}
	}

	truncated := false
	if len(nodes) > callGraphMaxNodes {
		truncated = true
		sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].Degree > nodes[j].Degree })
		nodes = nodes[:callGraphMaxNodes]
		kept := make(map[string]bool, len(nodes))
		for _, n := range nodes {
			kept[n.ID] = true
		}
		filtered := edges[:0]
		for _, e := range edges {
			if kept[e.Source] && kept[e.Target] {
				filtered = append(filtered, e)
			}
		}
		edges = filtered
	}

	return callGraphData{Nodes: nodes, Edges: edges, Truncated: truncated}, nil
}

// getCallGraph serves one binary's function-level call graph, by path
// (?path=), reusing the same completed-job/path-required/not-found
// validation as getBinary -- this is deliberately a separate on-demand
// endpoint rather than something baked into the report, for the same
// reason getBinary's own strings/functions payload isn't: a binary with
// thousands of functions shouldn't make every other view pay for it.
func (a *API) getCallGraph(w http.ResponseWriter, r *http.Request) {
	job, ok := a.store.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "job not found")
		return
	}
	if job.Status != StatusCompleted {
		writeErr(w, http.StatusConflict, "report not ready (job "+string(job.Status)+")")
		return
	}
	path := r.URL.Query().Get("path")
	if path == "" {
		writeErr(w, http.StatusBadRequest, "path is required")
		return
	}
	data, err := a.reportDB.GetBinary(job.ID, path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if data == nil {
		writeErr(w, http.StatusNotFound, "binary not found in this report")
		return
	}
	graph, err := buildCallGraph(data)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, graph)
}
