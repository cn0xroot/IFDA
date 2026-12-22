package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Go-side equivalents of the frontend's createDepGraphSim.search()/.focus()
// (service/web/index.html) for the MCP tools search_dep_graph and
// get_dep_graph_summary (see ai_tools.go's maxToolResultChars family for why
// everything here stays small and bounded): a model asking "what does
// mainApp depend on" has no browser to click a node in, so this reimplements
// the same "substring match, then take the matched node's one-hop
// neighborhood" query directly against the persisted {"nodes":[...],
// "edges":[...]} blob (ifda/report/depgraph.py), without ever materializing
// the whole force-directed layout.
const (
	// maxDepGraphSearchResults bounds one search_dep_graph match list, same
	// reasoning as the frontend's own cap in createDepGraphSim.search().
	maxDepGraphSearchResults = 20
	// maxDepGraphNeighbors bounds how many one-hop neighbors get_dep_graph
	// detail prints per relationship kind, so a hub node (e.g. libc.so.6,
	// depended on by hundreds of binaries) can't blow the tool-result clamp
	// by itself.
	maxDepGraphNeighbors = 40
)

type depGraphNode struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Path  string `json:"path,omitempty"`
	Arch  string `json:"arch,omitempty"`
}

type depGraphEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind"`
}

type depGraphData struct {
	Nodes     []depGraphNode `json:"nodes"`
	Edges     []depGraphEdge `json:"edges"`
	Truncated bool           `json:"truncated"`
}

// parseDepGraph decodes the stored dep_graph JSON. A job with no graph yet
// (ReportDB.GetDepGraph's {"nodes":[],"edges":[],"truncated":false}
// fallback) decodes cleanly to an empty graph, not an error.
func parseDepGraph(raw json.RawMessage) (*depGraphData, error) {
	var g depGraphData
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, err
	}
	return &g, nil
}

// searchDepGraphNodes does a case-insensitive substring match on label
// first, then path, mirroring the frontend search()'s ordering (a label hit
// is almost always the more relevant one -- it's the basename, while path
// hits are usually incidental directory-name matches).
//
// Within the label matches, an exact match ranks first and a prefix match
// second, ahead of a mere substring hit, with shorter labels as the
// tiebreaker -- the same ranking the frontend uses (see web/index.html's
// search()), for the same reason: a tree with both a `QtCar` binary and
// dozens of `libQtCarXxx.so` libraries would otherwise bury the one thing
// actually named "QtCar" past this tool's result cap, under every library
// that merely contains it.
func searchDepGraphNodes(g *depGraphData, query string, limit int) []depGraphNode {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil
	}
	if limit <= 0 || limit > maxDepGraphSearchResults {
		limit = maxDepGraphSearchResults
	}
	var byLabel, byPath []depGraphNode
	for _, n := range g.Nodes {
		if n.Kind == "root" {
			continue
		}
		if strings.Contains(strings.ToLower(n.Label), q) {
			byLabel = append(byLabel, n)
		} else if n.Path != "" && strings.Contains(strings.ToLower(n.Path), q) {
			byPath = append(byPath, n)
		}
	}
	rank := func(n depGraphNode) int {
		label := strings.ToLower(n.Label)
		switch {
		case label == q:
			return 0
		case strings.HasPrefix(label, q):
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(byLabel, func(i, j int) bool {
		ri, rj := rank(byLabel[i]), rank(byLabel[j])
		if ri != rj {
			return ri < rj
		}
		return len(byLabel[i].Label) < len(byLabel[j].Label)
	})
	out := append(byLabel, byPath...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// depGraphNeighbor is one edge incident to the focused node, with the
// neighbor already resolved and the direction normalized to "what does the
// focused node point at" vs "what points at the focused node" -- the
// distinction that turns a bare edge list into "depends on" vs "depended on
// by" in the rendered text.
type depGraphNeighbor struct {
	Node    depGraphNode
	Kind    string // "contains" | "needs" | "reads"
	Outward bool   // true: focused node -> neighbor; false: neighbor -> focused node
}

// depGraphFocus finds nodeID and collects every edge touching it, exactly
// like the frontend focus()'s one-hop neighbor set, but kept as a flat list
// of (neighbor, edge kind, direction) rather than a bare index set, since
// the MCP tool needs to render "depends on X" vs "depended on by Y" as
// distinct, labeled groups instead of one undifferentiated highlighted blob.
func depGraphFocus(g *depGraphData, nodeID string) (*depGraphNode, []depGraphNeighbor) {
	byID := make(map[string]depGraphNode, len(g.Nodes))
	for _, n := range g.Nodes {
		byID[n.ID] = n
	}
	self, ok := byID[nodeID]
	if !ok {
		return nil, nil
	}
	var neighbors []depGraphNeighbor
	for _, e := range g.Edges {
		switch {
		case e.Source == nodeID:
			if n, ok := byID[e.Target]; ok {
				neighbors = append(neighbors, depGraphNeighbor{Node: n, Kind: e.Kind, Outward: true})
			}
		case e.Target == nodeID:
			if n, ok := byID[e.Source]; ok {
				neighbors = append(neighbors, depGraphNeighbor{Node: n, Kind: e.Kind, Outward: false})
			}
		}
	}
	return &self, neighbors
}

// renderDepGraphDetail turns one focused node's neighbors into the grouped,
// human/model-readable text the search_dep_graph tool returns: what it
// needs, what needs it, what config files it reads, what config files read
// it (rare but possible if two binaries share a basename), and which
// directory contains it / what it contains (for a dir-kind node).
func renderDepGraphDetail(self depGraphNode, neighbors []depGraphNeighbor) string {
	groups := map[string][]string{}
	label := func(n depGraphNode) string {
		if n.Path != "" {
			return fmt.Sprintf("%s (%s)", n.Label, n.Path)
		}
		return n.Label
	}
	for _, nb := range neighbors {
		var key string
		switch {
		case nb.Kind == "needs" && nb.Outward:
			key = "depends on (needs)"
		case nb.Kind == "needs" && !nb.Outward:
			key = "depended on by (needed by)"
		case nb.Kind == "reads" && nb.Outward:
			key = "reads (config files)"
		case nb.Kind == "reads" && !nb.Outward:
			key = "read by (binaries referencing it)"
		case nb.Kind == "contains" && nb.Outward:
			key = "contains"
		case nb.Kind == "contains" && !nb.Outward:
			key = "located in"
		default:
			key = nb.Kind
		}
		groups[key] = append(groups[key], label(nb.Node))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "=== %s ===\nkind=%s", self.Label, self.Kind)
	if self.Path != "" {
		fmt.Fprintf(&b, " path=%s", self.Path)
	}
	if self.Arch != "" {
		fmt.Fprintf(&b, " arch=%s", self.Arch)
	}
	b.WriteString("\n\n")

	// Fixed, meaningful order rather than map iteration order.
	order := []string{
		"located in", "contains",
		"depends on (needs)", "depended on by (needed by)",
		"reads (config files)", "read by (binaries referencing it)",
	}
	for _, key := range order {
		items := groups[key]
		if len(items) == 0 {
			continue
		}
		sort.Strings(items)
		fmt.Fprintf(&b, "%s (%d):\n", key, len(items))
		shown := items
		truncated := false
		if len(shown) > maxDepGraphNeighbors {
			shown = shown[:maxDepGraphNeighbors]
			truncated = true
		}
		for _, it := range shown {
			fmt.Fprintf(&b, "  - %s\n", it)
		}
		if truncated {
			fmt.Fprintf(&b, "  ... and %d more\n", len(items)-len(shown))
		}
		b.WriteString("\n")
	}
	if len(neighbors) == 0 {
		b.WriteString("(no edges touch this node)\n")
	}
	return b.String()
}

// renderDepGraphSummary is the get_dep_graph_summary tool's output: counts
// only, so a model can decide whether/how to narrow a search_dep_graph call
// before ever seeing a single node -- pulling the whole graph (up to
// depgraph.MAX_NODES=1500 nodes) into a tool result would defeat the point
// of having a search tool at all.
func renderDepGraphSummary(g *depGraphData) string {
	byKind := map[string]int{}
	for _, n := range g.Nodes {
		byKind[n.Kind]++
	}
	byEdgeKind := map[string]int{}
	for _, e := range g.Edges {
		byEdgeKind[e.Kind]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d nodes, %d edges (truncated=%t)\n", len(g.Nodes), len(g.Edges), g.Truncated)
	b.WriteString("nodes by kind:\n")
	for _, k := range []string{"root", "dir", "executable", "shared-lib", "config"} {
		if n := byKind[k]; n > 0 {
			fmt.Fprintf(&b, "  %s: %d\n", k, n)
		}
	}
	b.WriteString("edges by kind:\n")
	for _, k := range []string{"contains", "needs", "reads"} {
		if n := byEdgeKind[k]; n > 0 {
			fmt.Fprintf(&b, "  %s: %d\n", k, n)
		}
	}
	if g.Truncated {
		b.WriteString("\nNote: this graph was capped to the best-connected nodes; some low-degree leaves were dropped.\n")
	}
	return b.String()
}
