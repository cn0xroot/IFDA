package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// The MCP-facing tool surface (FR-MCP-TOOL): everything ai_tools.go already
// offers the built-in Agent Loop, reachable instead by an external MCP
// client that has no implicit "current job" to close over -- every tool
// here takes job_id explicitly -- plus a few tools that only make sense
// standalone: browsing what jobs exist at all (list_jobs), a dashboard-level
// overview (get_job_summary), and querying the dependency relationship
// graph, which the Agent Loop was never given as a tool at all.

// jobScopedToolNames are the ai_tools.go tools reused as-is (via
// executeAITool), just with job_id promoted from an implicit closure
// variable to a required parameter.
var jobScopedToolNames = map[string]bool{
	"search_findings":    true,
	"get_finding_detail": true,
	"list_init_scripts":  true,
	"read_init_script":   true,
	"list_udev_rules":    true,
	"read_udev_rule":     true,
	"get_busybox_audit":  true,
	"get_services":       true,
}

// withJobIDRequired injects a required job_id parameter into a tool's
// schema. Safe to mutate in place: every call site builds its schema map
// fresh (schemaObj et al. never return a shared literal), so there is no
// aliasing between the aiTools() surface used by the Agent Loop and the
// mcpToolDefs() surface used here.
func withJobIDRequired(schema map[string]any) map[string]any {
	props, _ := schema["properties"].(map[string]any)
	if props == nil {
		props = map[string]any{}
	}
	props["job_id"] = schemaStr("The job id, from list_jobs. Must refer to a completed scan.")
	schema["properties"] = props
	req, _ := schema["required"].([]string)
	for _, r := range req {
		if r == "job_id" {
			return schema
		}
	}
	schema["required"] = append([]string{"job_id"}, req...)
	return schema
}

// mcpToolDefs is the full tool surface advertised over MCP's tools/list.
func mcpToolDefs() []aiToolDefinition {
	base := aiTools()
	defs := make([]aiToolDefinition, 0, len(base)+5)
	for _, d := range base {
		d.Schema = withJobIDRequired(d.Schema)
		defs = append(defs, d)
	}
	defs = append(defs,
		aiToolDefinition{
			Name: "list_jobs",
			Description: "List this IFDA instance's scan jobs: id, target path, status, binary/finding counts and when " +
				"each was created. Start here to find the job_id every other tool needs.",
			Schema: schemaObj(map[string]any{
				"status": map[string]any{
					"type": "string", "enum": []string{"queued", "running", "paused", "completed", "failed", "cancelled"},
					"description": "Only list jobs in this status. Omit to list every job.",
				},
				"limit":  schemaInt(fmt.Sprintf("Rows to return, default %d, max %d.", defaultListJobsRows, maxListJobsRows)),
				"offset": schemaInt("Rows to skip, for paging."),
			}),
		},
		aiToolDefinition{
			Name: "get_job_summary",
			Description: "The dashboard-level overview for one completed scan: target, kernel/arch, firmware size, " +
				"finding counts by severity and vulnerability class, binary/script/component counts, CVE count, and " +
				"identified network services/ports. Call this before search_findings to know what you're dealing with.",
			Schema: schemaObj(map[string]any{
				"job_id": schemaStr("The job id, from list_jobs."),
			}, "job_id"),
		},
		aiToolDefinition{
			Name: "search_dep_graph",
			Description: "Search one job's dependency relationship graph -- binaries, shared libraries and config files, " +
				"centered on the firmware root -- by name (case-insensitive substring match). Returns matching nodes' " +
				"ids; use get_dep_graph_node on a specific id to see what it depends on and what depends on it. This is " +
				"how you locate one binary/library in a firmware with thousands of files without pulling the whole graph.",
			Schema: schemaObj(map[string]any{
				"job_id": schemaStr("The job id, from list_jobs."),
				"query":  schemaStr("Substring to match against a node's filename (and, failing that, its full path)."),
				"limit":  schemaInt(fmt.Sprintf("Rows to return, default %d, max %d.", maxDepGraphSearchResults, maxDepGraphSearchResults)),
			}, "job_id", "query"),
		},
		aiToolDefinition{
			Name: "get_dep_graph_node",
			Description: "The full one-hop dependency detail for a single dependency-graph node: what shared libraries " +
				"it links against (needs), what other binaries depend on it (needed by), which config files it reads, " +
				"and which directory contains it. Use the id from search_dep_graph.",
			Schema: schemaObj(map[string]any{
				"job_id":  schemaStr("The job id, from list_jobs."),
				"node_id": schemaStr("Exact node id, from search_dep_graph's id= field."),
			}, "job_id", "node_id"),
		},
		aiToolDefinition{
			Name: "get_dep_graph_summary",
			Description: "Node/edge counts for one job's dependency relationship graph, broken down by kind. Call this " +
				"before search_dep_graph to gauge the graph's size -- a real firmware can have 1000+ nodes, far too " +
				"many to return whole.",
			Schema: schemaObj(map[string]any{
				"job_id": schemaStr("The job id, from list_jobs."),
			}, "job_id"),
		},
	)
	return defs
}

const (
	defaultListJobsRows = 50
	maxListJobsRows     = 200
)

// validateCompletedJob is the shared guard every job-scoped MCP tool opens
// with: a bad or not-yet-finished job_id should read as a correctable
// mistake (a mistyped id, a scan still running), not a bare failure, so the
// model can call list_jobs and retry.
func validateCompletedJob(store *Store, jobID string) (ok bool, errMsg string) {
	if jobID == "" {
		return false, "ERROR: job_id is required."
	}
	job, found := store.Get(jobID)
	if !found {
		return false, fmt.Sprintf("ERROR: no job with id %q. Call list_jobs to see available jobs.", jobID)
	}
	if job.Status != StatusCompleted {
		return false, fmt.Sprintf("ERROR: job %q is not completed yet (status=%s).", jobID, job.Status)
	}
	return true, ""
}

// executeMCPTool runs one MCP tools/call request. Like executeAITool, it
// never returns a hard error for a bad tool name or malformed arguments --
// isError (-> MCP's isError content flag) just tells the caller to
// surface the text as a failure rather than a normal result, so the model
// sees exactly the same explanatory text either way and can self-correct.
func executeMCPTool(reportDB *ReportDB, store *Store, name, argsJSON string) (result string, isError bool) {
	var args toolArgs
	if strings.TrimSpace(argsJSON) != "" {
		if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
			return fmt.Sprintf("ERROR: could not parse arguments as JSON (%v). Re-issue the call with a valid JSON object.", err), true
		}
	}

	var out string
	switch {
	case name == "list_jobs":
		out = mcpListJobs(store, args)
	case name == "get_job_summary":
		if ok, msg := validateCompletedJob(store, args.JobID); !ok {
			return msg, true
		}
		out = mcpJobSummary(reportDB, args.JobID)
	case name == "search_dep_graph":
		if ok, msg := validateCompletedJob(store, args.JobID); !ok {
			return msg, true
		}
		var errMsg string
		out, errMsg = mcpSearchDepGraph(reportDB, args)
		if errMsg != "" {
			return errMsg, true
		}
	case name == "get_dep_graph_node":
		if ok, msg := validateCompletedJob(store, args.JobID); !ok {
			return msg, true
		}
		var errMsg string
		out, errMsg = mcpDepGraphNode(reportDB, args)
		if errMsg != "" {
			return errMsg, true
		}
	case name == "get_dep_graph_summary":
		if ok, msg := validateCompletedJob(store, args.JobID); !ok {
			return msg, true
		}
		var errMsg string
		out, errMsg = mcpDepGraphSummary(reportDB, args)
		if errMsg != "" {
			return errMsg, true
		}
	case jobScopedToolNames[name]:
		if ok, msg := validateCompletedJob(store, args.JobID); !ok {
			return msg, true
		}
		out, _ = executeAITool(reportDB, args.JobID, toolCall{Name: name, Args: argsJSON})
	default:
		return fmt.Sprintf("ERROR: unknown tool %q.", name), true
	}

	if len(out) > maxToolResultChars {
		out = out[:maxToolResultChars] + "\n...[tool result truncated; narrow the query or use paging]"
	}
	return out, strings.HasPrefix(out, "ERROR:")
}

func mcpListJobs(store *Store, args toolArgs) string {
	limit := args.Limit
	if limit <= 0 {
		limit = defaultListJobsRows
	}
	if limit > maxListJobsRows {
		limit = maxListJobsRows
	}

	jobs := store.List()
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].CreatedAt.After(jobs[j].CreatedAt) })

	var filtered []*Job
	for _, j := range jobs {
		if args.Status != "" && string(j.Status) != args.Status {
			continue
		}
		filtered = append(filtered, j)
	}

	total := len(filtered)
	var b strings.Builder
	if args.Offset >= total {
		fmt.Fprintf(&b, "%d job(s) total (showing 0 from offset %d)\n", total, args.Offset)
		return b.String()
	}
	end := args.Offset + limit
	if end > total {
		end = total
	}
	page := filtered[args.Offset:end]
	fmt.Fprintf(&b, "%d job(s) total (showing %d from offset %d)\n\n", total, len(page), args.Offset)
	for _, j := range page {
		fmt.Fprintf(&b, "id=%s status=%s target=%s binaries=%d findings=%d high_crit=%d created_at=%s\n",
			j.ID, j.Status, j.Target, j.Binaries, j.Findings, j.HighCrit, j.CreatedAt.UTC().Format(time.RFC3339))
	}
	return b.String()
}

func mcpJobSummary(reportDB *ReportDB, jobID string) string {
	s, err := reportDB.GetSummary(jobID)
	if err != nil {
		return "ERROR: " + err.Error()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "target=%s\n", s.Target)
	fmt.Fprintf(&b, "kernel=%s arch=%s endian=%s\n", orNone(s.KernelVersion), orNone(s.ArchSummary), orNone(s.EndianSummary))
	fmt.Fprintf(&b, "firmware_size=%d bytes file_count=%d\n", s.FirmwareSize, s.FileCount)
	fmt.Fprintf(&b, "binaries=%d scripts=%d components=%d\n", s.Binaries, s.Scripts, s.Components)
	fmt.Fprintf(&b, "findings=%d (with a known CVE: %d)\n", s.Findings, s.CVECount)
	if len(s.BySeverity) > 0 {
		b.WriteString("by severity:")
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if n, ok := s.BySeverity[sev]; ok {
				fmt.Fprintf(&b, " %s=%d", sev, n)
			}
		}
		b.WriteString("\n")
	}
	if len(s.ByVulnClass) > 0 {
		b.WriteString("by vuln_class:\n")
		keys := make([]string, 0, len(s.ByVulnClass))
		for k := range s.ByVulnClass {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "  %s: %d\n", k, s.ByVulnClass[k])
		}
	}
	fmt.Fprintf(&b, "network services=%d (distinct open ports=%d)\n", s.ServiceCount, s.OpenPortCount)
	fmt.Fprintf(&b, "certificates=%d (rsa=%d)\n", s.CertCount, s.RsaCertCount)
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "(unknown)"
	}
	return s
}

func mcpSearchDepGraph(reportDB *ReportDB, args toolArgs) (string, string) {
	if strings.TrimSpace(args.Query) == "" {
		return "", "ERROR: query is required."
	}
	raw, err := reportDB.GetDepGraph(args.JobID)
	if err != nil {
		return "", "ERROR: " + err.Error()
	}
	g, err := parseDepGraph(raw)
	if err != nil {
		return "", "ERROR: could not parse this job's dependency graph: " + err.Error()
	}
	matches := searchDepGraphNodes(g, args.Query, args.Limit)
	if len(matches) == 0 {
		return fmt.Sprintf("No nodes matched %q in this job's dependency graph.", args.Query), ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d match(es) for %q:\n\n", len(matches), args.Query)
	for _, n := range matches {
		fmt.Fprintf(&b, "id=%s kind=%s label=%s", n.ID, n.Kind, n.Label)
		if n.Path != "" {
			fmt.Fprintf(&b, " path=%s", n.Path)
		}
		b.WriteString("\n")
	}
	b.WriteString("\nUse get_dep_graph_node with an id above to see its dependencies/dependents.\n")
	return b.String(), ""
}

func mcpDepGraphNode(reportDB *ReportDB, args toolArgs) (string, string) {
	if args.NodeID == "" {
		return "", "ERROR: node_id is required (an id from search_dep_graph)."
	}
	raw, err := reportDB.GetDepGraph(args.JobID)
	if err != nil {
		return "", "ERROR: " + err.Error()
	}
	g, err := parseDepGraph(raw)
	if err != nil {
		return "", "ERROR: could not parse this job's dependency graph: " + err.Error()
	}
	self, neighbors := depGraphFocus(g, args.NodeID)
	if self == nil {
		return "", fmt.Sprintf("ERROR: no node with id %q in this job's dependency graph. Ids come from search_dep_graph.", args.NodeID)
	}
	return renderDepGraphDetail(*self, neighbors), ""
}

func mcpDepGraphSummary(reportDB *ReportDB, args toolArgs) (string, string) {
	raw, err := reportDB.GetDepGraph(args.JobID)
	if err != nil {
		return "", "ERROR: " + err.Error()
	}
	g, err := parseDepGraph(raw)
	if err != nil {
		return "", "ERROR: could not parse this job's dependency graph: " + err.Error()
	}
	return renderDepGraphSummary(g), ""
}
