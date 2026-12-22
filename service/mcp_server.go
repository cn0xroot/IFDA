package main

import (
	"encoding/json"
	"io"
	"net/http"
)

// The MCP server endpoint (FR-MCP-SRV): POST /api/mcp speaks a small,
// stateless subset of MCP's Streamable HTTP transport -- JSON-RPC 2.0 over
// a single endpoint, one request per HTTP call, no server-held session
// state between calls. That statelessness is deliberate: it lets any
// number of MCP clients (Claude Code, Claude Desktop, or anything else
// speaking the protocol) hit the same IFDA instance concurrently without
// this server tracking which TCP connection belongs to which client.
//
// Only the methods a tool-only server needs are implemented: initialize,
// the notifications/initialized acknowledgement, tools/list, tools/call,
// and ping. Resources and prompts are out of scope for this iteration (see
// mcp-integration-requirements.zh-CN.md s.3 -- a future pass could add
// them without touching this dispatch).

// mcpProtocolVersion is the fallback this server advertises if a client's
// initialize call omits protocolVersion (which the spec doesn't actually
// allow, but being lenient here costs nothing). When a client does send a
// version, it's echoed back unchanged rather than renegotiated -- this
// server's method surface is small and stable enough across recent MCP
// revisions that there is nothing version-specific to gate on yet.
const mcpProtocolVersion = "2025-06-18"

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

func writeJSONRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func writeJSONRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(jsonRPCResponse{JSONRPC: "2.0", ID: id, Error: &jsonRPCError{Code: code, Message: message}})
}

// Standard JSON-RPC 2.0 error codes (https://www.jsonrpc.org/specification#error_object).
const (
	jsonRPCParseError     = -32700
	jsonRPCInvalidRequest = -32600
	jsonRPCMethodNotFound = -32601
	jsonRPCInvalidParams  = -32602
)

// handleMCP is the single entry point for the whole protocol. Auth has
// already been checked by mcpAuth (api.go) before this runs.
func (a *API) handleMCP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MiB: every real MCP request here is a few hundred bytes at most
	if err != nil {
		writeJSONRPCError(w, nil, jsonRPCParseError, "could not read request body")
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONRPCError(w, nil, jsonRPCParseError, "parse error: request body is not valid JSON")
		return
	}
	if req.JSONRPC != "2.0" {
		writeJSONRPCError(w, req.ID, jsonRPCInvalidRequest, `invalid request: "jsonrpc" must be "2.0"`)
		return
	}

	// A JSON-RPC notification (no "id") gets no response body at all --
	// notifications/initialized is the one every client actually sends,
	// but any unrecognized notification is accepted the same way rather
	// than erroring, since nothing it fails to understand was ever going
	// to produce a reply either way.
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"

	switch req.Method {
	case "initialize":
		a.mcpInitialize(w, req)
	case "notifications/initialized", "notifications/cancelled":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		writeJSONRPCResult(w, req.ID, map[string]any{})
	case "tools/list":
		a.mcpToolsList(w, req)
	case "tools/call":
		a.mcpToolsCall(w, req)
	default:
		if isNotification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSONRPCError(w, req.ID, jsonRPCMethodNotFound, "method not found: "+req.Method)
	}
}

func (a *API) mcpInitialize(w http.ResponseWriter, req jsonRPCRequest) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	json.Unmarshal(req.Params, &params) // malformed/absent params -> zero value, fall back below

	version := params.ProtocolVersion
	if version == "" {
		version = mcpProtocolVersion
	}
	writeJSONRPCResult(w, req.ID, map[string]any{
		"protocolVersion": version,
		"capabilities": map[string]any{
			"tools": map[string]any{},
		},
		"serverInfo": map[string]any{
			"name":    "ifda",
			"title":   "IFDA firmware scan data",
			"version": "0.1.0",
		},
	})
}

func (a *API) mcpToolsList(w http.ResponseWriter, req jsonRPCRequest) {
	defs := mcpToolDefs()
	tools := make([]map[string]any, 0, len(defs))
	for _, d := range defs {
		tools = append(tools, map[string]any{
			"name":        d.Name,
			"description": d.Description,
			"inputSchema": d.Schema,
		})
	}
	writeJSONRPCResult(w, req.ID, map[string]any{"tools": tools})
}

func (a *API) mcpToolsCall(w http.ResponseWriter, req jsonRPCRequest) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		writeJSONRPCError(w, req.ID, jsonRPCInvalidParams, `invalid params: "name" is required`)
		return
	}
	argsJSON := "{}"
	if len(params.Arguments) > 0 {
		argsJSON = string(params.Arguments)
	}

	result, isError := executeMCPTool(a.reportDB, a.store, params.Name, argsJSON)
	writeJSONRPCResult(w, req.ID, map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": result},
		},
		"isError": isError,
	})
}
