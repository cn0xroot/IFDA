package main

import (
	"encoding/json"
	"net/http"
	"time"
)

// Token management for the MCP server endpoint (FR-MCP-UI): these routes
// sit behind the ordinary browser-login auth() middleware, same as the AI
// provider settings -- only a logged-in user manages which MCP tokens
// exist, while the tokens themselves authenticate the separate /api/mcp
// endpoint (see mcpAuth in api.go).

func (a *API) listMCPTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := a.reportDB.ListAPITokens()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]APITokenPublic, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, t.Public())
	}
	writeJSON(w, http.StatusOK, out)
}

type createMCPTokenReq struct {
	Name string `json:"name"`
}

type createMCPTokenResp struct {
	APITokenPublic
	// Token is the plaintext credential -- present only in this one
	// response, right after creation. It is never stored (reportdb.go
	// keeps only its hash) and never returned again by any other endpoint,
	// which is why the frontend must show the user a "copy this now, you
	// won't see it again" prompt.
	Token string `json:"token"`
}

func (a *API) createMCPToken(w http.ResponseWriter, r *http.Request) {
	var req createMCPTokenReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	plaintext := generateAPIToken()
	now := time.Now().UTC().Format(time.RFC3339)
	t := APIToken{
		ID:        "tok-" + randHex(8),
		Name:      req.Name,
		TokenHash: hashAPIToken(plaintext),
		CreatedAt: now,
	}
	if err := a.reportDB.CreateAPIToken(t); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, createMCPTokenResp{APITokenPublic: t.Public(), Token: plaintext})
}

func (a *API) revokeMCPToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.reportDB.RevokeAPIToken(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}
