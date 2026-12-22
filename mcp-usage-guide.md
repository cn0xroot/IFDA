# Using IFDA over MCP

IFDA exposes completed scans to MCP clients (Claude Code, Claude Desktop, or
any other client that speaks Streamable HTTP MCP) over a single endpoint,
`POST /api/mcp`. A client with this configured can list your scans, search
findings, read init scripts and BusyBox audit results, and walk a firmware's
dependency graph — all read-only, scoped to jobs that have already finished.

This is a companion to the built-in "AI Analysis" tab, not a replacement:
AI Analysis runs a one-shot agent loop against a provider you configure
inside IFDA. MCP instead lets an *external* client you already use (one
without shell/API access of its own) read the same underlying data on
demand, as part of its own conversation.

## 1. Generate a token

MCP calls authenticate with a bearer token, separate from your login
session. Open **AI settings** in the web UI — there's an **MCP connection**
panel below the provider list.

1. Enter a name for the token (e.g. the client or machine that will use it —
   this is just a label, it doesn't affect what the token can do).
2. Click **Generate**. The token is shown once, in full. Copy it now — IFDA
   only ever stores its hash, so it cannot be shown again. If you lose it,
   revoke it and generate a new one.
3. The panel also shows the server URL (`<your IFDA host>/api/mcp`) and a
   ready-to-paste client config snippet with the token already filled in.

Tokens can be revoked individually from the same panel at any time; a
revoked token stops working immediately.

## 2. Point a client at it

The config format below is what Claude Code and Claude Desktop expect for a
Streamable HTTP MCP server (the panel's "copy config" button produces
exactly this, with your actual host and token substituted in):

```json
{
  "mcpServers": {
    "ifda": {
      "type": "http",
      "url": "http://<your-ifda-host>/api/mcp",
      "headers": { "Authorization": "Bearer <YOUR_TOKEN>" }
    }
  }
}
```

If IFDA sits behind TLS or a reverse proxy, use whatever external URL
reaches it — the endpoint path is always `/api/mcp`.

## 3. What a client gets

Every tool is read-only. Nothing here starts a new scan, changes
configuration, or writes anything other than request logs.

**Finding your way around:**

| Tool | What it does |
|---|---|
| `list_jobs` | List scan jobs — id, target, status, counts, creation time. Filterable by status. |
| `get_job_summary` | Dashboard-level overview of one completed job: kernel/arch, firmware size, findings by severity/class, service/cert counts. |

**Vulnerability findings** (same data the web UI's Findings tab shows):

| Tool | What it does |
|---|---|
| `search_findings` | Search findings by free text, vulnerability class, severity, component path or confidence. Returns compact rows, not full detail. |
| `get_finding_detail` | Full detail for specific finding ids: description, remediation, CVE ids, evidence, decompiled pseudocode where available. |

**Configuration and services:**

| Tool | What it does |
|---|---|
| `list_init_scripts` | List startup scripts (init.d or vendor equivalent) with sizes. |
| `read_init_script` | Read one startup script's full text. |
| `get_busybox_audit` | Compare this firmware's BusyBox build against a reference applet list (overview, missing applets, or extra commands). |
| `get_services` | Network services statically identified in the firmware, with inferred ports and confidence. |

**Dependency relationship graph** (same graph the web UI's Graph tab draws):

| Tool | What it does |
|---|---|
| `get_dep_graph_summary` | Node/edge counts by kind, so you know the graph's size before searching it. |
| `search_dep_graph` | Find a binary, library or config file by name (substring match, exact/prefix matches ranked first). |
| `get_dep_graph_node` | One node's full one-hop neighborhood: what it depends on, what depends on it, what config it reads, where it lives. |

Every tool except `list_jobs` takes a `job_id` (from `list_jobs`) and only
works against a job whose status is `completed` — a queued, running or
failed job returns a plain text error explaining why, not a crash.

## 4. A couple of example flows

**"What does this firmware actually run, and is any of it obviously bad?"**

1. `list_jobs` to find the job id.
2. `get_job_summary` for the overall shape — severity split, vulnerability
   classes present, services.
3. `search_findings` with `vuln_class: "command_injection"` (or whichever
   class stood out) and `severity: ["critical", "high"]`.
4. `get_finding_detail` on the ids that look worth a closer look, to get the
   evidence and pseudocode.

**"What does this one library actually link against?"**

1. `get_dep_graph_summary` to see roughly how big the graph is.
2. `search_dep_graph` with the library's name (or a distinctive substring of
   it) to get its node id.
3. `get_dep_graph_node` on that id for its full dependency list, grouped by
   relationship (depends on / depended on by / reads / read by / contains /
   located in).

## 5. If something doesn't work

- **401 / "invalid or revoked MCP token"** — the token was mistyped,
  revoked, or you passed a login-session token instead of an MCP token
  (they're different; a browser session cannot call `/api/mcp`).
- **A tool call returns `isError: true` with a plain-text message** —
  this is the normal path for "job not found," "job not completed yet," or
  a bad argument. It's not a protocol failure; read the message.
- **`-32601 method not found`** — the client called something other than
  `initialize`, `notifications/initialized`, `tools/list`, `tools/call` or
  `ping`.
- **A response field is truncated with "… and N more"** — results are
  capped (findings, dependency-graph neighbors, init script lists) so one
  call never returns an unbounded report. Use `limit`/`offset` where the
  tool offers them, or narrow the query.
