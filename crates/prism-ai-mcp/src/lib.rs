// SPDX-License-Identifier: MIT

use prism_ai_core::db::DbProfile;
use prism_ai_core::{AppPaths, CoreError};
use prism_ai_memory::{
    estimate_tokens, HandoffRequest, MemoryManager, MemoryQuery, ProposeMemoryRequest,
    SessionSearchQuery, SessionsManager,
};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData as McpError, ServerHandler, ServiceExt};
use serde_json::{json, Map, Value};
use std::sync::Arc;

pub const CORE_BLOCKS_URI: &str = "memory://core-blocks";
const BUDGET_SEARCH_TOK: usize = 800;
const BUDGET_TIMELINE_TOK: usize = 600;
const BUDGET_GET_TOK: usize = 1500;
const BUDGET_HANDOFF_TOK: usize = 1500;

#[derive(Clone)]
pub struct MemoryMcpServer {
    memory: MemoryManager,
    sessions: SessionsManager,
}

impl MemoryMcpServer {
    pub fn open(paths: &AppPaths) -> anyhow::Result<Self> {
        let memory = MemoryManager::open(paths, DbProfile::McpDirect, None)?;
        let sessions = SessionsManager::open(paths, DbProfile::McpDirect, None)?;
        Ok(Self { memory, sessions })
    }

    pub fn from_managers(memory: MemoryManager, sessions: SessionsManager) -> Self {
        Self { memory, sessions }
    }
}

pub async fn run_stdio_server(paths: AppPaths) -> anyhow::Result<()> {
    let server = MemoryMcpServer::open(&paths)?;
    let running = server.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    Ok(())
}

fn schema_obj(properties: Value, required: &[&str]) -> Arc<JsonObject> {
    let mut map = Map::new();
    map.insert("type".to_string(), json!("object"));
    map.insert("properties".to_string(), properties);
    if !required.is_empty() {
        map.insert("required".to_string(), json!(required));
    }
    Arc::new(map)
}

pub fn build_tools() -> Vec<Tool> {
    vec![
        Tool::new(
            "memory_search",
            "Layer 1 progressive disclosure: search local memory index (compact metadata only, <= 800 tok).",
            schema_obj(
                json!({
                    "query": { "type": "string" },
                    "scope": { "type": "string", "description": "global|project|agent|site" },
                    "scope_key": { "type": "string" },
                    "kind": { "type": "string" },
                    "as_of": { "type": "string", "description": "ISO date YYYY-MM-DD or RFC3339 for historical snapshot" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 20, "default": 8 }
                }),
                &["query"],
            ),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(true)
                .idempotent(true)
                .destructive(false)
                .open_world(false),
        ),
        Tool::new(
            "memory_timeline",
            "Layer 2 progressive disclosure: inspect evolution chain and 1-hop links around an anchor memory (<= 600 tok).",
            schema_obj(
                json!({
                    "anchor_id": { "type": "string" },
                    "before": { "type": "integer", "default": 3 },
                    "after": { "type": "integer", "default": 3 }
                }),
                &["anchor_id"],
            ),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(true)
                .idempotent(true)
                .destructive(false)
                .open_world(false),
        ),
        Tool::new(
            "memory_get",
            "Layer 3 progressive disclosure: fetch full content and why for up to 5 memory IDs (<= 1500 tok).",
            schema_obj(
                json!({
                    "ids": { "type": "array", "items": { "type": "string" }, "maxItems": 5 },
                    "include_history": { "type": "boolean", "default": false }
                }),
                &["ids"],
            ),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(true)
                .idempotent(true)
                .destructive(false)
                .open_world(false),
        ),
        Tool::new(
            "memory_propose",
            "Propose a candidate memory into Staging Inbox for human review. NEVER writes directly to Vault; PEM private keys are hard blocked.",
            schema_obj(
                json!({
                    "op": { "type": "string", "enum": ["add", "update", "supersede"] },
                    "target_id": { "type": "string" },
                    "title": { "type": "string" },
                    "content": { "type": "string" },
                    "why": { "type": "string" },
                    "scope": { "type": "string", "default": "global" },
                    "scope_key": { "type": "string", "default": "" },
                    "kind": { "type": "string", "default": "fact" },
                    "tags": { "type": "array", "items": { "type": "string" } }
                }),
                &["title", "content"],
            ),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(false)
                .idempotent(false)
                .destructive(false)
                .open_world(false),
        ),
        Tool::new(
            "session_search",
            "Search Opt-In authorized local tool session transcripts (snippets <= 160 chars, <= 800 tok).",
            schema_obj(
                json!({
                    "query": { "type": "string" },
                    "tool": { "type": "string" },
                    "days": { "type": "integer" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 20, "default": 8 }
                }),
                &["query"],
            ),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(true)
                .idempotent(true)
                .destructive(false)
                .open_world(false),
        ),
        Tool::new(
            "session_handoff",
            "Read a structured Context Handoff or bounded excerpt from an authorized session (<= 1500 tok).",
            schema_obj(
                json!({
                    "session_id": { "type": "string" },
                    "mode": { "type": "string", "enum": ["handoff", "excerpt"], "default": "handoff" },
                    "from": { "type": "integer", "default": 0 },
                    "max_chars": { "type": "integer", "default": 8000 }
                }),
                &["session_id"],
            ),
        )
        .with_annotations(
            ToolAnnotations::new()
                .read_only(true)
                .idempotent(true)
                .destructive(false)
                .open_world(false),
        ),
    ]
}

pub fn build_resources() -> Vec<Resource> {
    vec![Resource::new(CORE_BLOCKS_URI, "core-blocks")
        .with_title("Core Memory Blocks")
        .with_description("Active Tier 0 Core Blocks (<= 8,192 B / ~2,000 tokens)")
        .with_mime_type("text/markdown")]
}

pub async fn handle_read_resource(memory: &MemoryManager, uri: &str) -> Result<String, McpError> {
    if uri != CORE_BLOCKS_URI {
        return Err(McpError::invalid_params(
            format!("Unknown resource URI: {uri}"),
            None,
        ));
    }
    memory
        .render_core_blocks_markdown(false, 5)
        .map_err(|e| McpError::internal_error(e.to_string(), None))
}

pub async fn handle_tool_call(
    memory: &MemoryManager,
    sessions: &SessionsManager,
    name: &str,
    args: &Map<String, Value>,
) -> CallToolResult {
    match name {
        "memory_search" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("").to_string();
            let scope_kind = args.get("scope").and_then(Value::as_str).map(ToOwned::to_owned);
            let scope_key = args.get("scope_key").and_then(Value::as_str).map(ToOwned::to_owned);
            let kind = args.get("kind").and_then(Value::as_str).map(ToOwned::to_owned);
            let as_of = args.get("as_of").and_then(Value::as_str).map(ToOwned::to_owned);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(8)
                .clamp(1, 20) as usize;

            match memory.list_entries_sync(MemoryQuery {
                q: if query.is_empty() { None } else { Some(query) },
                scope_kind,
                scope_key,
                kind,
                as_of,
                limit: Some(limit),
                ..Default::default()
            }) {
                Ok(entries) => {
                    let mut items = Vec::new();
                    let mut used_tok = 0usize;
                    let mut truncated = false;
                    for e in entries {
                        let hint: String = e.content.chars().take(80).collect();
                        let row = json!({
                            "id": e.id,
                            "title": e.title,
                            "kind": e.kind,
                            "scope": e.scope_kind,
                            "valid_from": e.valid_from,
                            "score": ((e.score * 1000.0).round() / 1000.0),
                            "token_est": estimate_tokens(&e.content),
                            "one_line_hint": hint,
                        });
                        let tok = estimate_tokens(&row.to_string());
                        if !items.is_empty() && used_tok + tok > BUDGET_SEARCH_TOK {
                            truncated = true;
                            break;
                        }
                        used_tok += tok;
                        items.push(row);
                    }
                    let body = json!({ "items": items, "truncated": truncated, "budget_tokens": BUDGET_SEARCH_TOK });
                    CallToolResult::success(vec![ContentBlock::text(body.to_string())])
                }
                Err(e) => CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
            }
        }
        "memory_timeline" => {
            let anchor_id = match args.get("anchor_id").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s,
                _ => return CallToolResult::error(vec![ContentBlock::text("anchor_id required")]),
            };
            let before = args.get("before").and_then(Value::as_u64).unwrap_or(3) as usize;
            let after = args.get("after").and_then(Value::as_u64).unwrap_or(3) as usize;
            match memory.get_entry_detail_sync(anchor_id, false) {
                Ok(detail) => {
                    let max_items = (before + after + 1).max(1);
                    let mut chain_items = Vec::new();
                    let mut used_tok = 0usize;
                    let mut truncated = false;
                    for e in detail.evolution_chain.into_iter().take(max_items) {
                        let row = json!({
                            "id": e.id,
                            "title": e.title,
                            "valid_from": e.valid_from,
                            "valid_until": e.valid_until,
                            "superseded_by": e.superseded_by,
                        });
                        let tok = estimate_tokens(&row.to_string());
                        if !chain_items.is_empty() && used_tok + tok > BUDGET_TIMELINE_TOK {
                            truncated = true;
                            break;
                        }
                        used_tok += tok;
                        chain_items.push(row);
                    }
                    let links: Vec<Value> = detail
                        .links
                        .into_iter()
                        .take(10)
                        .map(|l| json!({ "src_id": l.src_id, "dst_id": l.dst_id, "rel_type": l.rel_type }))
                        .collect();
                    let body = json!({
                        "anchor_id": anchor_id,
                        "timeline": chain_items,
                        "links": links,
                        "truncated": truncated,
                        "budget_tokens": BUDGET_TIMELINE_TOK
                    });
                    CallToolResult::success(vec![ContentBlock::text(body.to_string())])
                }
                Err(e) => CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
            }
        }
        "memory_get" => {
            let ids: Vec<String> = args
                .get("ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .take(5)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let include_history = args
                .get("include_history")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let mut out_items = Vec::new();
            let mut used_tok = 0usize;
            let mut truncated = false;
            for id in ids {
                if let Ok(detail) = memory.get_entry_detail_sync(&id, true) {
                    let mut obj = json!({
                        "id": detail.entry.id,
                        "title": detail.entry.title,
                        "content": detail.entry.content,
                        "why": detail.entry.why,
                        "kind": detail.entry.kind,
                        "scope": detail.entry.scope_kind,
                        "tags": detail.entry.tags,
                        "valid_from": detail.entry.valid_from,
                        "source_session_id": detail.entry.source_session_id,
                    });
                    if include_history {
                        let hist: Vec<Value> = detail
                            .evolution_chain
                            .iter()
                            .map(|h| json!({ "id": h.id, "title": h.title, "valid_from": h.valid_from, "valid_until": h.valid_until }))
                            .collect();
                        obj["history"] = json!(hist);
                    }
                    let tok = estimate_tokens(&obj.to_string());
                    if used_tok + tok > BUDGET_GET_TOK {
                        if out_items.is_empty() {
                            let max_chars = BUDGET_GET_TOK.saturating_mul(2);
                            let clipped: String = detail.entry.content.chars().take(max_chars).collect();
                            obj["content"] = json!(clipped);
                            out_items.push(obj);
                        }
                        truncated = true;
                        break;
                    }
                    used_tok += tok;
                    out_items.push(obj);
                }
            }
            let body = json!({ "items": out_items, "truncated": truncated, "budget_tokens": BUDGET_GET_TOK });
            CallToolResult::success(vec![ContentBlock::text(body.to_string())])
        }
        "memory_propose" => {
            let op = args.get("op").and_then(Value::as_str).unwrap_or("add").to_string();
            let target_id = args.get("target_id").and_then(Value::as_str).map(ToOwned::to_owned);
            let title = args.get("title").and_then(Value::as_str).unwrap_or("").to_string();
            let content = args.get("content").and_then(Value::as_str).unwrap_or("").to_string();
            let why = args.get("why").and_then(Value::as_str).unwrap_or("").to_string();
            let scope_kind = args
                .get("scope")
                .and_then(Value::as_str)
                .unwrap_or("global")
                .to_string();
            let scope_key = args
                .get("scope_key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let kind = args.get("kind").and_then(Value::as_str).unwrap_or("fact").to_string();
            let tags: Vec<String> = args
                .get("tags")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
                .unwrap_or_default();

            match memory.propose_to_staging_sync(ProposeMemoryRequest {
                source_kind: "mcp_propose".to_string(),
                source_ref: "mcp-memory".to_string(),
                op,
                target_id,
                title,
                content,
                why,
                scope_kind,
                scope_key,
                kind,
                tags,
                clock_drift: false,
            }) {
                Ok(staged) => {
                    let body = json!({
                        "staging_id": staged.staging_id,
                        "status": "pending_review",
                        "risk_flags": staged.risk_flags
                    });
                    CallToolResult::success(vec![ContentBlock::text(body.to_string())])
                }
                Err(CoreError::PrivateKeyBlocked(msg)) => {
                    CallToolResult::error(vec![ContentBlock::text(format!("ERR_PRIVATE_KEY_BLOCKED: {msg}"))])
                }
                Err(e) => CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
            }
        }
        "session_search" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("").to_string();
            let tool = args.get("tool").and_then(Value::as_str).map(ToOwned::to_owned);
            let days = args.get("days").and_then(Value::as_i64);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(8)
                .clamp(1, 20) as usize;
            match sessions.search_sessions_sync(SessionSearchQuery {
                q: if query.is_empty() { None } else { Some(query) },
                tool,
                days,
                limit: Some(limit),
            }) {
                Ok(hits) => {
                    let mut items = Vec::new();
                    let mut used_tok = 0usize;
                    let mut truncated = false;
                    for h in hits {
                        let row = json!({
                            "session_id": h.session_id,
                            "tool": h.tool_id,
                            "project": h.project,
                            "ts": h.updated_at,
                            "snippet": h.snippet,
                        });
                        let tok = estimate_tokens(&row.to_string());
                        if !items.is_empty() && used_tok + tok > BUDGET_SEARCH_TOK {
                            truncated = true;
                            break;
                        }
                        used_tok += tok;
                        items.push(row);
                    }
                    let body = json!({ "items": items, "truncated": truncated, "budget_tokens": BUDGET_SEARCH_TOK });
                    CallToolResult::success(vec![ContentBlock::text(body.to_string())])
                }
                Err(e) => CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
            }
        }
        "session_handoff" => {
            let session_id = match args.get("session_id").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s,
                _ => return CallToolResult::error(vec![ContentBlock::text("session_id required")]),
            };
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("handoff");
            if mode == "excerpt" {
                let from = args.get("from").and_then(Value::as_i64).unwrap_or(0);
                let max_chars = args
                    .get("max_chars")
                    .and_then(Value::as_u64)
                    .unwrap_or(8000) as usize;
                match sessions.get_session_detail_sync(session_id, from, max_chars) {
                    Ok(detail) => {
                        let mut text = detail
                            .chunks
                            .iter()
                            .map(|c| format!("[{}] {}", c.role, c.content))
                            .collect::<Vec<_>>()
                            .join("\n\n");
                        let mut truncated = detail.has_more;
                        while estimate_tokens(&text) > BUDGET_HANDOFF_TOK && text.len() > 200 {
                            let mut cut = (text.len() * 4) / 5;
                            while !text.is_char_boundary(cut) && cut > 0 {
                                cut -= 1;
                            }
                            text.truncate(cut);
                            truncated = true;
                        }
                        let body = json!({
                            "session_id": detail.session_id,
                            "mode": "excerpt",
                            "text": text,
                            "has_more": truncated,
                            "next_from": detail.next_from,
                        });
                        CallToolResult::success(vec![ContentBlock::text(body.to_string())])
                    }
                    Err(e) => CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
                }
            } else {
                match sessions.generate_handoff_sync(session_id, HandoffRequest::default()) {
                    Ok(h) => CallToolResult::success(vec![ContentBlock::text(
                        serde_json::to_string(&h).unwrap_or_default(),
                    )]),
                    Err(e) => CallToolResult::error(vec![ContentBlock::text(e.to_string())]),
                }
            }
        }
        other => CallToolResult::error(vec![ContentBlock::text(format!("Unknown tool: {other}"))]),
    }
}

impl ServerHandler for MemoryMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .build(),
        )
        .with_server_info(Implementation::new(
            "prism-ai-memory",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(
            "PrismAI 3-layer progressive disclosure local memory & sessions MCP server. Use memory_search -> memory_timeline -> memory_get. memory_propose only writes to Staging Inbox.",
        )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(build_tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args = request.arguments.unwrap_or_default();
        let res = handle_tool_call(&self.memory, &self.sessions, request.name.as_ref(), &args).await;
        Ok(CallToolResponse::Complete(res))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult::with_all_items(build_resources()))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let text = handle_read_resource(&self.memory, &request.uri).await?;
        Ok(ReadResourceResponse::Complete(ReadResourceResult::new(vec![
            ResourceContents::text(text, request.uri),
        ])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_ai_memory::CreateMemoryRequest;
    use tempfile::tempdir;

    fn test_paths(tmp: &tempfile::TempDir) -> AppPaths {
        let root = tmp.path().to_path_buf();
        let p = AppPaths::from_roots_with_home(
            root.join("config"),
            root.join("data"),
            root.join("cache"),
            root.join("run"),
            root.join("home"),
        );
        p.ensure_dirs().unwrap();
        p
    }

    #[tokio::test]
    async fn ac_mem_19_20_21_mcp_tools_budgets_and_staging_only() {
        let tmp = tempdir().unwrap();
        let paths = test_paths(&tmp);
        let server = MemoryMcpServer::open(&paths).unwrap();

        let tools = build_tools();
        assert_eq!(tools.len(), 6);
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(
            names,
            vec![
                "memory_search",
                "memory_timeline",
                "memory_get",
                "memory_propose",
                "session_search",
                "session_handoff"
            ]
        );
        let resources = build_resources();
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].uri, CORE_BLOCKS_URI);

        // Seed 22 long memories to trigger hard token budget truncation
        let mut first_id = String::new();
        for i in 0..22 {
            let r = server
                .memory
                .create_entry_sync(CreateMemoryRequest {
                    title: format!("Decision {i}"),
                    content: format!("Entry {i} {}", "architecture ".repeat(600)),
                    why: "budget test".into(),
                    kind: "decision".into(),
                    scope_kind: "global".into(),
                    scope_key: "".into(),
                    tags: vec!["perf".into()],
                    origin: "manual".into(),
                    source_session_id: None,
                    confidence: 1.0,
                    pinned: false,
                    halflife_days: None,
                    privacy_tag: "syncable".into(),
                })
                .unwrap()
                .entry
                .unwrap();
            if i == 0 {
                first_id = r.id;
            }
        }

        let mut search_args = Map::new();
        search_args.insert("query".into(), json!("architecture"));
        search_args.insert("limit".into(), json!(20));
        let sr = handle_tool_call(&server.memory, &server.sessions, "memory_search", &search_args).await;
        let text = match &sr.content[0] {
            ContentBlock::Text(t) => t.text.clone(),
            _ => panic!("expected text"),
        };
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["truncated"], json!(true));
        assert!(estimate_tokens(&text) <= 900);

        let mut get_args = Map::new();
        get_args.insert("ids".into(), json!([first_id]));
        let gr = handle_tool_call(&server.memory, &server.sessions, "memory_get", &get_args).await;
        let gtext = match &gr.content[0] {
            ContentBlock::Text(t) => t.text.clone(),
            _ => panic!("expected text"),
        };
        let gparsed: Value = serde_json::from_str(&gtext).unwrap();
        assert_eq!(gparsed["truncated"], json!(true));

        // memory_propose MUST only write to Staging Inbox, NEVER directly to Vault
        let before_count = server.memory.list_entries_sync(MemoryQuery::default()).unwrap().len();
        let mut prop_args = Map::new();
        prop_args.insert("op".into(), json!("add"));
        prop_args.insert("title".into(), json!("Staged idea"));
        prop_args.insert("content".into(), json!("Must wait for human approval"));
        let pr = handle_tool_call(&server.memory, &server.sessions, "memory_propose", &prop_args).await;
        assert_eq!(pr.is_error, Some(false));
        let ptext = match &pr.content[0] {
            ContentBlock::Text(t) => t.text.clone(),
            _ => panic!("expected text"),
        };
        let pparsed: Value = serde_json::from_str(&ptext).unwrap();
        assert_eq!(pparsed["status"], json!("pending_review"));
        let after_count = server.memory.list_entries_sync(MemoryQuery::default()).unwrap().len();
        assert_eq!(before_count, after_count);
        assert_eq!(server.memory.list_staging_sync(None).unwrap().len(), 1);

        // PEM private key MUST be hard blocked
        let mut pem_args = Map::new();
        pem_args.insert("title".into(), json!("leak"));
        pem_args.insert(
            "content".into(),
            json!("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"),
        );
        let br = handle_tool_call(&server.memory, &server.sessions, "memory_propose", &pem_args).await;
        assert_eq!(br.is_error, Some(true));
    }
}
