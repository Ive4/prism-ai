// SPDX-License-Identifier: MIT

use crate::agents::{detect_path, expand_tilde_path, mcp_root_key_for_format, resolve_agent_enabled};
use crate::diff::unified_diff;
use crate::error::{CoreError, Result};
use crate::openbot::read_openbot_mcp_servers;
use crate::paths::{temp_sibling_path, write_owner_only_file, AppPaths};
use crate::redact::redact_sensitive;
use crate::secrets::{
    is_placeholder_value, is_sensitive_key_name, looks_like_plaintext_secret,
    mask_secret_values_in_text, parse_secret_placeholder, secret_placeholder, SecretStore,
};
use crate::state::{LibraryState, SharedStateLock};
use chrono::Utc;
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    #[default]
    Stdio,
    Http,
    Sse,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpProbeResult {
    pub server_id: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub tool_count: usize,
    pub tool_names: Vec<String>,
    pub error: Option<String>,
    pub probed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpServerRecord {
    pub id: String,
    pub name: String,
    pub transport: McpTransport,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub local_only: bool,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_directory: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_keys: Vec<String>,
    #[serde(default)]
    pub agents: Vec<String>,
    #[serde(default = "default_startup_timeout")]
    pub startup_timeout_secs: u64,
    #[serde(default = "default_call_timeout")]
    pub call_timeout_secs: u64,
    #[serde(default)]
    pub last_probe: Option<McpProbeResult>,
    #[serde(default)]
    pub openbot_sync_status: String, // "synced" | "not_in_openbot"
}

fn default_true() -> bool {
    true
}

fn default_startup_timeout() -> u64 {
    10
}

fn default_call_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct McpRegistryFile {
    version: u32,
    servers: Vec<McpServerRecord>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertMcpServerRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub transport: McpTransport,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub local_only: bool,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_directory: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub agents: Vec<String>,
    #[serde(default = "default_startup_timeout")]
    pub startup_timeout_secs: u64,
    #[serde(default = "default_call_timeout")]
    pub call_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PatchMcpServerRequest {
    pub name: Option<String>,
    pub transport: Option<McpTransport>,
    pub enabled: Option<bool>,
    pub local_only: Option<bool>,
    pub command: Option<Option<String>>,
    pub args: Option<Vec<String>>,
    pub working_directory: Option<Option<String>>,
    pub url: Option<Option<String>>,
    pub env: Option<BTreeMap<String, String>>,
    pub headers: Option<BTreeMap<String, String>>,
    pub agents: Option<Vec<String>>,
    pub startup_timeout_secs: Option<u64>,
    pub call_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpConfigWarning {
    pub agent_id: String,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpDiscoveredServer {
    pub source_agent: String,
    pub source_label: String,
    pub name: String,
    pub transport: McpTransport,
    pub enabled: bool,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub working_directory: Option<String>,
    pub url: Option<String>,
    pub non_secret_env: BTreeMap<String, String>,
    pub non_secret_headers: BTreeMap<String, String>,
    pub env_keys: Vec<String>,
    pub header_keys: Vec<String>,
    pub plaintext_secret_keys: Vec<String>,
    pub already_managed: bool,
    pub readonly_source: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpDiscoveredResponse {
    pub servers: Vec<McpDiscoveredServer>,
    pub config_warnings: Vec<McpConfigWarning>,
    pub secret_backend: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetSecretRequest {
    pub server_id: String,
    pub key: String,
    pub value: String,
    #[serde(default = "default_env_scope")]
    pub scope: String, // "env" | "header"
}

fn default_env_scope() -> String {
    "env".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct MigratePlaintextRequest {
    pub source_agent: String,
    pub name: String,
    #[serde(default)]
    pub server_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigratePlaintextResponse {
    pub server: McpServerRecord,
    pub migrated_keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProbeMcpRequest {
    pub server_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SyncMcpRequest {
    #[serde(default)]
    pub agent_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpSyncTargetDiff {
    pub agent_id: String,
    pub agent_name: String,
    pub path: String,
    pub format: String,
    pub has_changes: bool,
    pub blocked_error: Option<String>,
    pub diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpSyncPreviewResponse {
    pub targets: Vec<McpSyncTargetDiff>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpBackupEntry {
    pub id: String,
    pub agent_id: String,
    pub target_path: String,
    pub backup_path: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpSyncApplyResponse {
    pub written_agents: Vec<String>,
    pub backups: Vec<McpBackupEntry>,
    pub errors: Vec<McpConfigWarning>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RollbackRequest {
    pub backup_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenBotExportResponse {
    pub server_id: String,
    pub name: String,
    pub openbot_sync_status: String,
    pub json_snippet: String,
    pub prompt: String,
    pub required_secret_keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ImportBatchMcpItem {
    pub source_agent: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ImportBatchMcpRequest {
    #[serde(default)]
    pub items: Vec<ImportBatchMcpItem>,
    #[serde(default = "default_true")]
    pub migrate_plaintext: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportBatchMcpResponse {
    pub imported_count: usize,
    pub merged_count: usize,
    pub migrated_secrets_count: usize,
    pub skipped_count: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToggleBatchMcpRequest {
    #[serde(default)]
    pub server_ids: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToggleBatchMcpResponse {
    pub updated_count: usize,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeAllMcpResponse {
    pub results: Vec<McpProbeResult>,
    pub ok_count: usize,
    pub failed_count: usize,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SetMcpServerAgentsRequest {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub agent_ids: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub sync_now: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetMcpServerAgentsResponse {
    pub server: McpServerRecord,
    pub written_agents: Vec<String>,
    pub backups: Vec<McpBackupEntry>,
    pub errors: Vec<McpConfigWarning>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ApplyEnabledMcpRequest {
    #[serde(default)]
    pub server_ids: Vec<String>,
    #[serde(default)]
    pub agent_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplyEnabledMcpResponse {
    pub assigned_count: usize,
    pub written_agents: Vec<String>,
    pub backups: Vec<McpBackupEntry>,
    pub errors: Vec<McpConfigWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeleteMcpServerResponse {
    pub ok: bool,
    pub id: String,
    pub removed_from_agents: Vec<String>,
    pub backups: Vec<McpBackupEntry>,
    pub errors: Vec<McpConfigWarning>,
    pub readonly_sources: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteDiscoveredMcpRequest {
    pub source_agent: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeleteDiscoveredMcpResponse {
    pub ok: bool,
    pub source_agent: String,
    pub name: String,
    pub backup: Option<McpBackupEntry>,
}

#[derive(Clone, Copy)]
enum TargetFormat {
    ClaudeJson,
    CodexToml,
    OpenCodeJson,
    VsCodeJsonc,
}

impl TargetFormat {
    fn from_str_name(raw: &str) -> Self {
        match raw {
            "codex_toml" => TargetFormat::CodexToml,
            "opencode_json" => TargetFormat::OpenCodeJson,
            "vscode_jsonc" => TargetFormat::VsCodeJsonc,
            _ => TargetFormat::ClaudeJson,
        }
    }
}

struct TargetSpec {
    id: &'static str,
    name: &'static str,
    rel_path: &'static str,
    format: TargetFormat,
    root_key: &'static str,
}

#[derive(Clone)]
struct ResolvedMcpTarget {
    id: String,
    name: String,
    path: PathBuf,
    display_path: String,
    format: TargetFormat,
    root_key: String,
    enabled: bool,
}

const WRITABLE_TARGETS: &[TargetSpec] = &[
    TargetSpec {
        id: "claude",
        name: "Claude Code",
        rel_path: ".claude.json",
        format: TargetFormat::ClaudeJson,
        root_key: "mcpServers",
    },
    TargetSpec {
        id: "codex",
        name: "Codex",
        rel_path: ".codex/config.toml",
        format: TargetFormat::CodexToml,
        root_key: "mcp_servers",
    },
    TargetSpec {
        id: "antigravity",
        name: "Antigravity",
        rel_path: ".gemini/config/mcp_config.json",
        format: TargetFormat::ClaudeJson,
        root_key: "mcpServers",
    },
    TargetSpec {
        id: "claude_desktop",
        name: "Claude Desktop",
        rel_path: crate::agents::CLAUDE_DESKTOP_MCP_REL_PATH,
        format: TargetFormat::ClaudeJson,
        root_key: "mcpServers",
    },
    TargetSpec {
        id: "cursor",
        name: "Cursor",
        rel_path: ".cursor/mcp.json",
        format: TargetFormat::ClaudeJson,
        root_key: "mcpServers",
    },
    TargetSpec {
        id: "opencode",
        name: "OpenCode",
        rel_path: ".config/opencode/opencode.json",
        format: TargetFormat::OpenCodeJson,
        root_key: "mcp",
    },
    TargetSpec {
        id: "vscode",
        name: "VS Code",
        rel_path: crate::agents::VSCODE_MCP_REL_PATH,
        format: TargetFormat::VsCodeJsonc,
        root_key: "servers",
    },
];

#[derive(Clone)]
pub struct McpManager {
    paths: AppPaths,
    secrets: Arc<dyn SecretStore>,
    state_lock: SharedStateLock,
}

impl McpManager {
    pub fn new(
        paths: AppPaths,
        secrets: Arc<dyn SecretStore>,
        state_lock: SharedStateLock,
    ) -> Self {
        Self {
            paths,
            secrets,
            state_lock,
        }
    }

    pub fn secret_backend(&self) -> &'static str {
        self.secrets.backend_name()
    }

    fn resolved_targets(&self, state: &LibraryState) -> Vec<ResolvedMcpTarget> {
        let home = &self.paths.home_dir;
        let mut out = Vec::new();
        for spec in WRITABLE_TARGETS {
            let override_cfg = state.agent_configs.get(spec.id);
            let default_path = home.join(spec.rel_path);
            let custom_mcp = override_cfg
                .and_then(|c| c.custom_mcp_config_path.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let path = custom_mcp
                .map(|s| expand_tilde_path(s, home))
                .unwrap_or_else(|| default_path.clone());
            let display_path = if custom_mcp.is_some() {
                path.to_string_lossy().into_owned()
            } else {
                spec.rel_path.to_string()
            };
            let skills_detected = crate::agents::BUILTIN_TOOLS
                .iter()
                .find(|t| t.id == spec.id)
                .and_then(|t| t.skills_rel_path)
                .is_some_and(|rel| {
                    let sp = override_cfg
                        .and_then(|c| c.custom_skills_dir.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| expand_tilde_path(s, home))
                        .unwrap_or_else(|| home.join(rel));
                    detect_path(&sp, home)
                });
            let detected = skills_detected || detect_path(&path, home);
            let enabled = resolve_agent_enabled(spec.id, "tool", detected, false, state);
            out.push(ResolvedMcpTarget {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                path,
                display_path,
                format: spec.format,
                root_key: spec.root_key.to_string(),
                enabled,
            });
        }

        for ca in &state.custom_agents {
            let uid = format!("custom:{}", ca.id);
            let override_cfg = state.agent_configs.get(&uid);
            let raw_path = override_cfg
                .and_then(|c| c.custom_mcp_config_path.as_deref())
                .or(ca.mcp_config_path.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(raw_path) = raw_path else {
                continue;
            };
            let path = expand_tilde_path(raw_path, home);
            let detected = detect_path(&path, home);
            let enabled = resolve_agent_enabled(&uid, "custom", detected, ca.enabled, state);
            let fmt = TargetFormat::from_str_name(&ca.mcp_format);
            let root_key = mcp_root_key_for_format(&ca.mcp_format).to_string();
            out.push(ResolvedMcpTarget {
                id: uid,
                name: ca.name.clone(),
                display_path: path.to_string_lossy().into_owned(),
                path,
                format: fmt,
                root_key,
                enabled,
            });
        }
        out
    }

    fn find_readonly_sources_by_name(&self, id: &str, name: &str) -> Vec<String> {
        let mut sources = Vec::new();
        let target_id = id.to_ascii_lowercase();
        let target_name = name.trim().to_ascii_lowercase();
        let ob_servers = read_openbot_mcp_servers(&self.paths.openbot_db_path());
        if ob_servers.iter().any(|s| {
            let n = s.name.trim().to_ascii_lowercase();
            n == target_name || n == target_id || sanitize_server_id(&s.name) == id
        }) {
            sources.push("openbot".to_string());
        }
        let magpie_path = self.paths.magpie_library_json();
        if magpie_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&magpie_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if let Some(arr) = val.get("mcp").and_then(|v| v.as_array()) {
                        let hit = arr.iter().any(|entry| {
                            entry.get("name").and_then(|v| v.as_str()).is_some_and(|n| {
                                let lower = n.trim().to_ascii_lowercase();
                                lower == target_name || lower == target_id || sanitize_server_id(n) == id
                            })
                        });
                        if hit {
                            sources.push("magpie_library".to_string());
                        }
                    }
                }
            }
        }
        sources
    }

    fn load_registry(&self) -> McpRegistryFile {
        let Ok(raw) = fs::read_to_string(&self.paths.mcp_registry_file) else {
            return McpRegistryFile {
                version: 1,
                servers: Vec::new(),
            };
        };
        serde_json::from_str::<McpRegistryFile>(&raw).unwrap_or(McpRegistryFile {
            version: 1,
            servers: Vec::new(),
        })
    }

    fn save_registry(&self, reg: &McpRegistryFile) -> Result<()> {
        let mut out = reg.clone();
        out.version = 1;
        // Safety assertion: scrub accidental raw secrets from registry before disk write.
        for srv in &mut out.servers {
            scrub_server_record_secrets(srv);
        }
        let encoded = serde_json::to_vec_pretty(&out)?;
        write_owner_only_file(&self.paths.mcp_registry_file, &encoded)
    }

    fn openbot_live_names(&self) -> BTreeSet<String> {
        read_openbot_mcp_servers(&self.paths.openbot_db_path())
            .into_iter()
            .map(|s| s.name.trim().to_ascii_lowercase())
            .collect()
    }

    fn enrich_openbot_status(&self, servers: &mut [McpServerRecord]) {
        let live = self.openbot_live_names();
        for srv in servers {
            let k1 = srv.name.trim().to_ascii_lowercase();
            let k2 = srv.id.trim().to_ascii_lowercase();
            srv.openbot_sync_status = if live.contains(&k1) || live.contains(&k2) {
                "synced".to_string()
            } else {
                "not_in_openbot".to_string()
            };
        }
    }

    pub fn list_servers_sync(&self) -> Result<Vec<McpServerRecord>> {
        let mut reg = self.load_registry();
        self.enrich_openbot_status(&mut reg.servers);
        reg.servers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(reg.servers)
    }

    pub async fn list_servers(&self) -> Result<Vec<McpServerRecord>> {
        self.list_servers_sync()
    }

    pub fn create_server_sync(&self, req: UpsertMcpServerRequest) -> Result<McpServerRecord> {
        if req.name.trim().is_empty() {
            return Err(CoreError::InvalidInput("Server name is required".to_string()));
        }
        let id = req
            .id
            .as_deref()
            .map(sanitize_server_id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sanitize_server_id(&req.name));
        if id.is_empty() {
            return Err(CoreError::InvalidInput("Invalid server id".to_string()));
        }

        let mut reg = self.load_registry();
        if reg.servers.iter().any(|s| s.id == id) {
            return Err(CoreError::InvalidInput(format!(
                "MCP server already exists: {id}"
            )));
        }

        let mut env = BTreeMap::new();
        let mut headers = BTreeMap::new();
        let mut secret_keys = BTreeSet::new();

        for (k, v) in req.env {
            if is_placeholder_value(&v) {
                if parse_secret_placeholder(&v).is_some() {
                    secret_keys.insert(k.clone());
                }
                env.insert(k, v);
            } else if looks_like_plaintext_secret(&k, &v) {
                self.secrets.set(&id, &k, &v)?;
                secret_keys.insert(k.clone());
                env.insert(k.clone(), secret_placeholder(&id, &k));
            } else {
                env.insert(k, v);
            }
        }
        for (k, v) in req.headers {
            if is_placeholder_value(&v) {
                if parse_secret_placeholder(&v).is_some() {
                    secret_keys.insert(k.clone());
                }
                headers.insert(k, v);
            } else if looks_like_plaintext_secret(&k, &v) {
                self.secrets.set(&id, &k, &v)?;
                secret_keys.insert(k.clone());
                headers.insert(k.clone(), secret_placeholder(&id, &k));
            } else {
                headers.insert(k, v);
            }
        }

        let mut record = McpServerRecord {
            id,
            name: req.name.trim().to_string(),
            transport: req.transport,
            enabled: req.enabled,
            local_only: req.local_only,
            command: req.command.filter(|s| !s.trim().is_empty()),
            args: req.args,
            working_directory: req.working_directory.filter(|s| !s.trim().is_empty()),
            url: req.url.filter(|s| !s.trim().is_empty()),
            env,
            headers,
            secret_keys: secret_keys.into_iter().collect(),
            agents: req.agents,
            startup_timeout_secs: req.startup_timeout_secs.clamp(1, 120),
            call_timeout_secs: req.call_timeout_secs.clamp(1, 300),
            last_probe: None,
            openbot_sync_status: "not_in_openbot".to_string(),
        };

        reg.servers.push(record.clone());
        self.save_registry(&reg)?;
        self.enrich_openbot_status(std::slice::from_mut(&mut record));
        Ok(record)
    }

    pub fn update_server_sync(&self, id: &str, patch: PatchMcpServerRequest) -> Result<McpServerRecord> {
        let mut reg = self.load_registry();
        let Some(srv) = reg.servers.iter_mut().find(|s| s.id == id) else {
            return Err(CoreError::NotFound(format!("MCP server not found: {id}")));
        };

        if let Some(name) = patch.name.filter(|s| !s.trim().is_empty()) {
            srv.name = name.trim().to_string();
        }
        if let Some(t) = patch.transport {
            srv.transport = t;
        }
        if let Some(e) = patch.enabled {
            srv.enabled = e;
        }
        if let Some(lo) = patch.local_only {
            srv.local_only = lo;
        }
        if let Some(cmd) = patch.command {
            srv.command = cmd.filter(|s| !s.trim().is_empty());
        }
        if let Some(args) = patch.args {
            srv.args = args;
        }
        if let Some(wd) = patch.working_directory {
            srv.working_directory = wd.filter(|s| !s.trim().is_empty());
        }
        if let Some(url) = patch.url {
            srv.url = url.filter(|s| !s.trim().is_empty());
        }
        let mut secret_keys: BTreeSet<String> = srv.secret_keys.iter().cloned().collect();
        if let Some(env_patch) = patch.env {
            let mut next = BTreeMap::new();
            for (k, v) in env_patch {
                if is_placeholder_value(&v) {
                    if parse_secret_placeholder(&v).is_some() {
                        secret_keys.insert(k.clone());
                    }
                    next.insert(k, v);
                } else if looks_like_plaintext_secret(&k, &v) {
                    self.secrets.set(id, &k, &v)?;
                    secret_keys.insert(k.clone());
                    next.insert(k.clone(), secret_placeholder(id, &k));
                } else {
                    next.insert(k, v);
                }
            }
            srv.env = next;
        }
        if let Some(hdr_patch) = patch.headers {
            let mut next = BTreeMap::new();
            for (k, v) in hdr_patch {
                if is_placeholder_value(&v) {
                    if parse_secret_placeholder(&v).is_some() {
                        secret_keys.insert(k.clone());
                    }
                    next.insert(k, v);
                } else if looks_like_plaintext_secret(&k, &v) {
                    self.secrets.set(id, &k, &v)?;
                    secret_keys.insert(k.clone());
                    next.insert(k.clone(), secret_placeholder(id, &k));
                } else {
                    next.insert(k, v);
                }
            }
            srv.headers = next;
        }
        srv.secret_keys = secret_keys.into_iter().collect();
        if let Some(agents) = patch.agents {
            srv.agents = agents;
        }
        if let Some(st) = patch.startup_timeout_secs {
            srv.startup_timeout_secs = st.clamp(1, 120);
        }
        if let Some(ct) = patch.call_timeout_secs {
            srv.call_timeout_secs = ct.clamp(1, 300);
        }
        let mut updated = srv.clone();
        self.save_registry(&reg)?;
        self.enrich_openbot_status(std::slice::from_mut(&mut updated));
        Ok(updated)
    }

    pub fn delete_server_sync(
        &self,
        id: &str,
        remove_from_agents: bool,
    ) -> Result<DeleteMcpServerResponse> {
        let mut reg = self.load_registry();
        let Some(pos) = reg.servers.iter().position(|s| s.id == id) else {
            return Err(CoreError::NotFound(format!("MCP server not found: {id}")));
        };
        let srv = reg.servers[pos].clone();
        let others: Vec<McpServerRecord> = reg
            .servers
            .iter()
            .filter(|s| s.id != id)
            .cloned()
            .collect();

        let mut removed_from_agents = Vec::new();
        let mut backups = Vec::new();
        let mut errors = Vec::new();

        self.state_lock
            .update(&self.paths.library_state_file, |st| {
                if remove_from_agents {
                    let targets = self.resolved_targets(st);
                    for target in targets {
                        if !target.path.is_file() {
                            if let Some(set) = st.applied_mcp.get_mut(&target.id) {
                                set.remove(id);
                            }
                            continue;
                        }
                        let old_text = match fs::read_to_string(&target.path) {
                            Ok(t) => t,
                            Err(e) => {
                                errors.push(McpConfigWarning {
                                    agent_id: target.id.clone(),
                                    path: target.path.to_string_lossy().into_owned(),
                                    message: format!("Read error: {e}"),
                                });
                                continue;
                            }
                        };
                        let existing_keys = match read_target_server_keys(&target, &old_text) {
                            Ok(k) => k,
                            Err(msg) => {
                                errors.push(McpConfigWarning {
                                    agent_id: target.id.clone(),
                                    path: target.path.to_string_lossy().into_owned(),
                                    message: msg,
                                });
                                continue;
                            }
                        };
                        let matched = matching_keys_for_server(&existing_keys, &srv, &others);
                        if !matched.is_empty() {
                            match remove_keys_from_target_config(&target, &old_text, &matched) {
                                Ok((new_text, removed_keys)) if !removed_keys.is_empty() => {
                                    match write_target_config_atomically(
                                        &self.paths.mcp_backups_dir,
                                        &target,
                                        &old_text,
                                        &new_text,
                                        true,
                                    ) {
                                        Ok(bak_opt) => {
                                            if let Some(bak) = bak_opt {
                                                backups.push(bak);
                                            }
                                            removed_from_agents.push(target.id.clone());
                                        }
                                        Err(msg) => errors.push(McpConfigWarning {
                                            agent_id: target.id.clone(),
                                            path: target.path.to_string_lossy().into_owned(),
                                            message: msg,
                                        }),
                                    }
                                }
                                Ok(_) => {}
                                Err(msg) => errors.push(McpConfigWarning {
                                    agent_id: target.id.clone(),
                                    path: target.path.to_string_lossy().into_owned(),
                                    message: msg,
                                }),
                            }
                        }
                        if let Some(set) = st.applied_mcp.get_mut(&target.id) {
                            set.remove(id);
                        }
                    }
                } else {
                    for set in st.applied_mcp.values_mut() {
                        set.remove(id);
                    }
                }
                Ok(())
            })?;

        for key in &srv.secret_keys {
            let _ = self.secrets.delete(id, key);
        }
        reg.servers.remove(pos);
        self.save_registry(&reg)?;

        let readonly_sources = self.find_readonly_sources_by_name(&srv.id, &srv.name);
        Ok(DeleteMcpServerResponse {
            ok: true,
            id: id.to_string(),
            removed_from_agents,
            backups,
            errors,
            readonly_sources,
        })
    }

    pub fn set_server_agents_sync(
        &self,
        id: &str,
        req: SetMcpServerAgentsRequest,
    ) -> Result<SetMcpServerAgentsResponse> {
        let mut reg = self.load_registry();
        let Some(pos) = reg.servers.iter().position(|s| s.id == id) else {
            return Err(CoreError::NotFound(format!("MCP server not found: {id}")));
        };
        let state_snapshot = self.state_lock.read(&self.paths.library_state_file);
        let all_targets = self.resolved_targets(&state_snapshot);
        let target_map: BTreeMap<String, ResolvedMcpTarget> = all_targets
            .iter()
            .cloned()
            .map(|t| (t.id.clone(), t))
            .collect();

        let is_single_toggle = req.agent_id.is_some();
        let mut srv = reg.servers[pos].clone();
        let prev_agents: BTreeSet<String> = srv.agents.iter().cloned().collect();
        let mut next_agents = prev_agents.clone();
        let mut toggled_enable: Vec<String> = Vec::new();
        let mut toggled_disable: Vec<String> = Vec::new();

        if let Some(aid) = req.agent_id.as_deref() {
            if !target_map.contains_key(aid) {
                return Err(CoreError::NotFound(format!("MCP target agent not found: {aid}")));
            }
            let enable = req.enabled.unwrap_or(!prev_agents.contains(aid));
            if enable {
                next_agents.insert(aid.to_string());
                srv.enabled = true;
                toggled_enable.push(aid.to_string());
            } else {
                next_agents.remove(aid);
                toggled_disable.push(aid.to_string());
            }
        } else if let Some(list) = req.agent_ids.as_ref() {
            for aid in list {
                if !target_map.contains_key(aid) {
                    return Err(CoreError::NotFound(format!("MCP target agent not found: {aid}")));
                }
            }
            next_agents = list.iter().cloned().collect();
            if !next_agents.is_empty() && !srv.enabled {
                srv.enabled = true;
            }
            for aid in next_agents.difference(&prev_agents) {
                toggled_enable.push(aid.clone());
            }
            for aid in prev_agents.difference(&next_agents) {
                toggled_disable.push(aid.clone());
            }
        } else {
            return Err(CoreError::InvalidInput(
                "Provide agent_id or agent_ids".to_string(),
            ));
        }

        let others: Vec<McpServerRecord> = reg
            .servers
            .iter()
            .filter(|s| s.id != id)
            .cloned()
            .collect();

        // Pre-validate syntax for single-agent toggle so corrupted files reject BEFORE mutating registry.
        if req.sync_now && is_single_toggle {
            let aid = req.agent_id.as_deref().unwrap();
            let target = target_map.get(aid).unwrap();
            if target.path.is_file() {
                let old_text = fs::read_to_string(&target.path)?;
                if let Err(msg) = read_target_server_keys(target, &old_text) {
                    return Err(CoreError::InvalidInput(format!(
                        "Target config for {} has invalid syntax: {}",
                        target.id, msg
                    )));
                }
            }
        }

        srv.agents = next_agents.into_iter().collect();
        let mut written_agents = Vec::new();
        let mut backups = Vec::new();
        let mut errors = Vec::new();

        if req.sync_now {
            self.state_lock
                .update(&self.paths.library_state_file, |st| {
                    for aid in &toggled_enable {
                        let Some(target) = target_map.get(aid) else {
                            continue;
                        };
                        let exists = target.path.is_file();
                        let old_text = if exists {
                            match fs::read_to_string(&target.path) {
                                Ok(t) => t,
                                Err(e) => {
                                    errors.push(McpConfigWarning {
                                        agent_id: aid.clone(),
                                        path: target.path.to_string_lossy().into_owned(),
                                        message: format!("Read error: {e}"),
                                    });
                                    continue;
                                }
                            }
                        } else {
                            String::new()
                        };
                        let desired_for_target: Vec<&McpServerRecord> = std::iter::once(&srv)
                            .chain(
                                others
                                    .iter()
                                    .filter(|s| s.enabled && s.agents.iter().any(|a| a == aid)),
                            )
                            .collect();
                        let managed_prev = st.applied_mcp.get(aid);
                        let new_text = match render_merged_config(
                            target,
                            &old_text,
                            &desired_for_target,
                            managed_prev,
                        ) {
                            Ok(t) => t,
                            Err(msg) => {
                                errors.push(McpConfigWarning {
                                    agent_id: aid.clone(),
                                    path: target.path.to_string_lossy().into_owned(),
                                    message: msg,
                                });
                                continue;
                            }
                        };
                        if new_text != old_text {
                            match write_target_config_atomically(
                                &self.paths.mcp_backups_dir,
                                target,
                                &old_text,
                                &new_text,
                                exists,
                            ) {
                                Ok(bak_opt) => {
                                    if let Some(bak) = bak_opt {
                                        backups.push(bak);
                                    }
                                    written_agents.push(aid.clone());
                                }
                                Err(msg) => {
                                    errors.push(McpConfigWarning {
                                        agent_id: aid.clone(),
                                        path: target.path.to_string_lossy().into_owned(),
                                        message: msg,
                                    });
                                    continue;
                                }
                            }
                        }
                        st.applied_mcp.entry(aid.clone()).or_default().insert(srv.id.clone());
                    }

                    for aid in &toggled_disable {
                        let Some(target) = target_map.get(aid) else {
                            continue;
                        };
                        if target.path.is_file() {
                            let old_text = match fs::read_to_string(&target.path) {
                                Ok(t) => t,
                                Err(e) => {
                                    errors.push(McpConfigWarning {
                                        agent_id: aid.clone(),
                                        path: target.path.to_string_lossy().into_owned(),
                                        message: format!("Read error: {e}"),
                                    });
                                    continue;
                                }
                            };
                            let existing_keys = match read_target_server_keys(target, &old_text) {
                                Ok(k) => k,
                                Err(msg) => {
                                    errors.push(McpConfigWarning {
                                        agent_id: aid.clone(),
                                        path: target.path.to_string_lossy().into_owned(),
                                        message: msg,
                                    });
                                    continue;
                                }
                            };
                            let matched = matching_keys_for_server(&existing_keys, &srv, &others);
                            if !matched.is_empty() {
                                match remove_keys_from_target_config(target, &old_text, &matched) {
                                    Ok((new_text, removed_keys)) if !removed_keys.is_empty() => {
                                        match write_target_config_atomically(
                                            &self.paths.mcp_backups_dir,
                                            target,
                                            &old_text,
                                            &new_text,
                                            true,
                                        ) {
                                            Ok(bak_opt) => {
                                                if let Some(bak) = bak_opt {
                                                    backups.push(bak);
                                                }
                                                written_agents.push(aid.clone());
                                            }
                                            Err(msg) => errors.push(McpConfigWarning {
                                                agent_id: aid.clone(),
                                                path: target.path.to_string_lossy().into_owned(),
                                                message: msg,
                                            }),
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(msg) => errors.push(McpConfigWarning {
                                        agent_id: aid.clone(),
                                        path: target.path.to_string_lossy().into_owned(),
                                        message: msg,
                                    }),
                                }
                            }
                        }
                        if let Some(set) = st.applied_mcp.get_mut(aid) {
                            set.remove(&srv.id);
                        }
                    }
                    Ok(())
                })?;

            if is_single_toggle && !errors.is_empty() {
                return Err(CoreError::InvalidInput(errors[0].message.clone()));
            }
        }

        reg.servers[pos] = srv.clone();
        self.save_registry(&reg)?;
        self.enrich_openbot_status(std::slice::from_mut(&mut srv));

        Ok(SetMcpServerAgentsResponse {
            server: srv,
            written_agents,
            backups,
            errors,
        })
    }

    pub fn apply_enabled_sync(
        &self,
        req: ApplyEnabledMcpRequest,
    ) -> Result<ApplyEnabledMcpResponse> {
        let state = self.state_lock.read(&self.paths.library_state_file);
        let all_targets = self.resolved_targets(&state);
        let target_ids: Vec<String> = if req.agent_ids.is_empty() {
            all_targets
                .iter()
                .filter(|t| t.enabled)
                .map(|t| t.id.clone())
                .collect()
        } else {
            let valid: BTreeSet<&str> = all_targets.iter().map(|t| t.id.as_str()).collect();
            req.agent_ids
                .into_iter()
                .filter(|id| valid.contains(id.as_str()))
                .collect()
        };

        if target_ids.is_empty() {
            return Ok(ApplyEnabledMcpResponse {
                assigned_count: 0,
                written_agents: Vec::new(),
                backups: Vec::new(),
                errors: Vec::new(),
            });
        }

        let srv_filter: BTreeSet<&str> = req.server_ids.iter().map(String::as_str).collect();
        let mut reg = self.load_registry();
        let mut assigned_count = 0usize;
        for srv in &mut reg.servers {
            let selected = if srv_filter.is_empty() {
                srv.enabled
            } else {
                srv_filter.contains(srv.id.as_str())
            };
            if !selected {
                continue;
            }
            if !srv_filter.is_empty() && !srv.enabled {
                srv.enabled = true;
            }
            let mut set: BTreeSet<String> = srv.agents.iter().cloned().collect();
            for aid in &target_ids {
                if set.insert(aid.clone()) {
                    assigned_count += 1;
                }
            }
            srv.agents = set.into_iter().collect();
        }
        self.save_registry(&reg)?;

        let apply_res = self.sync_apply_sync(SyncMcpRequest {
            agent_ids: target_ids,
        })?;
        Ok(ApplyEnabledMcpResponse {
            assigned_count,
            written_agents: apply_res.written_agents,
            backups: apply_res.backups,
            errors: apply_res.errors,
        })
    }

    pub fn delete_discovered_sync(
        &self,
        req: DeleteDiscoveredMcpRequest,
    ) -> Result<DeleteDiscoveredMcpResponse> {
        if req.source_agent == "openbot" || req.source_agent == "magpie_library" {
            return Err(CoreError::InvalidInput(format!(
                "Cannot delete read-only external MCP source: {}",
                req.source_agent
            )));
        }
        let mut backup_out = None;
        self.state_lock
            .update(&self.paths.library_state_file, |st| {
                let targets = self.resolved_targets(st);
                let Some(target) = targets.into_iter().find(|t| t.id == req.source_agent) else {
                    return Err(CoreError::InvalidInput(format!(
                        "Unknown or read-only MCP source agent: {}",
                        req.source_agent
                    )));
                };
                if !target.path.is_file() {
                    return Err(CoreError::NotFound(format!(
                        "Config file not found for {}",
                        req.source_agent
                    )));
                }
                let old_text = fs::read_to_string(&target.path)?;
                let keys_to_remove = vec![req.name.clone()];
                let (new_text, removed) =
                    remove_keys_from_target_config(&target, &old_text, &keys_to_remove)
                        .map_err(CoreError::InvalidInput)?;
                if removed.is_empty() {
                    return Err(CoreError::NotFound(format!(
                        "MCP server '{}' not found in {}",
                        req.name, req.source_agent
                    )));
                }
                backup_out = write_target_config_atomically(
                    &self.paths.mcp_backups_dir,
                    &target,
                    &old_text,
                    &new_text,
                    true,
                )
                .map_err(CoreError::InvalidInput)?;
                let sanitized = sanitize_server_id(&req.name);
                if let Some(set) = st.applied_mcp.get_mut(&target.id) {
                    set.remove(&req.name);
                    set.remove(&sanitized);
                }
                Ok(())
            })?;
        Ok(DeleteDiscoveredMcpResponse {
            ok: true,
            source_agent: req.source_agent,
            name: req.name,
            backup: backup_out,
        })
    }

    pub fn set_secret_sync(&self, req: SetSecretRequest) -> Result<McpServerRecord> {
        if req.key.trim().is_empty() {
            return Err(CoreError::InvalidInput("Secret key is required".to_string()));
        }
        let mut reg = self.load_registry();
        let Some(srv) = reg.servers.iter_mut().find(|s| s.id == req.server_id) else {
            return Err(CoreError::NotFound(format!(
                "MCP server not found: {}",
                req.server_id
            )));
        };
        self.secrets.set(&req.server_id, req.key.trim(), &req.value)?;
        let ph = secret_placeholder(&req.server_id, req.key.trim());
        if req.scope.eq_ignore_ascii_case("header") {
            srv.headers.insert(req.key.trim().to_string(), ph);
        } else {
            srv.env.insert(req.key.trim().to_string(), ph);
        }
        if !srv.secret_keys.iter().any(|k| k == req.key.trim()) {
            srv.secret_keys.push(req.key.trim().to_string());
            srv.secret_keys.sort();
        }
        let mut updated = srv.clone();
        self.save_registry(&reg)?;
        self.enrich_openbot_status(std::slice::from_mut(&mut updated));
        Ok(updated)
    }

    pub fn delete_secret_sync(&self, server_id: &str, key: &str) -> Result<McpServerRecord> {
        let mut reg = self.load_registry();
        let Some(srv) = reg.servers.iter_mut().find(|s| s.id == server_id) else {
            return Err(CoreError::NotFound(format!(
                "MCP server not found: {server_id}"
            )));
        };
        self.secrets.delete(server_id, key)?;
        srv.secret_keys.retain(|k| k != key);
        srv.env.remove(key);
        srv.headers.remove(key);
        let mut updated = srv.clone();
        self.save_registry(&reg)?;
        self.enrich_openbot_status(std::slice::from_mut(&mut updated));
        Ok(updated)
    }

    pub fn discover_sync(&self) -> Result<McpDiscoveredResponse> {
        let reg = self.load_registry();
        let managed_names: BTreeSet<String> = reg
            .servers
            .iter()
            .flat_map(|s| {
                [
                    s.id.to_ascii_lowercase(),
                    s.name.trim().to_ascii_lowercase(),
                ]
            })
            .collect();

        let mut servers = Vec::new();
        let mut warnings = Vec::new();

        let state = self.state_lock.read(&self.paths.library_state_file);
        let targets = self.resolved_targets(&state);
        for target in &targets {
            if !target.path.is_file() {
                continue;
            }
            match read_target_servers(target, &target.path) {
                Ok(parsed) => {
                    for mut d in parsed {
                        d.already_managed = managed_names
                            .contains(&d.name.trim().to_ascii_lowercase())
                            || managed_names.contains(&sanitize_server_id(&d.name));
                        servers.push(d);
                    }
                }
                Err(msg) => warnings.push(McpConfigWarning {
                    agent_id: target.id.clone(),
                    path: target.path.to_string_lossy().into_owned(),
                    message: msg,
                }),
            }
        }

        // OpenBot strictly read-only SQLite discovery
        let ob_servers = read_openbot_mcp_servers(&self.paths.openbot_db_path());
        for s in ob_servers {
            let transport = if s.transport.eq_ignore_ascii_case("http") {
                McpTransport::Http
            } else {
                McpTransport::Stdio
            };
            let already = managed_names.contains(&s.name.trim().to_ascii_lowercase())
                || managed_names.contains(&sanitize_server_id(&s.name));
            let plaintext_secret_keys: Vec<String> = s
                .env_keys
                .iter()
                .chain(s.header_keys.iter())
                .filter(|k| is_sensitive_key_name(k))
                .cloned()
                .collect();
            servers.push(McpDiscoveredServer {
                source_agent: "openbot".to_string(),
                source_label: "OpenBot".to_string(),
                name: s.name,
                transport,
                enabled: s.enabled,
                command: if s.command.is_empty() {
                    None
                } else {
                    Some(s.command)
                },
                args: s.args,
                working_directory: if s.working_directory.is_empty() {
                    None
                } else {
                    Some(s.working_directory)
                },
                url: if s.url.is_empty() { None } else { Some(s.url) },
                non_secret_env: BTreeMap::new(),
                non_secret_headers: BTreeMap::new(),
                env_keys: s.env_keys,
                header_keys: s.header_keys,
                plaintext_secret_keys,
                already_managed: already,
                readonly_source: true,
            });
        }

        // Magpie library.json read-only discovery
        let magpie_path = self.paths.magpie_library_json();
        if magpie_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&magpie_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if let Some(arr) = val.get("mcp").and_then(|v| v.as_array()) {
                        for entry in arr {
                            let Some(name) = entry.get("name").and_then(|v| v.as_str()) else {
                                continue;
                            };
                            let transport = match entry
                                .get("transport")
                                .and_then(|v| v.as_str())
                                .unwrap_or("stdio")
                                .to_ascii_lowercase()
                                .as_str()
                            {
                                "http" => McpTransport::Http,
                                "sse" => McpTransport::Sse,
                                _ => McpTransport::Stdio,
                            };
                            let paused = entry
                                .get("paused")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let command = entry
                                .get("command")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned);
                            let args = json_str_array(entry.get("args"));
                            let url = entry
                                .get("url")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned);
                            let (non_secret_env, env_keys, mut plain_keys) =
                                split_kv_sanitized(entry.get("env"));
                            let (non_secret_headers, header_keys, hdr_plain) =
                                split_kv_sanitized(entry.get("headers"));
                            plain_keys.extend(hdr_plain);
                            let already = managed_names.contains(&name.trim().to_ascii_lowercase())
                                || managed_names.contains(&sanitize_server_id(name));
                            servers.push(McpDiscoveredServer {
                                source_agent: "magpie_library".to_string(),
                                source_label: "Magpie 库".to_string(),
                                name: name.to_string(),
                                transport,
                                enabled: !paused,
                                command,
                                args,
                                working_directory: None,
                                url,
                                non_secret_env,
                                non_secret_headers,
                                env_keys,
                                header_keys,
                                plaintext_secret_keys: plain_keys,
                                already_managed: already,
                                readonly_source: true,
                            });
                        }
                    }
                }
            }
        }

        servers.sort_by(|a, b| {
            a.already_managed
                .cmp(&b.already_managed)
                .then_with(|| a.source_agent.cmp(&b.source_agent))
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok(McpDiscoveredResponse {
            servers,
            config_warnings: warnings,
            secret_backend: self.secrets.backend_name().to_string(),
        })
    }

    pub fn migrate_plaintext_sync(
        &self,
        req: MigratePlaintextRequest,
    ) -> Result<MigratePlaintextResponse> {
        let state = self.state_lock.read(&self.paths.library_state_file);
        let targets = self.resolved_targets(&state);
        let Some(target) = targets.into_iter().find(|t| t.id == req.source_agent) else {
            return Err(CoreError::InvalidInput(format!(
                "Cannot migrate plaintext secrets from read-only or unknown source: {}",
                req.source_agent
            )));
        };
        let raw_entries = read_raw_target_secrets(&target, &target.path, &req.name)?;

        let server_id = req
            .server_id
            .as_deref()
            .map(sanitize_server_id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sanitize_server_id(&req.name));

        let mut migrated = Vec::new();
        let mut reg = self.load_registry();
        let existing_idx = reg.servers.iter().position(|s| s.id == server_id);
        let mut srv = if let Some(idx) = existing_idx {
            reg.servers[idx].clone()
        } else {
            McpServerRecord {
                id: server_id.clone(),
                name: req.name.clone(),
                transport: raw_entries.transport,
                enabled: true,
                local_only: false,
                command: raw_entries.command,
                args: raw_entries.args,
                working_directory: raw_entries.working_directory,
                url: raw_entries.url,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                secret_keys: Vec::new(),
                agents: vec![req.source_agent.clone()],
                startup_timeout_secs: 10,
                call_timeout_secs: 30,
                last_probe: None,
                openbot_sync_status: "not_in_openbot".to_string(),
            }
        };

        let mut secret_keys: BTreeSet<String> = srv.secret_keys.iter().cloned().collect();
        for (k, v) in raw_entries.env {
            if looks_like_plaintext_secret(&k, &v) {
                self.secrets.set(&server_id, &k, &v)?;
                srv.env.insert(k.clone(), secret_placeholder(&server_id, &k));
                secret_keys.insert(k.clone());
                migrated.push(k);
            } else {
                srv.env.insert(k, v);
            }
        }
        for (k, v) in raw_entries.headers {
            if looks_like_plaintext_secret(&k, &v) {
                self.secrets.set(&server_id, &k, &v)?;
                srv.headers
                    .insert(k.clone(), secret_placeholder(&server_id, &k));
                secret_keys.insert(k.clone());
                migrated.push(k);
            } else {
                srv.headers.insert(k, v);
            }
        }
        srv.secret_keys = secret_keys.into_iter().collect();
        if !srv.agents.contains(&req.source_agent) {
            srv.agents.push(req.source_agent);
        }

        if let Some(idx) = existing_idx {
            reg.servers[idx] = srv.clone();
        } else {
            reg.servers.push(srv.clone());
        }
        self.save_registry(&reg)?;
        self.enrich_openbot_status(std::slice::from_mut(&mut srv));
        migrated.sort();
        migrated.dedup();
        Ok(MigratePlaintextResponse {
            server: srv,
            migrated_keys: migrated,
        })
    }

    pub fn get_openbot_export_sync(&self, id: &str) -> Result<OpenBotExportResponse> {
        let mut servers = self.list_servers_sync()?;
        let srv = servers
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("MCP server not found: {id}")))?
            .clone();

        let mut env_obj = Map::new();
        for (k, v) in &srv.env {
            let safe_val = if parse_secret_placeholder(v).is_some() || is_sensitive_key_name(k) {
                "<SET_IN_OPENBOT>".to_string()
            } else {
                v.clone()
            };
            env_obj.insert(k.clone(), Value::String(safe_val));
        }
        let mut hdr_obj = Map::new();
        for (k, v) in &srv.headers {
            let safe_val = if parse_secret_placeholder(v).is_some() || is_sensitive_key_name(k) {
                "<SET_IN_OPENBOT>".to_string()
            } else {
                v.clone()
            };
            hdr_obj.insert(k.clone(), Value::String(safe_val));
        }

        let transport_str = match srv.transport {
            McpTransport::Stdio => "stdio",
            McpTransport::Http | McpTransport::Sse => "http",
        };
        let snippet = serde_json::json!({
            "name": srv.name,
            "transport": transport_str,
            "command": srv.command.clone().unwrap_or_default(),
            "args": srv.args,
            "url": srv.url.clone().unwrap_or_default(),
            "env": env_obj,
            "headers": hdr_obj,
        });
        let json_snippet = serde_json::to_string_pretty(&snippet)?;
        let prompt = format!(
            "请使用 openbot.save_mcp_server 添加或更新以下 MCP 服务（敏感凭据请在 OpenBot 安全表单中填写）：\n```json\n{json_snippet}\n```"
        );
        Ok(OpenBotExportResponse {
            server_id: srv.id,
            name: srv.name,
            openbot_sync_status: srv.openbot_sync_status,
            json_snippet,
            prompt,
            required_secret_keys: srv.secret_keys,
        })
    }

    pub async fn probe_server(&self, server_id: &str) -> Result<McpProbeResult> {
        let srv = {
            let reg = self.load_registry();
            reg.servers
                .into_iter()
                .find(|s| s.id == server_id)
                .ok_or_else(|| CoreError::NotFound(format!("MCP server not found: {server_id}")))?
        };

        let result = match srv.transport {
            McpTransport::Stdio => probe_stdio_server(&srv, &self.secrets).await,
            McpTransport::Http | McpTransport::Sse => probe_http_server(&srv, &self.secrets).await,
        };

        // Persist last_probe result
        let mut reg = self.load_registry();
        if let Some(entry) = reg.servers.iter_mut().find(|s| s.id == server_id) {
            entry.last_probe = Some(result.clone());
            let _ = self.save_registry(&reg);
        }
        Ok(result)
    }

    pub fn import_batch_sync(&self, req: ImportBatchMcpRequest) -> Result<ImportBatchMcpResponse> {
        let disc = self.discover_sync()?;
        let filter_keys: BTreeSet<(String, String)> = req
            .items
            .iter()
            .map(|i| (i.source_agent.clone(), i.name.trim().to_ascii_lowercase()))
            .collect();

        let candidates: Vec<McpDiscoveredServer> = disc
            .servers
            .into_iter()
            .filter(|d| {
                if !filter_keys.is_empty() {
                    filter_keys.contains(&(d.source_agent.clone(), d.name.trim().to_ascii_lowercase()))
                } else {
                    !d.already_managed
                }
            })
            .collect();

        // Group same-name discoveries by normalized server_id; keep writable sources before read-only.
        let mut grouped: BTreeMap<String, Vec<McpDiscoveredServer>> = BTreeMap::new();
        let mut skipped_count = 0usize;
        for mut d in candidates {
            let sid = sanitize_server_id(&d.name);
            if sid.is_empty() {
                skipped_count += 1;
                continue;
            }
            if filter_keys.is_empty() && d.already_managed {
                skipped_count += 1;
                continue;
            }
            // Enforce read-only invariant for OpenBot and Magpie regardless of payload.
            if d.source_agent == "openbot" || d.source_agent == "magpie_library" {
                d.readonly_source = true;
            }
            grouped.entry(sid).or_default().push(d);
        }

        let state = self.state_lock.read(&self.paths.library_state_file);
        let resolved_targets = self.resolved_targets(&state);
        let mut reg = self.load_registry();
        let mut imported_count = 0usize;
        let mut merged_count = 0usize;
        let mut migrated_secrets_count = 0usize;
        let mut errors = Vec::new();

        for (server_id, mut entries) in grouped {
            // Prefer writable sources first, then deterministic agent order.
            entries.sort_by(|a, b| {
                a.readonly_source
                    .cmp(&b.readonly_source)
                    .then_with(|| a.source_agent.cmp(&b.source_agent))
            });

            let writable_agents: BTreeSet<String> = entries
                .iter()
                .filter(|e| !e.readonly_source)
                .map(|e| e.source_agent.clone())
                .collect();

            let existing_idx = reg.servers.iter().position(|s| {
                s.id == server_id
                    || s.name.trim().eq_ignore_ascii_case(entries[0].name.trim())
            });

            let (mut record, is_new) = if let Some(idx) = existing_idx {
                let mut rec = reg.servers[idx].clone();
                let prev_len = rec.agents.len();
                let mut agent_set: BTreeSet<String> = rec.agents.into_iter().collect();
                for aid in &writable_agents {
                    agent_set.insert(aid.clone());
                }
                rec.agents = agent_set.into_iter().collect();
                if rec.agents.len() > prev_len {
                    merged_count += rec.agents.len() - prev_len;
                } else {
                    skipped_count += entries.len();
                }
                (rec, false)
            } else {
                let primary = &entries[0];
                let mut merged_env = BTreeMap::new();
                let mut merged_headers = BTreeMap::new();
                for e in &entries {
                    for (k, v) in &e.non_secret_env {
                        merged_env.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                    for (k, v) in &e.non_secret_headers {
                        merged_headers.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
                let rec = McpServerRecord {
                    id: server_id.clone(),
                    name: primary.name.trim().to_string(),
                    transport: primary.transport,
                    enabled: entries.iter().any(|e| e.enabled),
                    local_only: false,
                    command: entries.iter().find_map(|e| e.command.clone()),
                    args: entries
                        .iter()
                        .find(|e| !e.args.is_empty())
                        .map(|e| e.args.clone())
                        .unwrap_or_default(),
                    working_directory: entries.iter().find_map(|e| e.working_directory.clone()),
                    url: entries.iter().find_map(|e| e.url.clone()),
                    env: merged_env,
                    headers: merged_headers,
                    secret_keys: Vec::new(),
                    agents: writable_agents.into_iter().collect(),
                    startup_timeout_secs: 10,
                    call_timeout_secs: 30,
                    last_probe: None,
                    openbot_sync_status: "not_in_openbot".to_string(),
                };
                imported_count += 1;
                if entries.len() > 1 {
                    merged_count += entries.len() - 1;
                }
                (rec, true)
            };

            if req.migrate_plaintext {
                let mut secret_keys: BTreeSet<String> = record.secret_keys.iter().cloned().collect();
                let mut migrated_here = BTreeSet::new();
                for e in &entries {
                    if e.readonly_source {
                        continue;
                    }
                    let Some(target) = resolved_targets.iter().find(|t| t.id == e.source_agent) else {
                        continue;
                    };
                    let raw = match read_raw_target_secrets(target, &target.path, &e.name) {
                        Ok(r) => r,
                        Err(err) => {
                            errors.push(format!("{}/{}: {}", e.source_agent, e.name, redact_sensitive(&err.to_string())));
                            continue;
                        }
                    };
                    for (k, v) in raw.env {
                        if looks_like_plaintext_secret(&k, &v) {
                            if let Err(err) = self.secrets.set(&record.id, &k, &v) {
                                errors.push(format!("{}/{}: {}", record.id, k, err));
                            } else {
                                record.env.insert(k.clone(), secret_placeholder(&record.id, &k));
                                secret_keys.insert(k.clone());
                                migrated_here.insert(k);
                            }
                        } else if !record.env.contains_key(&k) {
                            record.env.insert(k, v);
                        }
                    }
                    for (k, v) in raw.headers {
                        if looks_like_plaintext_secret(&k, &v) {
                            if let Err(err) = self.secrets.set(&record.id, &k, &v) {
                                errors.push(format!("{}/{}: {}", record.id, k, err));
                            } else {
                                record.headers.insert(k.clone(), secret_placeholder(&record.id, &k));
                                secret_keys.insert(k.clone());
                                migrated_here.insert(k);
                            }
                        } else if !record.headers.contains_key(&k) {
                            record.headers.insert(k, v);
                        }
                    }
                }
                record.secret_keys = secret_keys.into_iter().collect();
                migrated_secrets_count += migrated_here.len();
            }

            if let Some(idx) = existing_idx {
                if !is_new {
                    reg.servers[idx] = record;
                }
            } else {
                reg.servers.push(record);
            }
        }

        self.save_registry(&reg)?;
        Ok(ImportBatchMcpResponse {
            imported_count,
            merged_count,
            migrated_secrets_count,
            skipped_count,
            errors,
        })
    }

    pub fn toggle_batch_sync(&self, req: ToggleBatchMcpRequest) -> Result<ToggleBatchMcpResponse> {
        let mut reg = self.load_registry();
        let filter: BTreeSet<&str> = req.server_ids.iter().map(String::as_str).collect();
        let mut updated_count = 0usize;
        for srv in &mut reg.servers {
            if filter.is_empty() || filter.contains(srv.id.as_str()) {
                srv.enabled = req.enabled;
                updated_count += 1;
            }
        }
        self.save_registry(&reg)?;
        Ok(ToggleBatchMcpResponse {
            updated_count,
            enabled: req.enabled,
        })
    }

    pub async fn probe_all_enabled(&self) -> Result<ProbeAllMcpResponse> {
        let enabled_servers: Vec<McpServerRecord> = {
            let reg = self.load_registry();
            reg.servers.into_iter().filter(|s| s.enabled).collect()
        };
        let secrets = self.secrets.clone();
        let results: Vec<McpProbeResult> = stream::iter(enabled_servers.into_iter().map(move |srv| {
            let secrets = secrets.clone();
            async move {
                match srv.transport {
                    McpTransport::Stdio => probe_stdio_server(&srv, &secrets).await,
                    McpTransport::Http | McpTransport::Sse => probe_http_server(&srv, &secrets).await,
                }
            }
        }))
        .buffer_unordered(4)
        .collect()
        .await;

        let mut ok_count = 0usize;
        let mut failed_count = 0usize;
        let mut reg = self.load_registry();
        for res in &results {
            if res.ok {
                ok_count += 1;
            } else {
                failed_count += 1;
            }
            if let Some(entry) = reg.servers.iter_mut().find(|s| s.id == res.server_id) {
                entry.last_probe = Some(res.clone());
            }
        }
        let _ = self.save_registry(&reg);
        Ok(ProbeAllMcpResponse {
            results,
            ok_count,
            failed_count,
        })
    }

    pub fn sync_preview_sync(&self, req: SyncMcpRequest) -> Result<McpSyncPreviewResponse> {
        let reg = self.load_registry();
        let state = self.state_lock.read(&self.paths.library_state_file);
        let filter: Option<BTreeSet<&str>> = if req.agent_ids.is_empty() {
            None
        } else {
            Some(req.agent_ids.iter().map(String::as_str).collect())
        };

        let known_secrets = self.collect_known_secret_values(&reg);
        let mut targets = Vec::new();
        for target in self.resolved_targets(&state) {
            if let Some(f) = &filter {
                if !f.contains(target.id.as_str()) {
                    continue;
                }
            }
            let path = &target.path;
            let exists = path.is_file();
            let old_text = if exists {
                match fs::read_to_string(path) {
                    Ok(t) => t,
                    Err(e) => {
                        targets.push(McpSyncTargetDiff {
                            agent_id: target.id.clone(),
                            agent_name: target.name.clone(),
                            path: path.to_string_lossy().into_owned(),
                            format: format_label(target.format).to_string(),
                            has_changes: false,
                            blocked_error: Some(format!("Read error: {e}")),
                            diff: String::new(),
                        });
                        continue;
                    }
                }
            } else {
                String::new()
            };

            let managed_prev = state.applied_mcp.get(&target.id);
            let desired: Vec<&McpServerRecord> = reg
                .servers
                .iter()
                .filter(|s| s.enabled && s.agents.iter().any(|a| a == &target.id))
                .collect();

            if !exists && desired.is_empty() && managed_prev.is_none_or(BTreeSet::is_empty) {
                continue;
            }

            match render_merged_config(&target, &old_text, &desired, managed_prev) {
                Ok(new_text) => {
                    let raw_diff = unified_diff(
                        &format!("{} (current)", target.display_path),
                        &format!("{} (proposed)", target.display_path),
                        &old_text,
                        &new_text,
                    );
                    let masked_diff = mask_secret_values_in_text(&raw_diff, &known_secrets);
                    targets.push(McpSyncTargetDiff {
                        agent_id: target.id.clone(),
                        agent_name: target.name.clone(),
                        path: path.to_string_lossy().into_owned(),
                        format: format_label(target.format).to_string(),
                        has_changes: !raw_diff.is_empty(),
                        blocked_error: None,
                        diff: masked_diff,
                    });
                }
                Err(msg) => {
                    targets.push(McpSyncTargetDiff {
                        agent_id: target.id.clone(),
                        agent_name: target.name.clone(),
                        path: path.to_string_lossy().into_owned(),
                        format: format_label(target.format).to_string(),
                        has_changes: false,
                        blocked_error: Some(msg),
                        diff: String::new(),
                    });
                }
            }
        }
        Ok(McpSyncPreviewResponse { targets })
    }

    pub fn sync_apply_sync(&self, req: SyncMcpRequest) -> Result<McpSyncApplyResponse> {
        let reg = self.load_registry();
        let filter: Option<BTreeSet<&str>> = if req.agent_ids.is_empty() {
            None
        } else {
            Some(req.agent_ids.iter().map(String::as_str).collect())
        };

        let mut written_agents = Vec::new();
        let mut backups = Vec::new();
        let mut errors = Vec::new();

        self.state_lock
            .update(&self.paths.library_state_file, |st| {
                let all_targets = self.resolved_targets(st);
                for target in all_targets {
                    if let Some(f) = &filter {
                        if !f.contains(target.id.as_str()) {
                            continue;
                        }
                    }
                    let path = &target.path;
                    let exists = path.is_file();
                    let old_text = if exists {
                        match fs::read_to_string(path) {
                            Ok(t) => t,
                            Err(e) => {
                                errors.push(McpConfigWarning {
                                    agent_id: target.id.clone(),
                                    path: path.to_string_lossy().into_owned(),
                                    message: format!("Read error: {e}"),
                                });
                                continue;
                            }
                        }
                    } else {
                        String::new()
                    };

                    let managed_prev = st.applied_mcp.get(&target.id);
                    let desired: Vec<&McpServerRecord> = reg
                        .servers
                        .iter()
                        .filter(|s| s.enabled && s.agents.iter().any(|a| a == &target.id))
                        .collect();
                    if !exists && desired.is_empty() && managed_prev.is_none_or(BTreeSet::is_empty)
                    {
                        continue;
                    }

                    let new_text = match render_merged_config(&target, &old_text, &desired, managed_prev)
                    {
                        Ok(t) => t,
                        Err(msg) => {
                            errors.push(McpConfigWarning {
                                agent_id: target.id.clone(),
                                path: path.to_string_lossy().into_owned(),
                                message: msg,
                            });
                            continue;
                        }
                    };
                    if new_text == old_text {
                        continue;
                    }

                    match write_target_config_atomically(
                        &self.paths.mcp_backups_dir,
                        &target,
                        &old_text,
                        &new_text,
                        exists,
                    ) {
                        Ok(bak_opt) => {
                            if let Some(bak) = bak_opt {
                                backups.push(bak);
                            }
                            let next_keys: BTreeSet<String> =
                                desired.iter().map(|s| s.id.clone()).collect();
                            st.applied_mcp.insert(target.id.clone(), next_keys);
                            written_agents.push(target.id.clone());
                        }
                        Err(msg) => {
                            errors.push(McpConfigWarning {
                                agent_id: target.id.clone(),
                                path: path.to_string_lossy().into_owned(),
                                message: msg,
                            });
                        }
                    }
                }
                Ok(())
            })?;

        Ok(McpSyncApplyResponse {
            written_agents,
            backups,
            errors,
        })
    }

    pub fn list_backups_sync(&self) -> Result<Vec<McpBackupEntry>> {
        let dir = &self.paths.mcp_backups_dir;
        let Ok(entries) = fs::read_dir(dir) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "json")
                && p.file_name()
                    .is_some_and(|n| n.to_string_lossy().ends_with(".meta.json"))
            {
                if let Ok(raw) = fs::read_to_string(&p) {
                    if let Ok(meta) = serde_json::from_str::<McpBackupEntry>(&raw) {
                        out.push(meta);
                    }
                }
            }
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(out)
    }

    pub fn rollback_sync(&self, backup_id: &str) -> Result<McpBackupEntry> {
        let backups = self.list_backups_sync()?;
        let entry = backups
            .into_iter()
            .find(|b| b.id == backup_id)
            .ok_or_else(|| CoreError::NotFound(format!("Backup not found: {backup_id}")))?;
        let backup_file = PathBuf::from(&entry.backup_path);
        let target_file = PathBuf::from(&entry.target_path);
        let bytes = fs::read(&backup_file)?;

        if target_file.is_file() {
            if let Ok(cur) = fs::read(&target_file) {
                let _ = create_mcp_backup(
                    &self.paths.mcp_backups_dir,
                    &format!("{}-pre-rollback", entry.agent_id),
                    &target_file,
                    &cur,
                );
            }
        }
        let tmp = temp_sibling_path(&target_file);
        write_0600_raw(&tmp, &bytes)?;
        let state = self.state_lock.read(&self.paths.library_state_file);
        if let Some(target) = self
            .resolved_targets(&state)
            .into_iter()
            .find(|t| t.id == entry.agent_id)
        {
            if let Err(msg) = validate_target_syntax(target.format, &tmp) {
                let _ = fs::remove_file(&tmp);
                return Err(CoreError::InvalidInput(format!(
                    "Backup failed syntax validation: {msg}"
                )));
            }
        }
        fs::rename(&tmp, &target_file)?;
        Ok(entry)
    }

    fn collect_known_secret_values(&self, reg: &McpRegistryFile) -> Vec<String> {
        let mut out = Vec::new();
        for srv in &reg.servers {
            for key in &srv.secret_keys {
                if let Ok(Some(val)) = self.secrets.get(&srv.id, key) {
                    if val.len() >= 4 {
                        out.push(val);
                    }
                }
            }
        }
        out
    }
}

// MARK: - Config Formatting & Merging

fn format_label(fmt: TargetFormat) -> &'static str {
    match fmt {
        TargetFormat::ClaudeJson => "json",
        TargetFormat::CodexToml => "toml",
        TargetFormat::OpenCodeJson => "json",
        TargetFormat::VsCodeJsonc => "jsonc",
    }
}

fn validate_target_syntax(fmt: TargetFormat, path: &Path) -> std::result::Result<(), String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    match fmt {
        TargetFormat::CodexToml => {
            raw.parse::<toml_edit::DocumentMut>()
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        TargetFormat::VsCodeJsonc => {
            let cleaned = strip_jsonc(&raw);
            serde_json::from_str::<Value>(&cleaned)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        TargetFormat::ClaudeJson | TargetFormat::OpenCodeJson => {
            serde_json::from_str::<Value>(&raw)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }
}

fn render_merged_config(
    target: &ResolvedMcpTarget,
    old_text: &str,
    desired: &[&McpServerRecord],
    managed_prev: Option<&BTreeSet<String>>,
) -> std::result::Result<String, String> {
    match target.format {
        TargetFormat::CodexToml => merge_codex_toml(old_text, desired, managed_prev),
        TargetFormat::ClaudeJson => {
            merge_json_servers(old_text, &target.root_key, desired, managed_prev, false)
        }
        TargetFormat::OpenCodeJson => merge_opencode_json(old_text, desired, managed_prev),
        TargetFormat::VsCodeJsonc => {
            merge_json_servers(old_text, &target.root_key, desired, managed_prev, true)
        }
    }
}

fn read_target_server_keys(
    target: &ResolvedMcpTarget,
    raw: &str,
) -> std::result::Result<Vec<String>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    match target.format {
        TargetFormat::CodexToml => {
            let doc: toml_edit::DocumentMut = raw
                .parse()
                .map_err(|e: toml_edit::TomlError| e.to_string())?;
            Ok(doc
                .get("mcp_servers")
                .and_then(|v| v.as_table())
                .map(|tbl| tbl.iter().map(|(k, _)| k.to_string()).collect())
                .unwrap_or_default())
        }
        TargetFormat::ClaudeJson | TargetFormat::VsCodeJsonc | TargetFormat::OpenCodeJson => {
            let src = if matches!(target.format, TargetFormat::VsCodeJsonc) {
                strip_jsonc(raw)
            } else {
                raw.to_string()
            };
            let val: Value = serde_json::from_str(&src).map_err(|e| e.to_string())?;
            Ok(val
                .get(&target.root_key)
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default())
        }
    }
}

fn matching_keys_for_server(
    existing_keys: &[String],
    srv: &McpServerRecord,
    other_servers: &[McpServerRecord],
) -> Vec<String> {
    let mut other_exact_or_sanitized: BTreeSet<String> = BTreeSet::new();
    for o in other_servers {
        other_exact_or_sanitized.insert(o.id.clone());
        other_exact_or_sanitized.insert(o.name.clone());
        other_exact_or_sanitized.insert(sanitize_server_id(&o.name));
    }
    existing_keys
        .iter()
        .filter(|k| {
            if *k == &srv.id || *k == &srv.name {
                return true;
            }
            let san = sanitize_server_id(k);
            san == srv.id && !other_exact_or_sanitized.contains(*k) && !other_exact_or_sanitized.contains(&san)
        })
        .cloned()
        .collect()
}

fn remove_keys_from_target_config(
    target: &ResolvedMcpTarget,
    old_text: &str,
    keys_to_remove: &[String],
) -> std::result::Result<(String, Vec<String>), String> {
    if old_text.trim().is_empty() || keys_to_remove.is_empty() {
        return Ok((old_text.to_string(), Vec::new()));
    }
    match target.format {
        TargetFormat::CodexToml => {
            let mut doc: toml_edit::DocumentMut = old_text
                .parse()
                .map_err(|e: toml_edit::TomlError| e.to_string())?;
            let mut removed = Vec::new();
            if let Some(tbl) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) {
                for k in keys_to_remove {
                    if tbl.remove(k).is_some() {
                        removed.push(k.clone());
                    }
                }
            }
            if removed.is_empty() {
                Ok((old_text.to_string(), removed))
            } else {
                Ok((doc.to_string(), removed))
            }
        }
        TargetFormat::ClaudeJson | TargetFormat::VsCodeJsonc | TargetFormat::OpenCodeJson => {
            let src = if matches!(target.format, TargetFormat::VsCodeJsonc) {
                strip_jsonc(old_text)
            } else {
                old_text.to_string()
            };
            let mut root: Value = serde_json::from_str(&src).map_err(|e| e.to_string())?;
            let mut removed = Vec::new();
            if let Some(map) = root
                .as_object_mut()
                .and_then(|o| o.get_mut(&target.root_key))
                .and_then(|v| v.as_object_mut())
            {
                for k in keys_to_remove {
                    if map.remove(k).is_some() {
                        removed.push(k.clone());
                    }
                }
            }
            if removed.is_empty() {
                Ok((old_text.to_string(), removed))
            } else {
                let mut rendered = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
                rendered.push('\n');
                Ok((rendered, removed))
            }
        }
    }
}

fn write_target_config_atomically(
    backups_dir: &Path,
    target: &ResolvedMcpTarget,
    old_text: &str,
    new_text: &str,
    exists: bool,
) -> std::result::Result<Option<McpBackupEntry>, String> {
    let backup = if exists {
        create_mcp_backup(backups_dir, &target.id, &target.path, old_text.as_bytes()).ok()
    } else {
        None
    };
    if let Some(parent) = target.path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp_path = temp_sibling_path(&target.path);
    write_0600_raw(&tmp_path, new_text.as_bytes()).map_err(|e| e.to_string())?;
    if let Err(msg) = validate_target_syntax(target.format, &tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Post-write validation failed: {msg}"));
    }
    if let Err(e) = fs::rename(&tmp_path, &target.path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    Ok(backup)
}

fn env_for_external_config(map: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in map {
        if parse_secret_placeholder(v).is_some() {
            // Export as ${KEY} reference instead of plaintext secret!
            out.insert(k.clone(), format!("${{{k}}}"));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn merge_codex_toml(
    old_text: &str,
    desired: &[&McpServerRecord],
    managed_prev: Option<&BTreeSet<String>>,
) -> std::result::Result<String, String> {
    let mut doc: toml_edit::DocumentMut = if old_text.trim().is_empty() {
        toml_edit::DocumentMut::new()
    } else {
        old_text.parse().map_err(|e: toml_edit::TomlError| e.to_string())?
    };

    let desired_ids: BTreeSet<&str> = desired.iter().map(|s| s.id.as_str()).collect();
    if let Some(prev) = managed_prev {
        if let Some(tbl) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) {
            for old_id in prev {
                if !desired_ids.contains(old_id.as_str()) {
                    tbl.remove(old_id);
                }
            }
        }
    }

    if !desired.is_empty() && !doc.contains_key("mcp_servers") {
        let mut tbl = toml_edit::Table::new();
        tbl.set_implicit(true);
        doc["mcp_servers"] = toml_edit::Item::Table(tbl);
    }

    if let Some(tbl) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) {
        for srv in desired {
            let mut st = toml_edit::Table::new();
            match srv.transport {
                McpTransport::Stdio => {
                    if let Some(cmd) = &srv.command {
                        st["command"] = toml_edit::value(cmd.as_str());
                    }
                    let mut arr = toml_edit::Array::new();
                    for a in &srv.args {
                        arr.push(a.as_str());
                    }
                    st["args"] = toml_edit::value(arr);
                    if let Some(wd) = &srv.working_directory {
                        st["cwd"] = toml_edit::value(wd.as_str());
                    }
                }
                McpTransport::Http | McpTransport::Sse => {
                    if let Some(url) = &srv.url {
                        st["url"] = toml_edit::value(url.as_str());
                    }
                }
            }
            let safe_env = env_for_external_config(&srv.env);
            if !safe_env.is_empty() {
                let mut env_tbl = toml_edit::InlineTable::new();
                for (k, v) in safe_env {
                    env_tbl.insert(&k, v.into());
                }
                st["env"] = toml_edit::value(env_tbl);
            }
            let safe_hdr = env_for_external_config(&srv.headers);
            if !safe_hdr.is_empty() {
                let mut h_tbl = toml_edit::InlineTable::new();
                for (k, v) in safe_hdr {
                    h_tbl.insert(&k, v.into());
                }
                st["http_headers"] = toml_edit::value(h_tbl);
            }
            tbl.insert(&srv.id, toml_edit::Item::Table(st));
        }
    }

    Ok(doc.to_string())
}

fn merge_json_servers(
    old_text: &str,
    root_key: &str,
    desired: &[&McpServerRecord],
    managed_prev: Option<&BTreeSet<String>>,
    allow_jsonc: bool,
) -> std::result::Result<String, String> {
    let mut root: Value = if old_text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        let parse_src = if allow_jsonc {
            strip_jsonc(old_text)
        } else {
            old_text.to_string()
        };
        serde_json::from_str(&parse_src).map_err(|e| e.to_string())?
    };

    let obj = root
        .as_object_mut()
        .ok_or_else(|| "Root JSON value must be an object".to_string())?;
    if !obj.contains_key(root_key) {
        obj.insert(root_key.to_string(), Value::Object(Map::new()));
    }
    let servers_map = obj
        .get_mut(root_key)
        .and_then(|v| v.as_object_mut())
        .ok_or_else(|| format!("{root_key} must be a JSON object"))?;

    let desired_ids: BTreeSet<&str> = desired.iter().map(|s| s.id.as_str()).collect();
    if let Some(prev) = managed_prev {
        for old_id in prev {
            if !desired_ids.contains(old_id.as_str()) {
                servers_map.remove(old_id);
            }
        }
    }

    for srv in desired {
        let mut entry = Map::new();
        match srv.transport {
            McpTransport::Stdio => {
                if allow_jsonc {
                    entry.insert("type".to_string(), Value::String("stdio".to_string()));
                }
                if let Some(cmd) = &srv.command {
                    entry.insert("command".to_string(), Value::String(cmd.clone()));
                }
                entry.insert(
                    "args".to_string(),
                    Value::Array(srv.args.iter().cloned().map(Value::String).collect()),
                );
                if let Some(wd) = &srv.working_directory {
                    entry.insert("cwd".to_string(), Value::String(wd.clone()));
                }
            }
            McpTransport::Http => {
                entry.insert("type".to_string(), Value::String("http".to_string()));
                if let Some(url) = &srv.url {
                    entry.insert("url".to_string(), Value::String(url.clone()));
                }
            }
            McpTransport::Sse => {
                entry.insert("type".to_string(), Value::String("sse".to_string()));
                if let Some(url) = &srv.url {
                    entry.insert("url".to_string(), Value::String(url.clone()));
                }
            }
        }
        let safe_env = env_for_external_config(&srv.env);
        if !safe_env.is_empty() {
            entry.insert(
                "env".to_string(),
                Value::Object(
                    safe_env
                        .into_iter()
                        .map(|(k, v)| (k, Value::String(v)))
                        .collect(),
                ),
            );
        }
        let safe_hdr = env_for_external_config(&srv.headers);
        if !safe_hdr.is_empty() {
            entry.insert(
                "headers".to_string(),
                Value::Object(
                    safe_hdr
                        .into_iter()
                        .map(|(k, v)| (k, Value::String(v)))
                        .collect(),
                ),
            );
        }
        servers_map.insert(srv.id.clone(), Value::Object(entry));
    }

    let mut rendered = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    rendered.push('\n');
    Ok(rendered)
}

fn merge_opencode_json(
    old_text: &str,
    desired: &[&McpServerRecord],
    managed_prev: Option<&BTreeSet<String>>,
) -> std::result::Result<String, String> {
    let mut root: Value = if old_text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str(old_text).map_err(|e| e.to_string())?
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "Root JSON must be an object".to_string())?;
    if !obj.contains_key("mcp") {
        obj.insert("mcp".to_string(), Value::Object(Map::new()));
    }
    let mcp_map = obj
        .get_mut("mcp")
        .and_then(|v| v.as_object_mut())
        .ok_or_else(|| "mcp must be a JSON object".to_string())?;

    let desired_ids: BTreeSet<&str> = desired.iter().map(|s| s.id.as_str()).collect();
    if let Some(prev) = managed_prev {
        for old_id in prev {
            if !desired_ids.contains(old_id.as_str()) {
                mcp_map.remove(old_id);
            }
        }
    }

    for srv in desired {
        let mut entry = Map::new();
        entry.insert("enabled".to_string(), Value::Bool(srv.enabled));
        match srv.transport {
            McpTransport::Stdio => {
                entry.insert("type".to_string(), Value::String("local".to_string()));
                let mut cmd_arr = Vec::new();
                if let Some(c) = &srv.command {
                    cmd_arr.push(Value::String(c.clone()));
                }
                for a in &srv.args {
                    cmd_arr.push(Value::String(a.clone()));
                }
                entry.insert("command".to_string(), Value::Array(cmd_arr));
                let safe_env = env_for_external_config(&srv.env);
                if !safe_env.is_empty() {
                    entry.insert(
                        "environment".to_string(),
                        Value::Object(
                            safe_env
                                .into_iter()
                                .map(|(k, v)| (k, Value::String(v)))
                                .collect(),
                        ),
                    );
                }
            }
            McpTransport::Http | McpTransport::Sse => {
                entry.insert("type".to_string(), Value::String("remote".to_string()));
                if let Some(u) = &srv.url {
                    entry.insert("url".to_string(), Value::String(u.clone()));
                }
                let safe_hdr = env_for_external_config(&srv.headers);
                if !safe_hdr.is_empty() {
                    entry.insert(
                        "headers".to_string(),
                        Value::Object(
                            safe_hdr
                                .into_iter()
                                .map(|(k, v)| (k, Value::String(v)))
                                .collect(),
                        ),
                    );
                }
            }
        }
        mcp_map.insert(srv.id.clone(), Value::Object(entry));
    }

    let mut rendered = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    rendered.push('\n');
    Ok(rendered)
}

// MARK: - Reading Target Configs (Sanitized)

struct RawTargetEntry {
    transport: McpTransport,
    command: Option<String>,
    args: Vec<String>,
    working_directory: Option<String>,
    url: Option<String>,
    env: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
}

fn read_target_servers(
    target: &ResolvedMcpTarget,
    path: &Path,
) -> std::result::Result<Vec<McpDiscoveredServer>, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    match target.format {
        TargetFormat::CodexToml => {
            let doc: toml_edit::DocumentMut = raw.parse().map_err(|e: toml_edit::TomlError| e.to_string())?;
            let Some(tbl) = doc.get("mcp_servers").and_then(|v| v.as_table()) else {
                return Ok(out);
            };
            for (name, item) in tbl.iter() {
                let Some(st) = item.as_table_like() else {
                    continue;
                };
                let url = st.get("url").and_then(|v| v.as_str()).map(ToOwned::to_owned);
                let command = st.get("command").and_then(|v| v.as_str()).map(ToOwned::to_owned);
                let transport = if url.is_some() && command.is_none() {
                    McpTransport::Http
                } else {
                    McpTransport::Stdio
                };
                let args = st
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(ToOwned::to_owned)).collect())
                    .unwrap_or_default();
                let working_directory = st.get("cwd").and_then(|v| v.as_str()).map(ToOwned::to_owned);
                let (non_secret_env, env_keys, mut plaintext) = split_toml_kv_sanitized(st.get("env"));
                let (non_secret_headers, header_keys, hdr_plain) =
                    split_toml_kv_sanitized(st.get("http_headers"));
                plaintext.extend(hdr_plain);
                plaintext.sort();
                plaintext.dedup();
                out.push(McpDiscoveredServer {
                    source_agent: target.id.clone(),
                    source_label: target.name.clone(),
                    name: name.to_string(),
                    transport,
                    enabled: st.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
                    command,
                    args,
                    working_directory,
                    url,
                    non_secret_env,
                    non_secret_headers,
                    env_keys,
                    header_keys,
                    plaintext_secret_keys: plaintext,
                    already_managed: false,
                    readonly_source: false,
                });
            }
        }
        TargetFormat::ClaudeJson | TargetFormat::VsCodeJsonc | TargetFormat::OpenCodeJson => {
            let src = if matches!(target.format, TargetFormat::VsCodeJsonc) {
                strip_jsonc(&raw)
            } else {
                raw
            };
            let val: Value = serde_json::from_str(&src).map_err(|e| e.to_string())?;
            let Some(map) = val.get(&target.root_key).and_then(|v| v.as_object()) else {
                return Ok(out);
            };
            for (name, entry) in map {
                let Some(obj) = entry.as_object() else {
                    continue;
                };
                let (command, args, url, transport, env_val, hdr_val) =
                    if matches!(target.format, TargetFormat::OpenCodeJson) {
                        let t = obj.get("type").and_then(|v| v.as_str()).unwrap_or("local");
                        if t == "remote" {
                            (
                                None,
                                Vec::new(),
                                obj.get("url").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                                McpTransport::Http,
                                None,
                                obj.get("headers"),
                            )
                        } else {
                            let arr = json_str_array(obj.get("command"));
                            let cmd = arr.first().cloned();
                            let rest = if arr.len() > 1 {
                                arr[1..].to_vec()
                            } else {
                                Vec::new()
                            };
                            (cmd, rest, None, McpTransport::Stdio, obj.get("environment"), None)
                        }
                    } else {
                        let t_str = obj
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let url = obj.get("url").and_then(|v| v.as_str()).map(ToOwned::to_owned);
                        let command = obj
                            .get("command")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        let transport = if t_str == "sse" {
                            McpTransport::Sse
                        } else if t_str == "http" || (url.is_some() && command.is_none()) {
                            McpTransport::Http
                        } else {
                            McpTransport::Stdio
                        };
                        (
                            command,
                            json_str_array(obj.get("args")),
                            url,
                            transport,
                            obj.get("env"),
                            obj.get("headers"),
                        )
                    };
                let (non_secret_env, env_keys, mut plaintext) = split_kv_sanitized(env_val);
                let (non_secret_headers, header_keys, hdr_plain) = split_kv_sanitized(hdr_val);
                plaintext.extend(hdr_plain);
                plaintext.sort();
                plaintext.dedup();
                out.push(McpDiscoveredServer {
                    source_agent: target.id.clone(),
                    source_label: target.name.clone(),
                    name: name.clone(),
                    transport,
                    enabled: obj.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
                    command,
                    args,
                    working_directory: obj.get("cwd").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                    url,
                    non_secret_env,
                    non_secret_headers,
                    env_keys,
                    header_keys,
                    plaintext_secret_keys: plaintext,
                    already_managed: false,
                    readonly_source: false,
                });
            }
        }
    }
    Ok(out)
}

fn read_raw_target_secrets(target: &ResolvedMcpTarget, path: &Path, server_name: &str) -> Result<RawTargetEntry> {
    let raw = fs::read_to_string(path)?;
    match target.format {
        TargetFormat::CodexToml => {
            let doc: toml_edit::DocumentMut = raw
                .parse()
                .map_err(|e: toml_edit::TomlError| CoreError::InvalidInput(e.to_string()))?;
            let st = doc
                .get("mcp_servers")
                .and_then(|v| v.get(server_name))
                .and_then(|v| v.as_table_like())
                .ok_or_else(|| CoreError::NotFound(format!("Server not found: {server_name}")))?;
            let url = st.get("url").and_then(|v| v.as_str()).map(ToOwned::to_owned);
            let command = st.get("command").and_then(|v| v.as_str()).map(ToOwned::to_owned);
            let transport = if url.is_some() && command.is_none() {
                McpTransport::Http
            } else {
                McpTransport::Stdio
            };
            let args = st
                .get("args")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(ToOwned::to_owned)).collect())
                .unwrap_or_default();
            Ok(RawTargetEntry {
                transport,
                command,
                args,
                working_directory: st.get("cwd").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                url,
                env: extract_toml_kv_raw(st.get("env")),
                headers: extract_toml_kv_raw(st.get("http_headers")),
            })
        }
        TargetFormat::ClaudeJson | TargetFormat::VsCodeJsonc | TargetFormat::OpenCodeJson => {
            let src = if matches!(target.format, TargetFormat::VsCodeJsonc) {
                strip_jsonc(&raw)
            } else {
                raw
            };
            let val: Value = serde_json::from_str(&src)?;
            let obj = val
                .get(&target.root_key)
                .and_then(|v| v.get(server_name))
                .and_then(|v| v.as_object())
                .ok_or_else(|| CoreError::NotFound(format!("Server not found: {server_name}")))?;
            let url = obj.get("url").and_then(|v| v.as_str()).map(ToOwned::to_owned);
            let (command, args, transport, env_val, hdr_val) =
                if matches!(target.format, TargetFormat::OpenCodeJson) {
                    let t = obj.get("type").and_then(|v| v.as_str()).unwrap_or("local");
                    if t == "remote" {
                        (None, Vec::new(), McpTransport::Http, None, obj.get("headers"))
                    } else {
                        let arr = json_str_array(obj.get("command"));
                        let cmd = arr.first().cloned();
                        let rest = if arr.len() > 1 { arr[1..].to_vec() } else { Vec::new() };
                        (cmd, rest, McpTransport::Stdio, obj.get("environment"), None)
                    }
                } else {
                    let cmd = obj.get("command").and_then(|v| v.as_str()).map(ToOwned::to_owned);
                    let t_str = obj.get("type").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                    let tr = if t_str == "sse" {
                        McpTransport::Sse
                    } else if t_str == "http" || (url.is_some() && cmd.is_none()) {
                        McpTransport::Http
                    } else {
                        McpTransport::Stdio
                    };
                    (cmd, json_str_array(obj.get("args")), tr, obj.get("env"), obj.get("headers"))
                };
            Ok(RawTargetEntry {
                transport,
                command,
                args,
                working_directory: obj.get("cwd").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                url,
                env: extract_json_kv_raw(env_val),
                headers: extract_json_kv_raw(hdr_val),
            })
        }
    }
}

// MARK: - Isolated Short-Lived Probe

#[cfg(windows)]
fn build_stdio_command(cmd_str: &str, args: &[String]) -> Command {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let resolved = resolve_windows_command_path(cmd_str);
    let lower = resolved.to_ascii_lowercase();
    let mut cmd = if lower.ends_with(".cmd") || lower.ends_with(".bat") || !Path::new(&resolved).exists() {
        let mut c = Command::new("cmd.exe");
        c.arg("/C").arg(cmd_str).args(args);
        c
    } else {
        let mut c = Command::new(&resolved);
        c.args(args);
        c
    };
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(windows)]
fn resolve_windows_command_path(cmd_str: &str) -> String {
    let raw = Path::new(cmd_str);
    if raw.is_absolute() || cmd_str.contains('\\') || cmd_str.contains('/') {
        if raw.exists() {
            return cmd_str.to_string();
        }
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    let exts: Vec<String> = pathext
        .split(';')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .collect();
    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(cmd_str);
        if direct.is_file() {
            return direct.to_string_lossy().into_owned();
        }
        for ext in &exts {
            let cand = dir.join(format!("{cmd_str}{ext}"));
            if cand.is_file() {
                return cand.to_string_lossy().into_owned();
            }
        }
    }
    cmd_str.to_string()
}

#[cfg(not(windows))]
fn build_stdio_command(cmd_str: &str, args: &[String]) -> Command {
    let mut cmd = Command::new(cmd_str);
    cmd.args(args);
    cmd
}

async fn probe_stdio_server(srv: &McpServerRecord, secrets: &Arc<dyn SecretStore>) -> McpProbeResult {
    let start = Instant::now();
    let probed_at = Utc::now().to_rfc3339();
    let Some(cmd_str) = srv.command.as_deref().filter(|s| !s.trim().is_empty()) else {
        return McpProbeResult {
            server_id: srv.id.clone(),
            ok: false,
            latency_ms: 0,
            tool_count: 0,
            tool_names: Vec::new(),
            error: Some("Missing command for stdio MCP server".to_string()),
            probed_at,
        };
    };

    let mut cmd = build_stdio_command(cmd_str, &srv.args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(wd) = &srv.working_directory {
        if Path::new(wd).is_dir() {
            cmd.current_dir(wd);
        }
    }
    for (k, v) in &srv.env {
        if let Some((sid, skey)) = parse_secret_placeholder(v) {
            if let Ok(Some(real)) = secrets.get(&sid, &skey) {
                cmd.env(k, real);
            }
        } else if let Some(env_name) = v.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
            if let Ok(val) = std::env::var(env_name) {
                cmd.env(k, val);
            }
        } else {
            cmd.env(k, v);
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return McpProbeResult {
                server_id: srv.id.clone(),
                ok: false,
                latency_ms: start.elapsed().as_millis() as u64,
                tool_count: 0,
                tool_names: Vec::new(),
                error: Some(redact_sensitive(&e.to_string())),
                probed_at,
            };
        }
    };

    let timeout = Duration::from_secs(srv.startup_timeout_secs.clamp(2, 10));
    let outcome = tokio::time::timeout(timeout, run_stdio_handshake(&mut child)).await;

    // Always kill and reap short-lived probe child to prevent zombies.
    let _ = child.kill().await;
    let _ = child.wait().await;
    let latency_ms = start.elapsed().as_millis() as u64;

    match outcome {
        Ok(Ok(tool_names)) => McpProbeResult {
            server_id: srv.id.clone(),
            ok: true,
            latency_ms,
            tool_count: tool_names.len(),
            tool_names,
            error: None,
            probed_at,
        },
        Ok(Err(msg)) => McpProbeResult {
            server_id: srv.id.clone(),
            ok: false,
            latency_ms,
            tool_count: 0,
            tool_names: Vec::new(),
            error: Some(redact_sensitive(&msg)),
            probed_at,
        },
        Err(_) => McpProbeResult {
            server_id: srv.id.clone(),
            ok: false,
            latency_ms,
            tool_count: 0,
            tool_names: Vec::new(),
            error: Some(format!("Probe timed out after {}s", timeout.as_secs())),
            probed_at,
        },
    }
}

async fn run_stdio_handshake(
    child: &mut tokio::process::Child,
) -> std::result::Result<Vec<String>, String> {
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Child stdin unavailable".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Child stdout unavailable".to_string())?;
    let mut reader = BufReader::new(stdout);

    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "prism-ai", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let init_line = format!("{}\n", init_req);
    stdin
        .write_all(init_line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stdin.flush().await.map_err(|e| e.to_string())?;

    let _ = read_jsonrpc_response(&mut reader, 1).await?;

    let notif = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    stdin
        .write_all(format!("{}\n", notif).as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stdin.flush().await.map_err(|e| e.to_string())?;

    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    stdin
        .write_all(format!("{}\n", list_req).as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stdin.flush().await.map_err(|e| e.to_string())?;

    let list_resp = read_jsonrpc_response(&mut reader, 2).await?;
    Ok(extract_tool_names(&list_resp))
}

async fn read_jsonrpc_response<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    expected_id: i64,
) -> std::result::Result<Value, String> {
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        let n = reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF while waiting for JSON-RPC response".to_string());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Handle Content-Length framing if server uses LSP-style framing
        if let Some(len_str) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            let content_len: usize = len_str
                .trim()
                .parse()
                .map_err(|_| "Invalid Content-Length header".to_string())?;
            loop {
                line.clear();
                reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut buf = vec![0u8; content_len];
            reader.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            if let Ok(val) = serde_json::from_slice::<Value>(&buf) {
                if val.get("id").and_then(|v| v.as_i64()) == Some(expected_id) {
                    return Ok(val);
                }
            }
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if val.get("id").and_then(|v| v.as_i64()) == Some(expected_id) {
                return Ok(val);
            }
        }
    }
    Err("Did not receive matching JSON-RPC response".to_string())
}

async fn probe_http_server(srv: &McpServerRecord, secrets: &Arc<dyn SecretStore>) -> McpProbeResult {
    let start = Instant::now();
    let probed_at = Utc::now().to_rfc3339();
    let Some(url) = srv.url.as_deref().filter(|s| !s.trim().is_empty()) else {
        return McpProbeResult {
            server_id: srv.id.clone(),
            ok: false,
            latency_ms: 0,
            tool_count: 0,
            tool_names: Vec::new(),
            error: Some("Missing URL for HTTP/SSE MCP server".to_string()),
            probed_at,
        };
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return McpProbeResult {
                server_id: srv.id.clone(),
                ok: false,
                latency_ms: start.elapsed().as_millis() as u64,
                tool_count: 0,
                tool_names: Vec::new(),
                error: Some(redact_sensitive(&e.to_string())),
                probed_at,
            };
        }
    };

    let mut hdrs = reqwest::header::HeaderMap::new();
    hdrs.insert(
        reqwest::header::ACCEPT,
        reqwest::header::HeaderValue::from_static("application/json, text/event-stream"),
    );
    for (k, v) in &srv.headers {
        let resolved = if let Some((sid, skey)) = parse_secret_placeholder(v) {
            secrets.get(&sid, &skey).ok().flatten()
        } else if let Some(env_name) = v.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
            std::env::var(env_name).ok()
        } else {
            Some(v.clone())
        };
        if let (Some(val), Ok(hn), Ok(hv)) = (
            resolved,
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            reqwest::header::HeaderValue::from_str(""),
        ) {
            let _ = hv;
            if let Ok(header_val) = reqwest::header::HeaderValue::from_str(&val) {
                hdrs.insert(hn, header_val);
            }
        }
    }

    let init_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "prism-ai", "version": env!("CARGO_PKG_VERSION") }
        }
    });

    let init_resp = client.post(url).headers(hdrs.clone()).json(&init_body).send().await;
    let init_resp = match init_resp {
        Ok(r) => r,
        Err(e) => {
            return McpProbeResult {
                server_id: srv.id.clone(),
                ok: false,
                latency_ms: start.elapsed().as_millis() as u64,
                tool_count: 0,
                tool_names: Vec::new(),
                error: Some(redact_sensitive(&e.to_string())),
                probed_at,
            };
        }
    };

    if let Some(sid_hdr) = init_resp.headers().get("mcp-session-id") {
        hdrs.insert("mcp-session-id", sid_hdr.clone());
    }
    let init_status = init_resp.status();
    if !init_status.is_success() {
        return McpProbeResult {
            server_id: srv.id.clone(),
            ok: false,
            latency_ms: start.elapsed().as_millis() as u64,
            tool_count: 0,
            tool_names: Vec::new(),
            error: Some(format!("HTTP {}", init_status.as_u16())),
            probed_at,
        };
    }
    let _ = init_resp.text().await;

    let list_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    let tool_names = match client.post(url).headers(hdrs).json(&list_body).send().await {
        Ok(resp) if resp.status().is_success() => {
            let text = resp.text().await.unwrap_or_default();
            parse_http_or_sse_json(&text)
                .map(|v| extract_tool_names(&v))
                .unwrap_or_default()
        }
        _ => Vec::new(),
    };

    McpProbeResult {
        server_id: srv.id.clone(),
        ok: true,
        latency_ms: start.elapsed().as_millis() as u64,
        tool_count: tool_names.len(),
        tool_names,
        error: None,
        probed_at,
    }
}

fn parse_http_or_sse_json(body: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        return Some(v);
    }
    for line in body.lines() {
        if let Some(data) = line.trim().strip_prefix("data:") {
            if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                return Some(v);
            }
        }
    }
    None
}

fn extract_tool_names(resp: &Value) -> Vec<String> {
    resp.get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("name").and_then(|n| n.as_str()).map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

// MARK: - Helpers

fn sanitize_server_id(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn scrub_server_record_secrets(srv: &mut McpServerRecord) {
    let mut keys: BTreeSet<String> = srv.secret_keys.iter().cloned().collect();
    for (k, v) in srv.env.iter_mut() {
        if !is_placeholder_value(v) && looks_like_plaintext_secret(k, v) {
            *v = secret_placeholder(&srv.id, k);
            keys.insert(k.clone());
        }
    }
    for (k, v) in srv.headers.iter_mut() {
        if !is_placeholder_value(v) && looks_like_plaintext_secret(k, v) {
            *v = secret_placeholder(&srv.id, k);
            keys.insert(k.clone());
        }
    }
    srv.secret_keys = keys.into_iter().collect();
}

fn json_str_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default()
}

fn split_kv_sanitized(val: Option<&Value>) -> (BTreeMap<String, String>, Vec<String>, Vec<String>) {
    let mut safe = BTreeMap::new();
    let mut keys = Vec::new();
    let mut plain = Vec::new();
    let Some(obj) = val.and_then(|v| v.as_object()) else {
        return (safe, keys, plain);
    };
    for (k, v) in obj {
        keys.push(k.clone());
        let s = v.as_str().unwrap_or("");
        if is_placeholder_value(s) {
            safe.insert(k.clone(), s.to_string());
        } else if looks_like_plaintext_secret(k, s) {
            plain.push(k.clone());
            // NEVER copy plaintext secret values into discovered DTOs!
        } else if !s.is_empty() {
            safe.insert(k.clone(), s.to_string());
        }
    }
    keys.sort();
    plain.sort();
    (safe, keys, plain)
}

fn split_toml_kv_sanitized(
    item: Option<&toml_edit::Item>,
) -> (BTreeMap<String, String>, Vec<String>, Vec<String>) {
    let mut safe = BTreeMap::new();
    let mut keys = Vec::new();
    let mut plain = Vec::new();
    let Some(tbl) = item.and_then(|i| i.as_table_like()) else {
        return (safe, keys, plain);
    };
    for (k, v) in tbl.iter() {
        keys.push(k.to_string());
        let s = v.as_str().unwrap_or("");
        if is_placeholder_value(s) {
            safe.insert(k.to_string(), s.to_string());
        } else if looks_like_plaintext_secret(k, s) {
            plain.push(k.to_string());
        } else if !s.is_empty() {
            safe.insert(k.to_string(), s.to_string());
        }
    }
    keys.sort();
    plain.sort();
    (safe, keys, plain)
}

fn extract_json_kv_raw(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

fn extract_toml_kv_raw(item: Option<&toml_edit::Item>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(tbl) = item.and_then(|i| i.as_table_like()) {
        for (k, v) in tbl.iter() {
            if let Some(s) = v.as_str() {
                out.insert(k.to_string(), s.to_string());
            }
        }
    }
    out
}

/// Strip // line comments, /* block */ comments, and trailing commas outside strings for JSONC (VS Code mcp.json).
pub fn strip_jsonc(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
        } else if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(chars.len());
        } else {
            out.push(c);
            i += 1;
        }
    }
    // Strip trailing commas before `}` or `]` outside strings.
    let c2: Vec<char> = out.chars().collect();
    let mut res = String::with_capacity(out.len());
    let mut j = 0usize;
    in_str = false;
    escaped = false;
    while j < c2.len() {
        let ch = c2[j];
        if in_str {
            res.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            res.push(ch);
            j += 1;
        } else if ch == ',' {
            let mut k = j + 1;
            while k < c2.len() && c2[k].is_whitespace() {
                k += 1;
            }
            if k < c2.len() && (c2[k] == '}' || c2[k] == ']') {
                j += 1;
                continue;
            }
            res.push(ch);
            j += 1;
        } else {
            res.push(ch);
            j += 1;
        }
    }
    res
}

fn create_mcp_backup(
    backups_dir: &Path,
    agent_id: &str,
    target_path: &Path,
    bytes: &[u8],
) -> Result<McpBackupEntry> {
    fs::create_dir_all(backups_dir)?;
    let ts = Utc::now().format("%Y%m%dT%H%M%S%3fZ");
    let id = format!("{ts}-{agent_id}");
    let backup_path = backups_dir.join(format!("{id}.bak"));
    write_0600_raw(&backup_path, bytes)?;
    let entry = McpBackupEntry {
        id: id.clone(),
        agent_id: agent_id.to_string(),
        target_path: target_path.to_string_lossy().into_owned(),
        backup_path: backup_path.to_string_lossy().into_owned(),
        created_at: Utc::now().to_rfc3339(),
    };
    let meta_path = backups_dir.join(format!("{id}.meta.json"));
    write_0600_raw(&meta_path, &serde_json::to_vec_pretty(&entry)?)?;
    Ok(entry)
}

fn write_0600_raw(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::InMemorySecretStore;
    use tempfile::tempdir;

    fn make_mcp(home: &Path) -> (McpManager, Arc<InMemorySecretStore>) {
        let paths = AppPaths::from_roots_with_home(
            home.join("cfg"),
            home.join("data"),
            home.join("cache"),
            home.join("run"),
            home.to_path_buf(),
        );
        paths.ensure_dirs().unwrap();
        let store = Arc::new(InMemorySecretStore::new());
        let lock = SharedStateLock::new();
        (McpManager::new(paths, store.clone(), lock), store)
    }

    #[test]
    fn lossless_codex_toml_sync_backup_rollback_and_jsonc() {
        let tmp = tempdir().unwrap();
        let (mgr, store) = make_mcp(tmp.path());

        // Codex config.toml with user comments, blank lines, and existing unmanaged server.
        let codex_path = tmp.path().join(".codex/config.toml");
        fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        let original_toml = r#"# User top comment
model = "o3"

# Preserve me!
[mcp_servers.native_keep]
command = "echo"
args = ["native"]
"#;
        fs::write(&codex_path, original_toml).unwrap();

        // VS Code JSONC config with comments & trailing comma.
        let vscode_path = tmp.path().join(crate::agents::VSCODE_MCP_REL_PATH);
        fs::create_dir_all(vscode_path.parent().unwrap()).unwrap();
        fs::write(
            &vscode_path,
            "{\n  // VS Code comment\n  \"servers\": {\n    \"keep\": { \"command\": \"echo\", },\n  }\n}\n",
        )
        .unwrap();

        // Corrupted Antigravity JSON must be blocked cleanly without failing preview.
        let agy_path = tmp.path().join(".gemini/config/mcp_config.json");
        fs::create_dir_all(agy_path.parent().unwrap()).unwrap();
        fs::write(&agy_path, "{broken json").unwrap();

        // Create managed server with plaintext secret -> automatically stored in InMemorySecretStore.
        let mut env = BTreeMap::new();
        env.insert("GITHUB_TOKEN".to_string(), "ghp_SUPERSECRET123456".to_string());
        env.insert("LOG_LEVEL".to_string(), "info".to_string());
        let created = mgr
            .create_server_sync(UpsertMcpServerRequest {
                id: Some("gh-demo".to_string()),
                name: "GitHub Demo".to_string(),
                transport: McpTransport::Stdio,
                enabled: true,
                local_only: false,
                command: Some("npx".to_string()),
                args: vec!["-y".to_string(), "@mcp/gh".to_string()],
                working_directory: None,
                url: None,
                env,
                headers: BTreeMap::new(),
                agents: vec!["codex".to_string(), "vscode".to_string(), "antigravity".to_string()],
                startup_timeout_secs: 10,
                call_timeout_secs: 30,
            })
            .unwrap();
        assert_eq!(created.secret_keys, vec!["GITHUB_TOKEN".to_string()]);
        assert_eq!(store.get("gh-demo", "GITHUB_TOKEN").unwrap().as_deref(), Some("ghp_SUPERSECRET123456"));
        let reg_raw = fs::read_to_string(&mgr.paths.mcp_registry_file).unwrap();
        assert!(!reg_raw.contains("ghp_SUPERSECRET123456"));

        // Discovery sees corrupted antigravity warning and never leaks secrets.
        let disc = mgr.discover_sync().unwrap();
        assert!(disc.config_warnings.iter().any(|w| w.agent_id == "antigravity"));

        // Preview diff masks secrets and flags antigravity as blocked.
        let preview = mgr.sync_preview_sync(SyncMcpRequest::default()).unwrap();
        let codex_diff = preview.targets.iter().find(|t| t.agent_id == "codex").unwrap();
        assert!(codex_diff.has_changes);
        assert!(!codex_diff.diff.contains("ghp_SUPERSECRET123456"));
        let agy_diff = preview.targets.iter().find(|t| t.agent_id == "antigravity").unwrap();
        assert!(agy_diff.blocked_error.is_some());

        // Apply writes Codex & VS Code, leaves corrupted Antigravity untouched.
        let applied = mgr.sync_apply_sync(SyncMcpRequest::default()).unwrap();
        assert!(applied.written_agents.contains(&"codex".to_string()));
        assert!(applied.written_agents.contains(&"vscode".to_string()));
        assert!(!applied.errors.is_empty());

        let updated_toml = fs::read_to_string(&codex_path).unwrap();
        assert!(updated_toml.contains("# User top comment"));
        assert!(updated_toml.contains("# Preserve me!"));
        assert!(updated_toml.contains("native_keep"));
        assert!(updated_toml.contains("[mcp_servers.gh-demo]"));
        assert!(updated_toml.contains("${GITHUB_TOKEN}"));
        assert!(!updated_toml.contains("ghp_SUPERSECRET123456"));

        // Corrupted file unchanged
        assert_eq!(fs::read_to_string(&agy_path).unwrap(), "{broken json");

        // Rollback restores original Codex config.
        let codex_bak = applied.backups.iter().find(|b| b.agent_id == "codex").unwrap();
        mgr.rollback_sync(&codex_bak.id).unwrap();
        assert_eq!(fs::read_to_string(&codex_path).unwrap(), original_toml);

        // OpenBot export is sanitized.
        let exported = mgr.get_openbot_export_sync("gh-demo").unwrap();
        assert!(!exported.json_snippet.contains("ghp_SUPERSECRET123456"));
        assert!(exported.json_snippet.contains("<SET_IN_OPENBOT>"));
    }

    #[test]
    fn migrate_plaintext_secret_moves_value_to_store() {
        let tmp = tempdir().unwrap();
        let (mgr, store) = make_mcp(tmp.path());
        let claude_path = tmp.path().join(".claude.json");
        fs::write(
            &claude_path,
            r#"{"mcpServers":{"slack":{"command":"npx","args":["slack"],"env":{"SLACK_BOT_TOKEN":"xoxb-real-secret-999","MODE":"fast"}}}}"#,
        )
        .unwrap();

        let disc = mgr.discover_sync().unwrap();
        let slack = disc.servers.iter().find(|s| s.name == "slack").unwrap();
        assert_eq!(slack.plaintext_secret_keys, vec!["SLACK_BOT_TOKEN".to_string()]);
        let disc_json = serde_json::to_string(&disc).unwrap();
        assert!(!disc_json.contains("xoxb-real-secret-999"));

        let res = mgr
            .migrate_plaintext_sync(MigratePlaintextRequest {
                source_agent: "claude".to_string(),
                name: "slack".to_string(),
                server_id: None,
            })
            .unwrap();
        assert_eq!(res.migrated_keys, vec!["SLACK_BOT_TOKEN".to_string()]);
        assert_eq!(
            store.get("slack", "SLACK_BOT_TOKEN").unwrap().as_deref(),
            Some("xoxb-real-secret-999")
        );
        let reg_raw = fs::read_to_string(&mgr.paths.mcp_registry_file).unwrap();
        assert!(!reg_raw.contains("xoxb-real-secret-999"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn probes_mock_stdio_mcp_server_and_reaps_child() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir().unwrap();
        let (mgr, _store) = make_mcp(tmp.path());

        let script = tmp.path().join("mock-mcp.sh");
        fs::write(
            &script,
            r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"1.0"}}}'
      ;;
    *'"method":"tools/list"'*)
      echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo_tool"},{"name":"ping_tool"}]}}'
      ;;
  esac
done
"#,
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        mgr.create_server_sync(UpsertMcpServerRequest {
            id: Some("mock-stdio".to_string()),
            name: "Mock Stdio".to_string(),
            transport: McpTransport::Stdio,
            enabled: true,
            local_only: true,
            command: Some(script.to_string_lossy().into_owned()),
            args: Vec::new(),
            working_directory: None,
            url: None,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
            agents: Vec::new(),
            startup_timeout_secs: 5,
            call_timeout_secs: 10,
        })
        .unwrap();

        let probe = mgr.probe_server("mock-stdio").await.unwrap();
        assert!(probe.ok, "probe failed: {:?}", probe.error);
        assert_eq!(probe.tool_count, 2);
        assert_eq!(probe.tool_names, vec!["echo_tool", "ping_tool"]);
    }

    #[test]
    fn import_batch_merges_same_name_across_tools_and_migrates_secrets() {
        let tmp = tempdir().unwrap();
        let (mgr, store) = make_mcp(tmp.path());

        let claude_path = tmp.path().join(".claude.json");
        fs::write(
            &claude_path,
            r#"{"mcpServers":{"proxyman":{"command":"npx","args":["-y","proxyman-mcp"],"env":{"PROXYMAN_TOKEN":"pm_secret_val_123","MODE":"auto"}}}}"#,
        )
        .unwrap();

        let codex_path = tmp.path().join(".codex/config.toml");
        fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        fs::write(
            &codex_path,
            "[mcp_servers.proxyman]\ncommand = \"npx\"\nargs = [\"-y\", \"proxyman-mcp\"]\n",
        )
        .unwrap();

        let agy_path = tmp.path().join(".gemini/config/mcp_config.json");
        fs::create_dir_all(agy_path.parent().unwrap()).unwrap();
        fs::write(
            &agy_path,
            r#"{"mcpServers":{"proxyman":{"command":"npx","args":["-y","proxyman-mcp"]}}}"#,
        )
        .unwrap();

        let magpie_path = tmp.path().join(".config/magpie/library.json");
        fs::create_dir_all(magpie_path.parent().unwrap()).unwrap();
        fs::write(
            &magpie_path,
            r#"{"mcp":[{"name":"proxyman","transport":"stdio","command":"npx","args":["-y","proxyman-mcp"],"env":{"MAGPIE_TOKEN":"mp_secret_never_read"}}]}"#,
        )
        .unwrap();

        let res = mgr
            .import_batch_sync(ImportBatchMcpRequest {
                items: Vec::new(),
                migrate_plaintext: true,
            })
            .unwrap();
        assert_eq!(res.imported_count, 1);
        assert_eq!(res.merged_count, 3); // codex + claude + magpie merged into 1 unified entry
        assert_eq!(res.migrated_secrets_count, 1);
        assert!(res.errors.is_empty());

        let servers = mgr.list_servers_sync().unwrap();
        assert_eq!(servers.len(), 1);
        let pm = &servers[0];
        assert_eq!(pm.id, "proxyman");
        // Only writable agents included; magpie_library strictly excluded.
        assert_eq!(
            pm.agents,
            vec!["antigravity".to_string(), "claude".to_string(), "codex".to_string()]
        );
        assert_eq!(
            store.get("proxyman", "PROXYMAN_TOKEN").unwrap().as_deref(),
            Some("pm_secret_val_123")
        );
        let reg_raw = fs::read_to_string(&mgr.paths.mcp_registry_file).unwrap();
        assert!(!reg_raw.contains("pm_secret_val_123"));
        assert!(!reg_raw.contains("mp_secret_never_read"));

        // Batch toggle disables then re-enables.
        let t_off = mgr
            .toggle_batch_sync(ToggleBatchMcpRequest {
                server_ids: vec!["proxyman".to_string()],
                enabled: false,
            })
            .unwrap();
        assert_eq!(t_off.updated_count, 1);
        assert!(!mgr.list_servers_sync().unwrap()[0].enabled);

        let t_on = mgr
            .toggle_batch_sync(ToggleBatchMcpRequest {
                server_ids: Vec::new(),
                enabled: true,
            })
            .unwrap();
        assert_eq!(t_on.updated_count, 1);
        assert!(mgr.list_servers_sync().unwrap()[0].enabled);
    }

    #[test]
    fn quick_agent_toggle_full_delete_across_all_targets_and_discovered_delete() {
        let tmp = tempdir().unwrap();
        let (mgr, _store) = make_mcp(tmp.path());

        // Pre-populate Claude (JSON) and Codex (TOML) with an unmanaged entry matching sanitized id.
        let claude_path = tmp.path().join(".claude.json");
        fs::write(
            &claude_path,
            r#"{"mcpServers":{"My Tool":{"command":"echo","args":["1"]},"keep_me":{"command":"echo","args":["k"]}}}"#,
        )
        .unwrap();

        let codex_path = tmp.path().join(".codex/config.toml");
        fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        fs::write(
            &codex_path,
            "[mcp_servers.my-tool]\ncommand = \"echo\"\nargs = [\"1\"]\n\n[mcp_servers.native]\ncommand = \"echo\"\nargs = [\"n\"]\n",
        )
        .unwrap();

        // Corrupted Antigravity JSON must refuse single-agent toggle BEFORE mutating registry.
        let agy_path = tmp.path().join(".gemini/config/mcp_config.json");
        fs::create_dir_all(agy_path.parent().unwrap()).unwrap();
        fs::write(&agy_path, "{invalid json").unwrap();

        // Register managed server assigned ONLY to claude (codex intentionally omitted to test full scan on delete!).
        let created = mgr
            .create_server_sync(UpsertMcpServerRequest {
                id: Some("my-tool".to_string()),
                name: "My Tool".to_string(),
                transport: McpTransport::Stdio,
                enabled: false,
                local_only: false,
                command: Some("echo".to_string()),
                args: vec!["1".to_string()],
                working_directory: None,
                url: None,
                env: BTreeMap::new(),
                headers: BTreeMap::new(),
                agents: vec!["claude".to_string()],
                startup_timeout_secs: 5,
                call_timeout_secs: 10,
            })
            .unwrap();
        assert!(!created.enabled);

        // Single-agent toggle onto corrupted Antigravity must return Err and keep registry unchanged.
        let bad = mgr.set_server_agents_sync(
            "my-tool",
            SetMcpServerAgentsRequest {
                agent_id: Some("antigravity".to_string()),
                enabled: Some(true),
                agent_ids: None,
                sync_now: true,
            },
        );
        assert!(bad.is_err());
        assert_eq!(mgr.list_servers_sync().unwrap()[0].agents, vec!["claude".to_string()]);

        // Toggle Cursor ON -> auto-enables server & writes ~/.cursor/mcp.json.
        let cursor_res = mgr
            .set_server_agents_sync(
                "my-tool",
                SetMcpServerAgentsRequest {
                    agent_id: Some("cursor".to_string()),
                    enabled: Some(true),
                    agent_ids: None,
                    sync_now: true,
                },
            )
            .unwrap();
        assert!(cursor_res.server.enabled);
        assert!(cursor_res.written_agents.contains(&"cursor".to_string()));
        assert!(tmp.path().join(".cursor/mcp.json").is_file());

        // Delete server with remove_from_agents=true -> cleans claude ("My Tool"), codex ("my-tool"), AND cursor!
        let del = mgr.delete_server_sync("my-tool", true).unwrap();
        assert!(del.ok);
        assert!(del.removed_from_agents.contains(&"claude".to_string()));
        assert!(del.removed_from_agents.contains(&"codex".to_string()));
        assert!(del.removed_from_agents.contains(&"cursor".to_string()));
        assert!(!fs::read_to_string(&claude_path).unwrap().contains("My Tool"));
        assert!(fs::read_to_string(&claude_path).unwrap().contains("keep_me"));
        assert!(!fs::read_to_string(&codex_path).unwrap().contains("my-tool"));
        assert!(fs::read_to_string(&codex_path).unwrap().contains("native"));
        assert!(!del.backups.is_empty());

        // Delete writable discovered server ("keep_me") succeeds with backup; read-only source rejected.
        let disc_del = mgr
            .delete_discovered_sync(DeleteDiscoveredMcpRequest {
                source_agent: "claude".to_string(),
                name: "keep_me".to_string(),
            })
            .unwrap();
        assert!(disc_del.ok && disc_del.backup.is_some());
        assert!(!fs::read_to_string(&claude_path).unwrap().contains("keep_me"));

        assert!(mgr
            .delete_discovered_sync(DeleteDiscoveredMcpRequest {
                source_agent: "openbot".to_string(),
                name: "anything".to_string(),
            })
            .is_err());
    }
}
