// SPDX-License-Identifier: MIT

use crate::error::{CoreError, Result};
use crate::mcp::{ApplyEnabledMcpRequest, McpManager};
use crate::paths::AppPaths;
use crate::skills::{
    DeployEnabledSkillsRequest, SkillCellState, SkillsManager,
};
use crate::state::{AgentConfigEntry, CustomAgentEntry, DeployMode, LibraryState, SharedStateLock};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
pub const CLAUDE_DESKTOP_MCP_REL_PATH: &str =
    "Library/Application Support/Claude/claude_desktop_config.json";
#[cfg(target_os = "windows")]
pub const CLAUDE_DESKTOP_MCP_REL_PATH: &str =
    "AppData/Roaming/Claude/claude_desktop_config.json";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub const CLAUDE_DESKTOP_MCP_REL_PATH: &str = ".config/Claude/claude_desktop_config.json";

#[cfg(target_os = "macos")]
pub const VSCODE_MCP_REL_PATH: &str = "Library/Application Support/Code/User/mcp.json";
#[cfg(target_os = "windows")]
pub const VSCODE_MCP_REL_PATH: &str = "AppData/Roaming/Code/User/mcp.json";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub const VSCODE_MCP_REL_PATH: &str = ".config/Code/User/mcp.json";

#[derive(Debug, Clone, Copy)]
pub struct BuiltinToolSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub short_label: &'static str,
    pub skills_rel_path: Option<&'static str>,
    pub mcp_rel_path: Option<&'static str>,
    pub mcp_format: Option<&'static str>,
    pub mcp_root_key: Option<&'static str>,
}

pub const BUILTIN_TOOLS: &[BuiltinToolSpec] = &[
    BuiltinToolSpec {
        id: "claude",
        name: "Claude Code",
        short_label: "Claude",
        skills_rel_path: Some(".claude/skills"),
        mcp_rel_path: Some(".claude.json"),
        mcp_format: Some("claude_json"),
        mcp_root_key: Some("mcpServers"),
    },
    BuiltinToolSpec {
        id: "codex",
        name: "Codex",
        short_label: "Codex",
        skills_rel_path: Some(".codex/skills"),
        mcp_rel_path: Some(".codex/config.toml"),
        mcp_format: Some("codex_toml"),
        mcp_root_key: Some("mcp_servers"),
    },
    BuiltinToolSpec {
        id: "antigravity",
        name: "Antigravity",
        short_label: "AGY",
        skills_rel_path: Some(".gemini/config/skills"),
        mcp_rel_path: Some(".gemini/config/mcp_config.json"),
        mcp_format: Some("claude_json"),
        mcp_root_key: Some("mcpServers"),
    },
    BuiltinToolSpec {
        id: "opencode",
        name: "OpenCode",
        short_label: "OpenCode",
        skills_rel_path: Some(".config/opencode/skills"),
        mcp_rel_path: Some(".config/opencode/opencode.json"),
        mcp_format: Some("opencode_json"),
        mcp_root_key: Some("mcp"),
    },
    BuiltinToolSpec {
        id: "cursor",
        name: "Cursor",
        short_label: "Cursor",
        skills_rel_path: Some(".cursor/skills"),
        mcp_rel_path: Some(".cursor/mcp.json"),
        mcp_format: Some("claude_json"),
        mcp_root_key: Some("mcpServers"),
    },
    BuiltinToolSpec {
        id: "claude_desktop",
        name: "Claude Desktop",
        short_label: "Claude Desktop",
        skills_rel_path: None,
        mcp_rel_path: Some(CLAUDE_DESKTOP_MCP_REL_PATH),
        mcp_format: Some("claude_json"),
        mcp_root_key: Some("mcpServers"),
    },
    BuiltinToolSpec {
        id: "vscode",
        name: "VS Code",
        short_label: "VS Code",
        skills_rel_path: None,
        mcp_rel_path: Some(VSCODE_MCP_REL_PATH),
        mcp_format: Some("vscode_jsonc"),
        mcp_root_key: Some("servers"),
    },
];

pub fn expand_tilde_path(raw: &str, home_dir: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home_dir.join(rest);
    }
    PathBuf::from(trimmed)
}

pub fn resolve_agent_enabled(
    id: &str,
    kind: &str,
    detected: bool,
    custom_default: bool,
    state: &LibraryState,
) -> bool {
    if let Some(cfg) = state.agent_configs.get(id) {
        return cfg.enabled;
    }
    match kind {
        "tool" | "openbot_global" => detected,
        "openbot_agent" => false,
        "project" => true,
        "custom" => custom_default,
        _ => false,
    }
}

pub fn is_valid_mcp_format(fmt: &str) -> bool {
    matches!(
        fmt,
        "claude_json" | "codex_toml" | "opencode_json" | "vscode_jsonc"
    )
}

pub fn mcp_root_key_for_format(fmt: &str) -> &'static str {
    match fmt {
        "codex_toml" => "mcp_servers",
        "opencode_json" => "mcp",
        "vscode_jsonc" => "servers",
        _ => "mcpServers",
    }
}

pub fn builtin_short_label(id: &str, fallback: &str) -> String {
    if let Some(spec) = BUILTIN_TOOLS.iter().find(|t| t.id == id) {
        return spec.short_label.to_string();
    }
    if id == "openbot_global" {
        return "OpenBot 全局".to_string();
    }
    fallback.to_string()
}

pub fn detect_path(path: &Path, home_dir: &Path) -> bool {
    if path.exists() {
        return true;
    }
    if let Some(parent) = path.parent() {
        if parent != home_dir && parent.exists() {
            return true;
        }
    }
    false
}

fn sanitize_custom_agent_slug(raw: &str) -> String {
    let stripped = raw.trim().strip_prefix("custom:").unwrap_or(raw.trim());
    stripped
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

fn deserialize_double_option<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnifiedAgentInfo {
    pub id: String,
    pub name: String,
    pub short_label: String,
    pub title: Option<String>,
    pub kind: String, // "tool" | "openbot_global" | "openbot_agent" | "project" | "custom"
    pub enabled: bool,
    pub detected: bool,
    pub supports_skills: bool,
    pub supports_mcp: bool,
    pub skills_dir: Option<String>,
    pub default_skills_dir: Option<String>,
    pub skills_is_ssot: bool,
    pub skills_readonly: bool,
    pub skills_mode: DeployMode,
    pub mcp_config_path: Option<String>,
    pub default_mcp_config_path: Option<String>,
    pub mcp_format: Option<String>,
    pub mcp_readonly: bool,
    pub deployed_skill_count: usize,
    pub configured_mcp_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentsListResponse {
    pub agents: Vec<UnifiedAgentInfo>,
    pub central_skills_dir: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PatchAgentRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub skills_mode: Option<DeployMode>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub custom_skills_dir: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub custom_mcp_config_path: Option<Option<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentBatchUpdateItem {
    pub id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BatchAgentsRequest {
    #[serde(default)]
    pub preset: Option<String>, // "detected_only" | "enable_all" | "disable_all"
    #[serde(default)]
    pub updates: Vec<AgentBatchUpdateItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateCustomAgentRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub skills_dir: Option<String>,
    #[serde(default)]
    pub mcp_config_path: Option<String>,
    #[serde(default = "default_claude_json")]
    pub mcp_format: String,
    #[serde(default)]
    pub deploy_mode: DeployMode,
}

fn default_true() -> bool {
    true
}

fn default_claude_json() -> String {
    "claude_json".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetupAllAgentsRequest {
    #[serde(default)]
    pub agent_ids: Vec<String>,
    #[serde(default = "default_true")]
    pub apply_skills: bool,
    #[serde(default = "default_true")]
    pub apply_mcp: bool,
}

impl Default for SetupAllAgentsRequest {
    fn default() -> Self {
        Self {
            agent_ids: Vec::new(),
            apply_skills: true,
            apply_mcp: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupAllAgentsResponse {
    pub target_agent_ids: Vec<String>,
    pub skills_deployed_count: usize,
    pub skills_skipped_count: usize,
    pub mcp_assigned_count: usize,
    pub mcp_written_agents: Vec<String>,
    pub mcp_backup_count: usize,
    pub errors: Vec<String>,
}

#[derive(Clone)]
pub struct AgentsManager {
    paths: AppPaths,
    skills: SkillsManager,
    mcp: McpManager,
    state_lock: SharedStateLock,
}

impl AgentsManager {
    pub fn new(
        paths: AppPaths,
        skills: SkillsManager,
        mcp: McpManager,
        state_lock: SharedStateLock,
    ) -> Self {
        Self {
            paths,
            skills,
            mcp,
            state_lock,
        }
    }

    pub fn list_agents_sync(&self) -> Result<AgentsListResponse> {
        let state = self.state_lock.read(&self.paths.library_state_file);
        let matrix = self.skills.get_matrix_sync()?;
        let servers = self.mcp.list_servers_sync()?;

        let mut skill_counts: BTreeMap<String, usize> = BTreeMap::new();
        for cell in &matrix.cells {
            if matches!(
                cell.state,
                SkillCellState::Linked | SkillCellState::Copied | SkillCellState::Drifted
            ) {
                *skill_counts.entry(cell.agent_id.clone()).or_insert(0) += 1;
            }
        }
        let non_paused_skill_count = matrix.skills.iter().filter(|s| !s.paused_here).count();

        let mut mcp_counts: BTreeMap<String, usize> = BTreeMap::new();
        for srv in &servers {
            for aid in &srv.agents {
                *mcp_counts.entry(aid.clone()).or_insert(0) += 1;
            }
        }

        let skill_agent_map: BTreeMap<String, &crate::skills::SkillAgentInfo> =
            matrix.agents.iter().map(|a| (a.id.clone(), a)).collect();

        let home = &self.paths.home_dir;
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();

        // 1. Built-in developer tools
        for spec in BUILTIN_TOOLS {
            seen.insert(spec.id.to_string());
            let override_cfg = state.agent_configs.get(spec.id);
            let default_skills_dir = spec
                .skills_rel_path
                .map(|r| home.join(r).to_string_lossy().into_owned());
            let default_mcp_path = spec
                .mcp_rel_path
                .map(|r| home.join(r).to_string_lossy().into_owned());

            let skills_dir = if spec.skills_rel_path.is_some() {
                override_cfg
                    .and_then(|c| c.custom_skills_dir.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| expand_tilde_path(s, home).to_string_lossy().into_owned())
                    .or_else(|| default_skills_dir.clone())
            } else {
                None
            };
            let mcp_config_path = if spec.mcp_rel_path.is_some() {
                override_cfg
                    .and_then(|c| c.custom_mcp_config_path.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| expand_tilde_path(s, home).to_string_lossy().into_owned())
                    .or_else(|| default_mcp_path.clone())
            } else {
                None
            };

            let skills_detected = skills_dir
                .as_deref()
                .is_some_and(|p| detect_path(Path::new(p), home));
            let mcp_detected = mcp_config_path
                .as_deref()
                .is_some_and(|p| detect_path(Path::new(p), home));
            let detected = skills_detected || mcp_detected;
            let enabled = resolve_agent_enabled(spec.id, "tool", detected, false, &state);
            let sk = skill_agent_map.get(spec.id);
            let is_ssot = sk.is_some_and(|a| a.is_ssot);
            let mode = sk
                .map(|a| a.mode)
                .or_else(|| override_cfg.and_then(|c| c.deploy_mode))
                .or_else(|| state.agent_modes.get(spec.id).copied())
                .unwrap_or(DeployMode::Symlink);

            let deployed_skill_count = if is_ssot {
                non_paused_skill_count
            } else {
                skill_counts.get(spec.id).copied().unwrap_or(0)
            };

            out.push(UnifiedAgentInfo {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                short_label: spec.short_label.to_string(),
                title: None,
                kind: "tool".to_string(),
                enabled,
                detected,
                supports_skills: spec.skills_rel_path.is_some(),
                supports_mcp: spec.mcp_rel_path.is_some(),
                skills_dir,
                default_skills_dir,
                skills_is_ssot: is_ssot,
                skills_readonly: sk.is_some_and(|a| a.readonly),
                skills_mode: mode,
                mcp_config_path,
                default_mcp_config_path: default_mcp_path,
                mcp_format: spec.mcp_format.map(ToOwned::to_owned),
                mcp_readonly: false,
                deployed_skill_count,
                configured_mcp_count: mcp_counts.get(spec.id).copied().unwrap_or(0),
            });
        }

        // 2. OpenBot global, individual OpenBot agents, and project directories (already resolved in matrix.agents)
        for sa in &matrix.agents {
            if seen.contains(&sa.id) {
                continue;
            }
            if sa.kind == "custom" {
                continue;
            }
            seen.insert(sa.id.clone());
            let default_skills_dir = match sa.kind.as_str() {
                "openbot_global" => Some(home.join(".agents/skills").to_string_lossy().into_owned()),
                "openbot_agent" => {
                    let aid = sa.id.strip_prefix("openbot:").unwrap_or(&sa.id);
                    Some(
                        self.paths
                            .openbot_agents_dir()
                            .join(aid)
                            .join(".agents/skills")
                            .to_string_lossy()
                            .into_owned(),
                    )
                }
                "project" => {
                    let pid = sa.id.strip_prefix("project:").unwrap_or(&sa.id);
                    state
                        .projects
                        .iter()
                        .find(|p| p.id == pid)
                        .map(|p| PathBuf::from(&p.path).join(".claude/skills").to_string_lossy().into_owned())
                        .or_else(|| Some(sa.skills_dir.clone()))
                }
                _ => Some(sa.skills_dir.clone()),
            };
            let deployed_skill_count = if sa.is_ssot {
                non_paused_skill_count
            } else {
                skill_counts.get(&sa.id).copied().unwrap_or(0)
            };
            out.push(UnifiedAgentInfo {
                id: sa.id.clone(),
                name: sa.name.clone(),
                short_label: builtin_short_label(&sa.id, &sa.name),
                title: sa.title.clone(),
                kind: sa.kind.clone(),
                enabled: sa.enabled,
                detected: sa.detected,
                supports_skills: true,
                supports_mcp: false,
                skills_dir: Some(sa.skills_dir.clone()),
                default_skills_dir,
                skills_is_ssot: sa.is_ssot,
                skills_readonly: sa.readonly,
                skills_mode: sa.mode,
                mcp_config_path: None,
                default_mcp_config_path: None,
                mcp_format: None,
                mcp_readonly: false,
                deployed_skill_count,
                configured_mcp_count: 0,
            });
        }

        // 3. Custom agents
        for ca in &state.custom_agents {
            let uid = format!("custom:{}", ca.id);
            if !seen.insert(uid.clone()) {
                continue;
            }
            let override_cfg = state.agent_configs.get(&uid);
            let default_skills = ca
                .skills_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| expand_tilde_path(s, home).to_string_lossy().into_owned());
            let default_mcp = ca
                .mcp_config_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| expand_tilde_path(s, home).to_string_lossy().into_owned());

            let skills_dir = override_cfg
                .and_then(|c| c.custom_skills_dir.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| expand_tilde_path(s, home).to_string_lossy().into_owned())
                .or_else(|| default_skills.clone());
            let mcp_path = override_cfg
                .and_then(|c| c.custom_mcp_config_path.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| expand_tilde_path(s, home).to_string_lossy().into_owned())
                .or_else(|| default_mcp.clone());

            let supports_skills = default_skills.is_some() || skills_dir.is_some();
            let supports_mcp = default_mcp.is_some() || mcp_path.is_some();
            let detected = skills_dir
                .as_deref()
                .is_some_and(|p| detect_path(Path::new(p), home))
                || mcp_path
                    .as_deref()
                    .is_some_and(|p| detect_path(Path::new(p), home));
            let enabled = resolve_agent_enabled(&uid, "custom", detected, ca.enabled, &state);
            let mode = override_cfg
                .and_then(|c| c.deploy_mode)
                .or_else(|| state.agent_modes.get(&uid).copied())
                .unwrap_or(ca.deploy_mode);
            let sk = skill_agent_map.get(&uid);
            let is_ssot = sk.is_some_and(|a| a.is_ssot);

            out.push(UnifiedAgentInfo {
                id: uid.clone(),
                name: ca.name.clone(),
                short_label: ca.name.clone(),
                title: Some(L_CUSTOM_TAG.to_string()),
                kind: "custom".to_string(),
                enabled,
                detected,
                supports_skills,
                supports_mcp,
                skills_dir,
                default_skills_dir: default_skills,
                skills_is_ssot: is_ssot,
                skills_readonly: false,
                skills_mode: mode,
                mcp_config_path: mcp_path,
                default_mcp_config_path: default_mcp,
                mcp_format: if supports_mcp {
                    Some(ca.mcp_format.clone())
                } else {
                    None
                },
                mcp_readonly: false,
                deployed_skill_count: if is_ssot {
                    non_paused_skill_count
                } else {
                    skill_counts.get(&uid).copied().unwrap_or(0)
                },
                configured_mcp_count: mcp_counts.get(&uid).copied().unwrap_or(0),
            });
        }

        Ok(AgentsListResponse {
            agents: out,
            central_skills_dir: matrix.central_dir,
        })
    }

    pub fn patch_agent_sync(
        &self,
        id: &str,
        req: PatchAgentRequest,
    ) -> Result<UnifiedAgentInfo> {
        let current = self.list_agents_sync()?;
        let Some(existing) = current.agents.iter().find(|a| a.id == id) else {
            return Err(CoreError::NotFound(format!("Agent not found: {id}")));
        };
        let default_enabled = existing.enabled;
        let existing_mode = existing.skills_mode;
        let is_custom = existing.kind == "custom";

        self.state_lock
            .update(&self.paths.library_state_file, |st| {
                let entry = st
                    .agent_configs
                    .entry(id.to_string())
                    .or_insert_with(|| AgentConfigEntry {
                        enabled: default_enabled,
                        deploy_mode: Some(existing_mode),
                        custom_skills_dir: None,
                        custom_mcp_config_path: None,
                    });
                if let Some(enabled) = req.enabled {
                    entry.enabled = enabled;
                }
                if let Some(mode) = req.skills_mode {
                    entry.deploy_mode = Some(mode);
                    st.agent_modes.insert(id.to_string(), mode);
                }
                if let Some(custom_skills) = req.custom_skills_dir {
                    entry.custom_skills_dir = custom_skills
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                }
                if let Some(custom_mcp) = req.custom_mcp_config_path {
                    entry.custom_mcp_config_path = custom_mcp
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                }
                if is_custom {
                    let slug = id.strip_prefix("custom:").unwrap_or(id);
                    if let Some(ca) = st.custom_agents.iter_mut().find(|c| c.id == slug) {
                        if let Some(enabled) = req.enabled {
                            ca.enabled = enabled;
                        }
                        if let Some(mode) = req.skills_mode {
                            ca.deploy_mode = mode;
                        }
                    }
                }
                Ok(())
            })?;

        let refreshed = self.list_agents_sync()?;
        refreshed
            .agents
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("Agent not found: {id}")))
    }

    pub fn batch_update_sync(&self, req: BatchAgentsRequest) -> Result<AgentsListResponse> {
        let current = self.list_agents_sync()?;
        self.state_lock
            .update(&self.paths.library_state_file, |st| {
                if let Some(preset) = req.preset.as_deref() {
                    match preset {
                        "detected_only" => {
                            for a in &current.agents {
                                let next_enabled = if a.kind == "openbot_agent" {
                                    false
                                } else {
                                    a.detected
                                };
                                let entry = st
                                    .agent_configs
                                    .entry(a.id.clone())
                                    .or_insert_with(|| AgentConfigEntry {
                                        enabled: a.enabled,
                                        deploy_mode: Some(a.skills_mode),
                                        custom_skills_dir: None,
                                        custom_mcp_config_path: None,
                                    });
                                entry.enabled = next_enabled;
                                if a.kind == "custom" {
                                    let slug = a.id.strip_prefix("custom:").unwrap_or(&a.id);
                                    if let Some(ca) = st.custom_agents.iter_mut().find(|c| c.id == slug) {
                                        ca.enabled = next_enabled;
                                    }
                                }
                            }
                        }
                        "enable_all" | "disable_all" => {
                            let flag = preset == "enable_all";
                            for a in &current.agents {
                                let entry = st
                                    .agent_configs
                                    .entry(a.id.clone())
                                    .or_insert_with(|| AgentConfigEntry {
                                        enabled: a.enabled,
                                        deploy_mode: Some(a.skills_mode),
                                        custom_skills_dir: None,
                                        custom_mcp_config_path: None,
                                    });
                                entry.enabled = flag;
                                if a.kind == "custom" {
                                    let slug = a.id.strip_prefix("custom:").unwrap_or(&a.id);
                                    if let Some(ca) = st.custom_agents.iter_mut().find(|c| c.id == slug) {
                                        ca.enabled = flag;
                                    }
                                }
                            }
                        }
                        other => {
                            return Err(CoreError::InvalidInput(format!(
                                "Unknown agents preset: {other}"
                            )));
                        }
                    }
                }

                for u in &req.updates {
                    let Some(meta) = current.agents.iter().find(|a| a.id == u.id) else {
                        continue;
                    };
                    let entry = st
                        .agent_configs
                        .entry(u.id.clone())
                        .or_insert_with(|| AgentConfigEntry {
                            enabled: meta.enabled,
                            deploy_mode: Some(meta.skills_mode),
                            custom_skills_dir: None,
                            custom_mcp_config_path: None,
                        });
                    entry.enabled = u.enabled;
                    if meta.kind == "custom" {
                        let slug = u.id.strip_prefix("custom:").unwrap_or(&u.id);
                        if let Some(ca) = st.custom_agents.iter_mut().find(|c| c.id == slug) {
                            ca.enabled = u.enabled;
                        }
                    }
                }
                Ok(())
            })?;

        self.list_agents_sync()
    }

    pub fn create_custom_agent_sync(
        &self,
        req: CreateCustomAgentRequest,
    ) -> Result<UnifiedAgentInfo> {
        let name = req.name.trim();
        if name.is_empty() {
            return Err(CoreError::InvalidInput("Agent name is required".to_string()));
        }
        let skills_dir = req
            .skills_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mcp_config_path = req
            .mcp_config_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if skills_dir.is_none() && mcp_config_path.is_none() {
            return Err(CoreError::InvalidInput(
                "At least one of skills_dir or mcp_config_path is required".to_string(),
            ));
        }
        let fmt = if req.mcp_format.trim().is_empty() {
            "claude_json".to_string()
        } else {
            req.mcp_format.trim().to_string()
        };
        if !is_valid_mcp_format(&fmt) {
            return Err(CoreError::InvalidInput(format!(
                "Unsupported mcp_format: {fmt}"
            )));
        }

        let slug = req
            .id
            .as_deref()
            .map(sanitize_custom_agent_slug)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sanitize_custom_agent_slug(name));
        let final_slug = if slug.is_empty() {
            uuid::Uuid::new_v4().simple().to_string()[..8].to_string()
        } else {
            slug
        };
        let uid = format!("custom:{final_slug}");

        self.state_lock
            .update(&self.paths.library_state_file, |st| {
                if st.custom_agents.iter().any(|c| c.id == final_slug) {
                    return Err(CoreError::InvalidInput(format!(
                        "Custom agent already exists: {final_slug}"
                    )));
                }
                st.custom_agents.push(CustomAgentEntry {
                    id: final_slug.clone(),
                    name: name.to_string(),
                    enabled: req.enabled,
                    skills_dir,
                    mcp_config_path,
                    mcp_format: fmt,
                    deploy_mode: req.deploy_mode,
                });
                st.agent_configs.insert(
                    uid.clone(),
                    AgentConfigEntry {
                        enabled: req.enabled,
                        deploy_mode: Some(req.deploy_mode),
                        custom_skills_dir: None,
                        custom_mcp_config_path: None,
                    },
                );
                st.agent_modes.insert(uid.clone(), req.deploy_mode);
                Ok(())
            })?;

        let refreshed = self.list_agents_sync()?;
        refreshed
            .agents
            .into_iter()
            .find(|a| a.id == uid)
            .ok_or_else(|| CoreError::Runtime("Failed to load created custom agent".to_string()))
    }

    pub fn delete_custom_agent_sync(&self, id: &str) -> Result<()> {
        let slug = id.trim().strip_prefix("custom:").unwrap_or(id.trim());
        let uid = format!("custom:{slug}");
        self.state_lock
            .update(&self.paths.library_state_file, |st| {
                let before = st.custom_agents.len();
                st.custom_agents.retain(|c| c.id != slug);
                if st.custom_agents.len() == before {
                    return Err(CoreError::NotFound(format!("Custom agent not found: {id}")));
                }
                st.agent_configs.remove(&uid);
                st.agent_modes.remove(&uid);
                st.applied_skills.remove(&uid);
                st.applied_mcp.remove(&uid);
                Ok(())
            })
    }

    pub fn setup_all_sync(&self, req: SetupAllAgentsRequest) -> Result<SetupAllAgentsResponse> {
        let list = self.list_agents_sync()?;
        let filter: BTreeSet<&str> = req.agent_ids.iter().map(String::as_str).collect();
        let targets: Vec<UnifiedAgentInfo> = list
            .agents
            .into_iter()
            .filter(|a| {
                if !filter.is_empty() {
                    filter.contains(a.id.as_str())
                } else {
                    a.enabled
                }
            })
            .collect();

        let target_agent_ids: Vec<String> = targets.iter().map(|a| a.id.clone()).collect();
        let mut errors = Vec::new();
        let mut skills_deployed_count = 0usize;
        let mut skills_skipped_count = 0usize;
        let mut mcp_assigned_count = 0usize;
        let mut mcp_written_agents = Vec::new();
        let mut mcp_backup_count = 0usize;

        if req.apply_skills {
            let skill_targets: Vec<String> = targets
                .iter()
                .filter(|a| a.supports_skills && !a.skills_readonly && !a.skills_is_ssot)
                .map(|a| a.id.clone())
                .collect();
            if !skill_targets.is_empty() {
                match self.skills.deploy_enabled_sync(DeployEnabledSkillsRequest {
                    skill_ids: Vec::new(),
                    agent_ids: skill_targets,
                }) {
                    Ok(res) => {
                        skills_deployed_count = res.ok_count;
                        skills_skipped_count = res.skipped.len();
                        errors.extend(res.errors);
                    }
                    Err(e) => errors.push(e.to_string()),
                }
            }
        }

        if req.apply_mcp {
            let mcp_targets: Vec<String> = targets
                .iter()
                .filter(|a| a.supports_mcp && !a.mcp_readonly)
                .map(|a| a.id.clone())
                .collect();
            if !mcp_targets.is_empty() {
                match self.mcp.apply_enabled_sync(ApplyEnabledMcpRequest {
                    server_ids: Vec::new(),
                    agent_ids: mcp_targets,
                }) {
                    Ok(res) => {
                        mcp_assigned_count = res.assigned_count;
                        mcp_written_agents = res.written_agents;
                        mcp_backup_count = res.backups.len();
                        for w in res.errors {
                            errors.push(format!("{}: {}", w.agent_id, w.message));
                        }
                    }
                    Err(e) => errors.push(e.to_string()),
                }
            }
        }

        Ok(SetupAllAgentsResponse {
            target_agent_ids,
            skills_deployed_count,
            skills_skipped_count,
            mcp_assigned_count,
            mcp_written_agents,
            mcp_backup_count,
            errors,
        })
    }
}

const L_CUSTOM_TAG: &str = "自定义 Agent";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuntimeConfig;
    use crate::mcp::{McpTransport, UpsertMcpServerRequest};
    use crate::secrets::InMemorySecretStore;
    use crate::skills::CreateSkillRequest;
    use std::fs;
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::sync::RwLock;

    fn make_agents(home: &Path) -> (AgentsManager, SkillsManager, McpManager) {
        let paths = AppPaths::from_roots_with_home(
            home.join("cfg"),
            home.join("data"),
            home.join("cache"),
            home.join("run"),
            home.to_path_buf(),
        );
        paths.ensure_dirs().unwrap();
        let cfg = Arc::new(RwLock::new(RuntimeConfig::default()));
        let lock = SharedStateLock::new();
        let skills = SkillsManager::new(paths.clone(), cfg, lock.clone());
        let mcp = McpManager::new(paths.clone(), Arc::new(InMemorySecretStore::new()), lock.clone());
        let agents = AgentsManager::new(paths, skills.clone(), mcp.clone(), lock);
        (agents, skills, mcp)
    }

    #[test]
    fn default_enabled_policy_custom_crud_path_override_and_setup_all() {
        let tmp = tempdir().unwrap();
        let (agents, skills, mcp) = make_agents(tmp.path());

        // Only claude skills dir exists; ~/.claude.json missing -> claude detected via skills dir.
        fs::create_dir_all(tmp.path().join(".claude/skills")).unwrap();
        // OpenBot agent dir exists -> default enabled MUST be false.
        fs::create_dir_all(tmp.path().join("OpenBot/Agents/agent-x/.agents/skills")).unwrap();
        // OpenBot global dir exists -> SSOT & detected -> default enabled true.
        fs::create_dir_all(tmp.path().join(".agents/skills")).unwrap();

        let list = agents.list_agents_sync().unwrap();
        let claude = list.agents.iter().find(|a| a.id == "claude").unwrap();
        assert!(claude.detected && claude.enabled);
        let vscode = list.agents.iter().find(|a| a.id == "vscode").unwrap();
        assert!(!vscode.detected && !vscode.enabled);
        let ob_x = list.agents.iter().find(|a| a.id == "openbot:agent-x").unwrap();
        assert!(ob_x.detected && !ob_x.enabled);
        let ob_g = list.agents.iter().find(|a| a.id == "openbot_global").unwrap();
        assert!(ob_g.skills_is_ssot && ob_g.enabled);

        // Create custom agent with both skills_dir and mcp_config_path using ~/ expansion.
        let custom_skills_abs = tmp.path().join("my-custom/skills");
        let custom_mcp_abs = tmp.path().join("my-custom/mcp.json");
        fs::create_dir_all(&custom_skills_abs).unwrap();
        let created = agents
            .create_custom_agent_sync(CreateCustomAgentRequest {
                id: Some("custom:demo".to_string()),
                name: "Demo Tool".to_string(),
                enabled: true,
                skills_dir: Some(custom_skills_abs.to_string_lossy().into_owned()),
                mcp_config_path: Some(custom_mcp_abs.to_string_lossy().into_owned()),
                mcp_format: "claude_json".to_string(),
                deploy_mode: DeployMode::Copy,
            })
            .unwrap();
        assert_eq!(created.id, "custom:demo");
        assert!(created.supports_skills && created.supports_mcp && created.enabled);

        // Override claude custom_skills_dir then clear it with null.
        let alt_dir = tmp.path().join("alt-claude-skills");
        fs::create_dir_all(&alt_dir).unwrap();
        let patched = agents
            .patch_agent_sync(
                "claude",
                PatchAgentRequest {
                    enabled: Some(true),
                    skills_mode: Some(DeployMode::Copy),
                    custom_skills_dir: Some(Some(alt_dir.to_string_lossy().into_owned())),
                    custom_mcp_config_path: None,
                },
            )
            .unwrap();
        assert_eq!(patched.skills_dir.as_deref(), Some(alt_dir.to_string_lossy().as_ref()));
        assert_eq!(patched.skills_mode, DeployMode::Copy);

        let cleared = agents
            .patch_agent_sync(
                "claude",
                PatchAgentRequest {
                    custom_skills_dir: Some(None),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(cleared.skills_dir, cleared.default_skills_dir);

        // Seed 1 skill & 1 MCP server and run setup-all across enabled agents.
        skills
            .create_skill_sync(CreateSkillRequest {
                slug: "setup-skill".to_string(),
                name: Some("Setup Skill".to_string()),
                description: "Demo".to_string(),
                body: Some("Body".to_string()),
                tags: Vec::new(),
            })
            .unwrap();
        mcp.create_server_sync(UpsertMcpServerRequest {
            id: Some("demo-mcp".to_string()),
            name: "Demo MCP".to_string(),
            transport: McpTransport::Stdio,
            enabled: true,
            local_only: false,
            command: Some("echo".to_string()),
            args: vec!["hi".to_string()],
            working_directory: None,
            url: None,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
            agents: Vec::new(),
            startup_timeout_secs: 5,
            call_timeout_secs: 10,
        })
        .unwrap();

        let setup = agents.setup_all_sync(SetupAllAgentsRequest::default()).unwrap();
        assert!(setup.errors.is_empty(), "errors: {:?}", setup.errors);
        assert!(setup.skills_deployed_count >= 2); // claude + custom:demo
        assert!(custom_skills_abs.join("setup-skill/SKILL.md").is_file());
        assert!(custom_mcp_abs.is_file());
        assert!(tmp.path().join(".claude.json").is_file());

        // Batch preset disable_all / detected_only.
        let disabled = agents
            .batch_update_sync(BatchAgentsRequest {
                preset: Some("disable_all".to_string()),
                updates: Vec::new(),
            })
            .unwrap();
        assert!(disabled.agents.iter().all(|a| !a.enabled));

        let det = agents
            .batch_update_sync(BatchAgentsRequest {
                preset: Some("detected_only".to_string()),
                updates: Vec::new(),
            })
            .unwrap();
        assert!(!det.agents.iter().find(|a| a.id == "openbot:agent-x").unwrap().enabled);
        assert!(det.agents.iter().find(|a| a.id == "claude").unwrap().enabled);

        // Deleting custom agent removes config record ONLY — disk files MUST survive!
        agents.delete_custom_agent_sync("custom:demo").unwrap();
        assert!(custom_skills_abs.join("setup-skill/SKILL.md").is_file());
        assert!(custom_mcp_abs.is_file());
    }
}
