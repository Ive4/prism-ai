// SPDX-License-Identifier: MIT

use crate::error::Result;
use crate::paths::write_owner_only_file;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeployMode {
    #[default]
    Symlink,
    Copy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppliedSkillRecord {
    pub skill_id: String,
    pub mode: DeployMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_link_kind: Option<String>,
    pub source_hash: String,
    pub deployed_at: String,
    #[serde(default)]
    pub target_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct SkillVersionMeta {
    pub source_kind: String, // "github" | "skills_sh" | "well_known" | "local" | "created"
    pub repo: Option<String>,
    pub skill_path: Option<String>,
    pub branch: Option<String>,
    pub installed_commit: Option<String>,
    pub installed_version_label: Option<String>,
    pub installed_at: Option<String>,
    pub installed_hash: Option<String>,
    pub latest_commit: Option<String>,
    pub latest_checked_at: Option<String>,
    pub update_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SkillMetaEntry {
    #[serde(default)]
    pub paused_here: bool,
    #[serde(default)]
    pub paused_agents: Vec<String>,
    #[serde(default)]
    pub local_only: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub version: Option<SkillVersionMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillPreset {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub skill_ids: Vec<String>,
    #[serde(default)]
    pub agent_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectDirEntry {
    pub id: String,
    pub name: String,
    pub path: String,
    #[serde(default = "default_copy_mode")]
    pub mode: DeployMode,
}

fn default_copy_mode() -> DeployMode {
    DeployMode::Copy
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct AgentConfigEntry {
    pub enabled: bool,
    pub deploy_mode: Option<DeployMode>,
    pub custom_skills_dir: Option<String>,
    pub custom_mcp_config_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CustomAgentEntry {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub skills_dir: Option<String>,
    pub mcp_config_path: Option<String>,
    pub mcp_format: String,
    pub deploy_mode: DeployMode,
}

impl Default for CustomAgentEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            skills_dir: None,
            mcp_config_path: None,
            mcp_format: "claude_json".to_string(),
            deploy_mode: DeployMode::Symlink,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LibraryState {
    pub version: u32,
    pub managed_skills: BTreeMap<String, SkillMetaEntry>,
    pub applied_skills: BTreeMap<String, BTreeMap<String, AppliedSkillRecord>>,
    pub agent_modes: BTreeMap<String, DeployMode>,
    pub presets: Vec<SkillPreset>,
    pub projects: Vec<ProjectDirEntry>,
    pub applied_mcp: BTreeMap<String, BTreeSet<String>>,
    pub agent_configs: BTreeMap<String, AgentConfigEntry>,
    pub custom_agents: Vec<CustomAgentEntry>,
}

impl LibraryState {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self {
                version: 1,
                ..Default::default()
            };
        };
        let mut st = serde_json::from_str::<Self>(&raw).unwrap_or_default();
        if st.version == 0 {
            st.version = 1;
        }
        st
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut cloned = self.clone();
        if cloned.version == 0 {
            cloned.version = 1;
        }
        let encoded = serde_json::to_vec_pretty(&cloned)?;
        write_owner_only_file(path, &encoded)
    }
}

#[derive(Clone)]
pub struct SharedStateLock {
    lock: Arc<Mutex<()>>,
}

impl Default for SharedStateLock {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedStateLock {
    pub fn new() -> Self {
        Self {
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn read(&self, path: &Path) -> LibraryState {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        LibraryState::load(path)
    }

    pub fn update<T>(&self, path: &Path, f: impl FnOnce(&mut LibraryState) -> Result<T>) -> Result<T> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = LibraryState::load(path);
        let out = f(&mut state)?;
        state.save(path)?;
        Ok(out)
    }
}
