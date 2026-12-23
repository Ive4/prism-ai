// SPDX-License-Identifier: MIT

use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const DEFAULT_OLLAMA_HOST: &str = "http://127.0.0.1:11434";
pub const DEFAULT_KEEP_ALIVE: &str = "5m";
pub const DEFAULT_HF_OFFICIAL: &str = "https://huggingface.co";
pub const DEFAULT_HF_MIRROR_CN: &str = "https://hf-mirror.com";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RuntimeConfig {
    pub ollama_path: Option<String>,
    pub host_url: String,
    pub keep_alive: String,
    pub models_dir: Option<String>,
    pub http_proxy: Option<String>,
    pub hf_mirror_url: Option<String>,
    pub auto_start: bool,
    pub stop_on_exit: bool,
    pub max_concurrent_downloads: usize,
    pub skills_central_dir: Option<String>,
    pub aria2_enabled: bool,
    pub aria2_path: Option<String>,
    pub aria2_max_connections: u8,
    pub aria2_max_concurrent: usize,
    pub aria2_speed_limit: Option<String>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            ollama_path: None,
            host_url: DEFAULT_OLLAMA_HOST.to_string(),
            keep_alive: DEFAULT_KEEP_ALIVE.to_string(),
            models_dir: None,
            http_proxy: None,
            hf_mirror_url: None,
            auto_start: false,
            stop_on_exit: true,
            max_concurrent_downloads: 1,
            skills_central_dir: None,
            aria2_enabled: true,
            aria2_path: None,
            aria2_max_connections: 8,
            aria2_max_concurrent: 2,
            aria2_speed_limit: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeConfigPatch {
    pub ollama_path: Option<Option<String>>,
    pub host_url: Option<String>,
    pub keep_alive: Option<String>,
    pub models_dir: Option<Option<String>>,
    pub http_proxy: Option<Option<String>>,
    pub hf_mirror_url: Option<Option<String>>,
    pub auto_start: Option<bool>,
    pub stop_on_exit: Option<bool>,
    pub max_concurrent_downloads: Option<usize>,
    pub skills_central_dir: Option<Option<String>>,
    pub aria2_enabled: Option<bool>,
    pub aria2_path: Option<Option<String>>,
    pub aria2_max_connections: Option<u8>,
    pub aria2_max_concurrent: Option<usize>,
    pub aria2_speed_limit: Option<Option<String>>,
}

impl RuntimeConfig {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        toml::from_str::<Self>(&raw).unwrap_or_default().normalized()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded = toml::to_string_pretty(&self.clone().normalized())
            .map_err(|e| crate::error::CoreError::Serde(e.to_string()))?;
        crate::paths::write_owner_only_file(path, encoded.as_bytes())
    }

    pub fn merge_patch(&mut self, patch: RuntimeConfigPatch) {
        if let Some(v) = patch.ollama_path {
            self.ollama_path = normalize_optional(v);
        }
        if let Some(v) = patch.host_url {
            let trimmed = v.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                self.host_url = trimmed.to_string();
            }
        }
        if let Some(v) = patch.keep_alive {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                self.keep_alive = trimmed.to_string();
            }
        }
        if let Some(v) = patch.models_dir {
            self.models_dir = normalize_optional(v);
        }
        if let Some(v) = patch.http_proxy {
            self.http_proxy = normalize_optional(v);
        }
        if let Some(v) = patch.hf_mirror_url {
            self.hf_mirror_url = normalize_optional(v);
        }
        if let Some(v) = patch.auto_start {
            self.auto_start = v;
        }
        if let Some(v) = patch.stop_on_exit {
            self.stop_on_exit = v;
        }
        if let Some(v) = patch.max_concurrent_downloads {
            self.max_concurrent_downloads = v.clamp(1, 2);
        }
        if let Some(v) = patch.skills_central_dir {
            self.skills_central_dir = normalize_optional(v);
        }
        if let Some(v) = patch.aria2_enabled {
            self.aria2_enabled = v;
        }
        if let Some(v) = patch.aria2_path {
            self.aria2_path = normalize_optional(v);
        }
        if let Some(v) = patch.aria2_max_connections {
            self.aria2_max_connections = v.clamp(1, 16);
        }
        if let Some(v) = patch.aria2_max_concurrent {
            self.aria2_max_concurrent = v.clamp(1, 5);
        }
        if let Some(v) = patch.aria2_speed_limit {
            self.aria2_speed_limit = normalize_speed_limit(v);
        }
        *self = self.clone().normalized();
    }

    pub fn normalized(mut self) -> Self {
        let host = self.host_url.trim().trim_end_matches('/');
        self.host_url = if host.is_empty() {
            DEFAULT_OLLAMA_HOST.to_string()
        } else if host.starts_with("http://") || host.starts_with("https://") {
            host.to_string()
        } else {
            format!("http://{host}")
        };
        let ka = self.keep_alive.trim();
        self.keep_alive = if ka.is_empty() {
            DEFAULT_KEEP_ALIVE.to_string()
        } else {
            ka.to_string()
        };
        self.ollama_path = normalize_optional(self.ollama_path);
        self.models_dir = normalize_optional(self.models_dir);
        self.http_proxy = normalize_optional(self.http_proxy);
        self.hf_mirror_url = normalize_optional(self.hf_mirror_url);
        self.skills_central_dir = normalize_optional(self.skills_central_dir);
        self.max_concurrent_downloads = self.max_concurrent_downloads.clamp(1, 2);
        self.aria2_path = normalize_optional(self.aria2_path);
        self.aria2_max_connections = self.aria2_max_connections.clamp(1, 16);
        self.aria2_max_concurrent = self.aria2_max_concurrent.clamp(1, 5);
        self.aria2_speed_limit = normalize_speed_limit(self.aria2_speed_limit);
        self
    }

    pub fn resolved_skills_central_dir(&self, paths: &crate::paths::AppPaths) -> std::path::PathBuf {
        self.skills_central_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| paths.default_skills_central_dir())
    }

    pub fn ollama_host_env_value(&self) -> String {
        self.host_url
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_string()
    }

    pub fn resolved_models_dir(&self) -> std::path::PathBuf {
        self.models_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(crate::paths::AppPaths::default_ollama_models_dir)
    }

    pub fn resolved_hf_base_url(&self, override_mirror: Option<&str>) -> String {
        let raw = override_mirror
            .or(self.hf_mirror_url.as_deref())
            .unwrap_or(DEFAULT_HF_OFFICIAL)
            .trim()
            .trim_end_matches('/');
        if raw.is_empty() {
            return DEFAULT_HF_OFFICIAL.to_string();
        }
        if raw.starts_with("https://") || raw.starts_with("http://127.0.0.1") || raw.starts_with("http://localhost") {
            raw.to_string()
        } else if !raw.contains("://") {
            format!("https://{raw}")
        } else {
            DEFAULT_HF_OFFICIAL.to_string()
        }
    }
}

fn normalize_optional(v: Option<String>) -> Option<String> {
    v.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn normalize_speed_limit(v: Option<String>) -> Option<String> {
    v.and_then(|s| {
        let t = s.trim();
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_alphanumeric()) {
            None
        } else {
            Some(t.to_string())
        }
    })
}
