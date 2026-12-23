// SPDX-License-Identifier: MIT

use crate::memory::MemoryManager;
use chrono::Utc;
use prism_ai_core::diff::unified_diff;
use prism_ai_core::mcp::{McpManager, McpTransport, SyncMcpRequest, UpsertMcpServerRequest};
use prism_ai_core::paths::temp_sibling_path;
use prism_ai_core::redact::scan_and_redact_dlp;
use prism_ai_core::state::SharedStateLock;
use prism_ai_core::{AppPaths, CoreError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const NEW_BEGIN_MARKER: &str = "<!-- prism-ai:memory:begin -->";
pub const NEW_END_MARKER: &str = "<!-- prism-ai:memory:end -->";
pub const LEGACY_BEGIN_MARKER: &str = "<!-- prismkit:memory:begin -->";
pub const LEGACY_END_MARKER: &str = "<!-- prismkit:memory:end -->";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleBridgeTarget {
    pub id: String,
    pub label: String,
    pub path: String,
    pub exists: bool,
    pub has_new_markers: bool,
    pub has_legacy_markers: bool,
    pub needs_migration: bool,
    pub status: String, // "synced" | "outdated" | "missing_block" | "legacy_migration" | "file_absent"
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RulePreviewRequest {
    #[serde(default)]
    pub target_paths: Vec<String>,
    #[serde(default)]
    pub include_why: bool,
    #[serde(default = "default_max_pinned")]
    pub max_pinned_tier1: usize,
}

fn default_max_pinned() -> usize {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleTargetDiff {
    pub path: String,
    pub has_changes: bool,
    pub needs_migration: bool,
    pub diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RulePreviewResponse {
    pub diffs: Vec<RuleTargetDiff>,
    pub confirm_token: String,
    pub include_why: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuleApplyRequest {
    pub target_paths: Vec<String>,
    pub confirm_token: String,
    #[serde(default)]
    pub include_why: bool,
    #[serde(default = "default_max_pinned")]
    pub max_pinned_tier1: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleApplyResponse {
    pub written_paths: Vec<String>,
    pub backup_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryMcpTargetStatus {
    pub agent_id: String,
    pub name: String,
    pub config_path: String,
    pub installed: bool,
    pub readonly: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InstallMemoryMcpRequest {
    pub agent_id: String,
    #[serde(default)]
    pub remove: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryMcpSnippets {
    pub command: String,
    pub args: Vec<String>,
    pub json_snippet: String,
    pub toml_snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WikiBridgeStatus {
    pub detected: bool,
    pub root_path: Option<String>,
    pub protected_rules: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WikiAppendRequest {
    pub wiki_root: String,
    pub rel_path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WikiIndexSummary {
    pub root_path: String,
    pub read_files: Vec<String>,
    pub byte_total: usize,
}

#[derive(Clone)]
pub struct MemoryBridgeManager {
    paths: AppPaths,
    memory: MemoryManager,
    state_lock: SharedStateLock,
}

impl MemoryBridgeManager {
    pub fn new(paths: AppPaths, memory: MemoryManager, state_lock: SharedStateLock) -> Self {
        Self {
            paths,
            memory,
            state_lock,
        }
    }

    fn default_rule_target_specs(&self) -> Vec<(String, String, PathBuf)> {
        let mut specs = vec![
            (
                "claude".to_string(),
                "Claude Code".to_string(),
                self.paths.home_dir.join(".claude/CLAUDE.md"),
            ),
            (
                "codex".to_string(),
                "Codex CLI".to_string(),
                self.paths.home_dir.join(".codex/AGENTS.md"),
            ),
            (
                "antigravity".to_string(),
                "Antigravity / Gemini".to_string(),
                self.paths.home_dir.join(".gemini/config/GEMINI.md"),
            ),
        ];
        let state = self.state_lock.read(&self.paths.library_state_file);
        for proj in state.projects {
            let p = PathBuf::from(&proj.path).join("AGENTS.md");
            specs.push((format!("project:{}", proj.id), proj.name, p));
        }
        specs
    }

    pub fn list_rule_targets_sync(&self, include_why: bool) -> Result<Vec<RuleBridgeTarget>> {
        let rendered = self.render_managed_block(include_why, 5)?;
        let mut out = Vec::new();
        for (id, label, path) in self.default_rule_target_specs() {
            let exists = path.is_file();
            let text = if exists {
                fs::read_to_string(&path).unwrap_or_default()
            } else {
                String::new()
            };
            let has_new = text.contains(NEW_BEGIN_MARKER) && text.contains(NEW_END_MARKER);
            let has_legacy = text.contains(LEGACY_BEGIN_MARKER) && text.contains(LEGACY_END_MARKER);
            let merged = merge_managed_block(&text, &rendered);
            let status = if !exists {
                "file_absent"
            } else if has_legacy {
                "legacy_migration"
            } else if !has_new {
                "missing_block"
            } else if merged != text {
                "outdated"
            } else {
                "synced"
            };
            out.push(RuleBridgeTarget {
                id,
                label,
                path: path.to_string_lossy().into_owned(),
                exists,
                has_new_markers: has_new,
                has_legacy_markers: has_legacy,
                needs_migration: has_legacy,
                status: status.to_string(),
            });
        }
        Ok(out)
    }

    pub fn render_managed_block(&self, include_why: bool, max_pinned_tier1: usize) -> Result<String> {
        let body = self
            .memory
            .render_core_blocks_markdown(include_why, max_pinned_tier1)?;
        Ok(format!(
            "{NEW_BEGIN_MARKER}\n{}\n{NEW_END_MARKER}",
            body.trim()
        ))
    }

    pub fn preview_rule_targets_sync(&self, req: RulePreviewRequest) -> Result<RulePreviewResponse> {
        let block = self.render_managed_block(req.include_why, req.max_pinned_tier1)?;
        let target_paths: Vec<PathBuf> = if req.target_paths.is_empty() {
            self.default_rule_target_specs()
                .into_iter()
                .map(|(_, _, p)| p)
                .collect()
        } else {
            req.target_paths.iter().map(PathBuf::from).collect()
        };

        let mut hasher = Sha256::new();
        hasher.update(if req.include_why { b"1" } else { b"0" });
        let mut diffs = Vec::new();
        for path in target_paths {
            let old_text = if path.is_file() {
                fs::read_to_string(&path).unwrap_or_default()
            } else {
                String::new()
            };
            let needs_migration =
                old_text.contains(LEGACY_BEGIN_MARKER) && old_text.contains(LEGACY_END_MARKER);
            let new_text = merge_managed_block(&old_text, &block);
            let diff = unified_diff(
                &format!("{} (current)", path.display()),
                &format!("{} (proposed)", path.display()),
                &old_text,
                &new_text,
            );
            hasher.update(path.to_string_lossy().as_bytes());
            hasher.update(new_text.as_bytes());
            diffs.push(RuleTargetDiff {
                path: path.to_string_lossy().into_owned(),
                has_changes: !diff.is_empty(),
                needs_migration,
                diff,
            });
        }
        Ok(RulePreviewResponse {
            diffs,
            confirm_token: hex::encode(hasher.finalize()),
            include_why: req.include_why,
        })
    }

    pub fn apply_rule_targets_sync(&self, req: RuleApplyRequest) -> Result<RuleApplyResponse> {
        let preview = self.preview_rule_targets_sync(RulePreviewRequest {
            target_paths: req.target_paths.clone(),
            include_why: req.include_why,
            max_pinned_tier1: req.max_pinned_tier1,
        })?;
        if preview.confirm_token != req.confirm_token {
            return Err(CoreError::ConfirmTokenRequired(
                "Rule file preview token mismatch; re-run preview before applying.".to_string(),
            ));
        }

        let block = self.render_managed_block(req.include_why, req.max_pinned_tier1)?;
        let _ = fs::create_dir_all(&self.paths.rule_backups_dir);
        let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();

        let mut written_paths = Vec::new();
        let mut backup_paths = Vec::new();

        for raw in req.target_paths {
            let path = PathBuf::from(&raw);
            let old_text = if path.is_file() {
                fs::read_to_string(&path).unwrap_or_default()
            } else {
                String::new()
            };
            let new_text = merge_managed_block(&old_text, &block);
            if new_text == old_text {
                continue;
            }
            if path.is_file() {
                let fname = path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "rules.md".to_string());
                let bak = self.paths.rule_backups_dir.join(format!("{fname}.bak.{stamp}"));
                fs::copy(&path, &bak)?;
                backup_paths.push(bak.to_string_lossy().into_owned());
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = temp_sibling_path(&path);
            {
                use std::io::Write;
                let mut f = fs::File::create(&tmp)?;
                f.write_all(new_text.as_bytes())?;
                f.sync_all()?;
            }
            fs::rename(&tmp, &path)?;
            written_paths.push(path.to_string_lossy().into_owned());
        }

        Ok(RuleApplyResponse {
            written_paths,
            backup_paths,
        })
    }

    // MARK: - Memory MCP Config Bridge

    pub fn get_mcp_config_status_sync(&self, mcp: &McpManager) -> Vec<MemoryMcpTargetStatus> {
        let servers = mcp.list_servers_sync().unwrap_or_default();
        let assigned = servers
            .iter()
            .find(|s| s.id == "prism-ai-memory" || s.name == "prism-ai-memory")
            .map(|s| s.agents.clone())
            .unwrap_or_default();

        let targets = [
            ("claude", "Claude Code", ".claude.json", false),
            ("codex", "Codex CLI", ".codex/config.toml", false),
            ("antigravity", "Antigravity", ".gemini/config/mcp_config.json", false),
            ("opencode", "OpenCode", ".config/opencode/opencode.json", false),
            ("cursor", "Cursor", ".cursor/mcp.json", false),
            ("openbot", "OpenBot", "OpenBot (read-only)", true),
        ];
        targets
            .into_iter()
            .map(|(id, name, rel, readonly)| MemoryMcpTargetStatus {
                agent_id: id.to_string(),
                name: name.to_string(),
                config_path: if readonly {
                    rel.to_string()
                } else {
                    self.paths.home_dir.join(rel).to_string_lossy().into_owned()
                },
                installed: assigned.iter().any(|a| a == id),
                readonly,
            })
            .collect()
    }

    pub fn install_mcp_config_sync(
        &self,
        req: InstallMemoryMcpRequest,
        mcp: &McpManager,
    ) -> Result<()> {
        if req.agent_id == "openbot" {
            return Err(CoreError::OpenBotReadOnly(
                "OpenBot is managed read-only; copy the JSON snippet instead of modifying openbot.db."
                    .to_string(),
            ));
        }
        let exe = resolve_prism_ai_cli_exe();
        let servers = mcp.list_servers_sync()?;
        let existing = servers
            .iter()
            .find(|s| s.id == "prism-ai-memory" || s.name == "prism-ai-memory");

        let mut agents = existing.map(|s| s.agents.clone()).unwrap_or_default();
        if req.remove {
            agents.retain(|a| a != &req.agent_id);
        } else if !agents.iter().any(|a| a == &req.agent_id) {
            agents.push(req.agent_id.clone());
        }

        if let Some(ex) = existing {
            mcp.update_server_sync(
                &ex.id,
                prism_ai_core::mcp::PatchMcpServerRequest {
                    agents: Some(agents),
                    ..Default::default()
                },
            )?;
        } else if !req.remove {
            mcp.create_server_sync(UpsertMcpServerRequest {
                id: Some("prism-ai-memory".to_string()),
                name: "prism-ai-memory".to_string(),
                transport: McpTransport::Stdio,
                enabled: true,
                local_only: true,
                command: Some(exe),
                args: vec!["mcp-memory".to_string(), "--stdio".to_string()],
                working_directory: None,
                url: None,
                env: Default::default(),
                headers: Default::default(),
                agents,
                startup_timeout_secs: 10,
                call_timeout_secs: 30,
            })?;
        }
        let _ = mcp.sync_apply_sync(SyncMcpRequest {
            agent_ids: vec![req.agent_id],
        })?;
        Ok(())
    }

    pub fn mcp_snippets() -> MemoryMcpSnippets {
        let exe = resolve_prism_ai_cli_exe();
        let json_snippet = serde_json::json!({
            "mcpServers": {
                "prism-ai-memory": {
                    "command": exe,
                    "args": ["mcp-memory", "--stdio"]
                }
            }
        });
        let toml_snippet = format!(
            "[mcp_servers.prism-ai-memory]\ncommand = \"{}\"\nargs = [\"mcp-memory\", \"--stdio\"]\n",
            exe.replace('\\', "\\\\")
        );
        MemoryMcpSnippets {
            command: exe,
            args: vec!["mcp-memory".to_string(), "--stdio".to_string()],
            json_snippet: serde_json::to_string_pretty(&json_snippet).unwrap_or_default(),
            toml_snippet,
        }
    }

    // MARK: - Phase 4 Karpathy LLM Wiki Guard

    pub fn wiki_status_sync(&self, custom_root: Option<&str>) -> WikiBridgeStatus {
        let candidate = custom_root
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                let p = self.paths.home_dir.join("Documents/Ive4-Vualt");
                if p.is_dir() {
                    Some(p)
                } else {
                    None
                }
            });
        WikiBridgeStatus {
            detected: candidate.as_ref().is_some_and(|p| p.is_dir()),
            root_path: candidate.map(|p| p.to_string_lossy().into_owned()),
            protected_rules: vec![
                "00-Raw/".to_string(),
                "Learning/".to_string(),
                "reviewed: true".to_string(),
            ],
        }
    }

    pub fn validate_wiki_write_guard(wiki_root: &Path, rel_path: &str) -> Result<PathBuf> {
        let rel = Path::new(rel_path);
        if rel.is_absolute() {
            return Err(CoreError::WikiProtected(
                "Absolute wiki target path rejected".to_string(),
            ));
        }
        let mut first_comp = None;
        for c in rel.components() {
            match c {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(CoreError::WikiProtected(
                        "Path traversal rejected by Wiki guard".to_string(),
                    ));
                }
                Component::Normal(s) if first_comp.is_none() => {
                    first_comp = Some(s.to_string_lossy().into_owned());
                }
                _ => {}
            }
        }
        if matches!(first_comp.as_deref(), Some("00-Raw") | Some("Learning")) {
            return Err(CoreError::WikiProtected(format!(
                "Refusing write inside protected Wiki directory: {rel_path}"
            )));
        }
        let full = wiki_root.join(rel);
        if full.is_file() {
            if let Ok(content) = fs::read_to_string(&full) {
                if has_reviewed_true_frontmatter(&content) {
                    return Err(CoreError::WikiProtected(format!(
                        "Refusing overwrite of reviewed: true Wiki note: {rel_path}"
                    )));
                }
            }
        }
        Ok(full)
    }

    pub fn wiki_append_inbox_sync(&self, req: WikiAppendRequest) -> Result<String> {
        let root = PathBuf::from(&req.wiki_root);
        let full = Self::validate_wiki_write_guard(&root, &req.rel_path)?;
        let dlp = scan_and_redact_dlp(&req.content);
        if dlp.blocked_private_key {
            return Err(CoreError::PrivateKeyBlocked(
                "Private key blocked from Wiki append".to_string(),
            ));
        }
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        let existing = if full.is_file() {
            fs::read_to_string(&full).unwrap_or_default()
        } else {
            String::new()
        };
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&dlp.sanitized_text);
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        let tmp = temp_sibling_path(&full);
        fs::write(&tmp, updated.as_bytes())?;
        fs::rename(&tmp, &full)?;
        Ok(full.to_string_lossy().into_owned())
    }

    pub fn wiki_index_readonly_sync(&self, wiki_root: &Path) -> Result<WikiIndexSummary> {
        // Strict low-token reading order: AGENTS.md -> index.md -> 10-Wiki/overview.md -> 20-Memory/{profile,hot,devices}.md
        const ORDER: &[&str] = &[
            "AGENTS.md",
            "index.md",
            "10-Wiki/overview.md",
            "20-Memory/profile.md",
            "20-Memory/hot.md",
            "20-Memory/devices.md",
        ];
        let mut read_files = Vec::new();
        let mut byte_total = 0usize;
        for rel in ORDER {
            let p = wiki_root.join(rel);
            if p.is_file() {
                let len = fs::metadata(&p).map(|m| m.len() as usize).unwrap_or(0);
                read_files.push((*rel).to_string());
                byte_total += len;
            }
        }
        Ok(WikiIndexSummary {
            root_path: wiki_root.to_string_lossy().into_owned(),
            read_files,
            byte_total,
        })
    }
}

/// Replace only the delimited managed block (migrating legacy `prismkit:memory` markers if found),
/// preserving every single byte outside the markers verbatim.
pub fn merge_managed_block(existing: &str, new_block: &str) -> String {
    if let (Some(b), Some(e)) = (existing.find(NEW_BEGIN_MARKER), existing.find(NEW_END_MARKER)) {
        if e >= b {
            let end_pos = e + NEW_END_MARKER.len();
            return format!("{}{new_block}{}", &existing[..b], &existing[end_pos..]);
        }
    }
    if let (Some(b), Some(e)) = (
        existing.find(LEGACY_BEGIN_MARKER),
        existing.find(LEGACY_END_MARKER),
    ) {
        if e >= b {
            let end_pos = e + LEGACY_END_MARKER.len();
            return format!("{}{new_block}{}", &existing[..b], &existing[end_pos..]);
        }
    }
    if existing.is_empty() {
        format!("{new_block}\n")
    } else if existing.ends_with("\n\n") {
        format!("{existing}{new_block}\n")
    } else if existing.ends_with('\n') {
        format!("{existing}\n{new_block}\n")
    } else {
        format!("{existing}\n\n{new_block}\n")
    }
}

fn has_reviewed_true_frontmatter(content: &str) -> bool {
    let Some(rest) = content.strip_prefix("---\n").or_else(|| content.strip_prefix("---\r\n")) else {
        return false;
    };
    let end = rest.find("\n---").or_else(|| rest.find("\r\n---"));
    let Some(end_idx) = end else {
        return false;
    };
    let fm = &rest[..end_idx];
    fm.lines().any(|line| {
        let trimmed = line.trim().to_lowercase();
        trimmed == "reviewed: true" || trimmed == "reviewed:true"
    })
}

/// Resolve the standalone CLI binary (`prism-ai` / `prism-ai.exe`) rather than the desktop GUI executable.
pub fn resolve_prism_ai_cli_exe() -> String {
    let cli_name = if cfg!(target_os = "windows") {
        "prism-ai.exe"
    } else {
        "prism-ai"
    };
    if let Ok(cur) = std::env::current_exe() {
        let fname = cur
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let is_cli = fname == "prism-ai" || fname == "prism-ai.exe";
        if is_cli {
            return cur.to_string_lossy().into_owned();
        }
        if let Some(parent) = cur.parent() {
            let sibling = parent.join(cli_name);
            if sibling.is_file() {
                return sibling.to_string_lossy().into_owned();
            }
        }
    }
    cli_name.to_string()
}

#[cfg(test)]
mod bridge_tests {
    use super::*;

    #[test]
    fn resolve_cli_exe_never_returns_desktop_or_test_binary_name() {
        let resolved = resolve_prism_ai_cli_exe();
        let lower = resolved.to_ascii_lowercase();
        assert!(
            lower.ends_with("prism-ai") || lower.ends_with("prism-ai.exe"),
            "expected CLI binary name, got: {resolved}"
        );
    }
}
