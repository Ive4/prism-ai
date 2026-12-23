// SPDX-License-Identifier: MIT

use crate::hardware::MemoryFitAssessment;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: &str = "1.0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemHello {
    pub protocol_version: String,
    pub core_version: String,
    pub pid: u32,
    pub os: String,
    pub arch: String,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeOwnership {
    NotInstalled,
    Stopped,
    Starting,
    Managed,
    Attached,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeStatus {
    pub cli_path: Option<String>,
    pub host_url: String,
    pub ownership: RuntimeOwnership,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub has_desktop_conflict: bool,
    pub systemd_managed: bool,
    pub lm_studio_detected: bool,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendCapabilities {
    pub managed_lifecycle: bool,
    pub pull_native: bool,
    pub unload: bool,
    pub quick_test: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelSource {
    Ollama,
    Huggingface,
    Modelscope,
    Local,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledModel {
    pub id: String,
    pub name: String,
    pub source: ModelSource,
    pub size_bytes: u64,
    pub parameter_size: Option<String>,
    pub quantization: Option<String>,
    pub family: Option<String>,
    pub context_length: Option<u64>,
    pub capabilities: Vec<String>,
    pub modified_at: Option<String>,
    #[serde(default)]
    pub offline_read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunningModelState {
    pub name: String,
    pub size_bytes: u64,
    pub size_vram_bytes: u64,
    pub context_length: Option<u64>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelShowInfo {
    pub name: String,
    pub family: Option<String>,
    pub parameter_size: Option<String>,
    pub quantization: Option<String>,
    pub context_length: Option<u64>,
    pub capabilities: Vec<String>,
    pub system_prompt: Option<String>,
    pub modelfile: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModelSortOrder {
    #[default]
    Popular,
    Newest,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModelSearchPage {
    pub items: Vec<RemoteModelCandidate>,
    pub total_count: u64,
    pub page: u32,
    pub page_size: u32,
    pub has_more: bool,
    pub is_fallback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DownloadFileSpec {
    pub path: String,
    pub download_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_url: Option<String>,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default)]
    pub is_companion: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuantizationVariant {
    pub quant_label: String,
    pub pull_ref: String,
    pub download_urls: Vec<String>,
    pub size_bytes: u64,
    pub is_sharded: bool,
    pub shard_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<String>,
    #[serde(default)]
    pub files: Vec<DownloadFileSpec>,
    #[serde(default)]
    pub companion_files: Vec<DownloadFileSpec>,
    pub memory_fit: MemoryFitAssessment,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteModelCandidate {
    pub source: ModelSource,
    pub repo_id: String,
    pub title: String,
    pub author: String,
    pub summary: String,
    pub downloads: u64,
    pub updated_at: Option<String>,
    pub tags: Vec<String>,
    pub variants: Vec<QuantizationVariant>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DownloadMode {
    OllamaNative,
    MirrorDirectImport,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DownloadJobState {
    Queued,
    Pulling,
    Verifying,
    Importing,
    Paused,
    Completed,
    Cancelled,
    Failed,
}

impl DownloadJobState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            DownloadJobState::Completed | DownloadJobState::Cancelled | DownloadJobState::Failed
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModelDownloadJob {
    pub id: String,
    pub pull_ref: String,
    pub source: ModelSource,
    pub mode: DownloadMode,
    pub state: DownloadJobState,
    pub status_text: Option<String>,
    pub completed_bytes: u64,
    pub total_bytes: u64,
    pub bytes_per_sec: f64,
    pub eta_seconds: Option<u64>,
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aria2_gid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitfield: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_pieces: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_file_index: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullRequest {
    pub pull_ref: String,
    #[serde(default = "default_ollama_source")]
    pub source: ModelSource,
    #[serde(default)]
    pub mode: Option<DownloadMode>,
    #[serde(default)]
    pub estimated_bytes: Option<u64>,
    #[serde(default)]
    pub download_urls: Vec<String>,
    #[serde(default)]
    pub files: Vec<DownloadFileSpec>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub mirror_url: Option<String>,
    #[serde(default)]
    pub local_tag: Option<String>,
}

fn default_ollama_source() -> ModelSource {
    ModelSource::Ollama
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickTestRequest {
    pub model_name: String,
    #[serde(default)]
    pub system_prompt: Option<String>,
    pub prompt: String,
    #[serde(default)]
    pub prompt_preset: Option<String>,
    #[serde(default = "default_num_ctx")]
    pub num_ctx: u32,
    #[serde(default)]
    pub thinking_enabled: bool,
    #[serde(default)]
    pub unload_after: bool,
}

fn default_num_ctx() -> u32 {
    4096
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenchmarkResult {
    pub model_name: String,
    pub prompt_preset: Option<String>,
    pub num_ctx: u32,
    pub thinking_enabled: bool,
    pub output_preview: String,
    pub ttft_ms: f64,
    pub decode_tokens_per_sec: f64,
    pub total_ms: f64,
    pub prompt_tokens: u64,
    pub output_tokens: u64,
    pub load_duration_ms: f64,
    pub was_cold_load: bool,
    pub vram_after_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuickTestStreamEvent {
    Loading { model_name: String },
    Delta { text: String },
    Done { result: BenchmarkResult },
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogSource {
    Core,
    Ollama,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogLine {
    pub timestamp: String,
    pub source: LogSource,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum DaemonEvent {
    RuntimeStatus(RuntimeStatus),
    RunningModels(Vec<RunningModelState>),
    InstalledModelsChanged,
    DownloadJob(ModelDownloadJob),
    LogLine(LogLine),
    Warning {
        message: String,
    },
    #[serde(rename = "hub.scan_progress")]
    HubScanProgress {
        scanned_roots: usize,
        total_roots: usize,
        current_tool: String,
        discovered_count: usize,
    },
    #[serde(rename = "hub.scan_completed")]
    HubScanCompleted {
        managed_count: usize,
        unmanaged_count: usize,
        duplicate_groups: usize,
        partial_count: usize,
        elapsed_ms: u64,
    },
    #[serde(rename = "hub.share_changed")]
    HubShareChanged {
        asset_id: String,
        tool_id: String,
        shared: bool,
        link_kind: Option<String>,
    },
    #[serde(rename = "hub.dedupe_progress")]
    HubDedupeProgress {
        plan_id: String,
        completed: usize,
        total: usize,
        freed_bytes: u64,
    },
    #[serde(rename = "hub.migrate_progress")]
    HubMigrateProgress {
        phase: String,
        completed_bytes: u64,
        total_bytes: u64,
        current_file: Option<String>,
    },
    #[serde(rename = "hub.volume_offline")]
    HubVolumeOffline {
        root_path: String,
        affected_assets: usize,
    },
    #[serde(rename = "memory.staging_updated")]
    MemoryStagingUpdated {
        pending_count: usize,
    },
    #[serde(rename = "memory.conflict_detected")]
    MemoryConflictDetected {
        conflict_count: usize,
        base_id: String,
    },
    #[serde(rename = "memory.core_budget_changed")]
    MemoryCoreBudgetChanged {
        used_bytes: usize,
        budget_bytes: usize,
    },
    #[serde(rename = "memory.sync_batch_applied")]
    MemorySyncBatchApplied {
        batch_id: String,
        from_peer: String,
        item_count: usize,
    },
    #[serde(rename = "memory.sync_batch_rolled_back")]
    MemorySyncBatchRolledBack {
        batch_id: String,
    },
    #[serde(rename = "memory.dlp_blocked")]
    MemoryDlpBlocked {
        category: String,
        source: String,
    },
    #[serde(rename = "sessions.scan_progress")]
    SessionsScanProgress {
        tool_id: String,
        scanned_files: usize,
        total_files: usize,
        indexed_sessions: usize,
    },
    #[serde(rename = "sessions.scan_completed")]
    SessionsScanCompleted {
        scanned_tools: usize,
        total_sessions: usize,
        elapsed_ms: u64,
    },
    #[serde(rename = "sessions.scan_warning")]
    SessionsScanWarning {
        tool_id: String,
        message: String,
    },
    #[serde(rename = "sync.network_changed")]
    SyncNetworkChanged {
        fingerprint_id: Option<String>,
        label: Option<String>,
        trusted: bool,
        status: String,
    },
    #[serde(rename = "sync.peer_presence")]
    SyncPeerPresence {
        peer_id: String,
        name: String,
        online: bool,
        effective_memory: String,
        effective_sessions: String,
    },
    #[serde(rename = "sync.pairing_state")]
    SyncPairingState {
        session_id: String,
        phase: String,
        peer_name: Option<String>,
        sas_code: Option<String>,
        sas_words: Vec<String>,
        expires_at: Option<String>,
        cooldown_until: Option<String>,
        error: Option<String>,
    },
    #[serde(rename = "sync.progress")]
    SyncProgress {
        peer_id: String,
        peer_name: String,
        domain: String,
        completed: usize,
        total: usize,
        bytes_transferred: u64,
    },
    #[serde(rename = "sync.batch_completed")]
    SyncBatchCompleted {
        peer_id: String,
        peer_name: String,
        domain: String,
        batch_id: Option<String>,
        applied: usize,
        staged: usize,
        conflicts: usize,
        sanitized_count: usize,
        blocked_count: usize,
        skipped_local_only: usize,
        rollbackable: bool,
    },
    #[serde(rename = "sync.outbound_sanitized")]
    SyncOutboundSanitized {
        peer_id: String,
        domain: String,
        action: String,
        rule_categories: Vec<String>,
        count: usize,
    },
    #[serde(rename = "sync.inbound_staged")]
    SyncInboundStaged {
        peer_id: String,
        peer_name: String,
        domain: String,
        count: usize,
    },
    #[serde(rename = "sync.peer_revoked")]
    SyncPeerRevoked {
        peer_id: String,
        peer_name: String,
        initiated_by: String,
        reason: String,
    },
}
