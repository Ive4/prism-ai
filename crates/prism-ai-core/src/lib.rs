// SPDX-License-Identifier: MIT

pub mod agents;
pub mod aria2;
pub mod backend;
pub mod config;
pub mod db;
pub mod diff;
pub mod error;
pub mod gguf;
pub mod hardware;
pub mod mcp;
pub mod model_hub;
pub mod models;
pub mod openbot;
pub mod paths;
pub mod redact;
pub mod registry;
pub mod runtime;
pub mod secrets;
pub mod skills;
pub mod skills_registry;
pub mod state;
pub mod sync_contract;
pub mod types;

pub use agents::AgentsManager;
pub use aria2::{
    Aria2AddOptions, Aria2AttachRequest, Aria2Ownership, Aria2ProxyMode, Aria2RpcClient,
    Aria2Status, Aria2TaskStatus,
};
pub use backend::{LocalLLMBackend, ProgressSender};
pub use config::{
    RuntimeConfig, RuntimeConfigPatch, DEFAULT_HF_MIRROR_CN, DEFAULT_HF_OFFICIAL,
    DEFAULT_KEEP_ALIVE, DEFAULT_OLLAMA_HOST,
};
pub use error::{CoreError, Result};
pub use hardware::{
    check_disk_space, evaluate_memory_fit, probe_available_disk, probe_hardware,
    required_disk_bytes, HardwareInfo, MemoryFitAssessment, MemoryFitLevel,
};
pub use mcp::McpManager;
pub use model_hub::ModelHubManager;
pub use paths::{
    cleanup_orphan_part_files, harden_dir_permissions_0700, harden_file_permissions_0600,
    write_owner_only_file, AppPaths,
};
pub use redact::{
    contains_blacklisted_cred_ref, contains_private_key, redact_sensitive, scan_and_redact_dlp,
    scan_outbound_sync_dlp, scan_prompt_injection, strip_url_query_if_signed, url_has_signed_query,
    DlpScanResult, OutboundDlpResult,
};
pub use registry::DownloadManager;
pub use runtime::OllamaBackend;
pub use secrets::{InMemorySecretStore, SecretStore, SystemSecretStore};
pub use skills::SkillsManager;
pub use state::{AgentConfigEntry, CustomAgentEntry, DeployMode, LibraryState, SharedStateLock};
pub use types::*;
