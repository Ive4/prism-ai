// SPDX-License-Identifier: MIT

use clap::{Parser, Subcommand, ValueEnum};
use prism_ai_core::{
    mcp::{SyncMcpRequest},
    skills::{
        AdoptSkillRequest, ConflictResolution, CreateSkillRequest, DeploySkillsRequest,
        PauseSkillRequest, ResolveConflictRequest, SyncSkillsRequest, UndeploySkillsRequest,
    },
    skills_registry::{CheckUpdatesRequest, SwitchVersionRequest, UpdateAllSkillsRequest},
    AppPaths, Aria2RpcClient, DeployMode, DownloadManager, LocalLLMBackend, McpManager,
    ModelSource, OllamaBackend, RuntimeConfig, SharedStateLock, SkillsManager, SystemSecretStore,
};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc, RwLock};

#[derive(Parser)]
#[command(name = "prism-ai", version, about = "Cross-platform local AI control-plane core")]
struct Cli {
    /// Isolated root directory for config/data/cache/run (useful for smoke tests)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Override HOME directory discovery (useful for isolated smoke tests)
    #[arg(long, global = true)]
    home_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run loopback HTTP/SSE sidecar daemon
    Serve {
        #[arg(long)]
        parent_pid: Option<u32>,
        #[arg(long)]
        no_stdin_watchdog: bool,
        #[arg(long)]
        write_lockfile: bool,
    },
    /// Probe Ollama and hardware status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Manage local Ollama models
    Models {
        #[command(subcommand)]
        action: ModelsAction,
    },
    /// Manage central SSOT skills and multi-agent deployment matrix
    Skills {
        #[command(subcommand)]
        action: SkillsAction,
    },
    /// Manage unified MCP registry, discovery, probes, and safe atomic sync
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
    /// Run standalone 6-tool progressive disclosure Memory MCP server over stdio
    McpMemory {
        #[arg(long)]
        stdio: bool,
    },
    /// Manage Tier 0 Core Blocks, Tier 1 bi-temporal Vault, Staging Inbox, and sync batches
    Memory {
        #[command(subcommand)]
        action: MemoryAction,
    },
    /// Manage Opt-In cross-tool read-only sessions and Context Handoffs
    Sessions {
        #[command(subcommand)]
        action: SessionsAction,
    },
    /// Manage zero-trust LAN encrypted sync for memory and sessions
    Sync {
        #[command(subcommand)]
        action: SyncAction,
    },
}

#[derive(Subcommand)]
enum SyncAction {
    /// Show LAN sync status and current network guard state
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List paired peers and effective direction intersections
    Peers {
        #[arg(long)]
        json: bool,
    },
    /// Pairing ceremony commands (host/join/confirm/cancel)
    Pair {
        #[command(subcommand)]
        action: SyncPairAction,
    },
    /// Trigger incremental sync immediately
    SyncNow {
        #[arg(long)]
        peer: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show 30-day zero-plaintext sync & DLP audit log
    Audit {
        #[arg(long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Emergency panic lock: disable sync, kill all live streams, close port & mDNS
    PanicLock {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SyncPairAction {
    Host {
        #[arg(long, hide = true)]
        allow_untrusted_strict_qr: bool,
        #[arg(long)]
        json: bool,
    },
    Join {
        endpoint: String,
        pin: String,
        #[arg(long)]
        qr_secret: Option<String>,
        #[arg(long, hide = true)]
        allow_untrusted_strict_qr: bool,
        #[arg(long)]
        json: bool,
    },
    Confirm {
        session_id: String,
        #[arg(long, default_value = "memory_only")]
        preset: String,
        #[arg(long, hide = true)]
        trust_current_network: bool,
        #[arg(long)]
        json: bool,
    },
    Cancel {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum MemoryAction {
    /// List Tier 0 Core Blocks and 8,192 B budget
    Blocks {
        /// Render active Core Blocks as Markdown (equivalent to memory://core-blocks)
        #[arg(long)]
        markdown: bool,
        /// Include decision rationale (why) when rendering Markdown
        #[arg(long)]
        include_why: bool,
        #[arg(long)]
        json: bool,
    },
    /// List Tier 1 Memory Vault entries
    Vault {
        #[arg(long)]
        as_of: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Add a new Tier 1 memory entry
    Add {
        title: String,
        content: String,
        #[arg(long, default_value = "")]
        why: String,
        #[arg(long, default_value = "fact")]
        kind: String,
        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long)]
        pinned: bool,
        #[arg(long)]
        json: bool,
    },
    /// Search Memory Vault (FTS5 trigram + <3 char LIKE fallback)
    Search {
        #[arg(default_value = "")]
        query: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        scope_key: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        as_of: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        /// Layer 1 compact metadata output (<= 800 tokens)
        #[arg(long)]
        compact: bool,
        #[arg(long)]
        json: bool,
    },
    /// Layer 2 progressive disclosure: evolution chain and 1-hop links around an anchor memory (<= 600 tokens)
    Timeline {
        anchor_id: String,
        #[arg(long, default_value_t = 3)]
        before: usize,
        #[arg(long, default_value_t = 3)]
        after: usize,
        #[arg(long)]
        json: bool,
    },
    /// Layer 3 progressive disclosure: fetch full content and why for up to 5 memory IDs (<= 1,500 tokens)
    Get {
        #[arg(required = true)]
        ids: Vec<String>,
        #[arg(long)]
        include_history: bool,
        /// Disable 1,500-token budget cap
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Propose a candidate memory into Staging Inbox for human review (never writes directly to Vault)
    Propose {
        title: String,
        content: String,
        #[arg(long, default_value = "add")]
        op: String,
        #[arg(long)]
        target_id: Option<String>,
        #[arg(long, default_value = "")]
        why: String,
        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long, default_value = "")]
        scope_key: String,
        #[arg(long, default_value = "fact")]
        kind: String,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// List pending Staging Inbox items
    Inbox {
        #[arg(long)]
        json: bool,
    },
    /// Approve only zero-risk Staging Inbox items
    ApproveSafe {
        #[arg(long)]
        json: bool,
    },
    /// List 30-day sync batches eligible for rollback
    SyncBatches {
        #[arg(long)]
        json: bool,
    },
    /// Rollback a direct-merge sync batch using pre-image snapshot
    Rollback {
        batch_id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SessionsAction {
    /// List all 6 Opt-In session sources (all disabled by default)
    Sources {
        #[arg(long)]
        json: bool,
    },
    /// Enable read-only Opt-In scanning for a tool
    Enable {
        tool_id: String,
        #[arg(long)]
        export_path: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Disable scanning for a tool
    Disable {
        tool_id: String,
        #[arg(long)]
        clear_cache: bool,
        #[arg(long)]
        json: bool,
    },
    /// Incrementally scan Opt-In enabled sources
    Scan {
        #[arg(long)]
        json: bool,
    },
    /// Search indexed sessions (supports @Claude/@Codex/@AGY/@OpenCode/@Cursor/@OpenBot)
    Search {
        #[arg(default_value = "")]
        query: String,
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        days: Option<i64>,
        #[arg(long)]
        limit: Option<usize>,
        /// Compact metadata output (<= 800 tokens)
        #[arg(long)]
        compact: bool,
        #[arg(long)]
        json: bool,
    },
    /// Read a bounded excerpt from an authorized session (<= 1,500 tokens unless --full)
    Excerpt {
        session_id: String,
        #[arg(long, default_value_t = 0)]
        from: i64,
        #[arg(long, default_value_t = 8000)]
        max_chars: usize,
        /// Disable 1,500-token budget cap
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
    },
    /// Generate a deterministic <=1,500 token Context Handoff
    Handoff {
        session_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Drop and rebuild sessions.sqlite derived search cache
    RebuildCache {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ModelsAction {
    /// List installed models (or offline manifests when stopped)
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// List models currently loaded in memory
    Ps {
        #[arg(long)]
        json: bool,
    },
    /// Pull a model from Ollama, Hugging Face, or ModelScope
    Pull {
        reference: String,
        #[arg(long, value_enum, default_value = "ollama")]
        source: SourceArg,
        #[arg(long)]
        mirror: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Unload one or all running models (keep_alive: 0)
    Unload {
        name: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Delete an installed model
    Rm {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// List persisted and active model download jobs
    Jobs {
        #[arg(long)]
        json: bool,
    },
    /// Resume a paused or failed model download job
    Resume {
        job_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Unified Local Model Hub commands (scan, adopt, health, dedupe, share)
    Hub {
        #[command(subcommand)]
        action: HubAction,
    },
}

#[derive(Subcommand)]
enum HubAction {
    /// Scan all local model directories and update central hub cache (read-only)
    Scan {
        #[arg(long)]
        json: bool,
    },
    /// List managed central hub assets
    Assets {
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List unmanaged model discoveries
    Unmanaged {
        #[arg(long)]
        json: bool,
    },
    /// Adopt a model path into the central hub
    Adopt {
        path: String,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        allow_cross_volume_copy: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run storage health audit (duplicates, orphan partials, broken links, offline volumes)
    Health {
        #[arg(long)]
        json: bool,
    },
    /// Generate read-only SHA-256 deduplication preview plan
    DedupePreview {
        #[arg(long)]
        json: bool,
    },
    /// Apply a confirmed deduplication plan
    DedupeApply {
        plan_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Move eligible stale orphan partials to Trash
    CleanupPartials {
        #[arg(long)]
        path: Vec<String>,
        #[arg(long)]
        ignore_quiet_window: bool,
        #[arg(long)]
        json: bool,
    },
    /// Toggle asset sharing state without deleting weight files
    Toggle {
        asset_id: String,
        #[arg(long)]
        disable: bool,
        #[arg(long)]
        json: bool,
    },
    /// Share a managed asset to a compatible runtime tool
    Share {
        asset_id: String,
        tool_id: String,
        #[arg(long)]
        allow_cross_volume_copy: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove a managed tool share without deleting the canonical source
    Unshare {
        asset_id: String,
        tool_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Delete a managed asset (or unlink readonly reference) using confirm token
    Rm {
        asset_id: String,
        #[arg(long)]
        confirm_token: String,
        #[arg(long)]
        unlink_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show Model Hub settings
    Settings {
        #[arg(long)]
        json: bool,
    },
    /// Preview migrating central hub to another folder/SSD
    MigratePreview {
        target_root: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SkillsAction {
    /// List central SSOT skills
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Show Skill x Agent matrix and unmanaged discoveries (read-only)
    Matrix {
        #[arg(long)]
        json: bool,
    },
    /// List drifted, conflicting, or broken deployments
    Conflicts {
        #[arg(long)]
        json: bool,
    },
    /// Adopt an unmanaged skill folder into the central SSOT library
    Adopt {
        source_path: String,
        #[arg(long)]
        slug: Option<String>,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        relink: bool,
        #[arg(long)]
        json: bool,
    },
    /// Deploy one or more skills to target agents
    Deploy {
        #[arg(long, required = true)]
        skill: Vec<String>,
        #[arg(long, required = true)]
        agent: Vec<String>,
        #[arg(long, value_enum)]
        mode: Option<DeployModeArg>,
        #[arg(long)]
        json: bool,
    },
    /// Undeploy PrismAI-managed skills from target agents
    Undeploy {
        #[arg(long, required = true)]
        skill: Vec<String>,
        #[arg(long, required = true)]
        agent: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Repair broken links and refresh drifted copies
    Sync {
        #[arg(long)]
        agent: Option<String>,
        #[arg(long, value_enum)]
        mode: Option<DeployModeArg>,
        #[arg(long)]
        json: bool,
    },
    /// Toggle paused_here / local_only for a skill
    Pause {
        skill_id: String,
        #[arg(long)]
        resume: bool,
        #[arg(long)]
        local_only: Option<bool>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve a skill conflict
    Resolve {
        skill_id: String,
        agent_id: String,
        #[arg(value_enum)]
        resolution: ResolutionArg,
        #[arg(long)]
        json: bool,
    },
    /// Create a new skill in the central SSOT library
    Create {
        slug: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        json: bool,
    },
    /// Discover remote skills from skills.sh rankings or fuzzy search
    Find {
        query: Option<String>,
        #[arg(long, default_value = "all-time")]
        tab: String,
        #[arg(long, default_value_t = 0)]
        page: u32,
        #[arg(long, default_value_t = 30)]
        limit: u32,
        #[arg(long)]
        refresh: bool,
        #[arg(long)]
        json: bool,
    },
    /// Check upstream GitHub commits for installed skills
    CheckUpdates {
        #[arg(long)]
        skill: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Update one skill to a ref/latest or update all upgradable skills
    Update {
        skill_id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long = "ref")]
        target_ref: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Delete a skill from the central SSOT library (with backup) and clean writable deployments
    Rm {
        skill_id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum McpAction {
    /// List unified MCP registry servers
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Scan all configured AI tools (and read-only OpenBot/Magpie) without exposing secrets
    Discovered {
        #[arg(long)]
        json: bool,
    },
    /// Probe an MCP server health and exposed tool list
    Probe {
        server_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Preview redacted diffs across target tool configs
    SyncPreview {
        #[arg(long)]
        agent: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Backup, validate, and atomically write MCP configs
    SyncApply {
        #[arg(long)]
        agent: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// List MCP backup snapshots
    Backups {
        #[arg(long)]
        json: bool,
    },
    /// Rollback a config file from a backup snapshot
    Rollback {
        backup_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Print sanitized OpenBot export snippet and prompt
    OpenbotExport {
        server_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Delete a managed MCP server and optionally remove it from all writable agent configs
    Rm {
        server_id: String,
        #[arg(long)]
        keep_in_agents: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum SourceArg {
    Ollama,
    Huggingface,
    Modelscope,
}

impl From<SourceArg> for ModelSource {
    fn from(value: SourceArg) -> Self {
        match value {
            SourceArg::Ollama => ModelSource::Ollama,
            SourceArg::Huggingface => ModelSource::Huggingface,
            SourceArg::Modelscope => ModelSource::Modelscope,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum DeployModeArg {
    Symlink,
    Copy,
}

impl From<DeployModeArg> for DeployMode {
    fn from(v: DeployModeArg) -> Self {
        match v {
            DeployModeArg::Symlink => DeployMode::Symlink,
            DeployModeArg::Copy => DeployMode::Copy,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum ResolutionArg {
    UseLibrary,
    KeepOwn,
    PromoteToLibrary,
}

impl From<ResolutionArg> for ConflictResolution {
    fn from(v: ResolutionArg) -> Self {
        match v {
            ResolutionArg::UseLibrary => ConflictResolution::UseLibrary,
            ResolutionArg::KeepOwn => ConflictResolution::KeepOwn,
            ResolutionArg::PromoteToLibrary => ConflictResolution::PromoteToLibrary,
        }
    }
}

fn create_context(
    data_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
) -> (
    AppPaths,
    RuntimeConfig,
    OllamaBackend,
    Aria2RpcClient,
    DownloadManager,
    SkillsManager,
    McpManager,
) {
    let paths = AppPaths::discover_with_overrides(data_dir, home_dir);
    let cfg = RuntimeConfig::load(&paths.config_file);
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let (events, _) = broadcast::channel(64);
    let backend = OllamaBackend::new(paths.clone(), cfg_arc.clone(), events.clone());
    let aria2 = Aria2RpcClient::new(paths.clone());
    let downloads = DownloadManager::new(backend.clone(), aria2.clone(), events);
    let state_lock = SharedStateLock::new();
    let skills = SkillsManager::new(paths.clone(), cfg_arc, state_lock.clone());
    let mcp = McpManager::new(paths.clone(), SystemSecretStore::from_env(), state_lock);
    (paths, cfg, backend, aria2, downloads, skills, mcp)
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let exit_code = match run(cli).await {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("error: {}", prism_ai_core::redact_sensitive(&err.to_string()));
            1
        }
    };
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = cli.data_dir.clone();
    let home_dir = cli.home_dir.clone();
    match cli.command {
        Commands::Serve {
            parent_pid,
            no_stdin_watchdog,
            write_lockfile,
        } => {
            prism_ai_daemon::run_server(prism_ai_daemon::ServeOptions {
                parent_pid,
                stdin_watchdog: !no_stdin_watchdog,
                write_lockfile,
                data_dir,
                home_dir,
            })
            .await?;
        }
        Commands::Status { json } => {
            let (_paths, cfg, backend, aria2, _, _, _) = create_context(data_dir, home_dir);
            let status = backend.detect_status().await;
            let aria2_status = aria2.status(&cfg).await;
            let hardware = prism_ai_core::probe_hardware(&cfg.resolved_models_dir());
            if json {
                let payload = serde_json::json!({
                    "runtime": status,
                    "aria2": aria2_status,
                    "hardware": hardware,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("Ollama ownership : {:?}", status.ownership);
                println!("CLI path         : {}", status.cli_path.as_deref().unwrap_or("not found"));
                println!("Host URL         : {}", status.host_url);
                println!("Version          : {}", status.version.as_deref().unwrap_or("-"));
                println!("Desktop conflict : {}", status.has_desktop_conflict);
                println!("LM Studio        : {}", status.lm_studio_detected);
                println!(
                    "aria2 status     : {:?} ({})",
                    aria2_status.ownership,
                    aria2_status.version.as_deref().unwrap_or("-")
                );
                println!("Memory           : {}", hardware.memory_label);
            }
        }
        Commands::Models { action } => match action {
            ModelsAction::Ls { json } => {
                let (_paths, cfg, backend, _, _, _, _) = create_context(data_dir.clone(), home_dir.clone());
                let (models, offline) = match backend.list_installed().await {
                    Ok(m) => (m, false),
                    Err(_) => (backend.scan_offline_manifests(&cfg.resolved_models_dir()), true),
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "models": models,
                            "offline_read_only": offline,
                        }))?
                    );
                } else if models.is_empty() {
                    println!("No models found.");
                } else {
                    for m in models {
                        let gb = m.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                        let flag = if offline { " [offline]" } else { "" };
                        println!("{:<36} {:>6.2} GB{}", m.name, gb, flag);
                    }
                }
            }
            ModelsAction::Ps { json } => {
                let (_paths, _cfg, backend, _, _, _, _) = create_context(data_dir.clone(), home_dir.clone());
                let models = backend.list_running().await.unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "models": models }))?);
                } else if models.is_empty() {
                    println!("No models currently loaded.");
                } else {
                    for m in models {
                        let gb = m.size_vram_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                        println!("{:<36} VRAM {:>6.2} GB  expires {}", m.name, gb, m.expires_at.as_deref().unwrap_or("-"));
                    }
                }
            }
            ModelsAction::Pull {
                reference,
                source,
                mirror: _mirror,
                json,
            } => {
                let (_paths, _cfg, backend, _, _, _, _) = create_context(data_dir.clone(), home_dir.clone());
                let _src: ModelSource = source.into();
                let (tx, mut rx) = mpsc::channel::<(u64, u64, Option<String>)>(64);
                let printer = tokio::spawn(async move {
                    while let Some((done, total, status)) = rx.recv().await {
                        if !json {
                            let st = status.as_deref().unwrap_or("pulling");
                            if total > 0 {
                                let pct = (done as f64 / total as f64) * 100.0;
                                eprint!("\r{st}: {pct:5.1}% ({done}/{total})   ");
                            } else {
                                eprint!("\r{st}   ");
                            }
                        }
                    }
                });
                prism_ai_core::registry::pull_ollama_native(&backend, &reference, tx).await?;
                let _ = printer.await;
                if json {
                    println!("{}", serde_json::json!({ "ok": true, "pull_ref": reference }));
                } else {
                    eprintln!();
                    println!("Pulled {reference}");
                }
            }
            ModelsAction::Unload { name, all, json } => {
                let (_paths, _cfg, backend, _, _, _, _) = create_context(data_dir.clone(), home_dir.clone());
                let count = if all {
                    backend.unload_all_models().await?
                } else if let Some(target) = name {
                    backend.unload_model(&target).await?;
                    1
                } else {
                    return Err("Specify a model name or --all".into());
                };
                if json {
                    println!("{}", serde_json::json!({ "ok": true, "unloaded_count": count }));
                } else {
                    println!("Unloaded {count} model(s).");
                }
            }
            ModelsAction::Rm { name, json } => {
                let (_paths, _cfg, backend, _, _, _, _) = create_context(data_dir.clone(), home_dir.clone());
                backend.delete_model(&name).await?;
                if json {
                    println!("{}", serde_json::json!({ "ok": true, "deleted": name }));
                } else {
                    println!("Deleted {name}");
                }
            }
            ModelsAction::Jobs { json } => {
                let (_paths, _cfg, _backend, _aria2, downloads, _, _) = create_context(data_dir.clone(), home_dir.clone());
                let jobs = downloads.list_jobs().await;
                if json {
                    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "jobs": jobs }))?);
                } else if jobs.is_empty() {
                    println!("No download jobs.");
                } else {
                    for j in jobs {
                        println!(
                            "{}  {:?}  {}  {}/{}",
                            j.id, j.state, j.pull_ref, j.completed_bytes, j.total_bytes
                        );
                    }
                }
            }
            ModelsAction::Resume { job_id, json } => {
                let (_paths, _cfg, _backend, _aria2, downloads, _, _) = create_context(data_dir.clone(), home_dir.clone());
                let job = downloads.resume_job(&job_id).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&job)?);
                } else {
                    println!("Resumed {} ({})", job.id, job.pull_ref);
                }
            }
            ModelsAction::Hub { action } => {
                let (paths, _cfg, backend, _aria2, downloads, _, _) = create_context(data_dir.clone(), home_dir.clone());
                let hub = prism_ai_core::ModelHubManager::new_standalone(paths);
                let _ = backend;
                match action {
                    HubAction::Scan { json } => {
                        let jobs = downloads.list_jobs().await;
                        let summary = hub.scan_sync(&jobs)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&summary)?);
                        } else {
                            println!(
                                "Managed={} Unmanaged={} Duplicates={} Partials={} Offline={} ({}ms)",
                                summary.managed_count,
                                summary.unmanaged_count,
                                summary.duplicate_groups,
                                summary.partial_count,
                                summary.offline_volume_count,
                                summary.elapsed_ms
                            );
                        }
                    }
                    HubAction::Assets { category, source, json } => {
                        let assets = hub.list_assets_sync(category.as_deref(), source.as_deref(), None, None)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "assets": assets }))?);
                        } else {
                            for a in assets {
                                println!("{:<20} {:<10} {:>10}  {}", a.id, a.origin_tool, a.logical_size_bytes, a.display_name);
                            }
                        }
                    }
                    HubAction::Unmanaged { json } => {
                        let jobs = downloads.list_jobs().await;
                        let items = hub.list_unmanaged_sync(&jobs)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "items": items }))?);
                        } else {
                            for a in items {
                                println!("{:<14} {:>10}  {} ({})", a.origin_tool, a.logical_size_bytes, a.display_name, a.canonical_path);
                            }
                        }
                    }
                    HubAction::Adopt { path, mode, allow_cross_volume_copy, json } => {
                        let res = hub.adopt_sync(prism_ai_core::model_hub::AdoptRequest {
                            path: Some(path),
                            mode,
                            allow_cross_volume_copy,
                            ..Default::default()
                        })?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res)?);
                        } else {
                            println!("Adopted={} Skipped={} Errors={}", res.adopted.len(), res.skipped.len(), res.errors.len());
                        }
                    }
                    HubAction::Health { json } => {
                        let jobs = downloads.list_jobs().await;
                        let health = hub.health_sync(&jobs)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&health)?);
                        } else {
                            println!(
                                "Duplicates={} (reclaimable={} B) Partials={} ({} B) Broken={} Offline={}",
                                health.duplicate_groups.len(),
                                health.total_reclaimable_bytes,
                                health.partial_artifacts.len(),
                                health.total_partial_bytes,
                                health.broken_links.len(),
                                health.offline_volumes.len()
                            );
                        }
                    }
                    HubAction::DedupePreview { json } => {
                        let jobs = downloads.list_jobs().await;
                        let preview = hub.dedupe_preview_sync(&jobs)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&preview)?);
                        } else {
                            println!("Plan={} Groups={} Reclaimable={} B", preview.plan_id, preview.groups.len(), preview.total_reclaimable_bytes);
                        }
                    }
                    HubAction::DedupeApply { plan_id, json } => {
                        let res = hub.dedupe_apply_sync(&plan_id)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res)?);
                        } else {
                            println!("Replaced={} Skipped={} Freed={} B", res.replaced_count, res.skipped_count, res.freed_bytes);
                        }
                    }
                    HubAction::CleanupPartials { path, ignore_quiet_window, json } => {
                        let jobs = downloads.list_jobs().await;
                        let res = hub.cleanup_partials_sync(
                            prism_ai_core::model_hub::CleanupPartialsRequest {
                                paths: path,
                                ignore_quiet_window,
                            },
                            &jobs,
                        )?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res)?);
                        } else {
                            println!("Trashed={} Freed={} B Skipped={}", res.trashed_paths.len(), res.freed_bytes, res.skipped.len());
                        }
                    }
                    HubAction::Toggle { asset_id, disable, json } => {
                        let asset = hub.toggle_asset_sync(&asset_id, !disable)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&asset)?);
                        } else {
                            println!("{} enabled={}", asset.display_name, asset.enabled);
                        }
                    }
                    HubAction::Share { asset_id, tool_id, allow_cross_volume_copy, json } => {
                        let entry = hub.share_asset(
                            &asset_id,
                            prism_ai_core::model_hub::ShareRequest {
                                tool_id,
                                allow_cross_volume_copy,
                            },
                        ).await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&entry)?);
                        } else {
                            println!("Shared to {} ({})", entry.tool_name, entry.link_kind.unwrap_or_default());
                        }
                    }
                    HubAction::Unshare { asset_id, tool_id, json } => {
                        hub.unshare_asset(&asset_id, &tool_id).await?;
                        if json {
                            println!("{}", serde_json::json!({ "ok": true }));
                        } else {
                            println!("Unshared {asset_id} from {tool_id}");
                        }
                    }
                    HubAction::Rm { asset_id, confirm_token, unlink_only, json } => {
                        let jobs = downloads.list_jobs().await;
                        let res = hub.delete_asset(
                            &asset_id,
                            prism_ai_core::model_hub::DeleteAssetRequest {
                                confirm_token,
                                unlink_only,
                            },
                            &jobs,
                            &[],
                        ).await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res)?);
                        } else {
                            println!("Deleted={} method={} freed={} B", res.deleted, res.method, res.honest_freed_bytes);
                        }
                    }
                    HubAction::Settings { json } => {
                        let settings = hub.get_settings_sync();
                        if json {
                            println!("{}", serde_json::to_string_pretty(&settings)?);
                        } else {
                            println!("Hub root: {}", settings.hub_root_dir);
                        }
                    }
                    HubAction::MigratePreview { target_root, json } => {
                        let plan = hub.migrate_preview_sync(&target_root)?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&plan)?);
                        } else {
                            println!("{} -> {} ({} B, cross_volume={}, ok={})", plan.source_root, plan.target_root, plan.total_bytes, plan.is_cross_volume, plan.sufficient_space);
                        }
                    }
                }
            }
        },
        Commands::Skills { action } => {
            let (_paths, _cfg, _backend, _aria2, _downloads, skills, _) = create_context(data_dir.clone(), home_dir.clone());
            match action {
                SkillsAction::Ls { json } => {
                    let list = skills.list_skills().await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "skills": list }))?);
                    } else {
                        for s in list {
                            let flags = if s.has_risk { " [risk]" } else { "" };
                            println!("{:<32} deployed={:<2}{}", s.id, s.deployed_agents.len(), flags);
                        }
                    }
                }
                SkillsAction::Matrix { json } => {
                    let matrix = skills.get_matrix().await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&matrix)?);
                    } else {
                        println!(
                            "SSOT: {} | agents={} | skills={} | unmanaged={} | conflicts={} | broken={} | risks={}",
                            matrix.central_dir,
                            matrix.agents.len(),
                            matrix.skills.len(),
                            matrix.unmanaged.len(),
                            matrix.conflict_count,
                            matrix.broken_count,
                            matrix.risk_count
                        );
                    }
                }
                SkillsAction::Conflicts { json } => {
                    let conflicts = skills.list_conflicts().await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "conflicts": conflicts }))?);
                    } else if conflicts.is_empty() {
                        println!("No conflicts.");
                    } else {
                        for c in conflicts {
                            println!("[{}] {} @ {} ({})", c.kind, c.skill_id, c.agent_id, c.target_path);
                        }
                    }
                }
                SkillsAction::Adopt {
                    source_path,
                    slug,
                    agent,
                    relink,
                    json,
                } => {
                    let adopted = skills
                        .adopt_skill(AdoptSkillRequest {
                            source_path,
                            slug,
                            relink,
                            agent_id: agent,
                        })
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&adopted)?);
                    } else {
                        println!("Adopted {}", adopted.id);
                    }
                }
                SkillsAction::Deploy {
                    skill,
                    agent,
                    mode,
                    json,
                } => {
                    let res = skills
                        .deploy_skills(DeploySkillsRequest {
                            skill_ids: skill,
                            agent_ids: agent,
                            mode: mode.map(Into::into),
                        })
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Deployed ok={} skipped={} errors={}", res.ok_count, res.skipped.len(), res.errors.len());
                    }
                }
                SkillsAction::Undeploy { skill, agent, json } => {
                    let res = skills
                        .undeploy_skills(UndeploySkillsRequest {
                            skill_ids: skill,
                            agent_ids: agent,
                            force: false,
                        })
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Undeployed ok={} skipped={} errors={}", res.ok_count, res.skipped.len(), res.errors.len());
                    }
                }
                SkillsAction::Sync { agent, mode, json } => {
                    let res = skills
                        .sync_skills(SyncSkillsRequest {
                            agent_id: agent,
                            mode: mode.map(Into::into),
                        })
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "Synced repaired={} refreshed={} conflicts_skipped={}",
                            res.repaired_links, res.refreshed_copies, res.skipped_conflicts
                        );
                    }
                }
                SkillsAction::Pause {
                    skill_id,
                    resume,
                    local_only,
                    json,
                } => {
                    let res = skills
                        .pause_skill(PauseSkillRequest {
                            skill_id,
                            paused_here: Some(!resume),
                            local_only,
                        })
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("{} paused_here={} local_only={}", res.id, res.paused_here, res.local_only);
                    }
                }
                SkillsAction::Resolve {
                    skill_id,
                    agent_id,
                    resolution,
                    json,
                } => {
                    skills
                        .resolve_conflict(ResolveConflictRequest {
                            skill_id: skill_id.clone(),
                            agent_id: agent_id.clone(),
                            resolution: resolution.into(),
                        })
                        .await?;
                    if json {
                        println!("{}", serde_json::json!({ "ok": true, "skill_id": skill_id, "agent_id": agent_id }));
                    } else {
                        println!("Resolved {skill_id} @ {agent_id}");
                    }
                }
                SkillsAction::Create {
                    slug,
                    name,
                    description,
                    json,
                } => {
                    let created = skills
                        .create_skill(CreateSkillRequest {
                            slug,
                            name,
                            description,
                            body: None,
                            tags: Vec::new(),
                        })
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&created)?);
                    } else {
                        println!("Created {}", created.id);
                    }
                }
                SkillsAction::Find {
                    query,
                    tab,
                    page,
                    limit,
                    refresh,
                    json,
                } => {
                    let q = query.unwrap_or_default();
                    let res = skills.discover_skills(&tab, &q, page, limit, refresh).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "skills.sh [{}] query={:?} total={} shown={}",
                            res.tab,
                            res.query,
                            res.total,
                            res.items.len()
                        );
                        for item in res.items {
                            let flag = if item.already_installed { " [installed]" } else { "" };
                            let official = if item.is_official { " [official]" } else { "" };
                            println!(
                                "  {:<32} {:>9}  {}{}{}",
                                item.name, item.installs, item.source, official, flag
                            );
                        }
                    }
                }
                SkillsAction::CheckUpdates { skill, json } => {
                    let res = skills
                        .check_updates(CheckUpdatesRequest { skill_ids: skill })
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "Checked={} updates_available={} rate_limited={}",
                            res.checked_count, res.updates_available_count, res.rate_limited
                        );
                        if let Some(msg) = res.rate_limit_message {
                            println!("  {msg}");
                        }
                    }
                }
                SkillsAction::Update {
                    skill_id,
                    all,
                    target_ref,
                    force,
                    json,
                } => {
                    if all || skill_id.is_none() {
                        let res = skills
                            .update_all_skills(UpdateAllSkillsRequest {
                                force_replace_edits: force,
                            })
                            .await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res)?);
                        } else {
                            println!(
                                "Updated={} skipped_local_edits={} failed={}",
                                res.updated_ids.len(),
                                res.skipped_local_edits.len(),
                                res.failed.len()
                            );
                        }
                    } else if let Some(sid) = skill_id {
                        let ref_val = target_ref.unwrap_or_else(|| "main".to_string());
                        let updated = skills
                            .switch_skill_version(
                                &sid,
                                SwitchVersionRequest {
                                    target_ref: ref_val,
                                    force_replace_edits: force,
                                },
                            )
                            .await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&updated)?);
                        } else {
                            println!("Updated {}", updated.id);
                        }
                    }
                }
                SkillsAction::Rm { skill_id, json } => {
                    let res = skills.delete_skill(&skill_id).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "Deleted {} (removed_agents={:?}, skipped_agents={:?}, readonly_sources={:?})",
                            res.id, res.removed_from_agents, res.skipped_agents, res.readonly_sources
                        );
                    }
                }
            }
        }
        Commands::Mcp { action } => {
            let (_paths, _cfg, _backend, _aria2, _downloads, _skills, mcp) = create_context(data_dir.clone(), home_dir.clone());
            match action {
                McpAction::Ls { json } => {
                    let servers = mcp.list_servers().await?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "servers": servers,
                                "secret_backend": mcp.secret_backend(),
                            }))?
                        );
                    } else {
                        for s in servers {
                            println!("{:<24} {:?} enabled={} openbot={}", s.id, s.transport, s.enabled, s.openbot_sync_status);
                        }
                    }
                }
                McpAction::Discovered { json } => {
                    let res = mcp.discover_sync()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "Discovered {} MCP server(s), {} warning(s) (secret_backend={})",
                            res.servers.len(),
                            res.config_warnings.len(),
                            res.secret_backend
                        );
                        for s in res.servers {
                            println!("  [{}] {} ({:?}) env_keys={:?}", s.source_agent, s.name, s.transport, s.env_keys);
                        }
                    }
                }
                McpAction::Probe { server_id, json } => {
                    let res = mcp.probe_server(&server_id).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("{} ok={} latency={}ms tools={}", res.server_id, res.ok, res.latency_ms, res.tool_count);
                    }
                }
                McpAction::SyncPreview { agent, json } => {
                    let res = mcp.sync_preview_sync(SyncMcpRequest { agent_ids: agent })?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        for t in res.targets {
                            println!("[{}] changes={} blocked={:?}", t.agent_id, t.has_changes, t.blocked_error);
                            if !t.diff.is_empty() {
                                println!("{}", t.diff);
                            }
                        }
                    }
                }
                McpAction::SyncApply { agent, json } => {
                    let res = mcp.sync_apply_sync(SyncMcpRequest { agent_ids: agent })?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Written={:?} backups={} errors={}", res.written_agents, res.backups.len(), res.errors.len());
                    }
                }
                McpAction::Backups { json } => {
                    let backups = mcp.list_backups_sync()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "backups": backups }))?);
                    } else {
                        for b in backups {
                            println!("{}  {} -> {}", b.id, b.agent_id, b.target_path);
                        }
                    }
                }
                McpAction::Rollback { backup_id, json } => {
                    let entry = mcp.rollback_sync(&backup_id)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&entry)?);
                    } else {
                        println!("Rolled back {}", entry.target_path);
                    }
                }
                McpAction::OpenbotExport { server_id, json } => {
                    let res = mcp.get_openbot_export_sync(&server_id)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("{}", res.prompt);
                    }
                }
                McpAction::Rm {
                    server_id,
                    keep_in_agents,
                    json,
                } => {
                    let res = mcp.delete_server_sync(&server_id, !keep_in_agents)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "Deleted {} (removed_agents={:?}, backups={}, readonly_sources={:?})",
                            res.id,
                            res.removed_from_agents,
                            res.backups.len(),
                            res.readonly_sources
                        );
                    }
                }
            }
        }
        Commands::McpMemory { stdio } => {
            let _ = stdio;
            let paths = AppPaths::discover_with_overrides(data_dir, home_dir);
            prism_ai_mcp::run_stdio_server(paths).await?;
        }
        Commands::Memory { action } => {
            const BUDGET_SEARCH_TOK: usize = 800;
            const BUDGET_TIMELINE_TOK: usize = 600;
            const BUDGET_GET_TOK: usize = 1500;

            let paths = AppPaths::discover_with_overrides(data_dir, home_dir);
            let mem = prism_ai_memory::MemoryManager::open(
                &paths,
                prism_ai_core::db::DbProfile::Memory,
                None,
            )?;
            match action {
                MemoryAction::Blocks {
                    markdown,
                    include_why,
                    json,
                } => {
                    if markdown {
                        let md = mem.render_core_blocks_markdown(include_why, 5)?;
                        if json {
                            println!("{}", serde_json::json!({ "markdown": md }));
                        } else {
                            print!("{md}");
                        }
                    } else {
                        let res = mem.list_core_blocks_sync()?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&res)?);
                        } else {
                            println!(
                                "Core Blocks: {}/{} B (~{} tok) [{}]",
                                res.used_bytes, res.budget_bytes, res.estimated_tokens, res.status
                            );
                            for b in res.blocks {
                                println!("  [{}] {} B (locked={})", b.label, b.byte_len, b.user_locked);
                            }
                        }
                    }
                }
                MemoryAction::Vault { as_of, json } => {
                    let items = mem.list_entries_sync(prism_ai_memory::MemoryQuery {
                        as_of,
                        ..Default::default()
                    })?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "entries": items }))?);
                    } else {
                        for e in items {
                            println!("{} [{}] {}", e.id, e.kind, e.title);
                        }
                    }
                }
                MemoryAction::Add {
                    title,
                    content,
                    why,
                    kind,
                    scope,
                    pinned,
                    json,
                } => {
                    let res = mem.create_entry_sync(prism_ai_memory::CreateMemoryRequest {
                        title,
                        content,
                        why,
                        kind,
                        scope_kind: scope,
                        scope_key: String::new(),
                        tags: Vec::new(),
                        origin: "manual".to_string(),
                        source_session_id: None,
                        confidence: 1.0,
                        pinned,
                        halflife_days: None,
                        privacy_tag: "syncable".to_string(),
                    })?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.staged {
                        println!("Staged for review (flags={:?})", res.risk_flags);
                    } else if let Some(e) = res.entry {
                        println!("Added {} ({})", e.id, e.title);
                    }
                }
                MemoryAction::Search {
                    query,
                    scope,
                    scope_key,
                    kind,
                    as_of,
                    limit,
                    compact,
                    json,
                } => {
                    let items = mem.list_entries_sync(prism_ai_memory::MemoryQuery {
                        q: if query.trim().is_empty() { None } else { Some(query) },
                        scope_kind: scope,
                        scope_key,
                        kind,
                        as_of,
                        limit: limit.map(|l| l.clamp(1, 50)),
                        ..Default::default()
                    })?;
                    if compact {
                        let mut out_items = Vec::new();
                        let mut used_tok = 0usize;
                        let mut truncated = false;
                        for e in items {
                            let hint: String = e.content.chars().take(80).collect();
                            let row = serde_json::json!({
                                "id": e.id,
                                "title": e.title,
                                "kind": e.kind,
                                "scope": e.scope_kind,
                                "valid_from": e.valid_from,
                                "score": ((e.score * 1000.0).round() / 1000.0),
                                "token_est": prism_ai_memory::estimate_tokens(&e.content),
                                "one_line_hint": hint,
                            });
                            let tok = prism_ai_memory::estimate_tokens(&row.to_string());
                            if !out_items.is_empty() && used_tok + tok > BUDGET_SEARCH_TOK {
                                truncated = true;
                                break;
                            }
                            used_tok += tok;
                            out_items.push(row);
                        }
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "items": out_items,
                                    "truncated": truncated,
                                    "budget_tokens": BUDGET_SEARCH_TOK,
                                }))?
                            );
                        } else {
                            for row in &out_items {
                                println!(
                                    "{} [{}] {} (score={}, ~{} tok) - {}",
                                    row["id"].as_str().unwrap_or(""),
                                    row["kind"].as_str().unwrap_or(""),
                                    row["title"].as_str().unwrap_or(""),
                                    row["score"],
                                    row["token_est"],
                                    row["one_line_hint"].as_str().unwrap_or("")
                                );
                            }
                            if truncated {
                                println!("(truncated at budget ~{} tok)", BUDGET_SEARCH_TOK);
                            }
                        }
                    } else if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "entries": items }))?);
                    } else {
                        for e in items {
                            println!("{} [{}] {} (score={:.3})", e.id, e.kind, e.title, e.score);
                        }
                    }
                }
                MemoryAction::Timeline {
                    anchor_id,
                    before,
                    after,
                    json,
                } => {
                    if anchor_id.trim().is_empty() {
                        return Err("anchor_id required".into());
                    }
                    let detail = mem.get_entry_detail_sync(&anchor_id, false)?;
                    let max_items = (before + after + 1).max(1);
                    let mut chain_items = Vec::new();
                    let mut used_tok = 0usize;
                    let mut truncated = false;
                    for e in detail.evolution_chain.into_iter().take(max_items) {
                        let row = serde_json::json!({
                            "id": e.id,
                            "title": e.title,
                            "valid_from": e.valid_from,
                            "valid_until": e.valid_until,
                            "superseded_by": e.superseded_by,
                        });
                        let tok = prism_ai_memory::estimate_tokens(&row.to_string());
                        if !chain_items.is_empty() && used_tok + tok > BUDGET_TIMELINE_TOK {
                            truncated = true;
                            break;
                        }
                        used_tok += tok;
                        chain_items.push(row);
                    }
                    let links: Vec<serde_json::Value> = detail
                        .links
                        .into_iter()
                        .take(10)
                        .map(|l| serde_json::json!({ "src_id": l.src_id, "dst_id": l.dst_id, "rel_type": l.rel_type }))
                        .collect();
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "anchor_id": anchor_id,
                                "timeline": chain_items,
                                "links": links,
                                "truncated": truncated,
                                "budget_tokens": BUDGET_TIMELINE_TOK,
                            }))?
                        );
                    } else {
                        println!("Anchor: {anchor_id}");
                        for row in &chain_items {
                            println!(
                                "  {} | {} | {} -> {}",
                                row["id"].as_str().unwrap_or(""),
                                row["title"].as_str().unwrap_or(""),
                                row["valid_from"].as_str().unwrap_or(""),
                                row["valid_until"].as_str().unwrap_or("active")
                            );
                        }
                        if !links.is_empty() {
                            println!("Links:");
                            for l in &links {
                                println!(
                                    "  {} --[{}]--> {}",
                                    l["src_id"].as_str().unwrap_or(""),
                                    l["rel_type"].as_str().unwrap_or(""),
                                    l["dst_id"].as_str().unwrap_or("")
                                );
                            }
                        }
                        if truncated {
                            println!("(truncated at budget ~{} tok)", BUDGET_TIMELINE_TOK);
                        }
                    }
                }
                MemoryAction::Get {
                    ids,
                    include_history,
                    full,
                    json,
                } => {
                    let mut out_items = Vec::new();
                    let mut used_tok = 0usize;
                    let mut truncated = false;
                    for id in ids.into_iter().take(5) {
                        if let Ok(detail) = mem.get_entry_detail_sync(&id, true) {
                            let mut obj = serde_json::json!({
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
                                let hist: Vec<serde_json::Value> = detail
                                    .evolution_chain
                                    .iter()
                                    .map(|h| serde_json::json!({
                                        "id": h.id,
                                        "title": h.title,
                                        "valid_from": h.valid_from,
                                        "valid_until": h.valid_until,
                                    }))
                                    .collect();
                                obj["history"] = serde_json::json!(hist);
                            }
                            if !full {
                                let tok = prism_ai_memory::estimate_tokens(&obj.to_string());
                                if used_tok + tok > BUDGET_GET_TOK {
                                    if out_items.is_empty() {
                                        let max_chars = BUDGET_GET_TOK.saturating_mul(2);
                                        let clipped: String = detail.entry.content.chars().take(max_chars).collect();
                                        obj["content"] = serde_json::json!(clipped);
                                        out_items.push(obj);
                                    }
                                    truncated = true;
                                    break;
                                }
                                used_tok += tok;
                            }
                            out_items.push(obj);
                        }
                    }
                    let budget_json = if full {
                        serde_json::Value::Null
                    } else {
                        serde_json::json!(BUDGET_GET_TOK)
                    };
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "items": out_items,
                                "truncated": truncated,
                                "budget_tokens": budget_json,
                            }))?
                        );
                    } else {
                        for item in &out_items {
                            println!(
                                "## {} [{}] ({})\n{}\n",
                                item["title"].as_str().unwrap_or(""),
                                item["kind"].as_str().unwrap_or(""),
                                item["id"].as_str().unwrap_or(""),
                                item["content"].as_str().unwrap_or("")
                            );
                            if let Some(why) = item["why"].as_str().filter(|s| !s.is_empty()) {
                                println!("Why: {why}\n");
                            }
                        }
                        if truncated {
                            println!("(truncated at budget ~{} tok; pass --full to disable)", BUDGET_GET_TOK);
                        }
                    }
                }
                MemoryAction::Propose {
                    title,
                    content,
                    op,
                    target_id,
                    why,
                    scope,
                    scope_key,
                    kind,
                    tags,
                    json,
                } => {
                    match mem.propose_to_staging_sync(prism_ai_memory::ProposeMemoryRequest {
                        source_kind: "cli_propose".to_string(),
                        source_ref: "prism-ai-cli".to_string(),
                        op,
                        target_id,
                        title,
                        content,
                        why,
                        scope_kind: scope,
                        scope_key,
                        kind,
                        tags,
                        clock_drift: false,
                    }) {
                        Ok(staged) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&serde_json::json!({
                                        "staging_id": staged.staging_id,
                                        "status": "pending_review",
                                        "risk_flags": staged.risk_flags,
                                    }))?
                                );
                            } else {
                                println!(
                                    "Staged {} (status=pending_review, flags={:?})",
                                    staged.staging_id, staged.risk_flags
                                );
                            }
                        }
                        Err(prism_ai_core::CoreError::PrivateKeyBlocked(msg)) => {
                            return Err(format!("ERR_PRIVATE_KEY_BLOCKED: {msg}").into());
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                MemoryAction::Inbox { json } => {
                    let items = mem.list_staging_sync(None)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "items": items }))?);
                    } else {
                        for i in items {
                            println!("{} [{}] op={} flags={:?}", i.staging_id, i.source_kind, i.proposed_op, i.risk_flags);
                        }
                    }
                }
                MemoryAction::ApproveSafe { json } => {
                    let res = mem.approve_safe_batch_sync()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Approved={} Skipped={}", res.approved_count, res.skipped_count);
                    }
                }
                MemoryAction::SyncBatches { json } => {
                    let batches = mem.list_sync_batches_sync()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "batches": batches }))?);
                    } else {
                        for b in batches {
                            println!("{} from={} items={} rolled_back={:?}", b.batch_id, b.from_peer, b.item_count, b.rolled_back_at);
                        }
                    }
                }
                MemoryAction::Rollback { batch_id, json } => {
                    let res = mem.rollback_sync_batch_sync(&batch_id)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Rolled back batch {}", res.batch_id);
                    }
                }
            }
        }
        Commands::Sessions { action } => {
            let paths = AppPaths::discover_with_overrides(data_dir, home_dir);
            let sess = prism_ai_memory::SessionsManager::open(
                &paths,
                prism_ai_core::db::DbProfile::Sessions,
                None,
            )?;
            match action {
                SessionsAction::Sources { json } => {
                    let sources = sess.list_sources_sync()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "sources": sources }))?);
                    } else {
                        for s in sources {
                            println!("{:<12} enabled={:<5} detected={:<5} indexed={}", s.tool_id, s.enabled, s.detected, s.indexed_count);
                        }
                    }
                }
                SessionsAction::Enable {
                    tool_id,
                    export_path,
                    json,
                } => {
                    let ep = if export_path.is_empty() { None } else { Some(export_path) };
                    let s = sess.patch_source_sync(
                        &tool_id,
                        prism_ai_memory::PatchSessionSourceRequest {
                            enabled: Some(true),
                            export_paths: ep,
                            ..Default::default()
                        },
                    )?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&s)?);
                    } else {
                        println!("Enabled {}", s.tool_id);
                    }
                }
                SessionsAction::Disable {
                    tool_id,
                    clear_cache,
                    json,
                } => {
                    let s = sess.patch_source_sync(
                        &tool_id,
                        prism_ai_memory::PatchSessionSourceRequest {
                            enabled: Some(false),
                            clear_cache_on_disable: Some(clear_cache),
                            ..Default::default()
                        },
                    )?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&s)?);
                    } else {
                        println!("Disabled {}", s.tool_id);
                    }
                }
                SessionsAction::Scan { json } => {
                    let rep = sess.scan_enabled_sources_sync()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    } else {
                        println!(
                            "Scanned tools={} files={} skipped_blacklisted={} indexed={} ({}ms)",
                            rep.scanned_tools, rep.scanned_files, rep.skipped_blacklisted, rep.indexed_sessions, rep.elapsed_ms
                        );
                    }
                }
                SessionsAction::Search {
                    query,
                    tool,
                    days,
                    limit,
                    compact,
                    json,
                } => {
                    const BUDGET_SEARCH_TOK: usize = 800;
                    let hits = sess.search_sessions_sync(prism_ai_memory::SessionSearchQuery {
                        q: if query.trim().is_empty() { None } else { Some(query) },
                        tool,
                        days,
                        limit,
                    })?;
                    if compact {
                        let mut out_items = Vec::new();
                        let mut used_tok = 0usize;
                        let mut truncated = false;
                        for h in hits {
                            let row = serde_json::json!({
                                "session_id": h.session_id,
                                "tool": h.tool_id,
                                "project": h.project,
                                "title": h.title,
                                "ts": h.updated_at,
                                "snippet": h.snippet,
                            });
                            let tok = prism_ai_memory::estimate_tokens(&row.to_string());
                            if !out_items.is_empty() && used_tok + tok > BUDGET_SEARCH_TOK {
                                truncated = true;
                                break;
                            }
                            used_tok += tok;
                            out_items.push(row);
                        }
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "items": out_items,
                                    "truncated": truncated,
                                    "budget_tokens": BUDGET_SEARCH_TOK,
                                }))?
                            );
                        } else {
                            for row in &out_items {
                                println!(
                                    "{} [{}] {} ({}) - {}",
                                    row["session_id"].as_str().unwrap_or(""),
                                    row["tool"].as_str().unwrap_or(""),
                                    row["title"].as_str().unwrap_or(""),
                                    row["project"].as_str().unwrap_or(""),
                                    row["snippet"].as_str().unwrap_or("")
                                );
                            }
                            if truncated {
                                println!("(truncated at budget ~{} tok)", BUDGET_SEARCH_TOK);
                            }
                        }
                    } else if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "hits": hits }))?);
                    } else {
                        for h in hits {
                            println!("{} [{}] {}", h.session_id, h.tool_id, h.title);
                        }
                    }
                }
                SessionsAction::Excerpt {
                    session_id,
                    from,
                    max_chars,
                    full,
                    json,
                } => {
                    const BUDGET_EXCERPT_TOK: usize = 1500;
                    let detail = sess.get_session_detail_sync(&session_id, from, max_chars)?;
                    let mut text = detail
                        .chunks
                        .iter()
                        .map(|c| format!("[{}] {}", c.role, c.content))
                        .collect::<Vec<_>>()
                        .join("\n\n");
                    let mut has_more = detail.has_more;
                    if !full {
                        while prism_ai_memory::estimate_tokens(&text) > BUDGET_EXCERPT_TOK
                            && text.len() > 200
                        {
                            let mut cut = (text.len() * 4) / 5;
                            while !text.is_char_boundary(cut) && cut > 0 {
                                cut -= 1;
                            }
                            text.truncate(cut);
                            has_more = true;
                        }
                    }
                    let budget_json = if full {
                        serde_json::Value::Null
                    } else {
                        serde_json::json!(BUDGET_EXCERPT_TOK)
                    };
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "session_id": detail.session_id,
                                "tool_id": detail.tool_id,
                                "title": detail.title,
                                "mode": "excerpt",
                                "text": text,
                                "has_more": has_more,
                                "next_from": detail.next_from,
                                "budget_tokens": budget_json,
                            }))?
                        );
                    } else {
                        println!("{text}");
                        if has_more {
                            println!("\n(has_more=true, next_from={:?})", detail.next_from);
                        }
                    }
                }
                SessionsAction::Handoff { session_id, json } => {
                    let h = sess.generate_handoff_sync(&session_id, prism_ai_memory::HandoffRequest::default())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&h)?);
                    } else {
                        println!("{}", h.markdown);
                    }
                }
                SessionsAction::RebuildCache { json } => {
                    sess.rebuild_cache_sync()?;
                    if json {
                        println!("{}", serde_json::json!({ "ok": true }));
                    } else {
                        println!("Rebuilt sessions.sqlite cache.");
                    }
                }
            }
        }
        Commands::Sync { action } => {
            let paths = AppPaths::discover_with_overrides(data_dir, home_dir);
            let _ = paths.ensure_dirs();
            let secret_store = SystemSecretStore::from_env();
            let sync = prism_ai_sync::SyncManager::open(
                &paths,
                secret_store,
                None,
                prism_ai_sync::SyncRuntimeConfig::from_env(),
            )?;
            let memory = prism_ai_memory::MemoryManager::open_with_peer_id(
                &paths,
                prism_ai_core::db::DbProfile::Memory,
                None,
                Some(sync.local_peer_id()),
            )?;
            let sessions = prism_ai_memory::SessionsManager::open(
                &paths,
                prism_ai_core::db::DbProfile::Sessions,
                None,
            )?;
            sync.register_adapter(Arc::new(prism_ai_memory::MemorySyncAdapter::new(memory)))
                .await;
            sync.register_adapter(Arc::new(prism_ai_memory::SessionsSyncAdapter::new(
                sessions,
                sync.local_peer_id(),
            )))
            .await;

            match action {
                SyncAction::Status { json } => {
                    let st = sync.status().await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        println!(
                            "LAN Sync: {} | device={} ({}) | mode={} | strict_pair={} | stealth={} | zero_trust=always | peers={}/{} online | crypto={}",
                            st.state,
                            st.device_name,
                            st.peer_id_short,
                            st.network_security_mode,
                            st.strict_pairing,
                            st.stealth_mode_active,
                            st.online_peers_count,
                            st.total_peers_count,
                            st.crypto_suite
                        );
                    }
                }
                SyncAction::Peers { json } => {
                    let peers = sync.list_peers().await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "peers": peers }))?);
                    } else {
                        for p in peers {
                            println!(
                                "{} {} [{}] mem={} sess={}",
                                &p.peer_id[..8.min(p.peer_id.len())],
                                p.device_name,
                                p.status,
                                p.memory_effective.effective,
                                p.sessions_effective.effective
                            );
                        }
                    }
                }
                SyncAction::Pair { action: pa } => match pa {
                    SyncPairAction::Host {
                        allow_untrusted_strict_qr,
                        json,
                    } => {
                        let resp = sync
                            .host_pairing_with_options(prism_ai_sync::PairingHostRequest {
                                allow_untrusted_network_strict_qr: allow_untrusted_strict_qr,
                            })
                            .await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&resp)?);
                        } else {
                            println!(
                                "PIN={} port={} strict={} expires={} invite={}",
                                resp.pin, resp.listen_port, resp.strict_pairing, resp.expires_at, resp.qr_payload
                            );
                        }
                    }
                    SyncPairAction::Join {
                        endpoint,
                        pin,
                        qr_secret,
                        allow_untrusted_strict_qr,
                        json,
                    } => {
                        let resp = sync
                            .join_pairing(prism_ai_sync::PairingJoinRequest {
                                endpoint,
                                pin,
                                qr_secret,
                                allow_untrusted_network_strict_qr: allow_untrusted_strict_qr,
                            })
                            .await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&resp)?);
                        } else {
                            println!(
                                "Session={} peer={} SAS={} ({})",
                                resp.session_id,
                                resp.peer_name,
                                resp.sas_code,
                                resp.sas_words.join(" ")
                            );
                        }
                    }
                    SyncPairAction::Confirm {
                        session_id,
                        preset,
                        trust_current_network,
                        json,
                    } => {
                        let resp = sync
                            .confirm_pairing(prism_ai_sync::PairingConfirmRequest {
                                session_id,
                                sas_confirmed: true,
                                preset,
                                trust_current_network,
                                network_label: None,
                                user_confirmed_private_lan: trust_current_network,
                            })
                            .await?;
                        if json {
                            println!("{}", serde_json::to_string_pretty(&resp)?);
                        } else {
                            println!("{}", resp.message);
                        }
                    }
                    SyncPairAction::Cancel { json } => {
                        sync.cancel_pairing().await?;
                        if json {
                            println!("{}", serde_json::json!({ "ok": true }));
                        } else {
                            println!("Pairing cancelled.");
                        }
                    }
                },
                SyncAction::SyncNow { peer, json } => {
                    if let Some(pid) = peer {
                        let o = sync.sync_now(&pid).await?;
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "peer_id": o.peer_id,
                                    "sent_items": o.sent_items,
                                    "recv_items": o.recv_items,
                                    "sanitized_count": o.sanitized_count,
                                    "blocked_count": o.blocked_count,
                                }))?
                            );
                        } else {
                            println!("Synced {}: sent={} recv={}", o.peer_name, o.sent_items, o.recv_items);
                        }
                    } else {
                        let list = sync.sync_all_online().await?;
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "synced_peers": list.len()
                                }))?
                            );
                        } else {
                            println!("Synced {} online peer(s).", list.len());
                        }
                    }
                }
                SyncAction::Audit { limit, json } => {
                    let entries = sync.list_audit(limit)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "entries": entries }))?);
                    } else {
                        for e in entries {
                            println!("{} [{}] {} ({})", e.created_at, e.event_kind, e.summary_safe, e.item_count);
                        }
                    }
                }
                SyncAction::PanicLock { json } => {
                    let st = sync.panic_lock().await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        println!("PANIC LOCK ENGAGED: sync disabled, active streams dropped, port closed.");
                    }
                }
            }
            sync.shutdown().await;
        }
    }
    Ok(())
}
