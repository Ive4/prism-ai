// SPDX-License-Identifier: MIT

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, patch, post},
    Json, Router,
};
use futures_util::stream::{self, Stream};
use prism_ai_core::{
    agents::{
        BatchAgentsRequest, CreateCustomAgentRequest, PatchAgentRequest, SetupAllAgentsRequest,
    },
    mcp::{
        ApplyEnabledMcpRequest, DeleteDiscoveredMcpRequest, ImportBatchMcpRequest,
        MigratePlaintextRequest, PatchMcpServerRequest, ProbeMcpRequest, RollbackRequest,
        SetMcpServerAgentsRequest, SetSecretRequest, SyncMcpRequest, ToggleBatchMcpRequest,
        UpsertMcpServerRequest,
    },
    model_hub::{
        AdoptRequest, CleanupPartialsRequest, DeleteAssetRequest, MigrateRequest,
        ModelHubSettingsPatch, ShareRequest, ToggleAssetRequest, UnshareRequest,
    },
    probe_hardware, registry,
    skills::{
        AddProjectRequest, AdoptBatchRequest, AdoptSkillRequest, CreateSkillRequest,
        DeleteUnmanagedSkillRequest, DeployEnabledSkillsRequest, DeploySkillsRequest,
        ImportSkillRequest, PauseBatchRequest, PauseSkillRequest, ResolveBatchRequest,
        ResolveConflictRequest, SyncSkillsRequest, UndeploySkillsRequest,
    },
    skills_registry::{
        CheckUpdatesRequest, InstallRemoteSkillRequest, SwitchVersionRequest,
        UpdateAllSkillsRequest,
    },
    state::SkillPreset,
    AgentsManager, Aria2AttachRequest, Aria2RpcClient, CoreError, DaemonEvent, DownloadManager,
    LocalLLMBackend, LogSource, McpManager, ModelHubManager, ModelSortOrder, ModelSource,
    OllamaBackend, PullRequest, QuickTestRequest, RuntimeConfigPatch, SkillsManager, SystemHello,
    PROTOCOL_VERSION,
};
use prism_ai_memory::{
    CreateCoreBlockRequest, CreateMemoryRequest, DecideStagingRequest, HandoffRequest,
    InstallMemoryMcpRequest, LinkRequest, MemoryBridgeManager, MemoryManager, MemoryQuery,
    PatchCoreBlockRequest, PatchMemoryRequest, PatchSessionSourceRequest, ProposeMemoryRequest,
    ResolveConflictRequest as MemoryResolveConflictRequest, RuleApplyRequest, RulePreviewRequest,
    SessionSearchQuery, SessionsManager, SupersedeMemoryRequest, WikiAppendRequest,
};
use prism_ai_sync::{
    PairingConfirmRequest, PairingJoinRequest, PatchPeerRequest, ResolveHeldItemRequest,
    SyncManager, SyncSettingsPatch, TrustCurrentNetworkRequest,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt as TokioStreamExt;

#[derive(Clone)]
pub struct AppState {
    pub backend: OllamaBackend,
    pub aria2: Aria2RpcClient,
    pub downloads: DownloadManager,
    pub model_hub: ModelHubManager,
    pub skills: SkillsManager,
    pub mcp: McpManager,
    pub agents: AgentsManager,
    pub memory: MemoryManager,
    pub sessions: SessionsManager,
    pub memory_bridge: MemoryBridgeManager,
    pub sync: SyncManager,
    pub events: broadcast::Sender<DaemonEvent>,
    pub shutdown_tx: watch::Sender<Option<bool>>,
    pub paths: prism_ai_core::AppPaths,
}

fn error_response(err: CoreError) -> Response {
    let status = StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = json!({
        "error": err.code(),
        "message": prism_ai_core::redact_sensitive(&err.to_string()),
    });
    (status, Json(body)).into_response()
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/health", get(system_hello))
        .route("/v1/system/hello", get(system_hello))
        .route("/v1/system/hardware", get(system_hardware))
        .route("/v1/system/shutdown", post(system_shutdown))
        .route("/v1/system/logs", get(system_logs).delete(clear_logs))
        .route("/v1/runtime/status", get(runtime_status))
        .route("/v1/runtime/detect", post(runtime_detect))
        .route("/v1/runtime/start", post(runtime_start))
        .route("/v1/runtime/stop", post(runtime_stop))
        .route("/v1/runtime/config", get(get_config).patch(patch_config))
        .route("/v1/runtime/aria2/attach", post(runtime_aria2_attach).delete(runtime_aria2_detach))
        .route("/v1/runtime/aria2/status", get(runtime_aria2_status))
        .route("/v1/models/installed", get(models_installed))
        .route("/v1/models/running", get(models_running))
        .route("/v1/models/show", post(models_show))
        .route("/v1/models/unload", post(models_unload))
        .route("/v1/models/delete", post(models_delete_body))
        .route("/v1/models/search", get(models_search))
        .route("/v1/models/variants", get(models_variants))
        .route("/v1/models/jobs", get(models_jobs))
        .route("/v1/models/pull", post(models_pull))
        .route("/v1/models/jobs/{id}/resume", post(models_resume_job))
        .route("/v1/models/jobs/{id}", delete(models_cancel_job))
        .route("/v1/models/quick-test", post(models_quick_test))
        .route("/v1/models/quick-test/stream", post(models_quick_test_stream))
        // Model Hub (Unified Local Model Central Library) — static routes strictly before /v1/models/{name}
        .route("/v1/models/hub/scan", post(hub_scan))
        .route("/v1/models/hub/assets", get(hub_list_assets))
        .route("/v1/models/hub/assets/{id}/toggle", post(hub_toggle_asset))
        .route("/v1/models/hub/assets/{id}/matrix", get(hub_asset_matrix))
        .route("/v1/models/hub/assets/{id}/share", post(hub_share_asset))
        .route("/v1/models/hub/assets/{id}/unshare", post(hub_unshare_asset))
        .route("/v1/models/hub/assets/{id}", get(hub_get_asset).delete(hub_delete_asset))
        .route("/v1/models/hub/unmanaged", get(hub_list_unmanaged))
        .route("/v1/models/hub/adopt", post(hub_adopt))
        .route("/v1/models/hub/ignore", post(hub_ignore_unmanaged))
        .route("/v1/models/hub/health", get(hub_health))
        .route("/v1/models/hub/dedupe/preview", post(hub_dedupe_preview))
        .route("/v1/models/hub/dedupe/apply", post(hub_dedupe_apply))
        .route("/v1/models/hub/cleanup-partials", post(hub_cleanup_partials))
        .route("/v1/models/hub/settings", get(hub_get_settings).patch(hub_patch_settings))
        .route("/v1/models/hub/migrate/preview", post(hub_migrate_preview))
        .route("/v1/models/hub/migrate/apply", post(hub_migrate_apply))
        .route("/v1/models/{name}", delete(models_delete_path))
        // Agents (Unified Settings & One-Click Setup) — static routes strictly before {id}
        .route("/v1/agents", get(agents_list))
        .route("/v1/agents/batch", post(agents_batch))
        .route("/v1/agents/setup-all", post(agents_setup_all))
        .route("/v1/agents/custom", post(agents_create_custom))
        .route("/v1/agents/custom/{id}", delete(agents_delete_custom))
        .route("/v1/agents/{id}", patch(agents_patch))
        // Skills (Phase 2)
        .route("/v1/skills", get(skills_list))
        .route("/v1/skills/matrix", get(skills_matrix))
        .route("/v1/skills/conflicts", get(skills_conflicts))
        .route("/v1/skills/adopt", post(skills_adopt))
        .route("/v1/skills/adopt-batch", post(skills_adopt_batch))
        .route("/v1/skills/resolve-batch", post(skills_resolve_batch))
        .route("/v1/skills/pause-batch", post(skills_pause_batch))
        .route("/v1/skills/discover", get(skills_discover))
        .route("/v1/skills/install-remote", post(skills_install_remote))
        .route("/v1/skills/check-updates", post(skills_check_updates))
        .route("/v1/skills/update-all", post(skills_update_all))
        .route("/v1/skills/deploy", post(skills_deploy))
        .route("/v1/skills/deploy-enabled", post(skills_deploy_enabled))
        .route("/v1/skills/undeploy", post(skills_undeploy))
        .route("/v1/skills/delete-unmanaged", post(skills_delete_unmanaged))
        .route("/v1/skills/sync", post(skills_sync))
        .route("/v1/skills/pause", post(skills_pause))
        .route("/v1/skills/resolve", post(skills_resolve))
        .route("/v1/skills/create", post(skills_create))
        .route("/v1/skills/import", post(skills_import))
        .route("/v1/skills/presets", get(skills_list_presets).post(skills_save_preset))
        .route("/v1/skills/presets/{id}", delete(skills_delete_preset))
        .route("/v1/skills/projects", post(skills_add_project))
        .route("/v1/skills/projects/{id}", delete(skills_remove_project))
        .route("/v1/skills/{id}/versions", get(skills_versions))
        .route("/v1/skills/{id}/switch-version", post(skills_switch_version))
        .route("/v1/skills/{id}", get(skills_get_one).delete(skills_delete_one))
        // MCP (Phase 2)
        .route("/v1/mcp/servers", get(mcp_list_servers).post(mcp_create_server))
        .route("/v1/mcp/servers/{id}/agents", post(mcp_set_server_agents))
        .route("/v1/mcp/servers/{id}", patch(mcp_patch_server).delete(mcp_delete_server))
        .route("/v1/mcp/servers/{id}/openbot-export", get(mcp_openbot_export))
        .route("/v1/mcp/discovered", get(mcp_discovered))
        .route("/v1/mcp/discovered/delete", post(mcp_delete_discovered))
        .route("/v1/mcp/apply-enabled", post(mcp_apply_enabled))
        .route("/v1/mcp/import-batch", post(mcp_import_batch))
        .route("/v1/mcp/toggle-batch", post(mcp_toggle_batch))
        .route("/v1/mcp/probe-all", post(mcp_probe_all))
        .route("/v1/mcp/secrets", post(mcp_set_secret))
        .route("/v1/mcp/secrets/{server_id}/{key}", delete(mcp_delete_secret))
        .route("/v1/mcp/migrate-plaintext", post(mcp_migrate_plaintext))
        .route("/v1/mcp/probe", post(mcp_probe))
        .route("/v1/mcp/sync/preview", post(mcp_sync_preview))
        .route("/v1/mcp/sync/apply", post(mcp_sync_apply))
        .route("/v1/mcp/backups", get(mcp_list_backups))
        .route("/v1/mcp/rollback", post(mcp_rollback))
        // Memory & Sessions v2.0 (static routes strictly before {id})
        .route("/v1/memory/core-blocks", get(memory_list_core_blocks).post(memory_create_core_block))
        .route("/v1/memory/core-blocks/{id}", patch(memory_patch_core_block).delete(memory_delete_core_block))
        .route("/v1/memory/entries", get(memory_list_entries).post(memory_create_entry))
        .route("/v1/memory/entries/{id}/supersede", post(memory_supersede_entry))
        .route("/v1/memory/entries/{id}", get(memory_get_entry).patch(memory_patch_entry).delete(memory_delete_entry))
        .route("/v1/memory/conflicts", get(memory_list_conflicts))
        .route("/v1/memory/conflicts/{id}/resolve", post(memory_resolve_conflict))
        .route("/v1/memory/links", post(memory_create_link).delete(memory_delete_link))
        .route("/v1/memory/staging/approve-safe-batch", post(memory_approve_safe_batch))
        .route("/v1/memory/staging", get(memory_list_staging).post(memory_propose_staging))
        .route("/v1/memory/staging/{id}/decide", post(memory_decide_staging))
        .route("/v1/memory/sync-batches", get(memory_list_sync_batches))
        .route("/v1/memory/sync-batches/{batch_id}/rollback", post(memory_rollback_sync_batch))
        .route("/v1/memory/embeddings/rebuild", post(memory_phase4_embeddings_stub))
        .route("/v1/memory/distill/jobs", get(memory_list_distill_jobs))
        .route("/v1/memory/distill/trigger", post(memory_phase4_distill_stub))
        .route("/v1/memory/lint", post(memory_lint))
        .route("/v1/memory/phase4-hint", get(memory_phase4_hint))
        .route("/v1/sessions/sources", get(sessions_list_sources))
        .route("/v1/sessions/sources/{tool_id}", patch(sessions_patch_source))
        .route("/v1/sessions/scan", post(sessions_scan))
        .route("/v1/sessions/rebuild-cache", post(sessions_rebuild_cache))
        .route("/v1/sessions/search", get(sessions_search))
        .route("/v1/sessions/{id}/handoff", post(sessions_handoff))
        .route("/v1/sessions/{id}/promote-to-staging", post(sessions_promote_to_staging))
        .route("/v1/sessions/{id}", get(sessions_get_detail))
        .route("/v1/memory/bridge/rule-targets/preview", post(bridge_preview_rules))
        .route("/v1/memory/bridge/rule-targets/apply", post(bridge_apply_rules))
        .route("/v1/memory/bridge/rule-targets", get(bridge_list_rules))
        .route("/v1/memory/bridge/mcp-config/install", post(bridge_install_mcp))
        .route("/v1/memory/bridge/mcp-config/snippet", get(bridge_mcp_snippet))
        .route("/v1/memory/bridge/mcp-config", get(bridge_mcp_status))
        .route("/v1/memory/bridge/wiki/status", get(bridge_wiki_status))
        .route("/v1/memory/bridge/wiki/index", post(bridge_wiki_index))
        .route("/v1/memory/bridge/wiki/append-inbox", post(bridge_wiki_append))
        // LAN Secure Sync (Wave 2B) — static routes strictly before {id}
        .route("/v1/sync/status", get(sync_status))
        .route("/v1/sync/settings", patch(sync_patch_settings))
        .route("/v1/sync/panic-lock", post(sync_panic_lock))
        .route("/v1/sync/nearby", get(sync_list_nearby))
        .route("/v1/sync/scan", post(sync_scan_nearby))
        .route("/v1/sync/sync-now", post(sync_all_now))
        .route("/v1/sync/pairing/host", post(sync_pairing_host))
        .route("/v1/sync/pairing/join", post(sync_pairing_join))
        .route("/v1/sync/pairing/confirm", post(sync_pairing_confirm))
        .route("/v1/sync/pairing/cancel", post(sync_pairing_cancel))
        .route("/v1/sync/networks", get(sync_list_networks))
        .route("/v1/sync/networks/trust-current", post(sync_trust_current_network))
        .route("/v1/sync/networks/{id}", delete(sync_remove_network))
        .route("/v1/sync/peers", get(sync_list_peers))
        .route("/v1/sync/peers/{id}/sync-now", post(sync_peer_now))
        .route("/v1/sync/peers/{id}/pause", post(sync_pause_peer))
        .route("/v1/sync/peers/{id}/resume", post(sync_resume_peer))
        .route("/v1/sync/peers/{id}", patch(sync_patch_peer).delete(sync_revoke_peer))
        .route("/v1/sync/audit", get(sync_list_audit))
        .route("/v1/sync/batches/{id}/rollback", post(sync_rollback_batch))
        .route("/v1/sync/sanitized-items", get(sync_list_held_items))
        .route("/v1/sync/sanitized-items/{id}/resolve", post(sync_resolve_held_item))
        .route("/v1/events", get(events_sse))
        .with_state(state)
}

async fn system_hello() -> Json<SystemHello> {
    Json(SystemHello {
        protocol_version: PROTOCOL_VERSION.to_string(),
        core_version: env!("CARGO_PKG_VERSION").to_string(),
        pid: std::process::id(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        capabilities: vec![
            "models".to_string(),
            "model_hub".to_string(),
            "skills".to_string(),
            "mcp".to_string(),
            "memory".to_string(),
            "sessions".to_string(),
            "sync".to_string(),
        ],
    })
}

async fn system_hardware(State(state): State<AppState>) -> Json<prism_ai_core::HardwareInfo> {
    let models_dir = {
        let r = state.backend.detect_status().await;
        let _ = r;
        let cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
        cfg.resolved_models_dir()
    };
    let hw = tokio::task::spawn_blocking(move || probe_hardware(&models_dir))
        .await
        .unwrap_or_else(|_| prism_ai_core::HardwareInfo {
            total_memory_bytes: 0,
            safe_memory_budget_bytes: 0,
            available_disk_bytes: 0,
            is_apple_silicon: cfg!(all(target_os = "macos", target_arch = "aarch64")),
            memory_label: "Unknown".to_string(),
        });
    Json(hw)
}

#[derive(Debug, Default, Deserialize)]
struct ShutdownBody {
    stop_managed_ollama: Option<bool>,
}

async fn system_shutdown(
    State(state): State<AppState>,
    body: Option<Json<ShutdownBody>>,
) -> Json<Value> {
    let stop_ollama = body.and_then(|b| b.0.stop_managed_ollama);
    let _ = state.shutdown_tx.send(stop_ollama);
    Json(json!({ "ok": true }))
}

#[derive(Debug, Deserialize)]
struct LogsQuery {
    source: Option<String>,
}

async fn system_logs(State(state): State<AppState>, Query(q): Query<LogsQuery>) -> Json<Value> {
    let filter = match q.source.as_deref() {
        Some("core") => Some(LogSource::Core),
        Some("ollama") => Some(LogSource::Ollama),
        _ => None,
    };
    let lines = state.backend.recent_logs(filter).await;
    Json(json!({ "logs": lines }))
}

async fn clear_logs(State(state): State<AppState>, Query(q): Query<LogsQuery>) -> Json<Value> {
    let filter = match q.source.as_deref() {
        Some("core") => Some(LogSource::Core),
        Some("ollama") => Some(LogSource::Ollama),
        _ => None,
    };
    state.backend.clear_logs(filter).await;
    Json(json!({ "ok": true }))
}

async fn runtime_status(State(state): State<AppState>) -> Json<prism_ai_core::RuntimeStatus> {
    Json(state.backend.detect_status_and_broadcast().await)
}

async fn runtime_detect(State(state): State<AppState>) -> Json<prism_ai_core::RuntimeStatus> {
    Json(state.backend.detect_status_and_broadcast().await)
}

async fn runtime_start(State(state): State<AppState>) -> Response {
    let cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
    match state.backend.start_managed(&cfg).await {
        Ok(status) => Json(status).into_response(),
        Err(err) => error_response(err),
    }
}

async fn runtime_stop(State(state): State<AppState>) -> Response {
    match state.backend.stop_managed().await {
        Ok(()) => {
            let status = state.backend.detect_status_and_broadcast().await;
            Json(status).into_response()
        }
        Err(err) => error_response(err),
    }
}

async fn get_config(State(state): State<AppState>) -> Json<prism_ai_core::RuntimeConfig> {
    Json(prism_ai_core::RuntimeConfig::load(&state.paths.config_file))
}

async fn patch_config(
    State(state): State<AppState>,
    Json(patch): Json<RuntimeConfigPatch>,
) -> Response {
    let mut cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
    cfg.merge_patch(patch);
    if let Err(err) = cfg.save(&state.paths.config_file) {
        return error_response(err);
    }
    let _ = state.backend.detect_status_and_broadcast().await;
    Json(cfg).into_response()
}

async fn runtime_aria2_attach(
    State(state): State<AppState>,
    Json(req): Json<Aria2AttachRequest>,
) -> Response {
    let cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
    match state.aria2.attach_host(req, &cfg).await {
        Ok(status) => Json(status).into_response(),
        Err(err) => error_response(err),
    }
}

async fn runtime_aria2_detach(State(state): State<AppState>) -> Json<prism_ai_core::Aria2Status> {
    let cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
    Json(state.aria2.detach_host(&cfg).await)
}

async fn runtime_aria2_status(State(state): State<AppState>) -> Json<prism_ai_core::Aria2Status> {
    let cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
    Json(state.aria2.status(&cfg).await)
}

async fn models_installed(State(state): State<AppState>) -> Response {
    match state.backend.list_installed().await {
        Ok(models) => Json(json!({ "models": models, "offline_read_only": false })).into_response(),
        Err(_) => {
            let cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
            let offline = state.backend.scan_offline_manifests(&cfg.resolved_models_dir());
            Json(json!({ "models": offline, "offline_read_only": true })).into_response()
        }
    }
}

async fn models_running(State(state): State<AppState>) -> Response {
    match state.backend.list_running().await {
        Ok(models) => Json(json!({ "models": models })).into_response(),
        Err(_) => Json(json!({ "models": [] })).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct NameBody {
    name: String,
}

async fn models_show(State(state): State<AppState>, Json(body): Json<NameBody>) -> Response {
    match state.backend.show_model(&body.name).await {
        Ok(info) => Json(info).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Debug, Deserialize)]
struct UnloadBody {
    name: Option<String>,
    #[serde(default)]
    all: bool,
}

async fn models_unload(State(state): State<AppState>, Json(body): Json<UnloadBody>) -> Response {
    if body.all {
        match state.backend.unload_all_models().await {
            Ok(count) => Json(json!({ "ok": true, "unloaded_count": count })).into_response(),
            Err(err) => error_response(err),
        }
    } else if let Some(name) = body.name.as_deref().filter(|s| !s.trim().is_empty()) {
        match state.backend.unload_model(name).await {
            Ok(()) => {
                if let Ok(running) = state.backend.list_running().await {
                    let _ = state.events.send(DaemonEvent::RunningModels(running));
                }
                Json(json!({ "ok": true, "unloaded_count": 1 })).into_response()
            }
            Err(err) => error_response(err),
        }
    } else {
        error_response(CoreError::InvalidInput("Provide name or all=true".to_string()))
    }
}

async fn models_delete_path(State(state): State<AppState>, Path(raw_name): Path<String>) -> Response {
    let name = urlencoding::decode(&raw_name)
        .map(|s| s.into_owned())
        .unwrap_or(raw_name);
    delete_model_inner(state, &name).await
}

async fn models_delete_body(State(state): State<AppState>, Json(body): Json<NameBody>) -> Response {
    delete_model_inner(state, &body.name).await
}

async fn delete_model_inner(state: AppState, name: &str) -> Response {
    match state.backend.delete_model(name).await {
        Ok(()) => {
            let _ = state.events.send(DaemonEvent::InstalledModelsChanged);
            Json(json!({ "ok": true })).into_response()
        }
        Err(err) => error_response(err),
    }
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    q: String,
    #[serde(default)]
    mirror: Option<String>,
    #[serde(default)]
    page: Option<u32>,
    #[serde(default)]
    page_size: Option<u32>,
    #[serde(default)]
    sort: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    refresh: Option<bool>,
}

fn parse_source(raw: Option<&str>) -> ModelSource {
    match raw.unwrap_or("ollama").to_lowercase().as_str() {
        "huggingface" | "hf" => ModelSource::Huggingface,
        "modelscope" | "ms" => ModelSource::Modelscope,
        _ => ModelSource::Ollama,
    }
}

fn parse_sort(raw: Option<&str>) -> ModelSortOrder {
    match raw.unwrap_or("popular").to_lowercase().as_str() {
        "newest" | "latest" | "recent" => ModelSortOrder::Newest,
        _ => ModelSortOrder::Popular,
    }
}

async fn models_search(State(state): State<AppState>, Query(q): Query<SearchQuery>) -> Response {
    let source = parse_source(q.source.as_deref());
    let sort = parse_sort(q.sort.as_deref());
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(30).clamp(1, 500);
    let cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
    let models_dir = cfg.resolved_models_dir();
    let hw = tokio::task::spawn_blocking(move || probe_hardware(&models_dir))
        .await
        .unwrap_or_else(|_| prism_ai_core::HardwareInfo {
            total_memory_bytes: 0,
            safe_memory_budget_bytes: 0,
            available_disk_bytes: 0,
            is_apple_silicon: false,
            memory_label: "Unknown".to_string(),
        });
    let mirror = q.mirror.as_deref().or(cfg.hf_mirror_url.as_deref());
    let opts = registry::SearchModelsOptions {
        source,
        query: &q.q,
        mirror_url: mirror,
        proxy: cfg.http_proxy.as_deref(),
        page,
        page_size,
        sort,
        category: q.category.as_deref(),
        force_refresh: q.refresh.unwrap_or(false),
    };
    match registry::search_models_page(&opts, &hw).await {
        Ok(result) => Json(result).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Debug, Deserialize)]
struct VariantsQuery {
    #[serde(default)]
    source: Option<String>,
    repo_id: String,
    #[serde(default)]
    mirror: Option<String>,
}

async fn models_variants(
    State(state): State<AppState>,
    Query(q): Query<VariantsQuery>,
) -> Response {
    let source = parse_source(q.source.as_deref());
    let cfg = prism_ai_core::RuntimeConfig::load(&state.paths.config_file);
    let models_dir = cfg.resolved_models_dir();
    let hw = tokio::task::spawn_blocking(move || probe_hardware(&models_dir))
        .await
        .unwrap_or_else(|_| prism_ai_core::HardwareInfo {
            total_memory_bytes: 0,
            safe_memory_budget_bytes: 0,
            available_disk_bytes: 0,
            is_apple_silicon: false,
            memory_label: "Unknown".to_string(),
        });
    let mirror = q.mirror.as_deref().or(cfg.hf_mirror_url.as_deref());
    match registry::fetch_variants(source, &q.repo_id, mirror, cfg.http_proxy.as_deref(), &hw).await
    {
        Ok(variants) => Json(json!({ "variants": variants })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn models_jobs(State(state): State<AppState>) -> Json<Value> {
    let jobs = state.downloads.list_jobs().await;
    Json(json!({ "jobs": jobs }))
}

async fn models_pull(State(state): State<AppState>, Json(req): Json<PullRequest>) -> Response {
    match state.downloads.enqueue_pull(req).await {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Debug, Deserialize)]
struct CancelJobQuery {
    #[serde(default)]
    delete_partial: bool,
}

async fn models_cancel_job(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<CancelJobQuery>,
) -> Response {
    match state.downloads.cancel_job(&id, q.delete_partial).await {
        Ok(job) => Json(job).into_response(),
        Err(err) => error_response(err),
    }
}

async fn models_resume_job(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    match state.downloads.resume_job(&id).await {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(err) => error_response(err),
    }
}

async fn models_quick_test(
    State(state): State<AppState>,
    Json(req): Json<QuickTestRequest>,
) -> Response {
    match state.backend.run_quick_test(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn models_quick_test_stream(
    State(state): State<AppState>,
    Json(req): Json<QuickTestRequest>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (tx, rx) = mpsc::channel(64);
    let backend = state.backend.clone();
    tokio::spawn(async move {
        let _ = backend.run_quick_test_stream(req, tx).await;
    });

    let s = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|ev| {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
            (Ok(Event::default().data(data)), rx)
        })
    });
    Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
}

async fn events_sse(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events.subscribe();
    let s = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => serde_json::to_string(&ev)
            .ok()
            .map(|data| Ok(Event::default().data(data))),
        Err(_) => None,
    });
    Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

// MARK: - Agents Endpoints

async fn agents_list(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.agents.list_agents_sync()).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn agents_patch(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PatchAgentRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.agents.patch_agent_sync(&decoded, req)).await {
        Ok(Ok(info)) => Json(info).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn agents_batch(
    State(state): State<AppState>,
    Json(req): Json<BatchAgentsRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.agents.batch_update_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn agents_create_custom(
    State(state): State<AppState>,
    Json(req): Json<CreateCustomAgentRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.agents.create_custom_agent_sync(req)).await {
        Ok(Ok(info)) => (StatusCode::CREATED, Json(info)).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn agents_delete_custom(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.agents.delete_custom_agent_sync(&decoded)).await {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn agents_setup_all(
    State(state): State<AppState>,
    body: Option<Json<SetupAllAgentsRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match tokio::task::spawn_blocking(move || state.agents.setup_all_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

// MARK: - Skills Endpoints

async fn skills_list(State(state): State<AppState>) -> Response {
    match state.skills.list_skills().await {
        Ok(skills) => Json(json!({ "skills": skills })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_get_one(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match state.skills.get_skill(&decoded).await {
        Ok(detail) => Json(detail).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_delete_one(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match state.skills.delete_skill(&decoded).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_delete_unmanaged(
    State(state): State<AppState>,
    Json(req): Json<DeleteUnmanagedSkillRequest>,
) -> Response {
    match state.skills.delete_unmanaged_skill(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_deploy_enabled(
    State(state): State<AppState>,
    body: Option<Json<DeployEnabledSkillsRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match state.skills.deploy_enabled(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_matrix(State(state): State<AppState>) -> Response {
    match state.skills.get_matrix().await {
        Ok(matrix) => Json(matrix).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_conflicts(State(state): State<AppState>) -> Response {
    match state.skills.list_conflicts().await {
        Ok(conflicts) => Json(json!({ "conflicts": conflicts })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_adopt(State(state): State<AppState>, Json(req): Json<AdoptSkillRequest>) -> Response {
    match state.skills.adopt_skill(req).await {
        Ok(skill) => Json(skill).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_adopt_batch(
    State(state): State<AppState>,
    Json(req): Json<AdoptBatchRequest>,
) -> Response {
    match state.skills.adopt_batch(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_resolve_batch(
    State(state): State<AppState>,
    Json(req): Json<ResolveBatchRequest>,
) -> Response {
    match state.skills.resolve_batch(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_pause_batch(
    State(state): State<AppState>,
    Json(req): Json<PauseBatchRequest>,
) -> Response {
    match state.skills.pause_batch(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Debug, Deserialize)]
struct DiscoverSkillsQuery {
    #[serde(default = "default_discover_tab")]
    tab: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    page: u32,
    #[serde(default = "default_discover_limit")]
    limit: u32,
    #[serde(default)]
    refresh: bool,
}

fn default_discover_tab() -> String {
    "all-time".to_string()
}

fn default_discover_limit() -> u32 {
    30
}

async fn skills_discover(
    State(state): State<AppState>,
    Query(q): Query<DiscoverSkillsQuery>,
) -> Response {
    match state
        .skills
        .discover_skills(&q.tab, &q.q, q.page, q.limit, q.refresh)
        .await
    {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_install_remote(
    State(state): State<AppState>,
    Json(req): Json<InstallRemoteSkillRequest>,
) -> Response {
    match state.skills.install_remote_skill(req).await {
        Ok(skill) => (StatusCode::CREATED, Json(skill)).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_check_updates(
    State(state): State<AppState>,
    body: Option<Json<CheckUpdatesRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match state.skills.check_updates(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_update_all(
    State(state): State<AppState>,
    body: Option<Json<UpdateAllSkillsRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match state.skills.update_all_skills(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_versions(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match state.skills.list_skill_versions(&decoded).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_switch_version(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SwitchVersionRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match state.skills.switch_skill_version(&decoded, req).await {
        Ok(skill) => Json(skill).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_deploy(
    State(state): State<AppState>,
    Json(req): Json<DeploySkillsRequest>,
) -> Response {
    match state.skills.deploy_skills(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_undeploy(
    State(state): State<AppState>,
    Json(req): Json<UndeploySkillsRequest>,
) -> Response {
    match state.skills.undeploy_skills(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_sync(
    State(state): State<AppState>,
    body: Option<Json<SyncSkillsRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match state.skills.sync_skills(req).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_pause(State(state): State<AppState>, Json(req): Json<PauseSkillRequest>) -> Response {
    match state.skills.pause_skill(req).await {
        Ok(skill) => Json(skill).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_resolve(
    State(state): State<AppState>,
    Json(req): Json<ResolveConflictRequest>,
) -> Response {
    match state.skills.resolve_conflict(req).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_create(
    State(state): State<AppState>,
    Json(req): Json<CreateSkillRequest>,
) -> Response {
    match state.skills.create_skill(req).await {
        Ok(skill) => (StatusCode::CREATED, Json(skill)).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_import(
    State(state): State<AppState>,
    Json(req): Json<ImportSkillRequest>,
) -> Response {
    match state.skills.import_skill(req).await {
        Ok(skill) => (StatusCode::CREATED, Json(skill)).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_list_presets(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "presets": state.skills.list_presets().await }))
}

async fn skills_save_preset(State(state): State<AppState>, Json(preset): Json<SkillPreset>) -> Response {
    match state.skills.save_preset(preset).await {
        Ok(p) => Json(p).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_delete_preset(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.skills.delete_preset(&id).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_add_project(
    State(state): State<AppState>,
    Json(req): Json<AddProjectRequest>,
) -> Response {
    match state.skills.add_project(req).await {
        Ok(proj) => (StatusCode::CREATED, Json(proj)).into_response(),
        Err(err) => error_response(err),
    }
}

async fn skills_remove_project(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.skills.remove_project(&id).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => error_response(err),
    }
}

// MARK: - MCP Endpoints

async fn mcp_list_servers(State(state): State<AppState>) -> Response {
    match state.mcp.list_servers().await {
        Ok(servers) => Json(json!({
            "servers": servers,
            "secret_backend": state.mcp.secret_backend(),
        }))
        .into_response(),
        Err(err) => error_response(err),
    }
}

async fn mcp_create_server(
    State(state): State<AppState>,
    Json(req): Json<UpsertMcpServerRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.mcp.create_server_sync(req)).await {
        Ok(Ok(srv)) => (StatusCode::CREATED, Json(srv)).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_patch_server(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(patch_req): Json<PatchMcpServerRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.mcp.update_server_sync(&decoded, patch_req)).await {
        Ok(Ok(srv)) => Json(srv).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct DeleteMcpQuery {
    #[serde(default = "default_true_bool")]
    remove_from_agents: bool,
}

async fn mcp_delete_server(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<DeleteMcpQuery>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || {
        state.mcp.delete_server_sync(&decoded, q.remove_from_agents)
    })
    .await
    {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_set_server_agents(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SetMcpServerAgentsRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.mcp.set_server_agents_sync(&decoded, req)).await
    {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_apply_enabled(
    State(state): State<AppState>,
    body: Option<Json<ApplyEnabledMcpRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match tokio::task::spawn_blocking(move || state.mcp.apply_enabled_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_delete_discovered(
    State(state): State<AppState>,
    Json(req): Json<DeleteDiscoveredMcpRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.mcp.delete_discovered_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_openbot_export(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.mcp.get_openbot_export_sync(&decoded)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_discovered(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.mcp.discover_sync()).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_import_batch(
    State(state): State<AppState>,
    body: Option<Json<ImportBatchMcpRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or(ImportBatchMcpRequest {
        items: Vec::new(),
        migrate_plaintext: true,
    });
    match tokio::task::spawn_blocking(move || state.mcp.import_batch_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_toggle_batch(
    State(state): State<AppState>,
    Json(req): Json<ToggleBatchMcpRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.mcp.toggle_batch_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_probe_all(State(state): State<AppState>) -> Response {
    match state.mcp.probe_all_enabled().await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn mcp_set_secret(
    State(state): State<AppState>,
    Json(req): Json<SetSecretRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.mcp.set_secret_sync(req)).await {
        Ok(Ok(srv)) => Json(srv).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_delete_secret(
    State(state): State<AppState>,
    Path((server_id, key)): Path<(String, String)>,
) -> Response {
    let sid = urlencoding::decode(&server_id)
        .map(|s| s.into_owned())
        .unwrap_or(server_id);
    let k = urlencoding::decode(&key)
        .map(|s| s.into_owned())
        .unwrap_or(key);
    match tokio::task::spawn_blocking(move || state.mcp.delete_secret_sync(&sid, &k)).await {
        Ok(Ok(srv)) => Json(srv).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_migrate_plaintext(
    State(state): State<AppState>,
    Json(req): Json<MigratePlaintextRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.mcp.migrate_plaintext_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_probe(State(state): State<AppState>, Json(req): Json<ProbeMcpRequest>) -> Response {
    match state.mcp.probe_server(&req.server_id).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn mcp_sync_preview(
    State(state): State<AppState>,
    body: Option<Json<SyncMcpRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match tokio::task::spawn_blocking(move || state.mcp.sync_preview_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_sync_apply(
    State(state): State<AppState>,
    body: Option<Json<SyncMcpRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match tokio::task::spawn_blocking(move || state.mcp.sync_apply_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_list_backups(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.mcp.list_backups_sync()).await {
        Ok(Ok(backups)) => Json(json!({ "backups": backups })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn mcp_rollback(State(state): State<AppState>, Json(req): Json<RollbackRequest>) -> Response {
    match tokio::task::spawn_blocking(move || state.mcp.rollback_sync(&req.backup_id)).await {
        Ok(Ok(entry)) => Json(entry).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

// MARK: - Unified Model Hub Endpoints

async fn hub_scan(State(state): State<AppState>) -> Response {
    let jobs = state.downloads.list_jobs().await;
    match tokio::task::spawn_blocking(move || state.model_hub.scan_sync(&jobs)).await {
        Ok(Ok(summary)) => Json(summary).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

#[derive(Debug, Default, Deserialize)]
struct HubAssetsQuery {
    category: Option<String>,
    source_tool: Option<String>,
    query: Option<String>,
    enabled: Option<bool>,
}

async fn hub_list_assets(
    State(state): State<AppState>,
    Query(q): Query<HubAssetsQuery>,
) -> Response {
    match tokio::task::spawn_blocking(move || {
        state.model_hub.list_assets_sync(
            q.category.as_deref(),
            q.source_tool.as_deref(),
            q.query.as_deref(),
            q.enabled,
        )
    })
    .await
    {
        Ok(Ok(assets)) => Json(json!({ "assets": assets })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_list_unmanaged(State(state): State<AppState>) -> Response {
    let jobs = state.downloads.list_jobs().await;
    match tokio::task::spawn_blocking(move || state.model_hub.list_unmanaged_sync(&jobs)).await {
        Ok(Ok(items)) => Json(json!({ "items": items })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

#[derive(Debug, Deserialize)]
struct IgnorePathRequest {
    path: String,
}

async fn hub_ignore_unmanaged(
    State(state): State<AppState>,
    Json(req): Json<IgnorePathRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.model_hub.ignore_unmanaged_sync(&req.path)).await {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_get_asset(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let jobs = state.downloads.list_jobs().await;
    let running: Vec<String> = state
        .backend
        .list_running()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|m| m.name)
        .collect();
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.model_hub.get_asset_detail_sync(&decoded, &jobs, &running)).await {
        Ok(Ok(detail)) => Json(detail).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_adopt(State(state): State<AppState>, Json(req): Json<AdoptRequest>) -> Response {
    match tokio::task::spawn_blocking(move || state.model_hub.adopt_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_toggle_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ToggleAssetRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.model_hub.toggle_asset_sync(&decoded, req.enabled)).await {
        Ok(Ok(asset)) => Json(asset).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_asset_matrix(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.model_hub.matrix_sync(&decoded)).await {
        Ok(Ok(matrix)) => Json(matrix).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_share_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ShareRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match state.model_hub.share_asset(&decoded, req).await {
        Ok(entry) => Json(entry).into_response(),
        Err(err) => error_response(err),
    }
}

async fn hub_unshare_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UnshareRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match state.model_hub.unshare_asset(&decoded, &req.tool_id).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn hub_health(State(state): State<AppState>) -> Response {
    let jobs = state.downloads.list_jobs().await;
    match tokio::task::spawn_blocking(move || state.model_hub.health_sync(&jobs)).await {
        Ok(Ok(health)) => Json(health).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_dedupe_preview(State(state): State<AppState>) -> Response {
    let jobs = state.downloads.list_jobs().await;
    match tokio::task::spawn_blocking(move || state.model_hub.dedupe_preview_sync(&jobs)).await {
        Ok(Ok(preview)) => Json(preview).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

#[derive(Debug, Deserialize)]
struct DedupeApplyBody {
    plan_id: String,
}

async fn hub_dedupe_apply(
    State(state): State<AppState>,
    Json(req): Json<DedupeApplyBody>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.model_hub.dedupe_apply_sync(&req.plan_id)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_cleanup_partials(
    State(state): State<AppState>,
    body: Option<Json<CleanupPartialsRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    let jobs = state.downloads.list_jobs().await;
    match tokio::task::spawn_blocking(move || state.model_hub.cleanup_partials_sync(req, &jobs)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_delete_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<DeleteAssetRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    let jobs = state.downloads.list_jobs().await;
    let running: Vec<String> = state
        .backend
        .list_running()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|m| m.name)
        .collect();
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match state.model_hub.delete_asset(&decoded, req, &jobs, &running).await {
        Ok(res) => Json(res).into_response(),
        Err(err) => error_response(err),
    }
}

async fn hub_get_settings(State(state): State<AppState>) -> Json<prism_ai_core::model_hub::ModelHubSettings> {
    Json(state.model_hub.get_settings_sync())
}

async fn hub_patch_settings(
    State(state): State<AppState>,
    Json(patch): Json<ModelHubSettingsPatch>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.model_hub.patch_settings_sync(patch)).await {
        Ok(Ok(settings)) => Json(settings).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_migrate_preview(
    State(state): State<AppState>,
    Json(req): Json<MigrateRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.model_hub.migrate_preview_sync(&req.target_root)).await {
        Ok(Ok(plan)) => Json(plan).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn hub_migrate_apply(
    State(state): State<AppState>,
    Json(req): Json<MigrateRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.model_hub.migrate_apply_sync(&req.target_root)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

// MARK: - Memory & Sessions v2.0 Endpoints

async fn memory_list_core_blocks(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.list_core_blocks_sync()).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_create_core_block(
    State(state): State<AppState>,
    Json(req): Json<CreateCoreBlockRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.create_core_block_sync(req)).await {
        Ok(Ok(block)) => (StatusCode::CREATED, Json(block)).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_patch_core_block(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PatchCoreBlockRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.memory.patch_core_block_sync(&decoded, req)).await {
        Ok(Ok(block)) => Json(block).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

#[derive(Debug, Default, Deserialize)]
struct DeleteCoreBlockQuery {
    #[serde(default)]
    promote_to_tier1: bool,
}

async fn memory_delete_core_block(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<DeleteCoreBlockQuery>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.memory.delete_core_block_sync(&decoded, q.promote_to_tier1)).await {
        Ok(Ok(promoted)) => Json(json!({ "ok": true, "promoted_entry": promoted })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_list_entries(
    State(state): State<AppState>,
    Query(q): Query<MemoryQuery>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.list_entries_sync(q)).await {
        Ok(Ok(entries)) => Json(json!({ "entries": entries })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_get_entry(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.memory.get_entry_detail_sync(&decoded, true)).await {
        Ok(Ok(detail)) => Json(detail).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_create_entry(
    State(state): State<AppState>,
    Json(req): Json<CreateMemoryRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.create_entry_sync(req)).await {
        Ok(Ok(res)) => {
            let status = if res.staged {
                StatusCode::ACCEPTED
            } else {
                StatusCode::CREATED
            };
            (status, Json(res)).into_response()
        }
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_supersede_entry(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SupersedeMemoryRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.memory.supersede_entry_sync(&decoded, req)).await {
        Ok(Ok(entry)) => (StatusCode::CREATED, Json(entry)).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_patch_entry(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PatchMemoryRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.memory.patch_entry_sync(&decoded, req)).await {
        Ok(Ok(entry)) => Json(entry).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_delete_entry(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.memory.delete_entry_sync(&decoded)).await {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_list_conflicts(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.list_conflicts_sync()).await {
        Ok(Ok(conflicts)) => Json(json!({ "conflicts": conflicts })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_resolve_conflict(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<MemoryResolveConflictRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.memory.resolve_conflict_sync(&decoded, req)).await {
        Ok(Ok(entry)) => Json(entry).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_create_link(
    State(state): State<AppState>,
    Json(req): Json<LinkRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.create_link_sync(req)).await {
        Ok(Ok(link)) => (StatusCode::CREATED, Json(link)).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

#[derive(Debug, Deserialize)]
struct DeleteLinkQuery {
    src_id: String,
    dst_id: String,
    rel_type: String,
}

async fn memory_delete_link(
    State(state): State<AppState>,
    Query(q): Query<DeleteLinkQuery>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.delete_link_sync(&q.src_id, &q.dst_id, &q.rel_type)).await {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

#[derive(Debug, Default, Deserialize)]
struct StagingQuery {
    source_kind: Option<String>,
}

async fn memory_list_staging(
    State(state): State<AppState>,
    Query(q): Query<StagingQuery>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.list_staging_sync(q.source_kind.as_deref())).await {
        Ok(Ok(items)) => Json(json!({ "items": items })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_propose_staging(
    State(state): State<AppState>,
    Json(req): Json<ProposeMemoryRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.propose_to_staging_sync(req)).await {
        Ok(Ok(item)) => (StatusCode::ACCEPTED, Json(item)).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_decide_staging(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<DecideStagingRequest>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || state.memory.decide_staging_sync(&decoded, req)).await {
        Ok(Ok(item)) => Json(item).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_approve_safe_batch(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.approve_safe_batch_sync()).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_list_sync_batches(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.list_sync_batches_sync()).await {
        Ok(Ok(batches)) => Json(json!({ "batches": batches })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_rollback_sync_batch(
    State(state): State<AppState>,
    Path(batch_id): Path<String>,
) -> Response {
    let decoded = urlencoding::decode(&batch_id).map(|s| s.into_owned()).unwrap_or(batch_id);
    match tokio::task::spawn_blocking(move || state.memory.rollback_sync_batch_sync(&decoded)).await {
        Ok(Ok(summary)) => Json(summary).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_list_distill_jobs(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.list_distill_jobs_sync()).await {
        Ok(Ok(jobs)) => Json(json!({ "jobs": jobs })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_phase4_embeddings_stub() -> Json<Value> {
    Json(json!({ "ok": false, "phase": 4, "message": "Phase 4 local embeddings are OFF by default (D-MEM-3)." }))
}

async fn memory_phase4_distill_stub() -> Json<Value> {
    Json(json!({ "ok": false, "phase": 4, "message": "Phase 4 background distillation is OFF by default (D-MEM-3)." }))
}

async fn memory_lint(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.memory.lint_memories_sync()).await {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn memory_phase4_hint(State(state): State<AppState>) -> Response {
    let names: Vec<String> = state
        .model_hub
        .list_assets_sync(None, None, None, None)
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.display_name)
        .collect();
    Json(MemoryManager::build_phase4_hint(&names)).into_response()
}

// Sessions endpoints

async fn sessions_list_sources(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.sessions.list_sources_sync()).await {
        Ok(Ok(sources)) => Json(json!({ "sources": sources })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn sessions_patch_source(
    State(state): State<AppState>,
    Path(tool_id): Path<String>,
    Json(req): Json<PatchSessionSourceRequest>,
) -> Response {
    let decoded = urlencoding::decode(&tool_id).map(|s| s.into_owned()).unwrap_or(tool_id);
    match tokio::task::spawn_blocking(move || state.sessions.patch_source_sync(&decoded, req)).await {
        Ok(Ok(src)) => Json(src).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn sessions_scan(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.sessions.scan_enabled_sources_sync()).await {
        Ok(Ok(rep)) => Json(rep).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn sessions_rebuild_cache(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.sessions.rebuild_cache_sync()).await {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn sessions_search(
    State(state): State<AppState>,
    Query(q): Query<SessionSearchQuery>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.sessions.search_sessions_sync(q)).await {
        Ok(Ok(hits)) => Json(json!({ "hits": hits })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

#[derive(Debug, Default, Deserialize)]
struct SessionDetailQuery {
    #[serde(default)]
    from: i64,
    #[serde(default = "default_session_max_chars")]
    max_chars: usize,
}

fn default_session_max_chars() -> usize {
    8000
}

async fn sessions_get_detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<SessionDetailQuery>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || {
        state.sessions.get_session_detail_sync(&decoded, q.from, q.max_chars)
    })
    .await
    {
        Ok(Ok(detail)) => Json(detail).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn sessions_handoff(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<HandoffRequest>>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    let req = body.map(|b| b.0).unwrap_or_default();
    match tokio::task::spawn_blocking(move || state.sessions.generate_handoff_sync(&decoded, req)).await {
        Ok(Ok(h)) => Json(h).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn sessions_promote_to_staging(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let decoded = urlencoding::decode(&id).map(|s| s.into_owned()).unwrap_or(id);
    match tokio::task::spawn_blocking(move || {
        let handoff = state.sessions.generate_handoff_sync(&decoded, HandoffRequest::default())?;
        let content = if !handoff.decisions.is_empty() {
            handoff.decisions.join("\n")
        } else {
            handoff.goal.clone()
        };
        state.memory.propose_to_staging_sync(ProposeMemoryRequest {
            source_kind: "mcp_propose".to_string(),
            source_ref: handoff.source_session_ref,
            op: "add".to_string(),
            target_id: None,
            title: handoff.goal.chars().take(64).collect(),
            content,
            why: "Promoted from cross-tool session handoff".to_string(),
            scope_kind: "global".to_string(),
            scope_key: String::new(),
            kind: "decision".to_string(),
            tags: vec!["session-handoff".to_string()],
            clock_drift: false,
        })
    })
    .await
    {
        Ok(Ok(item)) => (StatusCode::ACCEPTED, Json(item)).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

// Bridge endpoints

#[derive(Debug, Default, Deserialize)]
struct BridgeRuleQuery {
    #[serde(default)]
    include_why: bool,
}

async fn bridge_list_rules(
    State(state): State<AppState>,
    Query(q): Query<BridgeRuleQuery>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory_bridge.list_rule_targets_sync(q.include_why)).await {
        Ok(Ok(targets)) => Json(json!({ "targets": targets })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn bridge_preview_rules(
    State(state): State<AppState>,
    body: Option<Json<RulePreviewRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match tokio::task::spawn_blocking(move || state.memory_bridge.preview_rule_targets_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn bridge_apply_rules(
    State(state): State<AppState>,
    Json(req): Json<RuleApplyRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory_bridge.apply_rule_targets_sync(req)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn bridge_mcp_status(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || state.memory_bridge.get_mcp_config_status_sync(&state.mcp)).await {
        Ok(targets) => Json(json!({ "targets": targets })).into_response(),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn bridge_install_mcp(
    State(state): State<AppState>,
    Json(req): Json<InstallMemoryMcpRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory_bridge.install_mcp_config_sync(req, &state.mcp)).await {
        Ok(Ok(())) => Json(json!({ "ok": true })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn bridge_mcp_snippet() -> Json<prism_ai_memory::MemoryMcpSnippets> {
    Json(MemoryBridgeManager::mcp_snippets())
}

#[derive(Debug, Default, Deserialize)]
struct WikiQuery {
    root: Option<String>,
}

async fn bridge_wiki_status(
    State(state): State<AppState>,
    Query(q): Query<WikiQuery>,
) -> Json<prism_ai_memory::WikiBridgeStatus> {
    Json(state.memory_bridge.wiki_status_sync(q.root.as_deref()))
}

#[derive(Debug, Deserialize)]
struct WikiIndexBody {
    root: String,
}

async fn bridge_wiki_index(
    State(state): State<AppState>,
    Json(body): Json<WikiIndexBody>,
) -> Response {
    match tokio::task::spawn_blocking(move || {
        state.memory_bridge.wiki_index_readonly_sync(std::path::Path::new(&body.root))
    })
    .await
    {
        Ok(Ok(summary)) => Json(summary).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

async fn bridge_wiki_append(
    State(state): State<AppState>,
    Json(req): Json<WikiAppendRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || state.memory_bridge.wiki_append_inbox_sync(req)).await {
        Ok(Ok(path)) => Json(json!({ "ok": true, "path": path })).into_response(),
        Ok(Err(err)) => error_response(err),
        Err(e) => error_response(CoreError::Runtime(e.to_string())),
    }
}

// MARK: - LAN Secure Sync Endpoints (Wave 2B)

async fn sync_status(State(state): State<AppState>) -> Response {
    match state.sync.status().await {
        Ok(st) => Json(st).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_patch_settings(
    State(state): State<AppState>,
    Json(patch): Json<SyncSettingsPatch>,
) -> Response {
    match state.sync.patch_settings(patch).await {
        Ok(st) => Json(st).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_list_nearby(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "devices": state.sync.list_nearby() }))
}

async fn sync_scan_nearby(State(state): State<AppState>) -> Response {
    match state.sync.scan_nearby().await {
        Ok(devices) => Json(json!({ "devices": devices })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_all_now(State(state): State<AppState>) -> Response {
    match state.sync.sync_all_online().await {
        Ok(outcomes) => Json(json!({
            "synced_peers": outcomes.len(),
            "sent_items": outcomes.iter().map(|o| o.sent_items).sum::<usize>(),
            "recv_items": outcomes.iter().map(|o| o.recv_items).sum::<usize>(),
            "sanitized_count": outcomes.iter().map(|o| o.sanitized_count).sum::<usize>(),
            "blocked_count": outcomes.iter().map(|o| o.blocked_count).sum::<usize>(),
        }))
        .into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_panic_lock(State(state): State<AppState>) -> Response {
    match state.sync.panic_lock().await {
        Ok(st) => Json(st).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_pairing_host(
    State(state): State<AppState>,
    body: Option<Json<prism_ai_sync::PairingHostRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match state.sync.host_pairing_with_options(req).await {
        Ok(resp) => Json(resp).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_pairing_join(
    State(state): State<AppState>,
    Json(req): Json<PairingJoinRequest>,
) -> Response {
    match state.sync.join_pairing(req).await {
        Ok(resp) => Json(resp).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_pairing_confirm(
    State(state): State<AppState>,
    Json(req): Json<PairingConfirmRequest>,
) -> Response {
    match state.sync.confirm_pairing(req).await {
        Ok(resp) => Json(resp).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_pairing_cancel(State(state): State<AppState>) -> Response {
    match state.sync.cancel_pairing().await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_list_networks(State(state): State<AppState>) -> Response {
    match state.sync.list_networks() {
        Ok(networks) => Json(json!({ "networks": networks })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_trust_current_network(
    State(state): State<AppState>,
    body: Option<Json<TrustCurrentNetworkRequest>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    match state.sync.trust_current_network(req).await {
        Ok(net) => Json(net).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_remove_network(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    match state.sync.remove_network(&id).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_list_peers(State(state): State<AppState>) -> Response {
    match state.sync.list_peers().await {
        Ok(peers) => Json(json!({ "peers": peers })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_patch_peer(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(patch): Json<PatchPeerRequest>,
) -> Response {
    match state.sync.patch_peer(&id, patch) {
        Ok(peer) => Json(peer).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_peer_now(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    match state.sync.sync_now(&id).await {
        Ok(o) => Json(json!({
            "peer_id": o.peer_id,
            "peer_name": o.peer_name,
            "domains_synced": o.domains_synced,
            "sent_items": o.sent_items,
            "sent_bytes": o.sent_bytes,
            "recv_items": o.recv_items,
            "recv_bytes": o.recv_bytes,
            "sanitized_count": o.sanitized_count,
            "blocked_count": o.blocked_count,
            "held_count": o.held_count,
            "skipped_local_only": o.skipped_local_only,
            "batch_ids": o.batch_ids,
        }))
        .into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_pause_peer(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.sync.set_peer_paused(&id, true) {
        Ok(peer) => Json(peer).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_resume_peer(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.sync.set_peer_paused(&id, false) {
        Ok(peer) => Json(peer).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Debug, Default, Deserialize)]
struct RevokeBody {
    reason: Option<String>,
}

async fn sync_revoke_peer(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<RevokeBody>>,
) -> Response {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "user_revoked".to_string());
    match state.sync.revoke_peer(&id, &reason).await {
        Ok(()) => Json(json!({ "ok": true, "local_history_preserved": true })).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Debug, Default, Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn sync_list_audit(
    State(state): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> Response {
    match state.sync.list_audit(q.limit.unwrap_or(100)) {
        Ok(entries) => Json(json!({ "entries": entries })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_rollback_batch(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    match state.sync.rollback_batch(&id).await {
        Ok(()) => Json(json!({ "ok": true, "batch_id": id })).into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Debug, Default, Deserialize)]
struct HeldQuery {
    pending_only: Option<bool>,
}

async fn sync_list_held_items(
    State(state): State<AppState>,
    Query(q): Query<HeldQuery>,
) -> Response {
    match state.sync.list_held_items(q.pending_only.unwrap_or(true)) {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(err) => error_response(err),
    }
}

async fn sync_resolve_held_item(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ResolveHeldItemRequest>,
) -> Response {
    let is_skip = req.action == "skip_forever";
    match state.sync.resolve_held_item(&id, req).await {
        Ok(item) => {
            if is_skip && item.domain_id == "memory" {
                let _ = state.memory.mark_entry_local_only_sync(&item.record_id);
            }
            Json(item).into_response()
        }
        Err(err) => error_response(err),
    }
}
