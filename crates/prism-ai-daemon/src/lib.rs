// SPDX-License-Identifier: MIT

pub mod routes;
pub mod security;
pub mod watchdog;

use axum::middleware;
use prism_ai_core::{
    cleanup_orphan_part_files, db::DbProfile, write_owner_only_file, AgentsManager, AppPaths,
    Aria2RpcClient, DaemonEvent, DownloadManager, LocalLLMBackend, LogSource, McpManager,
    ModelHubManager, OllamaBackend, RuntimeConfig, SharedStateLock, SkillsManager,
    SystemSecretStore, PROTOCOL_VERSION,
};
use prism_ai_memory::{
    MemoryBridgeManager, MemoryManager, MemorySyncAdapter, SessionsManager, SessionsSyncAdapter,
};
use prism_ai_sync::{SyncManager, SyncRuntimeConfig};
use routes::{build_router, AppState};
use security::{generate_token, security_middleware, SecurityState};
use serde_json::json;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, RwLock};

pub struct ServeOptions {
    pub parent_pid: Option<u32>,
    pub stdin_watchdog: bool,
    pub write_lockfile: bool,
    pub data_dir: Option<std::path::PathBuf>,
    pub home_dir: Option<std::path::PathBuf>,
}

pub fn build_secured_router(state: AppState, token: String) -> axum::Router {
    let sec = SecurityState { token };
    build_router(state).layer(middleware::from_fn_with_state(sec, security_middleware))
}

pub struct InitializedDaemon {
    pub state: AppState,
    pub config: Arc<RwLock<RuntimeConfig>>,
    pub paths: AppPaths,
    pub shutdown_rx: watch::Receiver<Option<bool>>,
}

pub async fn init_app_state(opts: &ServeOptions) -> Result<InitializedDaemon, Box<dyn std::error::Error>> {
    let paths = AppPaths::discover_with_overrides(opts.data_dir.clone(), opts.home_dir.clone());
    let _ = paths.ensure_dirs();
    let _ = cleanup_orphan_part_files(&paths.model_pulls_dir);

    let cfg_val = RuntimeConfig::load(&paths.config_file);
    let config = Arc::new(RwLock::new(cfg_val.clone()));
    let (events, _) = broadcast::channel::<DaemonEvent>(256);
    let backend = OllamaBackend::new(paths.clone(), config.clone(), events.clone());
    let aria2 = Aria2RpcClient::new(paths.clone());
    let downloads = DownloadManager::new(backend.clone(), aria2.clone(), events.clone());
    let model_hub = ModelHubManager::new(paths.clone(), backend.clone(), events.clone());
    let state_lock = SharedStateLock::new();
    let skills = SkillsManager::new(paths.clone(), config.clone(), state_lock.clone());
    let secret_store = SystemSecretStore::from_env();
    let mcp = McpManager::new(paths.clone(), secret_store.clone(), state_lock.clone());
    let agents = AgentsManager::new(paths.clone(), skills.clone(), mcp.clone(), state_lock.clone());
    let sync = SyncManager::open(
        &paths,
        secret_store,
        Some(events.clone()),
        SyncRuntimeConfig::from_env(),
    )?;
    let memory = MemoryManager::open_with_peer_id(
        &paths,
        DbProfile::Memory,
        Some(events.clone()),
        Some(sync.local_peer_id()),
    )?;
    let sessions = SessionsManager::open(&paths, DbProfile::Sessions, Some(events.clone()))?;
    sync.register_adapter(Arc::new(MemorySyncAdapter::new(memory.clone())))
        .await;
    sync.register_adapter(Arc::new(SessionsSyncAdapter::new(
        sessions.clone(),
        sync.local_peer_id(),
    )))
    .await;
    sync.start_background();
    let memory_bridge = MemoryBridgeManager::new(paths.clone(), memory.clone(), state_lock);

    let (shutdown_tx, shutdown_rx) = watch::channel::<Option<bool>>(Some(false));
    let state = AppState {
        backend,
        aria2,
        downloads,
        model_hub,
        skills,
        mcp,
        agents,
        memory,
        sessions,
        memory_bridge,
        sync,
        events,
        shutdown_tx,
        paths: paths.clone(),
    };

    Ok(InitializedDaemon {
        state,
        config,
        paths,
        shutdown_rx,
    })
}

pub async fn run_server(opts: ServeOptions) -> Result<(), Box<dyn std::error::Error>> {
    let InitializedDaemon {
        state,
        config,
        paths,
        mut shutdown_rx,
    } = init_app_state(&opts).await?;
    let backend = state.backend.clone();
    let aria2 = state.aria2.clone();
    let sync = state.sync.clone();
    let events = state.events.clone();
    let shutdown_tx = state.shutdown_tx.clone();

    let token = generate_token();
    let app = build_secured_router(state, token.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    let handshake = json!({
        "protocol_version": PROTOCOL_VERSION,
        "pid": std::process::id(),
        "port": port,
        "token": token,
    });
    if opts.write_lockfile {
        let _ = write_owner_only_file(&paths.daemon_lock_file, handshake.to_string().as_bytes());
    }

    // Print line-1 handshake frame directly to stdout; NEVER log the token.
    {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{handshake}")?;
        stdout.flush()?;
    }

    backend
        .append_log(
            LogSource::Core,
            "info",
            &format!("prism-ai daemon listening on 127.0.0.1:{port} (pid={})", std::process::id()),
        )
        .await;

    if opts.stdin_watchdog {
        watchdog::spawn_stdin_watchdog(shutdown_tx.clone());
    }
    if let Some(ppid) = opts.parent_pid {
        watchdog::spawn_parent_pid_watchdog(ppid, shutdown_tx.clone());
    }

    // Keep config in sync on disk patches by periodically checking or broadcasting /api/ps changes.
    let poller_backend = backend.clone();
    let poller_events = events.clone();
    let poller_paths = paths.clone();
    let poller_cfg = config.clone();
    let poller_task = tokio::spawn(async move {
        let mut prev_running: Vec<prism_ai_core::RunningModelState> = Vec::new();
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        loop {
            interval.tick().await;
            let loaded_cfg = RuntimeConfig::load(&poller_paths.config_file);
            *poller_cfg.write().await = loaded_cfg;
            let status = poller_backend.detect_status_and_broadcast().await;
            if matches!(
                status.ownership,
                prism_ai_core::RuntimeOwnership::Managed | prism_ai_core::RuntimeOwnership::Attached
            ) {
                if let Ok(running) = poller_backend.list_running().await {
                    if running != prev_running {
                        prev_running = running.clone();
                        let _ = poller_events.send(DaemonEvent::RunningModels(running));
                    }
                }
            } else if !prev_running.is_empty() {
                prev_running.clear();
                let _ = poller_events.send(DaemonEvent::RunningModels(Vec::new()));
            }
        }
    });

    let server_result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.changed().await;
        })
        .await;

    poller_task.abort();
    sync.shutdown().await;
    aria2.shutdown_self_managed().await;

    let stop_override = *shutdown_tx.borrow();
    let should_stop_ollama = stop_override.unwrap_or_else(|| {
        RuntimeConfig::load(&paths.config_file).stop_on_exit
    });
    if should_stop_ollama && backend.is_managed_running().await.is_some() {
        let _ = backend.stop_managed().await;
    }

    if opts.write_lockfile {
        let _ = std::fs::remove_file(&paths.daemon_lock_file);
    }

    server_result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use tower::ServiceExt;

    fn make_test_app_with_dir(token: &str) -> (axum::Router, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_path_buf();
        let paths = AppPaths::from_roots_with_home(
            home.join("cfg"),
            home.join("data"),
            home.join("cache"),
            home.join("run"),
            home,
        );
        let _ = paths.ensure_dirs();
        let cfg = Arc::new(RwLock::new(RuntimeConfig::default()));
        let (events, _) = broadcast::channel(32);
        let backend = OllamaBackend::new(paths.clone(), cfg.clone(), events.clone());
        let aria2 = Aria2RpcClient::new(paths.clone());
        let downloads = DownloadManager::new(backend.clone(), aria2.clone(), events.clone());
        let model_hub = ModelHubManager::new_with_trash(
            paths.clone(),
            Arc::new(prism_ai_core::model_hub::MockTrashMover::new()),
            false,
        );
        let state_lock = SharedStateLock::new();
        let skills = SkillsManager::new(paths.clone(), cfg, state_lock.clone());
        let secret_store: Arc<dyn prism_ai_core::SecretStore> =
            Arc::new(prism_ai_core::InMemorySecretStore::new());
        let mcp = McpManager::new(paths.clone(), secret_store.clone(), state_lock.clone());
        let agents = AgentsManager::new(paths.clone(), skills.clone(), mcp.clone(), state_lock.clone());
        let sync_cfg = SyncRuntimeConfig {
            allow_loopback: true,
            enable_mdns: false,
            ..Default::default()
        };
        let sync = SyncManager::open(&paths, secret_store, Some(events.clone()), sync_cfg).unwrap();
        let memory = MemoryManager::open_with_peer_id(
            &paths,
            DbProfile::Memory,
            Some(events.clone()),
            Some(sync.local_peer_id()),
        )
        .unwrap();
        let sessions = SessionsManager::open(&paths, DbProfile::Sessions, Some(events.clone())).unwrap();
        let memory_bridge = MemoryBridgeManager::new(paths.clone(), memory.clone(), state_lock);
        let (shutdown_tx, _) = watch::channel(Some(false));
        let state = AppState {
            backend,
            aria2,
            downloads,
            model_hub,
            skills,
            mcp,
            agents,
            memory,
            sessions,
            memory_bridge,
            sync,
            events,
            shutdown_tx,
            paths,
        };
        (build_secured_router(state, token.to_string()), tmp)
    }

    fn make_test_app(token: &str) -> axum::Router {
        let (router, tmp) = make_test_app_with_dir(token);
        std::mem::forget(tmp);
        router
    }

    #[tokio::test]
    async fn enforces_bearer_host_and_origin_security() {
        let token = generate_token();
        assert_eq!(token.len(), 64);
        let app = make_test_app(&token);

        // Missing Authorization -> 401
        let req = Request::builder()
            .uri("/v1/system/hello")
            .header(header::HOST, "127.0.0.1:12345")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Wrong Authorization -> 401
        let req = Request::builder()
            .uri("/v1/system/hello")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, "Bearer wrongtoken")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Evil Host header -> 403
        let req = Request::builder()
            .uri("/v1/system/hello")
            .header(header::HOST, "evil.example:80")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Cross-site Origin header -> 403
        let req = Request::builder()
            .uri("/v1/system/hello")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Valid loopback + Bearer -> 200
        let req = Request::builder()
            .uri("/v1/system/hello")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn hello_capabilities_and_skills_mcp_endpoints_respond() {
        let token = generate_token();
        let app = make_test_app(&token);

        let req = Request::builder()
            .uri("/v1/system/hello")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v["capabilities"],
            json!(["models", "model_hub", "skills", "mcp", "memory", "sessions", "sync"])
        );

        for uri in [
            "/v1/skills",
            "/v1/skills/matrix",
            "/v1/mcp/servers",
            "/v1/mcp/discovered",
            "/v1/models/hub/assets",
            "/v1/models/hub/unmanaged",
            "/v1/models/hub/health",
            "/v1/models/hub/settings",
        ] {
            let r = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:12345")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(r).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "endpoint failed: {uri}");
        }

        // Verify new Phase 2.1 batch/version routes are mounted before /v1/skills/{id}
        let pause_req = Request::builder()
            .method("POST")
            .uri("/v1/skills/pause-batch")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"skill_ids":[],"paused_here":false}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(pause_req).await.unwrap().status(), StatusCode::OK);

        let mcp_toggle = Request::builder()
            .method("POST")
            .uri("/v1/mcp/toggle-batch")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"server_ids":[],"enabled":true}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(mcp_toggle).await.unwrap().status(), StatusCode::OK);

        // Model Hub endpoints must reject unauthenticated / cross-origin callers.
        let hub_unauth = Request::builder()
            .uri("/v1/models/hub/assets")
            .header(header::HOST, "127.0.0.1:12345")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(hub_unauth).await.unwrap().status(), StatusCode::UNAUTHORIZED);

        let hub_evil_origin = Request::builder()
            .uri("/v1/models/hub/health")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(hub_evil_origin).await.unwrap().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn aria2_attach_validates_loopback_and_resume_endpoint_handles_missing_job() {
        use axum::routing::post;
        use axum::Json;
        use tokio::net::TcpListener;

        let token = generate_token();
        let app = make_test_app(&token);

        // Reject non-loopback rpc_url -> 400
        let bad_req = Request::builder()
            .method("POST")
            .uri("/v1/runtime/aria2/attach")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"rpc_url":"http://evil.example:6800/jsonrpc","secret":"abc"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(bad_req).await.unwrap().status(), StatusCode::BAD_REQUEST);

        // Mock loopback aria2 RPC
        let mock_rpc = axum::Router::new().route(
            "/jsonrpc",
            post(|Json(body): Json<serde_json::Value>| async move {
                let method = body["method"].as_str().unwrap_or("");
                match method {
                    "aria2.getVersion" => Json(json!({ "result": { "version": "1.37.0" } })),
                    "aria2.getGlobalStat" => Json(json!({
                        "result": { "numActive": "0", "numWaiting": "0", "numStopped": "0", "downloadSpeed": "0" }
                    })),
                    _ => Json(json!({ "result": "OK" })),
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { let _ = axum::serve(listener, mock_rpc).await; });

        let attach_req = Request::builder()
            .method("POST")
            .uri("/v1/runtime/aria2/attach")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(r#"{{"rpc_url":"http://{addr}/jsonrpc","secret":"secret123","owner":"prismkit","pid":1234}}"#)))
            .unwrap();
        let attach_resp = app.clone().oneshot(attach_req).await.unwrap();
        assert_eq!(attach_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(attach_resp.into_body(), 1024 * 64).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["ownership"], "attached_host");
        assert_eq!(v["version"], "1.37.0");

        let status_req = Request::builder()
            .uri("/v1/runtime/aria2/status")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(status_req).await.unwrap().status(), StatusCode::OK);

        let detach_req = Request::builder()
            .method("DELETE")
            .uri("/v1/runtime/aria2/attach")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(detach_req).await.unwrap().status(), StatusCode::OK);

        let resume_req = Request::builder()
            .method("POST")
            .uri("/v1/models/jobs/missing-id/resume")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(resume_req).await.unwrap().status(), StatusCode::NOT_FOUND);

        srv.abort();
    }

    #[tokio::test]
    async fn agents_and_delete_routes_are_mounted_before_wildcards() {
        let token = generate_token();
        let app = make_test_app(&token);

        for (method, uri, body) in [
            ("GET", "/v1/agents", ""),
            ("POST", "/v1/agents/batch", r#"{"preset":"detected_only"}"#),
            ("POST", "/v1/agents/setup-all", r#"{"apply_skills":true,"apply_mcp":true}"#),
            ("POST", "/v1/skills/deploy-enabled", r#"{}"#),
            ("POST", "/v1/mcp/apply-enabled", r#"{}"#),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, "127.0.0.1:12345")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "route failed: {method} {uri}");
        }

        // Delete non-existent skill -> 404 (proves DELETE /v1/skills/{id} is mounted)
        let del_skill = Request::builder()
            .method("DELETE")
            .uri("/v1/skills/missing-skill")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(del_skill).await.unwrap().status(), StatusCode::NOT_FOUND);

        // Delete read-only MCP discovered -> 400
        let del_ro = Request::builder()
            .method("POST")
            .uri("/v1/mcp/discovered/delete")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"source_agent":"openbot","name":"foo"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(del_ro).await.unwrap().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn ac_mem_25_memory_sessions_bridge_routes_and_auth() {
        let token = generate_token();
        let app = make_test_app(&token);

        // Unauthorized rejected on new endpoints
        for uri in [
            "/v1/memory/core-blocks",
            "/v1/memory/entries",
            "/v1/memory/staging",
            "/v1/sessions/sources",
            "/v1/memory/bridge/rule-targets",
        ] {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:12345")
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        }

        // Cross-origin rejected
        let evil = Request::builder()
            .uri("/v1/memory/core-blocks")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(evil).await.unwrap().status(), StatusCode::FORBIDDEN);

        // Valid GETs succeed
        for uri in [
            "/v1/memory/core-blocks",
            "/v1/memory/entries",
            "/v1/memory/conflicts",
            "/v1/memory/staging",
            "/v1/memory/sync-batches",
            "/v1/memory/distill/jobs",
            "/v1/sessions/sources",
            "/v1/sessions/search",
            "/v1/memory/bridge/rule-targets",
            "/v1/memory/bridge/mcp-config",
            "/v1/memory/bridge/mcp-config/snippet",
            "/v1/memory/bridge/wiki/status",
        ] {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:12345")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK, "failed {uri}");
        }

        // Static routes before wildcards
        let approve_safe = Request::builder()
            .method("POST")
            .uri("/v1/memory/staging/approve-safe-batch")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(approve_safe).await.unwrap().status(), StatusCode::OK);

        let rebuild = Request::builder()
            .method("POST")
            .uri("/v1/sessions/rebuild-cache")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(rebuild).await.unwrap().status(), StatusCode::OK);

        // PEM private key hard-blocked -> 422
        let pem = Request::builder()
            .method("POST")
            .uri("/v1/memory/entries")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"title":"k","content":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(pem).await.unwrap().status(), StatusCode::UNPROCESSABLE_ENTITY);

        // openbot.db hard-blocked -> 403
        let ob = Request::builder()
            .method("PATCH")
            .uri("/v1/sessions/sources/openbot")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"enabled":true,"export_paths":["/tmp/openbot.db"]}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(ob).await.unwrap().status(), StatusCode::FORBIDDEN);

        // openbot mcp-config install hard-blocked -> 403
        let ob_mcp = Request::builder()
            .method("POST")
            .uri("/v1/memory/bridge/mcp-config/install")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"agent_id":"openbot"}"#))
            .unwrap();
        assert_eq!(app.clone().oneshot(ob_mcp).await.unwrap().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn ac_sync_21_daemon_sync_routes_auth_and_public_ip_reject() {
        let token = generate_token();
        let app = make_test_app(&token);

        // /v1/health alias returns capabilities including "sync"
        let health = Request::builder()
            .uri("/v1/health")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let h_resp = app.clone().oneshot(health).await.unwrap();
        assert_eq!(h_resp.status(), StatusCode::OK);
        let h_bytes = axum::body::to_bytes(h_resp.into_body(), 64 * 1024).await.unwrap();
        let h_json: serde_json::Value = serde_json::from_slice(&h_bytes).unwrap();
        assert!(h_json["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sync"));

        // Unauthenticated / evil Origin rejected on /v1/sync/*
        for uri in ["/v1/sync/status", "/v1/sync/peers", "/v1/sync/audit", "/v1/sync/networks"] {
            let unauth = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:12345")
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(unauth).await.unwrap().status(), StatusCode::UNAUTHORIZED);

            let evil = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:12345")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(evil).await.unwrap().status(), StatusCode::FORBIDDEN);
        }

        // Valid GETs succeed and never expose private key material
        for uri in [
            "/v1/sync/status",
            "/v1/sync/nearby",
            "/v1/sync/networks",
            "/v1/sync/peers",
            "/v1/sync/audit",
            "/v1/sync/sanitized-items",
        ] {
            let req = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:12345")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "failed {uri}");
            let body = String::from_utf8(
                axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap().to_vec(),
            )
            .unwrap();
            assert!(!body.contains("ed25519_seed_hex"));
            assert!(!body.contains("PRIVATE KEY"));
        }

        // Public IP rejected on /v1/sync/pairing/join -> 400 ERR_PUBLIC_IP_FORBIDDEN
        let pub_ip = Request::builder()
            .method("POST")
            .uri("/v1/sync/pairing/join")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"endpoint":"8.8.8.8:9443","pin":"123456"}"#))
            .unwrap();
        let resp = app.clone().oneshot(pub_ip).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], "ERR_PUBLIC_IP_FORBIDDEN");

        // GET /v1/sync/networks is always empty in Zero-Trust Always-On mode
        let nets_req = Request::builder()
            .uri("/v1/sync/networks")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let nets_resp = app.clone().oneshot(nets_req).await.unwrap();
        assert_eq!(nets_resp.status(), StatusCode::OK);
        let nbytes = axum::body::to_bytes(nets_resp.into_body(), 64 * 1024).await.unwrap();
        let nv: serde_json::Value = serde_json::from_slice(&nbytes).unwrap();
        assert_eq!(nv["networks"], json!([]));

        // POST /v1/sync/networks/trust-current is permanently rejected -> 400 ERR_NETWORK_TRUST_DISABLED
        let trust_req = Request::builder()
            .method("POST")
            .uri("/v1/sync/networks/trust-current")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"label":"Home","user_confirmed_private_lan":true}"#))
            .unwrap();
        let trust_resp = app.clone().oneshot(trust_req).await.unwrap();
        assert_eq!(trust_resp.status(), StatusCode::BAD_REQUEST);
        let tbytes = axum::body::to_bytes(trust_resp.into_body(), 64 * 1024).await.unwrap();
        let tv: serde_json::Value = serde_json::from_slice(&tbytes).unwrap();
        assert!(
            tv["message"]
                .as_str()
                .unwrap_or("")
                .contains("ERR_NETWORK_TRUST_DISABLED"),
            "unexpected trust-current response: {tv}"
        );

        // Zero-Trust pairing opens directly without any network trust prerequisite and forces strict 128-bit secret
        let host_req = Request::builder()
            .method("POST")
            .uri("/v1/sync/pairing/host")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let host_resp = app.clone().oneshot(host_req).await.unwrap();
        assert_eq!(host_resp.status(), StatusCode::OK);
        let hbytes = axum::body::to_bytes(host_resp.into_body(), 64 * 1024).await.unwrap();
        let hv: serde_json::Value = serde_json::from_slice(&hbytes).unwrap();
        assert_eq!(hv["strict_pairing"], true);
        assert_eq!(hv["pin"].as_str().unwrap_or("").len(), 6);
        assert_eq!(hv["qr_secret"].as_str().unwrap_or("").len(), 32);

        // Emergency panic-lock endpoint succeeds and leaves sync disabled
        let panic_req = Request::builder()
            .method("POST")
            .uri("/v1/sync/panic-lock")
            .header(header::HOST, "127.0.0.1:12345")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let panic_resp = app.clone().oneshot(panic_req).await.unwrap();
        assert_eq!(panic_resp.status(), StatusCode::OK);
        let pbytes = axum::body::to_bytes(panic_resp.into_body(), 64 * 1024).await.unwrap();
        let pv: serde_json::Value = serde_json::from_slice(&pbytes).unwrap();
        assert_eq!(pv["enabled"], false);
        assert_eq!(pv["strict_pairing"], true);
        assert_eq!(pv["network_security_mode"], "zero_trust_always");
        assert_eq!(pv["trusted_networks_only"], false);
    }
}
