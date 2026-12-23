// SPDX-License-Identifier: MIT

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use prism_ai_core::{
    AppPaths, Aria2RpcClient, DaemonEvent, DownloadFileSpec, DownloadJobState, DownloadManager,
    DownloadMode, LocalLLMBackend, ModelSource, OllamaBackend, PullRequest, QuickTestRequest,
    RuntimeConfig, RuntimeOwnership,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, RwLock};

#[derive(Clone)]
struct MockState {
    deleted: Arc<RwLock<Vec<String>>>,
    unloaded: Arc<RwLock<Vec<String>>>,
    chat_requests: Arc<RwLock<Vec<Value>>>,
    version_hits: Arc<AtomicUsize>,
}

async fn mock_version(State(s): State<MockState>) -> Json<Value> {
    s.version_hits.fetch_add(1, Ordering::SeqCst);
    Json(json!({ "version": "0.40.25-mock" }))
}

async fn mock_tags() -> Json<Value> {
    Json(json!({
        "models": [
            {
                "name": "qwen3.5:4b",
                "size": 2_900_000_000u64,
                "modified_at": "2026-12-20T00:00:00Z",
                "details": {
                    "family": "qwen35",
                    "parameter_size": "4.0B",
                    "quantization_level": "Q4_K_M"
                },
                "capabilities": ["vision", "tools"]
            }
        ]
    }))
}

async fn mock_ps() -> Json<Value> {
    Json(json!({
        "models": [
            {
                "name": "qwen3.5:4b",
                "size": 3_100_000_000u64,
                "size_vram": 3_100_000_000u64,
                "context_length": 4096,
                "expires_at": "2099-01-01T00:05:00Z"
            }
        ]
    }))
}

async fn mock_show(Json(body): Json<Value>) -> Json<Value> {
    let _name = body.get("name").and_then(|v| v.as_str()).unwrap_or("");
    Json(json!({
        "details": {
            "family": "qwen35",
            "parameter_size": "4.0B",
            "quantization_level": "Q4_K_M"
        },
        "model_info": {
            "qwen35.context_length": 32768
        },
        "capabilities": ["vision", "tools"],
        "system": "You are helpful.",
        "modelfile": "FROM qwen3.5:4b"
    }))
}

async fn mock_generate(State(s): State<MockState>, Json(body): Json<Value>) -> Json<Value> {
    if let Some(m) = body.get("model").and_then(|v| v.as_str()) {
        if body.get("keep_alive").and_then(|v| v.as_i64()) == Some(0) {
            s.unloaded.write().await.push(m.to_string());
        }
    }
    Json(json!({ "done": true }))
}

async fn mock_delete(State(s): State<MockState>, Json(body): Json<Value>) -> StatusCode {
    if let Some(m) = body.get("name").and_then(|v| v.as_str()) {
        s.deleted.write().await.push(m.to_string());
    }
    StatusCode::OK
}

async fn mock_chat(State(s): State<MockState>, Json(body): Json<Value>) -> Response {
    s.chat_requests.write().await.push(body);
    let ndjson = concat!(
        "{\"message\":{\"content\":\"Hello \"},\"done\":false}\n",
        "{\"message\":{\"content\":\"world!\"},\"done\":false}\n",
        "{\"message\":{\"content\":\"\"},\"done\":true,\"prompt_eval_count\":12,\"eval_count\":20,\"eval_duration\":500000000,\"load_duration\":120000000}\n"
    );
    (StatusCode::OK, ndjson).into_response()
}

#[tokio::test]
async fn attached_mock_ollama_full_model_lifecycle() {
    let state = MockState {
        deleted: Arc::new(RwLock::new(Vec::new())),
        unloaded: Arc::new(RwLock::new(Vec::new())),
        chat_requests: Arc::new(RwLock::new(Vec::new())),
        version_hits: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .route("/api/version", get(mock_version))
        .route("/api/tags", get(mock_tags))
        .route("/api/ps", get(mock_ps))
        .route("/api/show", post(mock_show))
        .route("/api/generate", post(mock_generate))
        .route("/api/delete", delete(mock_delete))
        .route("/api/chat", post(mock_chat))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_roots(
        tmp.path().join("cfg"),
        tmp.path().join("data"),
        tmp.path().join("cache"),
        tmp.path().join("run"),
    );
    let cfg = Arc::new(RwLock::new(RuntimeConfig {
        host_url: format!("http://{addr}"),
        ..Default::default()
    }));
    let (tx, _rx) = broadcast::channel(32);
    let backend = OllamaBackend::new(paths, cfg.clone(), tx);

    // Must detect existing external server as Attached and refuse to stop it.
    let status = backend.detect_status().await;
    assert_eq!(status.ownership, RuntimeOwnership::Attached);
    assert_eq!(status.version.as_deref(), Some("0.40.25-mock"));
    assert!(backend.stop_managed().await.is_err());

    // Installed / running / show
    let installed = backend.list_installed().await.unwrap();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].name, "qwen3.5:4b");
    assert_eq!(installed[0].quantization.as_deref(), Some("Q4_K_M"));

    let running = backend.list_running().await.unwrap();
    assert_eq!(running.len(), 1);
    assert_eq!(running[0].size_vram_bytes, 3_100_000_000);

    let show = backend.show_model("qwen3.5:4b").await.unwrap();
    assert_eq!(show.context_length, Some(32768));

    // Quick test explicitly passes num_ctx and think: false, computes ~40 tok/s
    let res = backend
        .run_quick_test(QuickTestRequest {
            model_name: "qwen3.5:4b".to_string(),
            system_prompt: Some("polish".to_string()),
            prompt: "hi".to_string(),
            prompt_preset: Some("polish".to_string()),
            num_ctx: 4096,
            thinking_enabled: false,
            unload_after: false,
        })
        .await
        .unwrap();
    assert_eq!(res.output_preview, "Hello world!");
    assert_eq!(res.output_tokens, 20);
    assert!((res.decode_tokens_per_sec - 40.0).abs() < 0.5);
    assert!(!res.was_cold_load);
    let sent = state.chat_requests.read().await;
    assert_eq!(sent[0]["options"]["num_ctx"], 4096);
    assert_eq!(sent[0]["think"], false);

    // Unload & delete
    backend.unload_model("qwen3.5:4b").await.unwrap();
    assert_eq!(state.unloaded.read().await.as_slice(), &["qwen3.5:4b"]);

    backend.delete_model("qwen3.5:4b").await.unwrap();
    assert_eq!(state.deleted.read().await.as_slice(), &["qwen3.5:4b"]);

    // Attached server is still alive and responding!
    assert_eq!(
        backend.probe_ollama_version(&format!("http://{addr}")).await.as_deref(),
        Some("0.40.25-mock")
    );
    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn pull_from_stopped_state_auto_starts_managed_ollama() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    // Pick an ephemeral free port, then drop the listener so fake ollama binds it.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let host_url = format!("http://127.0.0.1:{port}");

    let fake_ollama = tmp.path().join("fake-ollama");
    let script = r#"#!/usr/bin/env python3
import http.server, json, os, sys

if len(sys.argv) < 2 or sys.argv[1] != "serve":
    sys.exit(0)

host = os.environ.get("OLLAMA_HOST", "127.0.0.1:11434")
addr, port_s = host.rsplit(":", 1)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        if self.path == "/api/version":
            body = json.dumps({"version": "0.99.0-fake"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        if self.path == "/api/pull":
            lines = (
                json.dumps({"status": "pulling manifest"}) + "\n"
                + json.dumps({"status": "downloading", "completed": 50, "total": 100}) + "\n"
                + json.dumps({"status": "success", "completed": 100, "total": 100}) + "\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", str(len(lines)))
            self.end_headers()
            self.wfile.write(lines)
        else:
            self.send_response(404)
            self.end_headers()

http.server.ThreadingHTTPServer((addr, int(port_s)), Handler).serve_forever()
"#;
    std::fs::write(&fake_ollama, script).unwrap();
    let mut perms = std::fs::metadata(&fake_ollama).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_ollama, perms).unwrap();

    let paths = AppPaths::from_roots(
        tmp.path().join("cfg"),
        tmp.path().join("data"),
        tmp.path().join("cache"),
        tmp.path().join("run"),
    );
    let cfg = Arc::new(RwLock::new(RuntimeConfig {
        ollama_path: Some(fake_ollama.to_string_lossy().into_owned()),
        host_url: host_url.clone(),
        ..Default::default()
    }));
    let (tx, mut rx) = broadcast::channel(64);
    let backend = OllamaBackend::new(paths.clone(), cfg, tx.clone());
    let aria2 = Aria2RpcClient::new(paths);
    let downloads = DownloadManager::new(backend.clone(), aria2, tx);

    let initial = backend.detect_status().await;
    assert_eq!(initial.ownership, RuntimeOwnership::Stopped);

    let job = downloads
        .enqueue_pull(PullRequest {
            pull_ref: "qwen3:0.6b".to_string(),
            source: ModelSource::Ollama,
            mode: None,
            estimated_bytes: None,
            download_urls: Vec::new(),
            files: Vec::new(),
            repo_id: None,
            mirror_url: None,
            local_tag: None,
        })
        .await
        .unwrap();

    let mut saw_starting_text = false;
    let mut completed = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(12);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
            Ok(Ok(DaemonEvent::DownloadJob(j))) if j.id == job.id => {
                if j.status_text.as_deref() == Some("正在启动 Ollama 服务…") {
                    saw_starting_text = true;
                }
                if j.state == DownloadJobState::Completed {
                    completed = true;
                    break;
                }
                if j.state == DownloadJobState::Failed {
                    panic!("Job unexpectedly failed: {:?}", j.error_message);
                }
            }
            Ok(Ok(_)) => {}
            _ => {}
        }
    }

    let after_status = backend.detect_status().await;
    let _ = backend.stop_managed().await;

    assert!(saw_starting_text, "expected auto-start status message");
    assert!(completed, "expected pull job to complete after auto-start");
    assert_eq!(after_status.ownership, RuntimeOwnership::Managed);
    assert_eq!(after_status.version.as_deref(), Some("0.99.0-fake"));
}

#[tokio::test]
async fn mirror_direct_streaming_import_uploads_blobs_deletes_staging_and_registers_mmproj() {
    use axum::body::Bytes;
    use axum::extract::Path as AxumPath;
    use sha2::{Digest, Sha256};

    let shard1 = b"GGUF-shard-one-payload".to_vec();
    let mmproj = b"GGUF-mmproj-payload".to_vec();
    let sha_shard1 = hex::encode(Sha256::digest(&shard1));
    let sha_mmproj = hex::encode(Sha256::digest(&mmproj));

    let uploaded_blobs: Arc<RwLock<Vec<String>>> = Arc::new(RwLock::new(Vec::new()));
    let created_payloads: Arc<RwLock<Vec<Value>>> = Arc::new(RwLock::new(Vec::new()));
    let existing_digest = format!("sha256:{sha_mmproj}");

    let s1 = shard1.clone();
    let mp = mmproj.clone();
    let up = uploaded_blobs.clone();
    let cr = created_payloads.clone();
    let ex = existing_digest.clone();

    let app = Router::new()
        .route("/files/model-00001-of-00001.gguf", get(move || {
            let b = s1.clone();
            async move { (StatusCode::OK, b) }
        }))
        .route("/files/mmproj-f16.gguf", get(move || {
            let b = mp.clone();
            async move { (StatusCode::OK, b) }
        }))
        .route("/api/version", get(|| async { Json(json!({ "version": "0.40.25-mock" })) }))
        .route(
            "/api/blobs/{digest}",
            axum::routing::head(move |AxumPath(digest): AxumPath<String>| {
                let ex = ex.clone();
                async move {
                    if digest == ex {
                        StatusCode::OK
                    } else {
                        StatusCode::NOT_FOUND
                    }
                }
            })
            .post(move |AxumPath(digest): AxumPath<String>, body: Bytes| {
                let up = up.clone();
                async move {
                    if !body.is_empty() {
                        up.write().await.push(digest);
                        StatusCode::CREATED
                    } else {
                        StatusCode::BAD_REQUEST
                    }
                }
            }),
        )
        .route(
            "/api/create",
            post(move |Json(body): Json<Value>| {
                let cr = cr.clone();
                async move {
                    cr.write().await.push(body);
                    (StatusCode::OK, "{\"status\":\"success\"}\n").into_response()
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_roots(
        tmp.path().join("cfg"),
        tmp.path().join("data"),
        tmp.path().join("cache"),
        tmp.path().join("run"),
    );
    let _ = paths.ensure_dirs();
    let cfg = Arc::new(RwLock::new(RuntimeConfig {
        host_url: format!("http://{addr}"),
        aria2_enabled: false, // Exercise reqwest fallback + streaming /api/blobs + /api/create pipeline cleanly.
        ..Default::default()
    }));
    let (tx, mut rx) = broadcast::channel(64);
    let backend = OllamaBackend::new(paths.clone(), cfg, tx.clone());
    let aria2 = Aria2RpcClient::new(paths.clone());
    let downloads = DownloadManager::new(backend, aria2, tx);

    let job = downloads
        .enqueue_pull(PullRequest {
            pull_ref: "hf.co/Test/VLM:Q4_K_M".to_string(),
            source: ModelSource::Huggingface,
            mode: Some(DownloadMode::MirrorDirectImport),
            estimated_bytes: Some((shard1.len() + mmproj.len()) as u64),
            download_urls: Vec::new(),
            files: vec![
                DownloadFileSpec {
                    path: "model-00001-of-00001.gguf".to_string(),
                    download_url: format!("http://{addr}/files/model-00001-of-00001.gguf"),
                    fallback_url: None,
                    size_bytes: shard1.len() as u64,
                    sha256: Some(sha_shard1.clone()),
                    is_companion: false,
                },
                DownloadFileSpec {
                    path: "mmproj-f16.gguf".to_string(),
                    download_url: format!("http://{addr}/files/mmproj-f16.gguf"),
                    fallback_url: None,
                    size_bytes: mmproj.len() as u64,
                    sha256: Some(sha_mmproj.clone()),
                    is_companion: true,
                },
            ],
            repo_id: Some("Test/VLM".to_string()),
            mirror_url: None,
            local_tag: Some("test-vlm:q4".to_string()),
        })
        .await
        .unwrap();

    let mut final_job = None;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(DaemonEvent::DownloadJob(j))) =
            tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await
        {
            if j.id == job.id && j.state.is_terminal() {
                final_job = Some(j);
                break;
            }
        }
    }
    let finished = final_job.expect("expected job to finish");
    assert_eq!(finished.state, DownloadJobState::Completed, "err: {:?}", finished.error_message);

    // mmproj returned HEAD 200 so only shard1 should have been POSTed
    let uploaded = uploaded_blobs.read().await;
    assert_eq!(uploaded.as_slice(), &[format!("sha256:{sha_shard1}")]);

    // /api/create received BOTH shard1 and mmproj in `files` map
    let created = created_payloads.read().await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["model"], "test-vlm:q4");
    assert_eq!(created[0]["files"]["model-00001-of-00001.gguf"], format!("sha256:{sha_shard1}"));
    assert_eq!(created[0]["files"]["mmproj-f16.gguf"], format!("sha256:{sha_mmproj}"));

    // Staging dir removed after upload
    assert!(!paths.model_pulls_dir.join(&job.id).exists());
    srv.abort();
}
