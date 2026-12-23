// SPDX-License-Identifier: MIT

use crate::backend::{LocalLLMBackend, ProgressSender};
use crate::config::RuntimeConfig;
use crate::error::{CoreError, Result};
use crate::paths::AppPaths;
use crate::redact::redact_sensitive;
use crate::types::{
    BackendCapabilities, BenchmarkResult, DaemonEvent, InstalledModel, LogLine, LogSource,
    ModelShowInfo, ModelSource, PullRequest, QuickTestRequest, QuickTestStreamEvent,
    RunningModelState, RuntimeOwnership, RuntimeStatus,
};
use async_trait::async_trait;
use chrono::Utc;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};

const MAX_LOG_LINES: usize = 500;
const LM_STUDIO_MODELS_URL: &str = "http://127.0.0.1:1234/v1/models";

pub struct ManagedChild {
    pub pid: u32,
    pub child: Child,
}

#[derive(Clone)]
pub struct OllamaBackend {
    pub(crate) paths: AppPaths,
    pub(crate) config: Arc<RwLock<RuntimeConfig>>,
    pub(crate) local_http: reqwest::Client,
    pub(crate) managed: Arc<Mutex<Option<ManagedChild>>>,
    pub(crate) start_lock: Arc<Mutex<()>>,
    pub(crate) logs: Arc<Mutex<VecDeque<LogLine>>>,
    pub(crate) events: broadcast::Sender<DaemonEvent>,
    pub(crate) last_status: Arc<RwLock<Option<RuntimeStatus>>>,
}

impl OllamaBackend {
    pub fn new(
        paths: AppPaths,
        config: Arc<RwLock<RuntimeConfig>>,
        events: broadcast::Sender<DaemonEvent>,
    ) -> Self {
        let local_http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(60))
            .build()
            .expect("build loopback http client");
        Self {
            paths,
            config,
            local_http,
            managed: Arc::new(Mutex::new(None)),
            start_lock: Arc::new(Mutex::new(())),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            events,
            last_status: Arc::new(RwLock::new(None)),
        }
    }

    pub fn loopback_client(&self) -> &reqwest::Client {
        &self.local_http
    }

    pub async fn host_url(&self) -> String {
        self.config.read().await.host_url.clone()
    }

    pub async fn append_log(&self, source: LogSource, level: &str, message: &str) {
        let line = LogLine {
            timestamp: Utc::now().to_rfc3339(),
            source,
            level: level.to_string(),
            message: redact_sensitive(message),
        };
        {
            let mut buf = self.logs.lock().await;
            if buf.len() >= MAX_LOG_LINES {
                buf.pop_front();
            }
            buf.push_back(line.clone());
        }
        let _ = self.events.send(DaemonEvent::LogLine(line));
    }

    pub async fn recent_logs(&self, source: Option<LogSource>) -> Vec<LogLine> {
        let buf = self.logs.lock().await;
        buf.iter()
            .filter(|l| source.as_ref().map(|s| *s == l.source).unwrap_or(true))
            .cloned()
            .collect()
    }

    pub async fn clear_logs(&self, source: Option<LogSource>) {
        let mut buf = self.logs.lock().await;
        match source {
            None => buf.clear(),
            Some(s) => buf.retain(|l| l.source != s),
        }
    }

    pub async fn is_managed_running(&self) -> Option<u32> {
        let mut guard = self.managed.lock().await;
        if let Some(mc) = guard.as_mut() {
            match mc.child.try_wait() {
                Ok(None) => return Some(mc.pid),
                _ => {
                    *guard = None;
                }
            }
        }
        None
    }

    pub async fn probe_ollama_version(&self, host_url: &str) -> Option<String> {
        let url = format!("{}/api/version", host_url.trim_end_matches('/'));
        let resp = self
            .local_http
            .get(url)
            .timeout(Duration::from_millis(1200))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let json: serde_json::Value = resp.json().await.ok()?;
        json.get("version")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| Some("unknown".to_string()))
    }

    pub async fn probe_lm_studio(&self) -> bool {
        let Ok(resp) = self
            .local_http
            .get(LM_STUDIO_MODELS_URL)
            .timeout(Duration::from_millis(800))
            .send()
            .await
        else {
            return false;
        };
        if !resp.status().is_success() {
            return false;
        }
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            return false;
        };
        let has_data = val.get("data").and_then(|v| v.as_array()).is_some();
        let is_list = val.get("object").and_then(|v| v.as_str()) == Some("list");
        has_data && (is_list || val["data"].as_array().map(|a| !a.is_empty()).unwrap_or(false))
    }

    pub async fn detect_status_and_broadcast(&self) -> RuntimeStatus {
        let status = self.detect_status().await;
        let changed = {
            let mut prev = self.last_status.write().await;
            let diff = prev.as_ref() != Some(&status);
            *prev = Some(status.clone());
            diff
        };
        if changed {
            let _ = self
                .events
                .send(DaemonEvent::RuntimeStatus(status.clone()));
        }
        status
    }

    pub fn scan_offline_manifests(&self, models_dir: &Path) -> Vec<InstalledModel> {
        scan_ollama_offline_manifests(models_dir)
    }

    pub async fn run_quick_test_stream(
        &self,
        req: QuickTestRequest,
        tx: mpsc::Sender<QuickTestStreamEvent>,
    ) -> Result<BenchmarkResult> {
        crate::models::run_quick_test_stream(self, req, tx).await
    }

    pub async fn unload_all_models(&self) -> Result<usize> {
        let running = self.list_running().await?;
        let count = running.len();
        for model in running {
            self.unload_model(&model.name).await?;
        }
        let _ = self.events.send(DaemonEvent::RunningModels(Vec::new()));
        Ok(count)
    }

    pub async fn start_managed_impl(&self, cfg: &RuntimeConfig) -> Result<RuntimeStatus> {
        let _start_guard = self.start_lock.lock().await;
        // Never spawn a second instance if Ollama is already responding.
        if let Some(version) = self.probe_ollama_version(&cfg.host_url).await {
            let cli_path = resolve_ollama_binary(cfg.ollama_path.as_deref())
                .map(|p| p.to_string_lossy().into_owned());
            let managed_pid = self.is_managed_running().await;
            let status = RuntimeStatus {
                cli_path: cli_path.clone(),
                host_url: cfg.host_url.clone(),
                ownership: if managed_pid.is_some() {
                    RuntimeOwnership::Managed
                } else {
                    RuntimeOwnership::Attached
                },
                pid: managed_pid,
                version: Some(version),
                has_desktop_conflict: detect_desktop_conflict(cli_path.as_deref()),
                systemd_managed: detect_systemd_managed(),
                lm_studio_detected: self.probe_lm_studio().await,
                error_message: None,
            };
            *self.last_status.write().await = Some(status.clone());
            let _ = self
                .events
                .send(DaemonEvent::RuntimeStatus(status.clone()));
            return Ok(status);
        }

        let Some(binary) = resolve_ollama_binary(cfg.ollama_path.as_deref()) else {
            return Err(CoreError::NotInstalled);
        };

        let starting = RuntimeStatus {
            cli_path: Some(binary.to_string_lossy().into_owned()),
            host_url: cfg.host_url.clone(),
            ownership: RuntimeOwnership::Starting,
            pid: None,
            version: None,
            has_desktop_conflict: detect_desktop_conflict(Some(&binary.to_string_lossy())),
            systemd_managed: false,
            lm_studio_detected: false,
            error_message: None,
        };
        let _ = self.events.send(DaemonEvent::RuntimeStatus(starting));

        let env_map = build_ollama_serve_env(cfg, std::env::var("NO_PROXY").ok().as_deref());
        let mut cmd = Command::new(&binary);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        cmd.arg("serve")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);
        for (k, v) in &env_map {
            cmd.env(k, v);
        }

        self.append_log(
            LogSource::Ollama,
            "info",
            &format!(
                "Starting managed Ollama: {} serve (OLLAMA_HOST={}, OLLAMA_KEEP_ALIVE={})",
                binary.display(),
                cfg.ollama_host_env_value(),
                cfg.keep_alive
            ),
        )
        .await;

        let mut child = cmd.spawn().map_err(|e| {
            CoreError::Runtime(format!("Failed to spawn {}: {e}", binary.display()))
        })?;
        let pid = child.id().unwrap_or(0);

        if let Some(stdout) = child.stdout.take() {
            let backend = self.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if !line.trim().is_empty() {
                        backend.append_log(LogSource::Ollama, "info", &line).await;
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let backend = self.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if !line.trim().is_empty() {
                        backend.append_log(LogSource::Ollama, "stderr", &line).await;
                    }
                }
            });
        }

        *self.managed.lock().await = Some(ManagedChild { pid, child });

        // Poll /api/version up to 8 seconds for readiness.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        while tokio::time::Instant::now() < deadline {
            if let Some(version) = self.probe_ollama_version(&cfg.host_url).await {
                let status = RuntimeStatus {
                    cli_path: Some(binary.to_string_lossy().into_owned()),
                    host_url: cfg.host_url.clone(),
                    ownership: RuntimeOwnership::Managed,
                    pid: Some(pid),
                    version: Some(version),
                    has_desktop_conflict: detect_desktop_conflict(Some(&binary.to_string_lossy())),
                    systemd_managed: false,
                    lm_studio_detected: self.probe_lm_studio().await,
                    error_message: None,
                };
                *self.last_status.write().await = Some(status.clone());
                let _ = self
                    .events
                    .send(DaemonEvent::RuntimeStatus(status.clone()));
                return Ok(status);
            }
            if self.is_managed_running().await.is_none() {
                let msg = "Managed ollama serve exited before becoming ready".to_string();
                self.append_log(LogSource::Ollama, "error", &msg).await;
                let err_status = RuntimeStatus {
                    cli_path: Some(binary.to_string_lossy().into_owned()),
                    host_url: cfg.host_url.clone(),
                    ownership: RuntimeOwnership::Error,
                    pid: None,
                    version: None,
                    has_desktop_conflict: detect_desktop_conflict(Some(&binary.to_string_lossy())),
                    systemd_managed: false,
                    lm_studio_detected: self.probe_lm_studio().await,
                    error_message: Some(msg.clone()),
                };
                *self.last_status.write().await = Some(err_status.clone());
                let _ = self
                    .events
                    .send(DaemonEvent::RuntimeStatus(err_status));
                return Err(CoreError::Runtime(msg));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        let msg = "Timed out waiting for Ollama /api/version after 8s".to_string();
        self.append_log(LogSource::Ollama, "error", &msg).await;
        let err_status = RuntimeStatus {
            cli_path: Some(binary.to_string_lossy().into_owned()),
            host_url: cfg.host_url.clone(),
            ownership: RuntimeOwnership::Error,
            pid: Some(pid),
            version: None,
            has_desktop_conflict: detect_desktop_conflict(Some(&binary.to_string_lossy())),
            systemd_managed: false,
            lm_studio_detected: self.probe_lm_studio().await,
            error_message: Some(msg.clone()),
        };
        *self.last_status.write().await = Some(err_status.clone());
        let _ = self
            .events
            .send(DaemonEvent::RuntimeStatus(err_status));
        Err(CoreError::Runtime(msg))
    }

    pub async fn stop_managed_impl(&self) -> Result<()> {
        let taken = self.managed.lock().await.take();
        let Some(mut mc) = taken else {
            let cfg = self.config.read().await.clone();
            if self.probe_ollama_version(&cfg.host_url).await.is_some() {
                return Err(CoreError::AlreadyRunningExternal);
            }
            return Ok(());
        };

        self.append_log(
            LogSource::Ollama,
            "info",
            &format!("Stopping managed Ollama PID {}", mc.pid),
        )
        .await;

        #[cfg(unix)]
        unsafe {
            libc::kill(mc.pid as libc::pid_t, libc::SIGTERM);
        }
        #[cfg(not(unix))]
        let _ = mc.child.start_kill();

        let exited = tokio::time::timeout(Duration::from_secs(3), mc.child.wait()).await;
        if exited.is_err() {
            let _ = mc.child.kill().await;
            let _ = mc.child.wait().await;
        }

        let _ = self.detect_status_and_broadcast().await;
        Ok(())
    }

    pub fn stop_managed_sync_best_effort(&self) {
        if let Ok(mut guard) = self.managed.try_lock() {
            if let Some(mut mc) = guard.take() {
                #[cfg(unix)]
                unsafe {
                    libc::kill(mc.pid as libc::pid_t, libc::SIGTERM);
                }
                let _ = mc.child.start_kill();
            }
        }
    }
}

#[async_trait]
impl LocalLLMBackend for OllamaBackend {
    fn id(&self) -> &'static str {
        "ollama"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            managed_lifecycle: true,
            pull_native: true,
            unload: true,
            quick_test: true,
        }
    }

    async fn detect_status(&self) -> RuntimeStatus {
        let cfg = self.config.read().await.clone();
        let cli = resolve_ollama_binary(cfg.ollama_path.as_deref());
        let cli_path = cli.as_ref().map(|p| p.to_string_lossy().into_owned());
        let managed_pid = self.is_managed_running().await;
        let version = self.probe_ollama_version(&cfg.host_url).await;
        let lm_studio_detected = self.probe_lm_studio().await;
        let has_desktop_conflict = detect_desktop_conflict(cli_path.as_deref());
        let systemd_managed = detect_systemd_managed();

        let (ownership, pid) = if let Some(v_pid) = managed_pid {
            if version.is_some() {
                (RuntimeOwnership::Managed, Some(v_pid))
            } else {
                (RuntimeOwnership::Starting, Some(v_pid))
            }
        } else if version.is_some() {
            (RuntimeOwnership::Attached, None)
        } else if cli_path.is_some() {
            (RuntimeOwnership::Stopped, None)
        } else {
            (RuntimeOwnership::NotInstalled, None)
        };

        RuntimeStatus {
            cli_path,
            host_url: cfg.host_url,
            ownership,
            pid,
            version,
            has_desktop_conflict,
            systemd_managed,
            lm_studio_detected,
            error_message: None,
        }
    }

    async fn start_managed(&self, cfg: &RuntimeConfig) -> Result<RuntimeStatus> {
        self.start_managed_impl(cfg).await
    }

    async fn stop_managed(&self) -> Result<()> {
        self.stop_managed_impl().await
    }

    async fn list_installed(&self) -> Result<Vec<InstalledModel>> {
        crate::models::list_installed(self).await
    }

    async fn list_running(&self) -> Result<Vec<RunningModelState>> {
        crate::models::list_running(self).await
    }

    async fn show_model(&self, name: &str) -> Result<ModelShowInfo> {
        crate::models::show_model(self, name).await
    }

    async fn unload_model(&self, name: &str) -> Result<()> {
        crate::models::unload_model(self, name).await
    }

    async fn delete_model(&self, name: &str) -> Result<()> {
        crate::models::delete_model(self, name).await
    }

    async fn pull_model(&self, req: PullRequest, tx: ProgressSender) -> Result<()> {
        crate::registry::pull_ollama_native(self, &req.pull_ref, tx).await
    }

    async fn run_quick_test(&self, req: QuickTestRequest) -> Result<BenchmarkResult> {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
        crate::models::run_quick_test_stream(self, req, tx).await
    }
}

pub fn candidate_ollama_paths(custom_path: Option<&str>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(custom) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        paths.push(PathBuf::from(custom));
    }
    if cfg!(target_os = "macos") {
        paths.push(PathBuf::from("/opt/homebrew/bin/ollama"));
        paths.push(PathBuf::from("/usr/local/bin/ollama"));
    } else if cfg!(target_os = "windows") {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            paths.push(PathBuf::from(local_app_data).join("Programs/Ollama/ollama.exe"));
        }
    } else {
        paths.push(PathBuf::from("/usr/local/bin/ollama"));
        paths.push(PathBuf::from("/usr/bin/ollama"));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        let sep = if cfg!(target_os = "windows") { ';' } else { ':' };
        let exe_name = if cfg!(target_os = "windows") {
            "ollama.exe"
        } else {
            "ollama"
        };
        for dir in path_var.split(sep).filter(|s| !s.is_empty()) {
            paths.push(PathBuf::from(dir).join(exe_name));
        }
    }
    paths
}

pub fn resolve_ollama_binary(custom_path: Option<&str>) -> Option<PathBuf> {
    for candidate in candidate_ollama_paths(custom_path) {
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn build_ollama_serve_env(
    cfg: &RuntimeConfig,
    existing_no_proxy: Option<&str>,
) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("OLLAMA_HOST".to_string(), cfg.ollama_host_env_value());
    env.insert("OLLAMA_KEEP_ALIVE".to_string(), cfg.keep_alive.clone());
    if let Some(dir) = cfg.models_dir.as_deref().filter(|s| !s.trim().is_empty()) {
        env.insert("OLLAMA_MODELS".to_string(), dir.to_string());
    }
    if let Some(proxy) = cfg.http_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
        env.insert("HTTP_PROXY".to_string(), proxy.to_string());
        env.insert("HTTPS_PROXY".to_string(), proxy.to_string());
        env.insert("ALL_PROXY".to_string(), proxy.to_string());
    }

    let mut no_proxy_entries: Vec<String> = existing_no_proxy
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    for host in ["127.0.0.1", "localhost"] {
        if !no_proxy_entries.iter().any(|e| e.eq_ignore_ascii_case(host)) {
            no_proxy_entries.push(host.to_string());
        }
    }
    let joined = no_proxy_entries.join(",");
    env.insert("NO_PROXY".to_string(), joined.clone());
    env.insert("no_proxy".to_string(), joined);
    env
}

pub fn detect_desktop_conflict(cli_path: Option<&str>) -> bool {
    if cfg!(target_os = "macos") {
        let app_exists = Path::new("/Applications/Ollama.app").exists();
        if !app_exists {
            return false;
        }
        if let Some(cli) = cli_path {
            return !cli.starts_with("/Applications/Ollama.app");
        }
    }
    false
}

pub fn detect_systemd_managed() -> bool {
    #[cfg(target_os = "linux")]
    {
        return std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", "ollama"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn infer_model_source(name: &str) -> ModelSource {
    let lower = name.to_lowercase();
    if lower.starts_with("hf.co/")
        || lower.starts_with("huggingface.co/")
        || lower.starts_with("hf-mirror/")
    {
        ModelSource::Huggingface
    } else if lower.starts_with("modelscope.cn/") {
        ModelSource::Modelscope
    } else {
        ModelSource::Ollama
    }
}

pub fn scan_ollama_offline_manifests(models_root: &Path) -> Vec<InstalledModel> {
    let mut by_name: std::collections::HashMap<String, InstalledModel> =
        std::collections::HashMap::new();
    for subdir in ["manifests", "manifests-v2"] {
        let manifests_root = models_root.join(subdir);
        if !manifests_root.exists() {
            continue;
        }
        let mut batch = Vec::new();
        walk_manifests(&manifests_root, &manifests_root, &mut batch);
        let is_v2 = subdir == "manifests-v2";
        for item in batch {
            match by_name.get(&item.name) {
                None => {
                    by_name.insert(item.name.clone(), item);
                }
                Some(existing) => {
                    if item.size_bytes > existing.size_bytes
                        || (item.size_bytes == existing.size_bytes && is_v2)
                    {
                        by_name.insert(item.name.clone(), item);
                    }
                }
            }
        }
    }
    let mut results: Vec<InstalledModel> = by_name.into_values().collect();
    results.sort_by(|a, b| a.name.cmp(&b.name));
    results
}

fn walk_manifests(root: &Path, dir: &Path, out: &mut Vec<InstalledModel>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_manifests(root, &path, out);
            continue;
        }
        let Ok(raw) = std::fs::read(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            continue;
        };
        if val.get("config").and_then(|c| c.as_object()).is_none() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if parts.len() < 3 {
            continue;
        }
        let tag = parts.last().cloned().unwrap_or_else(|| "latest".to_string());
        let name_parts = if parts[0].eq_ignore_ascii_case("registry.ollama.ai") {
            if parts.len() >= 4 && parts[1].eq_ignore_ascii_case("library") {
                &parts[2..parts.len() - 1]
            } else {
                &parts[1..parts.len() - 1]
            }
        } else {
            &parts[0..parts.len() - 1]
        };
        let model_name = name_parts.join("/");
        let full_name = if model_name.is_empty() {
            tag
        } else {
            format!("{model_name}:{tag}")
        };
        let size_bytes: u64 = val
            .get("layers")
            .and_then(|v| v.as_array())
            .map(|layers| {
                layers
                    .iter()
                    .filter_map(|l| l.get("size").and_then(|s| s.as_u64()))
                    .sum()
            })
            .unwrap_or(0);
        let source = infer_model_source(&full_name);
        out.push(InstalledModel {
            id: format!("offline:{full_name}"),
            name: full_name,
            source,
            size_bytes,
            parameter_size: None,
            quantization: None,
            family: None,
            context_length: None,
            capabilities: Vec::new(),
            modified_at: None,
            offline_read_only: true,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_env_always_includes_loopback_no_proxy() {
        let cfg = RuntimeConfig {
            host_url: "http://127.0.0.1:11434".to_string(),
            keep_alive: "10m".to_string(),
            http_proxy: Some("http://127.0.0.1:7890".to_string()),
            ..Default::default()
        };
        let env = build_ollama_serve_env(&cfg, Some("corp.local"));
        assert_eq!(env.get("OLLAMA_HOST").unwrap(), "127.0.0.1:11434");
        assert_eq!(env.get("OLLAMA_KEEP_ALIVE").unwrap(), "10m");
        assert_eq!(env.get("HTTP_PROXY").unwrap(), "http://127.0.0.1:7890");
        assert_eq!(env.get("HTTPS_PROXY").unwrap(), "http://127.0.0.1:7890");
        let np = env.get("NO_PROXY").unwrap();
        assert!(np.contains("corp.local"));
        assert!(np.contains("127.0.0.1"));
        assert!(np.contains("localhost"));
    }

    #[test]
    fn infers_model_sources() {
        assert_eq!(infer_model_source("qwen3.5:4b"), ModelSource::Ollama);
        assert_eq!(
            infer_model_source("hf.co/Qwen/Qwen3-4B-GGUF:Q4_K_M"),
            ModelSource::Huggingface
        );
        assert_eq!(
            infer_model_source("hf-mirror/Qwen/Qwen3-8B-GGUF:Q4_K_M"),
            ModelSource::Huggingface
        );
        assert_eq!(
            infer_model_source("modelscope.cn/Qwen/Qwen3-4B-GGUF:Q4_K_M"),
            ModelSource::Modelscope
        );
    }

    #[test]
    fn scans_offline_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir
            .path()
            .join("manifests/registry.ollama.ai/library/qwen3.5/4b");
        std::fs::create_dir_all(manifest_path.parent().unwrap()).unwrap();
        std::fs::write(
            &manifest_path,
            r#"{"config":{},"layers":[{"size":1000},{"size":2500}]}"#,
        )
        .unwrap();
        let models = scan_ollama_offline_manifests(dir.path());
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].name, "qwen3.5:4b");
        assert_eq!(models[0].size_bytes, 3500);
        assert!(models[0].offline_read_only);
    }

    #[test]
    fn scans_offline_manifests_v1_and_v2_deduplicated() {
        let dir = tempfile::tempdir().unwrap();
        let v1_only = dir
            .path()
            .join("manifests/registry.ollama.ai/library/legacy/1b");
        let v2_only = dir
            .path()
            .join("manifests-v2/registry.ollama.ai/library/modern/8b");
        let dup_v1 = dir
            .path()
            .join("manifests/registry.ollama.ai/library/shared/4b");
        let dup_v2 = dir
            .path()
            .join("manifests-v2/registry.ollama.ai/library/shared/4b");

        for p in [&v1_only, &v2_only, &dup_v1, &dup_v2] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        std::fs::write(&v1_only, r#"{"config":{},"layers":[{"size":100}]}"#).unwrap();
        std::fs::write(&v2_only, r#"{"config":{},"layers":[{"size":200}]}"#).unwrap();
        std::fs::write(&dup_v1, r#"{"config":{},"layers":[{"size":300}]}"#).unwrap();
        std::fs::write(&dup_v2, r#"{"config":{},"layers":[{"size":500}]}"#).unwrap();

        let models = scan_ollama_offline_manifests(dir.path());
        assert_eq!(models.len(), 3);
        let legacy = models.iter().find(|m| m.name == "legacy:1b").unwrap();
        let modern = models.iter().find(|m| m.name == "modern:8b").unwrap();
        let shared = models.iter().find(|m| m.name == "shared:4b").unwrap();
        assert_eq!(legacy.size_bytes, 100);
        assert_eq!(modern.size_bytes, 200);
        assert_eq!(shared.size_bytes, 500);
    }

    #[test]
    fn scans_offline_manifests_preserves_registry_and_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("manifests/registry.ollama.ai/library/qwen3.5/4b", "qwen3.5:4b", ModelSource::Ollama),
            ("manifests/registry.ollama.ai/alice/custom-model/q4", "alice/custom-model:q4", ModelSource::Ollama),
            (
                "manifests-v2/registry.ollama.ai/hf-mirror/Qwen/Qwen3-8B-GGUF/Q4_K_M",
                "hf-mirror/Qwen/Qwen3-8B-GGUF:Q4_K_M",
                ModelSource::Huggingface,
            ),
            (
                "manifests-v2/modelscope.cn/unsloth/Muse-Glimmer-1.5-30B-GGUF/UD-Q4_K_XL",
                "modelscope.cn/unsloth/Muse-Glimmer-1.5-30B-GGUF:UD-Q4_K_XL",
                ModelSource::Modelscope,
            ),
            ("manifests-v2/hf.co/Org/Repo/Q4_K_M", "hf.co/Org/Repo:Q4_K_M", ModelSource::Huggingface),
        ];

        for (rel, _, _) in &cases {
            let p = dir.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, r#"{"config":{},"layers":[{"size":1024}]}"#).unwrap();
        }

        let models = scan_ollama_offline_manifests(dir.path());
        assert_eq!(models.len(), cases.len());
        for (_, expected_name, expected_source) in &cases {
            let found = models.iter().find(|m| m.name == *expected_name).unwrap_or_else(|| {
                panic!("missing {expected_name} in {:?}", models.iter().map(|m| &m.name).collect::<Vec<_>>())
            });
            assert_eq!(found.source, *expected_source, "source mismatch for {expected_name}");
        }
    }
}
