// SPDX-License-Identifier: MIT

use crate::config::RuntimeConfig;
use crate::error::{CoreError, Result};
use crate::paths::{write_owner_only_file, AppPaths};
use crate::redact::redact_sensitive;
use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, RwLock};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Aria2Ownership {
    AttachedHost,
    SelfManaged,
    FallbackReqwest,
    Unavailable,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Aria2ProxyMode {
    Direct,
    HttpProxy,
    Socks5Only,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Aria2AttachRequest {
    pub rpc_url: String,
    pub secret: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Aria2Status {
    pub ownership: Aria2Ownership,
    pub rpc_url: Option<String>,
    pub owner: Option<String>,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub binary_path: Option<String>,
    pub active_count: usize,
    pub waiting_count: usize,
    pub stopped_count: usize,
    pub download_speed_bytes: u64,
    pub proxy_mode: Aria2ProxyMode,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Aria2TaskStatus {
    pub gid: String,
    pub status: String,
    pub total_length: u64,
    pub completed_length: u64,
    pub download_speed: u64,
    pub connections: u32,
    pub bitfield: Option<String>,
    pub num_pieces: u32,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Aria2AddOptions {
    pub dir: PathBuf,
    pub out: String,
    pub split: u8,
    pub max_connection_per_server: u8,
    pub min_split_size: String,
    pub checksum_sha256: Option<String>,
    pub http_proxy: Option<String>,
    pub continue_download: bool,
    pub allow_overwrite: bool,
    pub auto_file_renaming: bool,
    pub pause: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedAria2Endpoint {
    pub rpc_url: String,
    pub secret: String,
    pub ownership: Aria2Ownership,
    pub version: Option<String>,
    pub proxy_url: Option<String>,
}

#[derive(Debug, Clone)]
struct AttachedEndpoint {
    rpc_url: String,
    secret: String,
    owner: Option<String>,
    pid: Option<u32>,
    version: Option<String>,
}

struct SelfManagedChild {
    pid: u32,
    child: Child,
    rpc_url: String,
    secret: String,
    version: String,
    binary_path: String,
    conf_path: PathBuf,
    lock_path: PathBuf,
}

pub fn validate_loopback_rpc_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('@') || trimmed.contains('?') || trimmed.contains('#')
    {
        return Err(CoreError::InvalidInput(
            "aria2 RPC URL must be a plain loopback http://127.0.0.1:<port>/jsonrpc or localhost URL".to_string(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(CoreError::InvalidInput(
            "aria2 RPC URL must use http:// loopback scheme".to_string(),
        ));
    };
    let Some((host_port, path)) = rest.split_once('/') else {
        return Err(CoreError::InvalidInput(
            "aria2 RPC URL must end with /jsonrpc".to_string(),
        ));
    };
    if path != "jsonrpc" {
        return Err(CoreError::InvalidInput(
            "aria2 RPC URL path must be /jsonrpc".to_string(),
        ));
    }
    let Some((host, port_str)) = host_port.rsplit_once(':') else {
        return Err(CoreError::InvalidInput(
            "aria2 RPC URL must include explicit port".to_string(),
        ));
    };
    let host_ok = host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost");
    if !host_ok {
        return Err(CoreError::InvalidInput(
            "aria2 RPC URL host must be 127.0.0.1 or localhost".to_string(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| CoreError::InvalidInput("aria2 RPC URL port is invalid".to_string()))?;
    if port == 0 {
        return Err(CoreError::InvalidInput(
            "aria2 RPC URL port must be in 1..=65535".to_string(),
        ));
    }
    Ok(format!("http://{host}:{port}/jsonrpc"))
}

pub fn detect_proxy_mode(cfg: &RuntimeConfig) -> (Aria2ProxyMode, Option<String>) {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(p) = cfg.http_proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(p.to_string());
    }
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                candidates.push(trimmed.to_string());
            }
        }
    }
    detect_proxy_mode_from_list(&candidates)
}

pub fn detect_proxy_mode_from_list(candidates: &[String]) -> (Aria2ProxyMode, Option<String>) {
    let mut saw_socks = false;
    for raw in candidates {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return (Aria2ProxyMode::HttpProxy, Some(raw.trim().to_string()));
        }
        if lower.starts_with("socks") {
            saw_socks = true;
        }
    }
    if saw_socks {
        (Aria2ProxyMode::Socks5Only, None)
    } else {
        (Aria2ProxyMode::Direct, None)
    }
}

pub fn parse_aria2_version_output(output: &str) -> Option<(String, bool, bool)> {
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    let re = VER_RE.get_or_init(|| {
        Regex::new(r"(?i)aria2\s+(?:version|版本)\s+([0-9]+\.[0-9]+\.[0-9]+)").expect("valid version regex")
    });
    let version = re
        .captures(output)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())?;
    let lower = output.to_ascii_lowercase();
    let has_https = lower.contains("https");
    let has_digest = lower.contains("message digest");
    Some((version, has_https, has_digest))
}

pub fn is_supported_aria2_version(version: &str, has_https: bool, has_digest: bool) -> bool {
    if !has_https || !has_digest {
        return false;
    }
    let parts: Vec<u32> = version
        .split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .collect();
    if parts.len() < 2 {
        return false;
    }
    let major = parts[0];
    let minor = parts[1];
    major > 1 || (major == 1 && minor >= 35)
}

pub fn candidate_aria2_paths(custom_path: Option<&str>, paths: &AppPaths) -> Vec<PathBuf> {
    let mut list = Vec::new();
    if let Some(custom) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        list.push(PathBuf::from(custom));
    }
    if cfg!(target_os = "macos") {
        list.push(
            paths
                .home_dir
                .join("Library/Application Support/PrismKit/bin/aria2c"),
        );
        list.push(
            paths
                .home_dir
                .join("Library/Application Support/prism-ai/bin/aria2c"),
        );
    } else if cfg!(target_os = "windows") {
        list.push(paths.config_dir.join("bin/aria2c.exe"));
    } else {
        list.push(paths.config_dir.join("bin/aria2c"));
    }
    let exe_name = if cfg!(target_os = "windows") {
        "aria2c.exe"
    } else {
        "aria2c"
    };
    list.push(paths.home_dir.join(".local/bin").join(exe_name));
    if cfg!(target_os = "macos") {
        list.push(PathBuf::from("/opt/homebrew/bin/aria2c"));
        list.push(PathBuf::from("/usr/local/bin/aria2c"));
    } else if !cfg!(target_os = "windows") {
        list.push(PathBuf::from("/usr/local/bin/aria2c"));
        list.push(PathBuf::from("/usr/bin/aria2c"));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        let sep = if cfg!(target_os = "windows") { ';' } else { ':' };
        for dir in path_var.split(sep).filter(|s| !s.is_empty()) {
            list.push(PathBuf::from(dir).join(exe_name));
        }
    }
    list
}

fn is_executable_file(path: &Path) -> bool {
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

pub fn probe_aria2_binary(path: &Path) -> Option<String> {
    if !is_executable_file(path) {
        return None;
    }
    let mut cmd = std::process::Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd
        .arg("--version")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let (version, has_https, has_digest) = parse_aria2_version_output(&text)?;
    if is_supported_aria2_version(&version, has_https, has_digest) {
        Some(version)
    } else {
        None
    }
}

pub fn detect_aria2_binary(custom_path: Option<&str>, paths: &AppPaths) -> Option<(PathBuf, String)> {
    for candidate in candidate_aria2_paths(custom_path, paths) {
        if let Some(version) = probe_aria2_binary(&candidate) {
            return Some((candidate, version));
        }
    }
    None
}

pub fn is_rate_limit_error(st: &Aria2TaskStatus) -> bool {
    if st.error_code.as_deref() == Some("22") {
        return true;
    }
    if let Some(msg) = st.error_message.as_deref() {
        let lower = msg.to_ascii_lowercase();
        if lower.contains("429") || lower.contains("too many requests") {
            return true;
        }
    }
    false
}

fn generate_rpc_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn pick_ephemeral_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    Ok(port.max(1024))
}

#[derive(Clone)]
pub struct Aria2RpcClient {
    paths: AppPaths,
    http: reqwest::Client,
    attached: Arc<RwLock<Option<AttachedEndpoint>>>,
    self_managed: Arc<Mutex<Option<SelfManagedChild>>>,
    spawn_lock: Arc<Mutex<()>>,
}

impl Aria2RpcClient {
    pub fn new(paths: AppPaths) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("build loopback aria2 rpc client");
        Self {
            paths,
            http,
            attached: Arc::new(RwLock::new(None)),
            self_managed: Arc::new(Mutex::new(None)),
            spawn_lock: Arc::new(Mutex::new(())),
        }
    }

    async fn rpc_call(&self, rpc_url: &str, secret: &str, method: &str, params: Vec<Value>) -> Result<Value> {
        let mut full_params = Vec::with_capacity(params.len() + 1);
        full_params.push(Value::String(format!("token:{secret}")));
        full_params.extend(params);

        let body = json!({
            "jsonrpc": "2.0",
            "id": "prism-ai",
            "method": method,
            "params": full_params,
        });
        let resp = self
            .http
            .post(rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| CoreError::Http(redact_sensitive(&e.to_string())))?;
        let status = resp.status();
        let val: Value = resp
            .json()
            .await
            .map_err(|e| CoreError::Http(redact_sensitive(&e.to_string())))?;
        if let Some(err) = val.get("error") {
            let msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("aria2 RPC error");
            return Err(CoreError::Runtime(format!(
                "aria2.{method} failed: {}",
                redact_sensitive(msg)
            )));
        }
        if !status.is_success() {
            return Err(CoreError::Http(format!(
                "aria2.{method} returned HTTP {}",
                status.as_u16()
            )));
        }
        Ok(val.get("result").cloned().unwrap_or(Value::Null))
    }

    pub async fn get_version(&self, rpc_url: &str, secret: &str) -> Result<String> {
        let res = self.rpc_call(rpc_url, secret, "aria2.getVersion", vec![]).await?;
        res.get("version")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(|| CoreError::Runtime("Missing version in aria2.getVersion response".to_string()))
    }

    pub async fn get_global_stat(&self, rpc_url: &str, secret: &str) -> Result<(usize, usize, usize, u64)> {
        let res = self.rpc_call(rpc_url, secret, "aria2.getGlobalStat", vec![]).await?;
        let parse_u = |k: &str| -> u64 {
            res.get(k)
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
        };
        Ok((
            parse_u("numActive") as usize,
            parse_u("numWaiting") as usize,
            parse_u("numStopped") as usize,
            parse_u("downloadSpeed"),
        ))
    }

    pub async fn add_uri(&self, rpc_url: &str, secret: &str, uris: &[String], opts: &Aria2AddOptions) -> Result<String> {
        let mut options = json!({
            "dir": opts.dir.to_string_lossy(),
            "out": opts.out,
            "split": opts.split.clamp(1, 16).to_string(),
            "max-connection-per-server": opts.max_connection_per_server.clamp(1, 16).to_string(),
            "min-split-size": if opts.min_split_size.is_empty() { "8M" } else { opts.min_split_size.as_str() },
            "continue": if opts.continue_download { "true" } else { "false" },
            "allow-overwrite": if opts.allow_overwrite { "true" } else { "false" },
            "auto-file-renaming": if opts.auto_file_renaming { "true" } else { "false" },
            "uri-selector": "inorder",
            "reuse-uri": "true",
            "file-allocation": if cfg!(target_os = "linux") { "falloc" } else { "none" },
            "pause": if opts.pause { "true" } else { "false" },
        });
        if let Some(obj) = options.as_object_mut() {
            if let Some(sha) = opts.checksum_sha256.as_deref().filter(|s| s.len() == 64) {
                obj.insert("checksum".to_string(), Value::String(format!("sha-256={sha}")));
            }
            if let Some(proxy) = opts.http_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
                obj.insert("all-proxy".to_string(), Value::String(proxy.trim().to_string()));
                obj.insert("no-proxy".to_string(), Value::String("127.0.0.1,localhost,::1".to_string()));
            }
        }
        let res = self
            .rpc_call(rpc_url, secret, "aria2.addUri", vec![json!(uris), options])
            .await?;
        res.as_str()
            .map(ToString::to_string)
            .ok_or_else(|| CoreError::Runtime("Missing GID in aria2.addUri response".to_string()))
    }

    pub async fn tell_status(&self, rpc_url: &str, secret: &str, gid: &str) -> Result<Aria2TaskStatus> {
        let keys = json!([
            "gid",
            "status",
            "totalLength",
            "completedLength",
            "downloadSpeed",
            "connections",
            "bitfield",
            "numPieces",
            "errorCode",
            "errorMessage",
            "files"
        ]);
        let res = self
            .rpc_call(rpc_url, secret, "aria2.tellStatus", vec![json!(gid), keys])
            .await?;
        let parse_u64 = |k: &str| -> u64 {
            res.get(k)
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let files = res
            .get("files")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| f.get("path").and_then(|p| p.as_str()).map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Aria2TaskStatus {
            gid: res.get("gid").and_then(|v| v.as_str()).unwrap_or(gid).to_string(),
            status: res.get("status").and_then(|v| v.as_str()).unwrap_or("unknown").to_string(),
            total_length: parse_u64("totalLength"),
            completed_length: parse_u64("completedLength"),
            download_speed: parse_u64("downloadSpeed"),
            connections: parse_u64("connections") as u32,
            bitfield: res.get("bitfield").and_then(|v| v.as_str()).map(ToString::to_string),
            num_pieces: parse_u64("numPieces") as u32,
            error_code: res.get("errorCode").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(ToString::to_string),
            error_message: res
                .get("errorMessage")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(redact_sensitive),
            files,
        })
    }

    pub async fn pause(&self, rpc_url: &str, secret: &str, gid: &str) -> Result<()> {
        let _ = self.rpc_call(rpc_url, secret, "aria2.pause", vec![json!(gid)]).await?;
        Ok(())
    }

    pub async fn unpause(&self, rpc_url: &str, secret: &str, gid: &str) -> Result<()> {
        let _ = self.rpc_call(rpc_url, secret, "aria2.unpause", vec![json!(gid)]).await?;
        Ok(())
    }

    pub async fn force_remove(&self, rpc_url: &str, secret: &str, gid: &str) -> Result<()> {
        let _ = self.rpc_call(rpc_url, secret, "aria2.forceRemove", vec![json!(gid)]).await?;
        Ok(())
    }

    pub async fn remove_download_result(&self, rpc_url: &str, secret: &str, gid: &str) -> Result<()> {
        let _ = self
            .rpc_call(rpc_url, secret, "aria2.removeDownloadResult", vec![json!(gid)])
            .await?;
        Ok(())
    }

    pub async fn save_session(&self, rpc_url: &str, secret: &str) -> Result<()> {
        let _ = self.rpc_call(rpc_url, secret, "aria2.saveSession", vec![]).await?;
        Ok(())
    }

    pub async fn change_global_option(&self, rpc_url: &str, secret: &str, options: Value) -> Result<()> {
        let _ = self
            .rpc_call(rpc_url, secret, "aria2.changeGlobalOption", vec![options])
            .await?;
        Ok(())
    }

    pub async fn attach_host(&self, req: Aria2AttachRequest, cfg: &RuntimeConfig) -> Result<Aria2Status> {
        let validated_url = validate_loopback_rpc_url(&req.rpc_url)?;
        let secret = req.secret.trim().to_string();
        if secret.is_empty() {
            return Err(CoreError::InvalidInput("aria2 RPC secret cannot be empty".to_string()));
        }
        let version = self.get_version(&validated_url, &secret).await?;
        *self.attached.write().await = Some(AttachedEndpoint {
            rpc_url: validated_url,
            secret,
            owner: req.owner.filter(|s| !s.trim().is_empty()).or_else(|| Some("host".to_string())),
            pid: req.pid,
            version: Some(version),
        });
        // Drop any self-managed aria2c instance so only one daemon runs.
        self.shutdown_self_managed().await;
        Ok(self.status(cfg).await)
    }

    pub async fn detach_host(&self, cfg: &RuntimeConfig) -> Aria2Status {
        *self.attached.write().await = None;
        self.status(cfg).await
    }

    pub async fn status(&self, cfg: &RuntimeConfig) -> Aria2Status {
        let (proxy_mode, _) = detect_proxy_mode(cfg);
        if let Some(att) = self.attached.read().await.clone() {
            match self.get_version(&att.rpc_url, &att.secret).await {
                Ok(ver) => {
                    let (active, waiting, stopped, speed) = self
                        .get_global_stat(&att.rpc_url, &att.secret)
                        .await
                        .unwrap_or((0, 0, 0, 0));
                    return Aria2Status {
                        ownership: Aria2Ownership::AttachedHost,
                        rpc_url: Some(att.rpc_url),
                        owner: att.owner,
                        pid: att.pid,
                        version: Some(ver),
                        binary_path: None,
                        active_count: active,
                        waiting_count: waiting,
                        stopped_count: stopped,
                        download_speed_bytes: speed,
                        proxy_mode,
                        message: None,
                    };
                }
                Err(_) => {
                    // Fall through to self-managed/fallback check while keeping ownership clear.
                    return Aria2Status {
                        ownership: Aria2Ownership::FallbackReqwest,
                        rpc_url: None,
                        owner: att.owner,
                        pid: att.pid,
                        version: att.version,
                        binary_path: None,
                        active_count: 0,
                        waiting_count: 0,
                        stopped_count: 0,
                        download_speed_bytes: 0,
                        proxy_mode,
                        message: Some("Attached host aria2 RPC is unreachable; falling back to reqwest".to_string()),
                    };
                }
            }
        }

        let self_snap = {
            let mut guard = self.self_managed.lock().await;
            if let Some(sm) = guard.as_mut() {
                if matches!(sm.child.try_wait(), Ok(None)) {
                    Some((sm.rpc_url.clone(), sm.secret.clone(), sm.pid, sm.version.clone(), sm.binary_path.clone()))
                } else {
                    let _ = std::fs::remove_file(&sm.conf_path);
                    let _ = std::fs::remove_file(&sm.lock_path);
                    *guard = None;
                    None
                }
            } else {
                None
            }
        };
        if let Some((rpc_url, secret, pid, ver, bin)) = self_snap {
            let (active, waiting, stopped, speed) = self
                .get_global_stat(&rpc_url, &secret)
                .await
                .unwrap_or((0, 0, 0, 0));
            return Aria2Status {
                ownership: Aria2Ownership::SelfManaged,
                rpc_url: Some(rpc_url),
                owner: Some("prism-ai".to_string()),
                pid: Some(pid),
                version: Some(ver),
                binary_path: Some(bin),
                active_count: active,
                waiting_count: waiting,
                stopped_count: stopped,
                download_speed_bytes: speed,
                proxy_mode,
                message: None,
            };
        }

        if !cfg.aria2_enabled {
            return Aria2Status {
                ownership: Aria2Ownership::FallbackReqwest,
                rpc_url: None,
                owner: None,
                pid: None,
                version: None,
                binary_path: None,
                active_count: 0,
                waiting_count: 0,
                stopped_count: 0,
                download_speed_bytes: 0,
                proxy_mode,
                message: Some("aria2 acceleration disabled by configuration".to_string()),
            };
        }
        if proxy_mode == Aria2ProxyMode::Socks5Only {
            return Aria2Status {
                ownership: Aria2Ownership::FallbackReqwest,
                rpc_url: None,
                owner: None,
                pid: None,
                version: None,
                binary_path: None,
                active_count: 0,
                waiting_count: 0,
                stopped_count: 0,
                download_speed_bytes: 0,
                proxy_mode,
                message: Some("SOCKS5-only proxy detected; aria2 does not support SOCKS5 natively, falling back to reqwest".to_string()),
            };
        }

        if let Some((bin, ver)) = detect_aria2_binary(cfg.aria2_path.as_deref(), &self.paths) {
            Aria2Status {
                ownership: Aria2Ownership::FallbackReqwest,
                rpc_url: None,
                owner: None,
                pid: None,
                version: Some(ver),
                binary_path: Some(bin.to_string_lossy().into_owned()),
                active_count: 0,
                waiting_count: 0,
                stopped_count: 0,
                download_speed_bytes: 0,
                proxy_mode,
                message: Some("aria2c ready for on-demand launch".to_string()),
            }
        } else {
            Aria2Status {
                ownership: Aria2Ownership::Unavailable,
                rpc_url: None,
                owner: None,
                pid: None,
                version: None,
                binary_path: None,
                active_count: 0,
                waiting_count: 0,
                stopped_count: 0,
                download_speed_bytes: 0,
                proxy_mode,
                message: Some("aria2c not found; using native reqwest fallback".to_string()),
            }
        }
    }

    pub async fn resolve_active_endpoint(&self, cfg: &RuntimeConfig) -> Option<ResolvedAria2Endpoint> {
        if !cfg.aria2_enabled {
            return None;
        }
        let (proxy_mode, proxy_url) = detect_proxy_mode(cfg);
        if proxy_mode == Aria2ProxyMode::Socks5Only {
            return None;
        }

        // Tier 1: Host-attached RPC
        if let Some(att) = self.attached.read().await.clone() {
            if let Ok(ver) = self.get_version(&att.rpc_url, &att.secret).await {
                return Some(ResolvedAria2Endpoint {
                    rpc_url: att.rpc_url,
                    secret: att.secret,
                    ownership: Aria2Ownership::AttachedHost,
                    version: Some(ver),
                    proxy_url,
                });
            }
        }

        // Tier 2: Self-managed on-demand aria2c
        let _guard = self.spawn_lock.lock().await;
        {
            let mut sm_guard = self.self_managed.lock().await;
            if let Some(sm) = sm_guard.as_mut() {
                if matches!(sm.child.try_wait(), Ok(None)) {
                    if self.get_version(&sm.rpc_url, &sm.secret).await.is_ok() {
                        return Some(ResolvedAria2Endpoint {
                            rpc_url: sm.rpc_url.clone(),
                            secret: sm.secret.clone(),
                            ownership: Aria2Ownership::SelfManaged,
                            version: Some(sm.version.clone()),
                            proxy_url,
                        });
                    }
                }
                let _ = std::fs::remove_file(&sm.conf_path);
                let _ = std::fs::remove_file(&sm.lock_path);
                *sm_guard = None;
            }
        }

        let (binary, version) = detect_aria2_binary(cfg.aria2_path.as_deref(), &self.paths)?;
        self.spawn_self_managed(binary, version, cfg, proxy_url).await.ok()
    }

    async fn spawn_self_managed(
        &self,
        binary: PathBuf,
        version: String,
        cfg: &RuntimeConfig,
        proxy_url: Option<String>,
    ) -> Result<ResolvedAria2Endpoint> {
        let _ = std::fs::create_dir_all(&self.paths.data_dir);
        let _ = std::fs::create_dir_all(&self.paths.run_dir);
        if !self.paths.aria2_session_file.exists() {
            write_owner_only_file(&self.paths.aria2_session_file, b"")?;
        }
        let secret = generate_rpc_secret();

        for _attempt in 0..3 {
            let port = pick_ephemeral_port()?;
            let rpc_url = format!("http://127.0.0.1:{port}/jsonrpc");
            let file_alloc = if cfg!(target_os = "linux") {
                "falloc"
            } else {
                "none"
            };
            let mut conf_lines = vec![
                "enable-rpc=true".to_string(),
                "rpc-listen-all=false".to_string(),
                "rpc-allow-origin-all=false".to_string(),
                format!("rpc-listen-port={port}"),
                format!("rpc-secret={secret}"),
                "rpc-max-request-size=2M".to_string(),
                format!("file-allocation={file_alloc}"),
                "disk-cache=32M".to_string(),
                "continue=true".to_string(),
                "auto-file-renaming=false".to_string(),
                "allow-overwrite=true".to_string(),
                format!("max-concurrent-downloads={}", cfg.aria2_max_concurrent.clamp(1, 5)),
                format!("max-connection-per-server={}", cfg.aria2_max_connections.clamp(1, 16)),
                format!("split={}", cfg.aria2_max_connections.clamp(1, 16)),
                "min-split-size=8M".to_string(),
                "no-proxy=127.0.0.1,localhost,::1".to_string(),
                format!("input-file={}", self.paths.aria2_session_file.display()),
                format!("save-session={}", self.paths.aria2_session_file.display()),
                "save-session-interval=30".to_string(),
                "force-save=false".to_string(),
                "console-log-level=warn".to_string(),
            ];
            if let Some(limit) = cfg.aria2_speed_limit.as_deref().filter(|s| !s.is_empty()) {
                conf_lines.push(format!("max-overall-download-limit={limit}"));
            }
            if let Some(proxy) = proxy_url.as_deref().filter(|s| !s.is_empty()) {
                conf_lines.push(format!("all-proxy={proxy}"));
            }
            let conf_bytes = format!("{}\n", conf_lines.join("\n"));
            write_owner_only_file(&self.paths.aria2_run_conf_file, conf_bytes.as_bytes())?;

            // NEVER pass rpc-secret on command line arguments (ps aux safety).
            let mut cmd = Command::new(&binary);
            #[cfg(windows)]
            cmd.creation_flags(0x0800_0000);
            cmd.arg(format!("--conf-path={}", self.paths.aria2_run_conf_file.display()))
                .arg(format!("--stop-with-process={}", std::process::id()))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(false);
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let _ = std::fs::remove_file(&self.paths.aria2_run_conf_file);
                    return Err(CoreError::Runtime(format!("Failed to spawn aria2c: {e}")));
                }
            };
            let pid = child.id().unwrap_or(0);
            let lock_payload = json!({
                "pid": pid,
                "port": port,
                "started_at": Utc::now().to_rfc3339(),
            });
            let _ = write_owner_only_file(
                &self.paths.aria2_lock_file,
                lock_payload.to_string().as_bytes(),
            );

            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while tokio::time::Instant::now() < deadline {
                if self.get_version(&rpc_url, &secret).await.is_ok() {
                    *self.self_managed.lock().await = Some(SelfManagedChild {
                        pid,
                        child,
                        rpc_url: rpc_url.clone(),
                        secret: secret.clone(),
                        version: version.clone(),
                        binary_path: binary.to_string_lossy().into_owned(),
                        conf_path: self.paths.aria2_run_conf_file.clone(),
                        lock_path: self.paths.aria2_lock_file.clone(),
                    });
                    return Ok(ResolvedAria2Endpoint {
                        rpc_url,
                        secret,
                        ownership: Aria2Ownership::SelfManaged,
                        version: Some(version),
                        proxy_url,
                    });
                }
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }

            let _ = child.start_kill();
            let _ = child.wait().await;
            let _ = std::fs::remove_file(&self.paths.aria2_run_conf_file);
            let _ = std::fs::remove_file(&self.paths.aria2_lock_file);
        }

        Err(CoreError::Runtime("Failed to start self-managed aria2c RPC".to_string()))
    }

    pub async fn shutdown_self_managed(&self) {
        let taken = self.self_managed.lock().await.take();
        let Some(mut sm) = taken else {
            return;
        };
        let _ = self.save_session(&sm.rpc_url, &sm.secret).await;
        let _ = self
            .rpc_call(&sm.rpc_url, &sm.secret, "aria2.shutdown", vec![])
            .await;
        if tokio::time::timeout(Duration::from_secs(2), sm.child.wait())
            .await
            .is_err()
        {
            let _ = self
                .rpc_call(&sm.rpc_url, &sm.secret, "aria2.forceShutdown", vec![])
                .await;
            #[cfg(unix)]
            unsafe {
                libc::kill(sm.pid as libc::pid_t, libc::SIGTERM);
            }
            if tokio::time::timeout(Duration::from_secs(1), sm.child.wait())
                .await
                .is_err()
            {
                let _ = sm.child.kill().await;
                let _ = sm.child.wait().await;
            }
        }
        let _ = std::fs::remove_file(&sm.conf_path);
        let _ = std::fs::remove_file(&sm.lock_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::post, Json, Router};
    use tokio::net::TcpListener;

    #[test]
    fn validates_loopback_rpc_urls_strictly() {
        assert_eq!(
            validate_loopback_rpc_url("http://127.0.0.1:6800/jsonrpc").unwrap(),
            "http://127.0.0.1:6800/jsonrpc"
        );
        assert_eq!(
            validate_loopback_rpc_url("http://localhost:16800/jsonrpc").unwrap(),
            "http://localhost:16800/jsonrpc"
        );
        assert!(validate_loopback_rpc_url("http://192.168.1.5:6800/jsonrpc").is_err());
        assert!(validate_loopback_rpc_url("https://127.0.0.1:6800/jsonrpc").is_err());
        assert!(validate_loopback_rpc_url("http://127.0.0.1:6800/other").is_err());
        assert!(validate_loopback_rpc_url("http://user:pw@127.0.0.1:6800/jsonrpc").is_err());
        assert!(validate_loopback_rpc_url("http://127.0.0.1:0/jsonrpc").is_err());
        assert!(validate_loopback_rpc_url("http://127.0.0.1:6800/jsonrpc?x=1").is_err());
    }

    #[test]
    fn parses_english_and_chinese_aria2_version_and_checks_features() {
        let en = "aria2 version 1.37.0\nEnabled Features: Async DNS, HTTPS, Message Digest\n";
        let (v, https, md) = parse_aria2_version_output(en).unwrap();
        assert_eq!(v, "1.37.0");
        assert!(is_supported_aria2_version(&v, https, md));

        let zh = "aria2 版本 1.37.0\n已启用的功能: Async DNS, HTTPS, Message Digest, XML-RPC\n";
        let (vz, hz, mz) = parse_aria2_version_output(zh).unwrap();
        assert_eq!(vz, "1.37.0");
        assert!(is_supported_aria2_version(&vz, hz, mz));

        assert!(!is_supported_aria2_version("1.34.9", true, true));
        assert!(!is_supported_aria2_version("1.37.0", false, true));
        assert!(!is_supported_aria2_version("1.37.0", true, false));
    }

    #[test]
    fn detects_socks5_only_vs_http_proxy() {
        assert_eq!(
            detect_proxy_mode_from_list(&[]),
            (Aria2ProxyMode::Direct, None)
        );
        assert_eq!(
            detect_proxy_mode_from_list(&["socks5://127.0.0.1:1080".to_string()]),
            (Aria2ProxyMode::Socks5Only, None)
        );
        assert_eq!(
            detect_proxy_mode_from_list(&[
                "socks5://127.0.0.1:1080".to_string(),
                "http://127.0.0.1:7890".to_string()
            ]),
            (Aria2ProxyMode::HttpProxy, Some("http://127.0.0.1:7890".to_string()))
        );
    }

    #[test]
    fn detects_rate_limit_errors() {
        let mut st = Aria2TaskStatus {
            gid: "1".to_string(),
            status: "error".to_string(),
            total_length: 0,
            completed_length: 0,
            download_speed: 0,
            connections: 0,
            bitfield: None,
            num_pieces: 0,
            error_code: Some("22".to_string()),
            error_message: Some("HTTP response header was bad or unexpected".to_string()),
            files: vec![],
        };
        assert!(is_rate_limit_error(&st));
        st.error_code = Some("1".to_string());
        st.error_message = Some("Server returned 429 Too Many Requests".to_string());
        assert!(is_rate_limit_error(&st));
        st.error_message = Some("connection refused".to_string());
        assert!(!is_rate_limit_error(&st));
    }

    #[tokio::test]
    async fn attach_status_add_uri_tell_status_and_detach_round_trip() {
        let expected_secret = "token:deadbeefsecret";
        let app = Router::new().route(
            "/jsonrpc",
            post(move |Json(body): Json<Value>| async move {
                let method = body["method"].as_str().unwrap_or("");
                let token = body["params"][0].as_str().unwrap_or("");
                if token != expected_secret {
                    return Json(json!({ "error": { "code": 1, "message": "Unauthorized" } }));
                }
                match method {
                    "aria2.getVersion" => Json(json!({ "result": { "version": "1.37.0" } })),
                    "aria2.getGlobalStat" => Json(json!({
                        "result": { "numActive": "1", "numWaiting": "0", "numStopped": "2", "downloadSpeed": "2048" }
                    })),
                    "aria2.addUri" => Json(json!({ "result": "0123456789abcdef" })),
                    "aria2.tellStatus" => Json(json!({
                        "result": {
                            "gid": "0123456789abcdef",
                            "status": "active",
                            "totalLength": "1000",
                            "completedLength": "500",
                            "downloadSpeed": "1024",
                            "connections": "8",
                            "bitfield": "f0",
                            "numPieces": "8",
                            "files": [{ "path": "/tmp/model.gguf" }]
                        }
                    })),
                    _ => Json(json!({ "result": "OK" })),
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
        let client = Aria2RpcClient::new(paths);
        let cfg = RuntimeConfig::default();

        let status = client
            .attach_host(
                Aria2AttachRequest {
                    rpc_url: format!("http://{addr}/jsonrpc"),
                    secret: "deadbeefsecret".to_string(),
                    owner: Some("prismkit".to_string()),
                    pid: Some(4242),
                },
                &cfg,
            )
            .await
            .unwrap();
        assert_eq!(status.ownership, Aria2Ownership::AttachedHost);
        assert_eq!(status.version.as_deref(), Some("1.37.0"));
        assert_eq!(status.active_count, 1);
        assert_eq!(status.download_speed_bytes, 2048);

        let ep = client.resolve_active_endpoint(&cfg).await.unwrap();
        let gid = client
            .add_uri(
                &ep.rpc_url,
                &ep.secret,
                &["https://example.com/a.gguf".to_string()],
                &Aria2AddOptions {
                    dir: tmp.path().to_path_buf(),
                    out: "a.gguf".to_string(),
                    split: 8,
                    max_connection_per_server: 8,
                    min_split_size: "8M".to_string(),
                    continue_download: true,
                    allow_overwrite: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(gid, "0123456789abcdef");

        let ts = client.tell_status(&ep.rpc_url, &ep.secret, &gid).await.unwrap();
        assert_eq!(ts.status, "active");
        assert_eq!(ts.completed_length, 500);
        assert_eq!(ts.connections, 8);
        assert_eq!(ts.bitfield.as_deref(), Some("f0"));

        let detached = client.detach_host(&cfg).await;
        assert_ne!(detached.ownership, Aria2Ownership::AttachedHost);
        srv.abort();
    }
}
