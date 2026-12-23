// SPDX-License-Identifier: MIT

pub mod direction;
pub mod dlp;
pub mod engine;
pub mod identity;
pub mod mdns;
pub mod network_guard;
pub mod pairing;
pub mod store;
pub mod tls;
pub mod wire;

pub use direction::{
    direction_to_api_str, evaluate_effective_direction, parse_direction_api_str,
    EffectiveDirectionInfo,
};
pub use engine::{
    domain_id_from_str, domain_id_to_str, evaluate_network_policy_for, EffectiveNetworkPolicy,
    SyncEngine, SyncPeerOutcome,
};
pub use identity::{
    delete_pair_psk, derive_pair_psk, load_pair_psk, store_pair_psk, DeviceIdentity,
    RevocationTombstone, SYNC_PSK_SECRET_SERVER,
};
pub use mdns::{
    build_mdns_txt_properties, MdnsService, NearbyDevice, MDNS_CAPABILITIES, MDNS_PROTO_VERSION,
    MDNS_SERVICE_TYPE,
};
pub use network_guard::{
    detect_local_lan_ipv4, is_allowed_lan_ip, is_proxy_fake_ip, is_proxy_fake_ip_v4,
    normalize_mac_addr, parse_macos_arp_output, parse_macos_route_output,
    parse_macos_scutil_global_ipv4, parse_macos_scutil_ipv4_output,
    parse_macos_scutil_service_keys, parse_windows_arp_output, parse_windows_route_output,
    validate_manual_endpoint, MacosScutilIpv4, MockNetworkProbe, NetworkFingerprint,
    NetworkProbe, SystemNetworkProbe,
};
pub use pairing::{
    PairingConfig, PairingConfirmResponse, PairingHostResponse, PairingJoinResponse,
    PairingManager,
};
pub use store::{
    SyncAuditEntry, SyncHeldItem, SyncSettings, SyncStore, TrustedNetworkRecord,
    TrustedPeerRecord,
};

use prism_ai_core::sync_contract::{PeerId, SyncDomainAdapter, SyncEnvelope};
use prism_ai_core::{AppPaths, CoreError, DaemonEvent, Result, SecretStore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, RwLock};
use tokio::task::JoinHandle;

#[derive(Clone)]
pub struct SyncRuntimeConfig {
    pub allow_loopback: bool,
    pub enable_mdns: bool,
    pub pairing: PairingConfig,
    pub batch_limit: usize,
    pub bind_ip: String,
    pub network_probe: Option<Arc<dyn NetworkProbe>>,
    pub monitor_interval: Duration,
}

impl Default for SyncRuntimeConfig {
    fn default() -> Self {
        Self {
            allow_loopback: false,
            enable_mdns: true,
            pairing: PairingConfig::default(),
            batch_limit: 50,
            bind_ip: "0.0.0.0".to_string(),
            network_probe: None,
            monitor_interval: Duration::from_secs(2),
        }
    }
}

impl SyncRuntimeConfig {
    pub fn from_env() -> Self {
        let allow_loopback = std::env::var("PRISM_AI_SYNC_ALLOW_LOOPBACK")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let enable_mdns = !std::env::var("PRISM_AI_SYNC_DISABLE_MDNS")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        Self {
            allow_loopback,
            enable_mdns,
            ..Default::default()
        }
    }
}

pub const CRYPTO_SUITE_ID: &str = "knock-v2+tls1.3-mtls+chacha20poly1305-padded";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncStatusResponse {
    pub enabled: bool,
    pub device_name: String,
    pub peer_id: String,
    pub peer_id_short: String,
    pub state: String, // "disabled" | "zero_trust_stealth" | "syncing"
    pub trusted_networks_only: bool,
    pub allow_vpn_interfaces: bool,
    pub outbound_secret_mode: String,
    pub inbound_memory_mode: String,
    pub network_security_mode: String,
    pub strict_pairing: bool,
    pub stealth_mode_active: bool,
    pub crypto_suite: String,
    pub listen_port: Option<u16>,
    pub current_network: Option<NetworkFingerprint>,
    pub current_network_trusted: bool,
    pub current_network_label: Option<String>,
    pub online_peers_count: usize,
    pub total_peers_count: usize,
    pub recent_sanitized_count: usize,
    pub pending_held_count: usize,
    pub key_store_backend: String,
    #[serde(default)]
    pub panic_locked: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SyncSettingsPatch {
    pub enabled: Option<bool>,
    pub device_name: Option<String>,
    pub trusted_networks_only: Option<bool>,
    pub allow_vpn_interfaces: Option<bool>,
    pub outbound_secret_mode: Option<String>,
    pub inbound_memory_mode: Option<String>,
    pub network_security_mode: Option<String>,
    pub strict_pairing: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TrustCurrentNetworkRequest {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub user_confirmed_private_lan: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PairingHostRequest {
    #[serde(default)]
    pub allow_untrusted_network_strict_qr: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PairingJoinRequest {
    pub endpoint: String,
    pub pin: String,
    #[serde(default)]
    pub qr_secret: Option<String>,
    #[serde(default)]
    pub allow_untrusted_network_strict_qr: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PairingConfirmRequest {
    pub session_id: String,
    #[serde(default)]
    pub sas_confirmed: bool,
    #[serde(default = "default_preset")]
    pub preset: String,
    #[serde(default)]
    pub trust_current_network: bool,
    #[serde(default)]
    pub network_label: Option<String>,
    #[serde(default)]
    pub user_confirmed_private_lan: bool,
}

fn default_preset() -> String {
    "memory_only".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncPeerView {
    pub peer_id: String,
    pub device_name: String,
    pub os: String,
    pub last_endpoint: Option<String>,
    pub status: String, // "online" | "paused_manual" | "revoked_by_remote" | "offline"
    pub memory_direction: String,
    pub sessions_direction: String,
    pub memory_effective: EffectiveDirectionInfo,
    pub sessions_effective: EffectiveDirectionInfo,
    pub inbound_memory_mode: String,
    pub paused_manual: bool,
    pub revoked_by_remote: bool,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub items_sent: u64,
    pub items_received: u64,
    pub last_sync_at: Option<String>,
    pub paired_at: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PatchPeerRequest {
    pub memory_direction: Option<String>,
    pub sessions_direction: Option<String>,
    pub inbound_memory_mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolveHeldItemRequest {
    pub action: String, // "send_redacted" | "skip_forever"
}

struct ListenerHandle {
    port: u16,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[derive(Clone)]
pub struct SyncManager {
    identity: DeviceIdentity,
    store: SyncStore,
    secret_store: Arc<dyn SecretStore>,
    pairing: PairingManager,
    engine: SyncEngine,
    mdns: MdnsService,
    probe: Arc<dyn NetworkProbe>,
    runtime_cfg: SyncRuntimeConfig,
    adapters: Arc<RwLock<HashMap<String, Arc<dyn SyncDomainAdapter>>>>,
    events: Option<broadcast::Sender<DaemonEvent>>,
    secret_backend: &'static str,
    listener: Arc<tokio::sync::Mutex<Option<ListenerHandle>>>,
    monitor_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    monitor_shutdown: Arc<Mutex<Option<watch::Sender<bool>>>>,
    last_net_state: Arc<Mutex<(Option<String>, bool, &'static str)>>,
    panic_locked: Arc<std::sync::atomic::AtomicBool>,
}

impl SyncManager {
    pub fn open(
        paths: &AppPaths,
        secret_store: Arc<dyn SecretStore>,
        events: Option<broadcast::Sender<DaemonEvent>>,
        runtime_cfg: SyncRuntimeConfig,
    ) -> Result<Self> {
        let _ = paths.ensure_dirs();
        let secret_backend = secret_store.backend_name();
        let identity = DeviceIdentity::load_or_create(secret_store.as_ref())?;
        let store = SyncStore::open(paths)?;
        let probe = runtime_cfg
            .network_probe
            .clone()
            .unwrap_or_else(|| Arc::new(SystemNetworkProbe::new()));
        let pairing = PairingManager::new(
            runtime_cfg.pairing.clone(),
            identity.clone(),
            store.clone(),
            secret_store.clone(),
            events.clone(),
        );
        let adapters = Arc::new(RwLock::new(HashMap::new()));
        let engine = SyncEngine::new(
            identity.clone(),
            store.clone(),
            secret_store.clone(),
            probe.clone(),
            pairing.clone(),
            adapters.clone(),
            events.clone(),
            runtime_cfg.batch_limit,
        );
        let mdns = MdnsService::new(runtime_cfg.enable_mdns, identity.peer_id_short());

        Ok(Self {
            identity,
            store,
            secret_store,
            pairing,
            engine,
            mdns,
            probe,
            runtime_cfg,
            adapters,
            events,
            secret_backend,
            listener: Arc::new(tokio::sync::Mutex::new(None)),
            monitor_task: Arc::new(Mutex::new(None)),
            monitor_shutdown: Arc::new(Mutex::new(None)),
            last_net_state: Arc::new(Mutex::new((None, false, "disabled"))),
            panic_locked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    pub fn local_peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    pub fn local_peer_id_hex(&self) -> String {
        self.identity.peer_id_hex()
    }

    pub fn store(&self) -> &SyncStore {
        &self.store
    }

    pub fn engine(&self) -> &SyncEngine {
        &self.engine
    }

    pub fn allow_loopback(&self) -> bool {
        self.runtime_cfg.allow_loopback
    }

    pub async fn register_adapter(&self, adapter: Arc<dyn SyncDomainAdapter>) {
        let key = domain_id_to_str(&adapter.domain_id());
        self.adapters.write().await.insert(key, adapter);
    }

    fn emit(&self, ev: DaemonEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(ev);
        }
    }

    fn evaluate_policy(&self, settings: &SyncSettings) -> EffectiveNetworkPolicy {
        evaluate_network_policy_for(settings, self.probe.as_ref(), &self.store)
    }

    pub async fn ensure_listener_started(&self) -> Result<u16> {
        let mut guard = self.listener.lock().await;
        if let Some(ref handle) = *guard {
            return Ok(handle.port);
        }
        let settings = self.store.get_settings()?;
        let bind_addr = format!("{}:{}", self.runtime_cfg.bind_ip, settings.listen_port);
        let tcp = TcpListener::bind(&bind_addr)
            .await
            .map_err(|e| CoreError::Runtime(format!("LAN sync bind {bind_addr} failed: {e}")))?;
        let port = tcp.local_addr()?.port();
        let (tx, rx) = watch::channel(false);
        let engine = self.engine.clone();
        let task = tokio::spawn(async move {
            engine.run_listener(tcp, port, rx).await;
        });
        *guard = Some(ListenerHandle {
            port,
            shutdown_tx: tx,
            task,
        });
        self.mdns.unregister();
        Ok(port)
    }

    pub async fn stop_listener(&self) {
        self.mdns.unregister();
        let handle = { self.listener.lock().await.take() };
        if let Some(h) = handle {
            let _ = h.shutdown_tx.send(true);
            h.task.abort();
        }
    }

    pub async fn current_listen_port(&self) -> Option<u16> {
        self.listener.lock().await.as_ref().map(|h| h.port)
    }

    pub async fn reconcile_network_state(&self) -> Result<()> {
        let settings = self.store.get_settings()?;
        let policy = self.evaluate_policy(&settings);
        let fp_hash = policy.fingerprint.as_ref().map(|f| f.fingerprint_hash.clone());

        let (state_changed, network_switched) = {
            if let Ok(mut last) = self.last_net_state.lock() {
                let switched = match (&last.0, &fp_hash) {
                    (Some(old), Some(new)) => old != new,
                    _ => false,
                };
                let changed = last.0 != fp_hash || last.1 != policy.trusted || last.2 != policy.state_label;
                *last = (fp_hash.clone(), policy.trusted, policy.state_label);
                (changed, switched)
            } else {
                (false, false)
            }
        };

        if network_switched {
            self.engine.cancel_all_sessions();
        }
        self.mdns.unregister();

        let active_pairing = self.pairing.is_host_window_open();
        if policy.sync_allowed {
            let _ = self.ensure_listener_started().await;
        } else if active_pairing {
            self.engine.cancel_all_sessions();
        } else {
            self.engine.cancel_all_sessions();
            self.stop_listener().await;
        }

        if state_changed {
            self.emit(DaemonEvent::SyncNetworkChanged {
                fingerprint_id: fp_hash,
                label: policy.label,
                trusted: policy.trusted,
                status: policy.state_label.to_string(),
            });
        }
        Ok(())
    }

    pub fn start_background(&self) {
        let mut guard = match self.monitor_task.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if guard.is_some() {
            return;
        }
        let (tx, mut rx) = watch::channel(false);
        if let Ok(mut s) = self.monitor_shutdown.lock() {
            *s = Some(tx);
        }
        let mgr = self.clone();
        let interval_dur = self.runtime_cfg.monitor_interval;
        *guard = Some(tokio::spawn(async move {
            let _ = mgr.reconcile_network_state().await;
            let mut ticker = tokio::time::interval(interval_dur);
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let _ = mgr.reconcile_network_state().await;
                    }
                }
            }
        }));
    }

    pub async fn shutdown(&self) {
        if let Ok(mut s) = self.monitor_shutdown.lock() {
            if let Some(tx) = s.take() {
                let _ = tx.send(true);
            }
        }
        if let Ok(mut g) = self.monitor_task.lock() {
            if let Some(t) = g.take() {
                t.abort();
            }
        }
        self.pairing.cancel_all();
        self.engine.cancel_all_sessions();
        self.stop_listener().await;
        self.mdns.shutdown();
    }

    /// One-click emergency panic lock: disable sync, abort pairing, kill all live sessions,
    /// close listener, unregister mDNS, and record `panic_locked` audit.
    pub async fn panic_lock(&self) -> Result<SyncStatusResponse> {
        let mut s = self.store.get_settings()?;
        s.enabled = false;
        self.store.save_settings(&s)?;
        self.panic_locked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.pairing.cancel_all();
        self.engine.cancel_all_sessions();
        self.stop_listener().await;
        let _ = self.store.append_audit(
            None,
            None,
            None,
            "panic_locked",
            &[],
            1,
            0,
            None,
            false,
            "emergency_panic_lock_engaged",
        );
        self.reconcile_network_state().await?;
        self.status().await
    }

    // MARK: - REST / CLI Operations

    pub async fn status(&self) -> Result<SyncStatusResponse> {
        let settings = self.store.get_settings()?;
        let policy = self.evaluate_policy(&settings);
        let listen_port = self.current_listen_port().await;
        let peers = self.store.list_peers()?;
        let online_count = peers
            .iter()
            .filter(|p| !p.paused_manual && !p.revoked_by_remote && self.engine.is_peer_online(&p.peer_id))
            .count();
        Ok(SyncStatusResponse {
            enabled: settings.enabled,
            device_name: settings.device_name,
            peer_id: self.identity.peer_id_hex(),
            peer_id_short: self.identity.peer_id_short(),
            state: policy.state_label.to_string(),
            trusted_networks_only: false,
            allow_vpn_interfaces: settings.allow_vpn_interfaces,
            outbound_secret_mode: settings.outbound_secret_mode,
            inbound_memory_mode: settings.inbound_memory_mode,
            network_security_mode: "zero_trust_always".to_string(),
            strict_pairing: true,
            stealth_mode_active: policy.stealth_mode_active,
            crypto_suite: CRYPTO_SUITE_ID.to_string(),
            listen_port,
            current_network: policy.fingerprint,
            current_network_trusted: false,
            current_network_label: None,
            online_peers_count: online_count,
            total_peers_count: peers.len(),
            recent_sanitized_count: self.store.count_recent_sanitized(),
            pending_held_count: self.store.count_pending_held(),
            key_store_backend: self.secret_backend.to_string(),
            panic_locked: self
                .panic_locked
                .load(std::sync::atomic::Ordering::SeqCst),
        })
    }

    pub async fn patch_settings(&self, patch: SyncSettingsPatch) -> Result<SyncStatusResponse> {
        let mut s = self.store.get_settings()?;
        if let Some(en) = patch.enabled {
            s.enabled = en;
            if en {
                self.panic_locked
                    .store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        if let Some(name) = patch.device_name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                s.device_name = trimmed.chars().take(48).collect();
            }
        }
        if patch.trusted_networks_only == Some(true) {
            return Err(CoreError::InvalidInput(
                "ERR_NETWORK_TRUST_DISABLED: Zero-Trust mode never trusts any network".to_string(),
            ));
        }
        if patch.strict_pairing == Some(false) {
            return Err(CoreError::InvalidInput(
                "ERR_STRICT_PAIRING_REQUIRED: strict 128-bit pairing cannot be disabled in Zero-Trust mode".to_string(),
            ));
        }
        if let Some(vpn) = patch.allow_vpn_interfaces {
            s.allow_vpn_interfaces = vpn;
        }
        if let Some(mode) = patch.outbound_secret_mode {
            match mode.as_str() {
                "redact" | "hold" => s.outbound_secret_mode = mode,
                _ => {
                    return Err(CoreError::InvalidInput(
                        "outbound_secret_mode must be 'redact' or 'hold'".to_string(),
                    ))
                }
            }
        }
        if let Some(mode) = patch.inbound_memory_mode {
            match mode.as_str() {
                "staging" | "auto_merge" => s.inbound_memory_mode = mode,
                _ => {
                    return Err(CoreError::InvalidInput(
                        "inbound_memory_mode must be 'staging' or 'auto_merge'".to_string(),
                    ))
                }
            }
        }
        if let Some(net_mode) = patch.network_security_mode {
            if net_mode != "zero_trust_always" {
                return Err(CoreError::InvalidInput(
                    "ERR_NETWORK_TRUST_DISABLED: network_security_mode is locked to 'zero_trust_always'".to_string(),
                ));
            }
        }
        s.trusted_networks_only = false;
        s.network_security_mode = "zero_trust_always".to_string();
        s.strict_pairing = true;
        self.store.save_settings(&s)?;
        self.reconcile_network_state().await?;
        self.status().await
    }

    pub fn list_nearby(&self) -> Vec<NearbyDevice> {
        Vec::new()
    }

    pub async fn scan_nearby(&self) -> Result<Vec<NearbyDevice>> {
        self.mdns.unregister();
        Ok(Vec::new())
    }

    pub async fn host_pairing(&self) -> Result<PairingHostResponse> {
        self.host_pairing_with_options(PairingHostRequest::default())
            .await
    }

    pub async fn host_pairing_with_options(
        &self,
        req: PairingHostRequest,
    ) -> Result<PairingHostResponse> {
        let _ = req.allow_untrusted_network_strict_qr;
        let settings = self.store.get_settings()?;
        let policy = self.evaluate_policy(&settings);
        let port = self.ensure_listener_started().await?;
        let preferred_cidr = policy.fingerprint.as_ref().map(|f| f.subnet_cidr.as_str());
        let suggested_endpoint = detect_local_lan_ipv4(preferred_cidr, settings.allow_vpn_interfaces)
            .map(|ip| format!("{ip}:{port}"));
        let resp = self
            .pairing
            .open_host_window(port, true, suggested_endpoint)?;
        self.mdns.unregister();
        Ok(resp)
    }

    pub async fn join_pairing(&self, req: PairingJoinRequest) -> Result<PairingJoinResponse> {
        let _ = req.allow_untrusted_network_strict_qr;
        let target = validate_manual_endpoint(&req.endpoint, self.runtime_cfg.allow_loopback)?;
        let pin = req.pin.trim();
        if pin.len() != 6 || !pin.chars().all(|c| c.is_ascii_digit()) {
            return Err(CoreError::InvalidInput(
                "Pairing code must be exactly 6 digits".to_string(),
            ));
        }
        let local_port = self.current_listen_port().await.unwrap_or(0);
        self.pairing
            .join(target, pin, req.qr_secret, local_port, true)
            .await
    }

    pub async fn confirm_pairing(&self, req: PairingConfirmRequest) -> Result<PairingConfirmResponse> {
        let resp = self
            .pairing
            .confirm(&req.session_id, req.sas_confirmed, &req.preset)
            .await?;
        self.mdns.unregister();
        Ok(resp)
    }

    pub async fn cancel_pairing(&self) -> Result<()> {
        self.pairing.cancel_all();
        self.reconcile_network_state().await?;
        Ok(())
    }

    pub fn list_networks(&self) -> Result<Vec<TrustedNetworkRecord>> {
        Ok(Vec::new())
    }

    pub async fn trust_current_network(
        &self,
        req: TrustCurrentNetworkRequest,
    ) -> Result<TrustedNetworkRecord> {
        let _ = req;
        Err(CoreError::InvalidInput(
            "ERR_NETWORK_TRUST_DISABLED: Zero-Trust mode never trusts any network".to_string(),
        ))
    }

    pub async fn remove_network(&self, id: &str) -> Result<()> {
        let removed = self.store.remove_trusted_network(id)?;
        if removed.is_none() {
            return Err(CoreError::NotFound(format!("Trusted network not found: {id}")));
        }
        self.reconcile_network_state().await?;
        Ok(())
    }

    pub async fn list_peers(&self) -> Result<Vec<SyncPeerView>> {
        let raw = self.store.list_peers()?;
        let views = raw
            .into_iter()
            .map(|p| {
                let mem_eff = evaluate_effective_direction(
                    if p.paused_manual || p.revoked_by_remote {
                        prism_ai_core::sync_contract::SyncDirection::Paused
                    } else {
                        p.memory_direction
                    },
                    p.remote_memory_direction,
                );
                let sess_eff = evaluate_effective_direction(
                    if p.paused_manual || p.revoked_by_remote {
                        prism_ai_core::sync_contract::SyncDirection::Paused
                    } else {
                        p.sessions_direction
                    },
                    p.remote_sessions_direction,
                );
                let status = if p.revoked_by_remote {
                    "revoked_by_remote"
                } else if p.paused_manual {
                    "paused_manual"
                } else if self.engine.is_peer_online(&p.peer_id) {
                    "online"
                } else {
                    "offline"
                };
                SyncPeerView {
                    peer_id: p.peer_id,
                    device_name: p.device_name,
                    os: p.os,
                    last_endpoint: p.last_endpoint,
                    status: status.to_string(),
                    memory_direction: direction_to_api_str(p.memory_direction).to_string(),
                    sessions_direction: direction_to_api_str(p.sessions_direction).to_string(),
                    memory_effective: mem_eff,
                    sessions_effective: sess_eff,
                    inbound_memory_mode: p.inbound_memory_mode,
                    paused_manual: p.paused_manual,
                    revoked_by_remote: p.revoked_by_remote,
                    bytes_sent: p.bytes_sent,
                    bytes_received: p.bytes_received,
                    items_sent: p.items_sent,
                    items_received: p.items_received,
                    last_sync_at: p.last_sync_at,
                    paired_at: p.paired_at,
                }
            })
            .collect();
        Ok(views)
    }

    pub fn patch_peer(&self, peer_id: &str, patch: PatchPeerRequest) -> Result<TrustedPeerRecord> {
        let mem = match patch.memory_direction {
            Some(ref s) => Some(
                parse_direction_api_str(s)
                    .ok_or_else(|| CoreError::InvalidInput(format!("Invalid memory_direction: {s}")))?,
            ),
            None => None,
        };
        let sess = match patch.sessions_direction {
            Some(ref s) => Some(
                parse_direction_api_str(s)
                    .ok_or_else(|| CoreError::InvalidInput(format!("Invalid sessions_direction: {s}")))?,
            ),
            None => None,
        };
        if let Some(ref mode) = patch.inbound_memory_mode {
            if mode != "staging" && mode != "auto_merge" {
                return Err(CoreError::InvalidInput(
                    "inbound_memory_mode must be 'staging' or 'auto_merge'".to_string(),
                ));
            }
        }
        self.store.update_peer_policy(
            peer_id,
            mem,
            sess,
            patch.inbound_memory_mode.as_deref(),
            None,
        )
    }

    pub fn set_peer_paused(&self, peer_id: &str, paused: bool) -> Result<TrustedPeerRecord> {
        let rec = self
            .store
            .update_peer_policy(peer_id, None, None, None, Some(paused))?;
        if paused {
            self.engine.cancel_peer_sessions(peer_id);
        }
        Ok(rec)
    }

    pub async fn sync_now(&self, peer_id: &str) -> Result<SyncPeerOutcome> {
        let settings = self.store.get_settings()?;
        if !settings.enabled {
            return Err(CoreError::InvalidInput(
                "LAN sync is disabled; enable it before syncing".to_string(),
            ));
        }
        self.engine.sync_with_peer(peer_id).await
    }

    pub async fn sync_all_online(&self) -> Result<Vec<SyncPeerOutcome>> {
        let peers = self.store.list_peers()?;
        let mut results = Vec::new();
        for p in peers {
            if p.paused_manual || p.revoked_by_remote {
                continue;
            }
            if let Ok(res) = self.sync_now(&p.peer_id).await {
                results.push(res);
            }
        }
        Ok(results)
    }

    pub async fn revoke_peer(&self, peer_id: &str, reason: &str) -> Result<()> {
        let target = self
            .store
            .get_peer(peer_id)?
            .ok_or_else(|| CoreError::NotFound(format!("Peer not found: {peer_id}")))?;
        let target_bytes: PeerId = hex::decode(&target.peer_id)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| CoreError::InvalidInput("Invalid peer id hex".to_string()))?;
        let seq = self.store.next_revocation_seq()?;
        let tomb = self
            .identity
            .create_revocation_tombstone(target_bytes, seq, reason);

        // Best-effort notify target while it is still trusted for mTLS handshake, then other peers.
        let _ = self.engine.send_revocation_notice(&target, &tomb).await;
        let others: Vec<TrustedPeerRecord> = self
            .store
            .list_peers()?
            .into_iter()
            .filter(|p| p.peer_id != target.peer_id)
            .collect();
        for other in others {
            let _ = self.engine.send_revocation_notice(&other, &tomb).await;
        }

        // Remove pinning, delete pairwise PSK, kill live sessions, persist blacklist, keep local history!
        self.store.revoke_peer_local(
            &target.peer_id,
            reason,
            Some(&tomb),
            &self.identity.peer_id_hex(),
            seq,
        )?;
        let _ = delete_pair_psk(self.secret_store.as_ref(), &target.peer_id);
        self.engine.cancel_peer_sessions(&target.peer_id);
        let _ = self.store.append_audit(
            Some(&target.peer_id),
            Some(&target.device_name),
            None,
            "peer_revoked",
            &[],
            1,
            0,
            None,
            false,
            "revoked_local_history_preserved",
        );
        self.emit(DaemonEvent::SyncPeerRevoked {
            peer_id: target.peer_id,
            peer_name: target.device_name,
            initiated_by: "local".to_string(),
            reason: reason.to_string(),
        });
        Ok(())
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<SyncAuditEntry>> {
        self.store.list_audit(limit)
    }

    pub fn list_held_items(&self, pending_only: bool) -> Result<Vec<SyncHeldItem>> {
        self.store.list_held_items(pending_only)
    }

    pub async fn rollback_batch(&self, batch_id: &str) -> Result<()> {
        let domain = self
            .store
            .mark_batch_rolled_back(batch_id)?
            .unwrap_or_else(|| "memory".to_string());
        let adapter = { self.adapters.read().await.get(&domain).cloned() }
            .ok_or_else(|| CoreError::NotFound(format!("No adapter for domain {domain}")))?;
        adapter
            .rollback_batch(batch_id)
            .await
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        let _ = self.store.append_audit(
            None,
            None,
            Some(&domain),
            "batch_rolled_back",
            &[],
            1,
            0,
            Some(batch_id),
            false,
            "rolled_back_within_30_days",
        );
        Ok(())
    }

    pub async fn resolve_held_item(
        &self,
        id: &str,
        req: ResolveHeldItemRequest,
    ) -> Result<SyncHeldItem> {
        let stored = self
            .store
            .get_held_item(id)?
            .ok_or_else(|| CoreError::NotFound(format!("Held item not found: {id}")))?;
        match req.action.as_str() {
            "send_redacted" => {
                let env: SyncEnvelope = serde_json::from_str(&stored.redacted_envelope_json)
                    .map_err(|e| CoreError::Serde(e.to_string()))?;
                self.engine
                    .push_single_envelope_to_peer(&stored.item.peer_id, &stored.item.domain_id, env)
                    .await?;
                self.store.resolve_held_item_status(id, "sent_redacted")?;
                let mut updated = stored.item;
                updated.status = "sent_redacted".to_string();
                Ok(updated)
            }
            "skip_forever" => {
                self.store
                    .resolve_held_item_status(id, "skipped_local_only")?;
                let mut updated = stored.item;
                updated.status = "skipped_local_only".to_string();
                Ok(updated)
            }
            _ => Err(CoreError::InvalidInput(
                "action must be 'send_redacted' or 'skip_forever'".to_string(),
            )),
        }
    }
}
