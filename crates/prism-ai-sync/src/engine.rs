// SPDX-License-Identifier: MIT

use crate::direction::{direction_to_api_str, evaluate_effective_direction};
use crate::dlp::{gate_outbound_envelope, OutboundGateOutcome};
use crate::identity::{
    delete_pair_psk, load_pair_psk, DeviceIdentity, RevocationTombstone,
};
use crate::network_guard::{NetworkFingerprint, NetworkProbe};
use crate::pairing::PairingManager;
use crate::store::{SyncSettings, SyncStore, TrustedPeerRecord};
use crate::tls::{
    authenticated_peer_id_from_certs, build_mtls_client_config,
    build_mtls_server_config_for_peer, export_sync_session_binding_client,
    export_sync_session_binding_server, map_tls_connect_error, NEUTRAL_TLS_SNI,
};
use crate::wire::{
    build_knock_packet, compute_knock_mac, constant_time_eq, current_epoch_30s,
    derive_sync_session_keys, DomainPolicyAdvert, EncryptedFrameChannel, KnockReplayCache,
    WireMessage, KNOCK_BODY_LEN, PROTO_PAIRING_TLS, PROTO_SYNC_KNOCK_V2,
};
use prism_ai_core::redact::scan_prompt_injection;
use prism_ai_core::sync_contract::{
    ApplyReport, DomainCursor, DomainId, InboundApplyMode, KeyRange, PeerId, SyncBatch,
    SyncDirection, SyncDomainAdapter, SyncEnvelope,
};
use prism_ai_core::{CoreError, DaemonEvent, Result, SecretStore};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch, RwLock};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_AUDIT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_AUDIT_MAX_PER_WINDOW: usize = 20;

#[derive(Debug, Clone)]
pub struct EffectiveNetworkPolicy {
    pub fingerprint: Option<NetworkFingerprint>,
    pub trusted: bool,
    pub label: Option<String>,
    pub stealth_mode_active: bool,
    pub sync_allowed: bool,
    pub mdns_allowed: bool,
    pub pairing_allowed: bool,
    pub force_outbound_hold: bool,
    pub force_inbound_staging: bool,
    pub manual_sync_only: bool,
    pub state_label: &'static str,
}

pub fn evaluate_network_policy_for(
    settings: &SyncSettings,
    probe: &dyn NetworkProbe,
    _store: &SyncStore,
) -> EffectiveNetworkPolicy {
    // Passive probe only: used for suggested_endpoint CIDR selection and killing live streams on network switch.
    // Zero-Trust Always-On never trusts any network and never blocks sync or pairing based on network identity.
    let fingerprint = probe.current_fingerprint();

    if !settings.enabled {
        return EffectiveNetworkPolicy {
            fingerprint,
            trusted: false,
            label: None,
            stealth_mode_active: false,
            sync_allowed: false,
            mdns_allowed: false,
            pairing_allowed: true,
            force_outbound_hold: false,
            force_inbound_staging: false,
            manual_sync_only: false,
            state_label: "disabled",
        };
    }

    EffectiveNetworkPolicy {
        fingerprint,
        trusted: false,
        label: None,
        stealth_mode_active: true,
        sync_allowed: true,
        mdns_allowed: false,
        pairing_allowed: true,
        force_outbound_hold: false,
        force_inbound_staging: false,
        manual_sync_only: false,
        state_label: "zero_trust_stealth",
    }
}

async fn run_with_cancel<T, F>(
    fut: F,
    global_rx: &mut watch::Receiver<bool>,
    peer_rx: &mut watch::Receiver<bool>,
    timeout_dur: Duration,
) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    tokio::select! {
        biased;
        _ = global_rx.changed() => Err(CoreError::Cancelled),
        _ = peer_rx.changed() => Err(CoreError::Cancelled),
        res = tokio::time::timeout(timeout_dur, fut) => {
            match res {
                Ok(inner) => inner,
                Err(_) => Err(CoreError::Cancelled),
            }
        }
    }
}

fn parse_peer_id_bytes(peer_id_hex: &str) -> Result<PeerId> {
    let raw = hex::decode(peer_id_hex)
        .map_err(|_| CoreError::IdentityMismatch("ERR_IDENTITY_MISMATCH: invalid peer id hex".to_string()))?;
    raw.try_into()
        .map_err(|_| CoreError::IdentityMismatch("ERR_IDENTITY_MISMATCH: peer id must be 32 bytes".to_string()))
}

pub fn domain_id_to_str(id: &DomainId) -> String {
    match id {
        DomainId::Memory => "memory".to_string(),
        DomainId::Sessions => "sessions".to_string(),
        DomainId::Custom(s) => s.clone(),
    }
}

pub fn domain_id_from_str(s: &str) -> DomainId {
    match s {
        "memory" => DomainId::Memory,
        "sessions" => DomainId::Sessions,
        other => DomainId::Custom(other.to_string()),
    }
}

#[derive(Debug, Clone, Default)]
pub struct SyncPeerOutcome {
    pub peer_id: String,
    pub peer_name: String,
    pub domains_synced: Vec<String>,
    pub sent_items: usize,
    pub sent_bytes: u64,
    pub recv_items: usize,
    pub recv_bytes: u64,
    pub sanitized_count: usize,
    pub blocked_count: usize,
    pub held_count: usize,
    pub skipped_local_only: usize,
    pub batch_ids: Vec<String>,
}

/// Core 5 Hz SSE progress throttler (`>= 200ms` minimum interval per peer+domain).
#[derive(Clone, Default)]
pub struct ProgressThrottler {
    last_sent: Arc<Mutex<HashMap<String, Instant>>>,
}

impl ProgressThrottler {
    pub fn should_emit(&self, key: &str, force: bool) -> bool {
        if force {
            if let Ok(mut g) = self.last_sent.lock() {
                g.insert(key.to_string(), Instant::now());
            }
            return true;
        }
        let now = Instant::now();
        if let Ok(mut g) = self.last_sent.lock() {
            if let Some(prev) = g.get(key) {
                if now.duration_since(*prev) < Duration::from_millis(200) {
                    return false;
                }
            }
            g.insert(key.to_string(), now);
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub struct SyncEngine {
    identity: DeviceIdentity,
    store: SyncStore,
    secret_store: Arc<dyn SecretStore>,
    probe: Arc<dyn NetworkProbe>,
    pairing: PairingManager,
    adapters: Arc<RwLock<HashMap<String, Arc<dyn SyncDomainAdapter>>>>,
    events: Option<broadcast::Sender<DaemonEvent>>,
    throttler: ProgressThrottler,
    batch_limit: usize,
    online_peers: Arc<Mutex<HashMap<String, Instant>>>,
    progress_emit_counter: Arc<Mutex<usize>>,
    replay_cache: KnockReplayCache,
    global_cancel: Arc<Mutex<watch::Sender<bool>>>,
    peer_cancels: Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
    probe_audit_limiter: Arc<Mutex<Vec<Instant>>>,
}

impl SyncEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity: DeviceIdentity,
        store: SyncStore,
        secret_store: Arc<dyn SecretStore>,
        probe: Arc<dyn NetworkProbe>,
        pairing: PairingManager,
        adapters: Arc<RwLock<HashMap<String, Arc<dyn SyncDomainAdapter>>>>,
        events: Option<broadcast::Sender<DaemonEvent>>,
        batch_limit: usize,
    ) -> Self {
        let (global_tx, _) = watch::channel(false);
        Self {
            identity,
            store,
            secret_store,
            probe,
            pairing,
            adapters,
            events,
            throttler: ProgressThrottler::default(),
            batch_limit: batch_limit.clamp(1, 500),
            online_peers: Arc::new(Mutex::new(HashMap::new())),
            progress_emit_counter: Arc::new(Mutex::new(0)),
            replay_cache: KnockReplayCache::default(),
            global_cancel: Arc::new(Mutex::new(global_tx)),
            peer_cancels: Arc::new(Mutex::new(HashMap::new())),
            probe_audit_limiter: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn evaluate_network_policy(&self) -> Result<EffectiveNetworkPolicy> {
        let settings = self.store.get_settings()?;
        Ok(evaluate_network_policy_for(
            &settings,
            self.probe.as_ref(),
            &self.store,
        ))
    }

    fn subscribe_global_cancel(&self) -> watch::Receiver<bool> {
        self.global_cancel
            .lock()
            .map(|g| g.subscribe())
            .unwrap_or_else(|_| watch::channel(true).1)
    }

    fn subscribe_peer_cancel(&self, peer_id: &str) -> watch::Receiver<bool> {
        if let Ok(mut map) = self.peer_cancels.lock() {
            let entry = map
                .entry(peer_id.to_string())
                .or_insert_with(|| watch::channel(false).0);
            entry.subscribe()
        } else {
            watch::channel(true).1
        }
    }

    pub fn cancel_all_sessions(&self) {
        if let Ok(mut g) = self.global_cancel.lock() {
            let _ = g.send(true);
            *g = watch::channel(false).0;
        }
        if let Ok(mut map) = self.peer_cancels.lock() {
            for (_, tx) in map.drain() {
                let _ = tx.send(true);
            }
        }
        if let Ok(mut online) = self.online_peers.lock() {
            online.clear();
        }
    }

    pub fn cancel_peer_sessions(&self, peer_id: &str) {
        if let Ok(mut map) = self.peer_cancels.lock() {
            if let Some(tx) = map.remove(peer_id) {
                let _ = tx.send(true);
            }
        }
        self.mark_peer_offline(peer_id);
    }

    fn record_probe_dropped(&self, reason: &str) {
        let allow = {
            if let Ok(mut guard) = self.probe_audit_limiter.lock() {
                let now = Instant::now();
                guard.retain(|t| now.duration_since(*t) < PROBE_AUDIT_WINDOW);
                if guard.len() < PROBE_AUDIT_MAX_PER_WINDOW {
                    guard.push(now);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if allow {
            let _ = self.store.append_audit(
                None,
                None,
                None,
                "unauthenticated_probe_dropped",
                &[],
                1,
                0,
                None,
                false,
                reason,
            );
        }
    }

    pub fn is_peer_online(&self, peer_id: &str) -> bool {
        self.online_peers
            .lock()
            .ok()
            .and_then(|g| g.get(peer_id).copied())
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
    }

    pub fn mark_peer_online(&self, peer_id: &str, name: &str, mem_eff: &str, sess_eff: &str) {
        if let Ok(mut g) = self.online_peers.lock() {
            g.insert(peer_id.to_string(), Instant::now());
        }
        self.emit(DaemonEvent::SyncPeerPresence {
            peer_id: peer_id.to_string(),
            name: name.to_string(),
            online: true,
            effective_memory: mem_eff.to_string(),
            effective_sessions: sess_eff.to_string(),
        });
    }

    pub fn mark_peer_offline(&self, peer_id: &str) {
        if let Ok(mut g) = self.online_peers.lock() {
            g.remove(peer_id);
        }
    }

    pub fn emit_progress_throttled(
        &self,
        peer_id: &str,
        peer_name: &str,
        domain: &str,
        completed: usize,
        total: usize,
        bytes_transferred: u64,
    ) {
        let force = total > 0 && completed >= total;
        let key = format!("{peer_id}:{domain}");
        if self.throttler.should_emit(&key, force) {
            if let Ok(mut c) = self.progress_emit_counter.lock() {
                *c += 1;
            }
            self.emit(DaemonEvent::SyncProgress {
                peer_id: peer_id.to_string(),
                peer_name: peer_name.to_string(),
                domain: domain.to_string(),
                completed,
                total,
                bytes_transferred,
            });
        }
    }

    fn emit(&self, ev: DaemonEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(ev);
        }
    }

    fn peer_domain_direction(&self, peer: &TrustedPeerRecord, domain_id: &str) -> SyncDirection {
        if peer.paused_manual || peer.revoked_by_remote {
            return SyncDirection::Paused;
        }
        match domain_id {
            "memory" => peer.memory_direction,
            "sessions" => peer.sessions_direction,
            _ => peer.memory_direction,
        }
    }

    async fn build_local_adverts(&self, peer: &TrustedPeerRecord) -> Vec<DomainPolicyAdvert> {
        let map = self.adapters.read().await;
        let mut adverts: Vec<DomainPolicyAdvert> = map
            .iter()
            .map(|(dom_id, adp)| DomainPolicyAdvert {
                domain_id: dom_id.clone(),
                schema_version: adp.schema_version(),
                direction: self.peer_domain_direction(peer, dom_id),
            })
            .collect();
        adverts.sort_by(|a, b| a.domain_id.cmp(&b.domain_id));
        adverts
    }

    pub async fn run_listener(
        self,
        listener: TcpListener,
        sync_port: u16,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((mut tcp, addr)) = accept_res else {
                        continue;
                    };
                    let engine = self.clone();
                    tokio::spawn(async move {
                        let mut magic = [0u8; 1];
                        if tokio::time::timeout(Duration::from_secs(3), tcp.read_exact(&mut magic)).await.is_err() {
                            return;
                        }
                        match magic[0] {
                            PROTO_PAIRING_TLS => {
                                if !engine.pairing.is_host_window_open() {
                                    engine.record_probe_dropped("pairing_window_closed");
                                    return;
                                }
                                let _ = engine.pairing.handle_host_stream(tcp, addr.ip(), sync_port).await;
                            }
                            PROTO_SYNC_KNOCK_V2 => {
                                let _ = engine.handle_inbound_knock_v2(tcp, addr).await;
                            }
                            _ => {
                                // Zero-byte silent drop hides server certificate and PrismAI identity.
                                engine.record_probe_dropped("unknown_proto_silent_drop");
                            }
                        }
                    });
                }
            }
        }
    }

    fn match_knock_peer(&self, epoch_30s: u64, client_nonce: &[u8; 16], mac: &[u8; 32]) -> Option<(String, [u8; 32])> {
        let now_epoch = current_epoch_30s();
        if now_epoch.abs_diff(epoch_30s) > 1 {
            return None;
        }
        let peers = self.store.list_peers().ok()?;
        let mut matched: Option<(String, [u8; 32])> = None;
        // Iterate every trusted non-revoked peer to avoid early-exit timing leaks.
        for peer in peers {
            if self.store.is_peer_revoked(&peer.peer_id) {
                continue;
            }
            if let Ok(Some(psk)) = load_pair_psk(self.secret_store.as_ref(), &peer.peer_id) {
                let expected = compute_knock_mac(&psk, epoch_30s, client_nonce);
                if constant_time_eq(&expected, mac) && matched.is_none() {
                    matched = Some((peer.peer_id, psk));
                }
            }
        }
        matched
    }

    async fn handle_inbound_knock_v2(&self, mut tcp: TcpStream, addr: SocketAddr) -> Result<()> {
        // Hard-check network security policy on inbound entry (never piggyback on open pairing window).
        let policy = self.evaluate_network_policy()?;
        if !policy.sync_allowed {
            self.record_probe_dropped("inbound_blocked_network_policy");
            return Err(CoreError::UntrustedNetwork("ERR_UNTRUSTED_NETWORK".to_string()));
        }

        // Layer 0: 3s timeout reading 56B knock body; zero-byte silent drop on any failure.
        let mut body = [0u8; KNOCK_BODY_LEN];
        if tokio::time::timeout(Duration::from_secs(3), tcp.read_exact(&mut body))
            .await
            .is_err()
        {
            self.record_probe_dropped("knock_body_timeout_or_short");
            return Err(CoreError::InvalidInput("Short knock packet".to_string()));
        }
        let epoch_30s = u64::from_be_bytes(body[0..8].try_into().unwrap_or([0u8; 8]));
        let client_nonce: [u8; 16] = body[8..24].try_into().unwrap_or([0u8; 16]);
        let mac: [u8; 32] = body[24..56].try_into().unwrap_or([0u8; 32]);

        let Some((knock_peer_id, pair_psk)) = self.match_knock_peer(epoch_30s, &client_nonce, &mac) else {
            self.record_probe_dropped("knock_mac_failed");
            return Err(CoreError::PeerRevoked("ERR_KNOCK_REJECTED".to_string()));
        };
        if !self.replay_cache.check_and_record(epoch_30s, client_nonce) {
            self.record_probe_dropped("knock_replay_dropped");
            return Err(CoreError::InvalidInput("Knock replay rejected".to_string()));
        }

        let mut global_rx = self.subscribe_global_cancel();
        let mut peer_rx = self.subscribe_peer_cancel(&knock_peer_id);

        // Layer 1: TLS 1.3 mTLS pinned strictly to the Knock-authenticated peer ID.
        let server_cfg = build_mtls_server_config_for_peer(
            &self.identity,
            self.store.clone(),
            Some(knock_peer_id.clone()),
        )?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let tls = run_with_cancel(
            async { acceptor.accept(tcp).await.map_err(map_tls_connect_error) },
            &mut global_rx,
            &mut peer_rx,
            Duration::from_secs(10),
        )
        .await?;

        let cert_peer_id = authenticated_peer_id_from_certs(tls.get_ref().1.peer_certificates())?;
        if !constant_time_eq(cert_peer_id.as_bytes(), knock_peer_id.as_bytes()) {
            let _ = self.store.append_audit(
                Some(&cert_peer_id),
                None,
                None,
                "identity_mismatch",
                &[],
                1,
                0,
                None,
                false,
                "ERR_IDENTITY_MISMATCH: knock peer != tls cert peer",
            );
            return Err(CoreError::IdentityMismatch("ERR_IDENTITY_MISMATCH".to_string()));
        }

        // Layer 2: Application-layer ChaCha20-Poly1305 E2EE + bucketed random padding.
        let sync_exporter = export_sync_session_binding_server(tls.get_ref().1)?;
        let (k_c2s, k_s2c) = derive_sync_session_keys(&pair_psk, &sync_exporter, &client_nonce)?;
        let client_pid_bytes = parse_peer_id_bytes(&cert_peer_id)?;
        let mut chan = EncryptedFrameChannel::new_server(
            tls,
            &k_c2s,
            &k_s2c,
            client_pid_bytes,
            self.identity.peer_id(),
        )?;

        let (hello, _) = run_with_cancel(
            chan.read_message(),
            &mut global_rx,
            &mut peer_rx,
            SESSION_IDLE_TIMEOUT,
        )
        .await?;
        let WireMessage::Hello {
            peer_id_hex: claimed_peer_id,
            device_name: _remote_name,
            os: _remote_os,
            policies: remote_policies,
        } = hello
        else {
            return Err(CoreError::InvalidInput("Expected Hello frame".to_string()));
        };

        // Triple identity binding: Knock == TLS cert == Hello.peer_id_hex.
        if !constant_time_eq(claimed_peer_id.as_bytes(), cert_peer_id.as_bytes()) {
            let peer_name = self
                .store
                .get_peer(&cert_peer_id)
                .ok()
                .flatten()
                .map(|p| p.device_name);
            let _ = self.store.append_audit(
                Some(&cert_peer_id),
                peer_name.as_deref(),
                None,
                "identity_mismatch",
                &[],
                1,
                0,
                None,
                false,
                "ERR_IDENTITY_MISMATCH: hello peer_id != tls cert peer_id",
            );
            return Err(CoreError::IdentityMismatch(
                "ERR_IDENTITY_MISMATCH: hello identity spoofing blocked".to_string(),
            ));
        }

        // From here on, NEVER reference `claimed_peer_id`; ONLY trust `cert_peer_id`.
        let settings = self.store.get_settings()?;
        let Some(peer) = self.store.get_peer(&cert_peer_id)? else {
            return Err(CoreError::PeerRevoked("ERR_PEER_REVOKED".to_string()));
        };
        if self.store.is_peer_revoked(&cert_peer_id) {
            return Err(CoreError::PeerRevoked("ERR_PEER_REVOKED".to_string()));
        }

        let remote_mem = remote_policies
            .iter()
            .find(|p| p.domain_id == "memory")
            .map(|p| p.direction);
        let remote_sess = remote_policies
            .iter()
            .find(|p| p.domain_id == "sessions")
            .map(|p| p.direction);
        let _ = self.store.update_peer_remote_directions(
            &cert_peer_id,
            remote_mem,
            remote_sess,
            None,
        );

        let local_adverts = self.build_local_adverts(&peer).await;
        run_with_cancel(
            chan.write_message(&WireMessage::HelloAck {
                peer_id_hex: self.identity.peer_id_hex(),
                device_name: settings.device_name.clone(),
                os: std::env::consts::OS.to_string(),
                policies: local_adverts,
            }),
            &mut global_rx,
            &mut peer_rx,
            SESSION_IDLE_TIMEOUT,
        )
        .await?;

        let mem_eff = evaluate_effective_direction(
            self.peer_domain_direction(&peer, "memory"),
            remote_mem,
        );
        let sess_eff = evaluate_effective_direction(
            self.peer_domain_direction(&peer, "sessions"),
            remote_sess,
        );
        self.mark_peer_online(
            &cert_peer_id,
            &peer.device_name,
            &mem_eff.effective,
            &sess_eff.effective,
        );

        let mut recv_bytes = 0u64;
        let mut sent_bytes = 0u64;
        let mut recv_items = 0usize;
        let mut sent_items = 0usize;

        while let Ok((frame, bytes_in)) =
            run_with_cancel(chan.read_message(), &mut global_rx, &mut peer_rx, SESSION_IDLE_TIMEOUT)
                .await
        {
            recv_bytes += bytes_in;
            // Re-check network policy & peer revocation on EVERY inbound RPC frame.
            let live_policy = self.evaluate_network_policy()?;
            if !live_policy.sync_allowed {
                break;
            }
            let Some(live_peer) = self.store.get_peer(&cert_peer_id)? else {
                break;
            };
            if self.store.is_peer_revoked(&cert_peer_id) {
                break;
            }
            match frame {
                WireMessage::Done => break,
                WireMessage::RevocationNotice { tombstone } => {
                    self.handle_revocation_notice(&cert_peer_id, tombstone);
                    break;
                }
                WireMessage::PushBatch {
                    domain_id,
                    envelopes,
                    next_cursor,
                    has_more,
                } => {
                    let local_dir = self.peer_domain_direction(&live_peer, &domain_id);
                    if !local_dir.can_pull() {
                        let _ = self.store.append_audit(
                            Some(&cert_peer_id),
                            Some(&live_peer.device_name),
                            Some(&domain_id),
                            "policy_denied",
                            &[],
                            envelopes.len(),
                            0,
                            None,
                            false,
                            &format!(
                                "Inbound push rejected: local policy is {}",
                                direction_to_api_str(local_dir)
                            ),
                        );
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::PolicyDenied {
                                domain_id,
                                reason: "ERR_POLICY_DENIED: local domain does not accept inbound pushes".to_string(),
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                        continue;
                    }
                    let (report, _) = self
                        .apply_inbound_envelopes(
                            &live_peer,
                            &domain_id,
                            envelopes,
                            next_cursor,
                            has_more,
                            live_policy.force_inbound_staging,
                        )
                        .await?;
                    recv_items += report.applied + report.staged_for_review + report.conflicts_preserved;
                    let Ok(b) = run_with_cancel(
                        chan.write_message(&WireMessage::PushBatchAck {
                            domain_id,
                            applied: report.applied,
                            staged: report.staged_for_review,
                            conflicts: report.conflicts_preserved,
                            blocked: report.blocked_dlp,
                        }),
                        &mut global_rx,
                        &mut peer_rx,
                        SESSION_IDLE_TIMEOUT,
                    )
                    .await else { break };
                    sent_bytes += b;
                }
                WireMessage::PullDeltaReq {
                    domain_id,
                    cursor,
                    limit,
                } => {
                    let local_dir = self.peer_domain_direction(&live_peer, &domain_id);
                    if !local_dir.can_push() {
                        let _ = self.store.append_audit(
                            Some(&cert_peer_id),
                            Some(&live_peer.device_name),
                            Some(&domain_id),
                            "policy_denied",
                            &[],
                            0,
                            0,
                            None,
                            false,
                            &format!(
                                "Inbound pull rejected: local policy is {}",
                                direction_to_api_str(local_dir)
                            ),
                        );
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::PolicyDenied {
                                domain_id,
                                reason: "ERR_POLICY_DENIED: local domain forbids outbound push".to_string(),
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                        continue;
                    }
                    let adapter = { self.adapters.read().await.get(&domain_id).cloned() };
                    let Some(adp) = adapter else {
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::PullDeltaResp {
                                domain_id,
                                envelopes: Vec::new(),
                                next_cursor: None,
                                has_more: false,
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                        continue;
                    };
                    let batch = adp
                        .export_since(cursor.as_ref(), limit.clamp(1, self.batch_limit))
                        .await
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    let (allowed, _san, _blk, _held, _skip) = self.filter_outbound_batch(
                        &live_peer,
                        &domain_id,
                        batch.envelopes,
                        live_policy.force_outbound_hold,
                    );
                    sent_items += allowed.len();
                    let Ok(b) = run_with_cancel(
                        chan.write_message(&WireMessage::PullDeltaResp {
                            domain_id,
                            envelopes: allowed,
                            next_cursor: batch.next_cursor,
                            has_more: batch.has_more,
                        }),
                        &mut global_rx,
                        &mut peer_rx,
                        SESSION_IDLE_TIMEOUT,
                    )
                    .await else { break };
                    sent_bytes += b;
                }
                WireMessage::RbsrFingerprintReq { domain_id, range } => {
                    let local_dir = self.peer_domain_direction(&live_peer, &domain_id);
                    if !local_dir.can_push() {
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::PolicyDenied {
                                domain_id,
                                reason: "ERR_POLICY_DENIED".to_string(),
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                        continue;
                    }
                    let adapter = { self.adapters.read().await.get(&domain_id).cloned() };
                    if let Some(adp) = adapter {
                        let fp = adp
                            .range_fingerprint(&range)
                            .await
                            .map_err(|e| CoreError::Runtime(e.to_string()))?;
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::RbsrFingerprintResp {
                                domain_id,
                                fingerprint: fp,
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                    }
                }
                WireMessage::RbsrListIdsReq {
                    domain_id,
                    range,
                    limit,
                } => {
                    let local_dir = self.peer_domain_direction(&live_peer, &domain_id);
                    if !local_dir.can_push() {
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::PolicyDenied {
                                domain_id,
                                reason: "ERR_POLICY_DENIED".to_string(),
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                        continue;
                    }
                    let adapter = { self.adapters.read().await.get(&domain_id).cloned() };
                    if let Some(adp) = adapter {
                        let ids = adp
                            .list_ids_in_range(&range, limit.clamp(1, 10_000))
                            .await
                            .map_err(|e| CoreError::Runtime(e.to_string()))?;
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::RbsrListIdsResp { domain_id, ids }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                    }
                }
                WireMessage::ExportByIdsReq { domain_id, ids } => {
                    let local_dir = self.peer_domain_direction(&live_peer, &domain_id);
                    if !local_dir.can_push() {
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::PolicyDenied {
                                domain_id,
                                reason: "ERR_POLICY_DENIED".to_string(),
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                        continue;
                    }
                    let adapter = { self.adapters.read().await.get(&domain_id).cloned() };
                    if let Some(adp) = adapter {
                        let envs = adp
                            .export_by_ids(&ids)
                            .await
                            .map_err(|e| CoreError::Runtime(e.to_string()))?;
                        let (allowed, _san, _blk, _held, _skip) = self.filter_outbound_batch(
                            &live_peer,
                            &domain_id,
                            envs,
                            live_policy.force_outbound_hold,
                        );
                        sent_items += allowed.len();
                        let Ok(b) = run_with_cancel(
                            chan.write_message(&WireMessage::ExportByIdsResp {
                                domain_id,
                                envelopes: allowed,
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await else { break };
                        sent_bytes += b;
                    }
                }
                _ => {}
            }
        }

        if sent_items > 0 || recv_items > 0 || sent_bytes > 0 || recv_bytes > 0 {
            let _ = self.store.record_peer_transfer(
                &cert_peer_id,
                sent_items,
                sent_bytes,
                recv_items,
                recv_bytes,
            );
        }
        let _ = addr;
        Ok(())
    }

    /// Open a triple-layered outbound channel: Layer 0 Knock v2 + Layer 1 TLS 1.3 mTLS + Layer 2 E2EE.
    pub async fn open_outbound_secure_channel(
        &self,
        peer: &TrustedPeerRecord,
    ) -> Result<(
        EncryptedFrameChannel<tokio_rustls::client::TlsStream<TcpStream>>,
        String,
        watch::Receiver<bool>,
        watch::Receiver<bool>,
    )> {
        if self.store.is_peer_revoked(&peer.peer_id) {
            return Err(CoreError::PeerRevoked("ERR_PEER_REVOKED".to_string()));
        }
        let pair_psk = load_pair_psk(self.secret_store.as_ref(), &peer.peer_id)?
            .ok_or_else(|| CoreError::PeerRevoked("ERR_PEER_PSK_MISSING: re-pair device".to_string()))?;
        let ep_str = peer
            .last_endpoint
            .clone()
            .ok_or_else(|| CoreError::NotFound("Peer endpoint not known".to_string()))?;
        let target: SocketAddr = ep_str
            .parse()
            .map_err(|_| CoreError::InvalidInput(format!("Invalid stored peer endpoint: {ep_str}")))?;

        let mut global_rx = self.subscribe_global_cancel();
        let mut peer_rx = self.subscribe_peer_cancel(&peer.peer_id);

        let mut tcp = run_with_cancel(
            async {
                TcpStream::connect(target)
                    .await
                    .map_err(CoreError::Io)
            },
            &mut global_rx,
            &mut peer_rx,
            Duration::from_secs(8),
        )
        .await?;

        let mut client_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut client_nonce);
        let knock_pkt = build_knock_packet(&pair_psk, current_epoch_30s(), client_nonce);
        tcp.write_all(&knock_pkt).await?;
        tcp.flush().await?;

        let client_cfg = build_mtls_client_config(
            &self.identity,
            self.store.clone(),
            peer.peer_id.clone(),
        )?;
        let connector = TlsConnector::from(client_cfg);
        let server_name = ServerName::try_from(NEUTRAL_TLS_SNI.to_string())
            .map_err(|_| CoreError::Runtime("Invalid SNI".to_string()))?;
        let tls = run_with_cancel(
            async { connector.connect(server_name, tcp).await.map_err(map_tls_connect_error) },
            &mut global_rx,
            &mut peer_rx,
            Duration::from_secs(10),
        )
        .await?;

        let cert_peer_id = authenticated_peer_id_from_certs(tls.get_ref().1.peer_certificates())?;
        if !constant_time_eq(cert_peer_id.as_bytes(), peer.peer_id.as_bytes()) {
            let _ = self.store.append_audit(
                Some(&cert_peer_id),
                Some(&peer.device_name),
                None,
                "identity_mismatch",
                &[],
                1,
                0,
                None,
                false,
                "ERR_IDENTITY_MISMATCH: server cert != expected peer",
            );
            return Err(CoreError::IdentityMismatch("ERR_IDENTITY_MISMATCH".to_string()));
        }

        let sync_exporter = export_sync_session_binding_client(tls.get_ref().1)?;
        let (k_c2s, k_s2c) = derive_sync_session_keys(&pair_psk, &sync_exporter, &client_nonce)?;
        let server_pid_bytes = parse_peer_id_bytes(&cert_peer_id)?;
        let chan = EncryptedFrameChannel::new_client(
            tls,
            &k_c2s,
            &k_s2c,
            self.identity.peer_id(),
            server_pid_bytes,
        )?;
        Ok((chan, cert_peer_id, global_rx, peer_rx))
    }

    pub async fn sync_with_peer(&self, peer_id_hex: &str) -> Result<SyncPeerOutcome> {
        let policy = self.evaluate_network_policy()?;
        if !policy.sync_allowed {
            return Err(CoreError::UntrustedNetwork(
                "ERR_UNTRUSTED_NETWORK: current network forbids syncing".to_string(),
            ));
        }
        let peer = self
            .store
            .get_peer(peer_id_hex)?
            .ok_or_else(|| CoreError::NotFound(format!("Peer not found: {peer_id_hex}")))?;
        if self.store.is_peer_revoked(peer_id_hex) {
            return Err(CoreError::PeerRevoked("ERR_PEER_REVOKED".to_string()));
        }
        if peer.paused_manual || peer.revoked_by_remote {
            return Ok(SyncPeerOutcome {
                peer_id: peer.peer_id,
                peer_name: peer.device_name,
                ..Default::default()
            });
        }

        let (mut chan, cert_peer_id, mut global_rx, mut peer_rx) =
            self.open_outbound_secure_channel(&peer).await?;

        let settings = self.store.get_settings()?;
        let local_adverts = self.build_local_adverts(&peer).await;
        run_with_cancel(
            chan.write_message(&WireMessage::Hello {
                peer_id_hex: self.identity.peer_id_hex(),
                device_name: settings.device_name,
                os: std::env::consts::OS.to_string(),
                policies: local_adverts,
            }),
            &mut global_rx,
            &mut peer_rx,
            SESSION_IDLE_TIMEOUT,
        )
        .await?;

        let (ack_msg, ack_bytes) = run_with_cancel(
            chan.read_message(),
            &mut global_rx,
            &mut peer_rx,
            SESSION_IDLE_TIMEOUT,
        )
        .await?;
        let WireMessage::HelloAck {
            peer_id_hex: ack_peer_id,
            policies: remote_policies,
            ..
        } = ack_msg
        else {
            return Err(CoreError::InvalidInput("Expected HelloAck".to_string()));
        };
        if !constant_time_eq(ack_peer_id.as_bytes(), cert_peer_id.as_bytes()) {
            let _ = self.store.append_audit(
                Some(&cert_peer_id),
                Some(&peer.device_name),
                None,
                "identity_mismatch",
                &[],
                1,
                0,
                None,
                false,
                "ERR_IDENTITY_MISMATCH: hello_ack peer_id != tls cert peer_id",
            );
            return Err(CoreError::IdentityMismatch("ERR_IDENTITY_MISMATCH".to_string()));
        }

        let remote_mem = remote_policies
            .iter()
            .find(|p| p.domain_id == "memory")
            .map(|p| p.direction);
        let remote_sess = remote_policies
            .iter()
            .find(|p| p.domain_id == "sessions")
            .map(|p| p.direction);
        let _ = self
            .store
            .update_peer_remote_directions(&cert_peer_id, remote_mem, remote_sess, None);

        let mem_eff = evaluate_effective_direction(
            self.peer_domain_direction(&peer, "memory"),
            remote_mem,
        );
        let sess_eff = evaluate_effective_direction(
            self.peer_domain_direction(&peer, "sessions"),
            remote_sess,
        );
        self.mark_peer_online(
            &cert_peer_id,
            &peer.device_name,
            &mem_eff.effective,
            &sess_eff.effective,
        );

        let mut outcome = SyncPeerOutcome {
            peer_id: cert_peer_id.clone(),
            peer_name: peer.device_name.clone(),
            recv_bytes: ack_bytes,
            ..Default::default()
        };

        let adapters_snapshot: Vec<(String, Arc<dyn SyncDomainAdapter>)> = {
            let map = self.adapters.read().await;
            let mut list: Vec<_> = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            list.sort_by(|a, b| a.0.cmp(&b.0));
            list
        };

        for (dom_id, adp) in adapters_snapshot {
            let local_dir = self.peer_domain_direction(&peer, &dom_id);
            let remote_dir = remote_policies
                .iter()
                .find(|p| p.domain_id == dom_id)
                .map(|p| p.direction);
            let eff = evaluate_effective_direction(local_dir, remote_dir);

            if !eff.can_push && !eff.can_pull {
                continue;
            }
            outcome.domains_synced.push(dom_id.clone());

            // 1) PUSH outbound delta if effective intersection permits pushing.
            if eff.can_push {
                let push_cursor_key = format!("push:{dom_id}");
                let mut cursor = self.store.get_cursor(&cert_peer_id, &push_cursor_key)?;
                let mut pushed_so_far = 0usize;
                loop {
                    let batch = adp
                        .export_since(cursor.as_ref(), self.batch_limit)
                        .await
                        .map_err(|e| CoreError::Runtime(e.to_string()))?;
                    let has_more = batch.has_more;
                    let next_cur = batch.next_cursor.clone();
                    let raw_count = batch.envelopes.len();
                    let (allowed, san, blk, held, skip) = self.filter_outbound_batch(
                        &peer,
                        &dom_id,
                        batch.envelopes,
                        policy.force_outbound_hold,
                    );
                    outcome.sanitized_count += san;
                    outcome.blocked_count += blk;
                    outcome.held_count += held;
                    outcome.skipped_local_only += skip;

                    if !allowed.is_empty() {
                        let send_count = allowed.len();
                        let b = run_with_cancel(
                            chan.write_message(&WireMessage::PushBatch {
                                domain_id: dom_id.clone(),
                                envelopes: allowed,
                                next_cursor: next_cur.clone(),
                                has_more,
                            }),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await?;
                        outcome.sent_bytes += b;
                        let (resp, rb) = run_with_cancel(
                            chan.read_message(),
                            &mut global_rx,
                            &mut peer_rx,
                            SESSION_IDLE_TIMEOUT,
                        )
                        .await?;
                        outcome.recv_bytes += rb;
                        match resp {
                            WireMessage::PushBatchAck {
                                applied,
                                staged,
                                conflicts,
                                ..
                            } => {
                                let newly_accepted = applied + staged + conflicts;
                                outcome.sent_items += newly_accepted;
                                pushed_so_far += send_count;
                                self.emit_progress_throttled(
                                    &cert_peer_id,
                                    &peer.device_name,
                                    &dom_id,
                                    pushed_so_far,
                                    if has_more { pushed_so_far + self.batch_limit } else { pushed_so_far },
                                    outcome.sent_bytes,
                                );
                            }
                            WireMessage::PolicyDenied { .. } => break,
                            _ => {}
                        }
                    }

                    if let Some(ref nc) = next_cur {
                        let _ = self.store.set_cursor(&cert_peer_id, &push_cursor_key, nc);
                        cursor = Some(nc.clone());
                    }
                    if !has_more || raw_count == 0 {
                        break;
                    }
                }
            }

            // 2) PULL inbound delta + RBSR gap verification if effective intersection permits pulling.
            if eff.can_pull {
                let pull_cursor_key = format!("pull:{dom_id}");
                let mut cursor = self.store.get_cursor(&cert_peer_id, &pull_cursor_key)?;
                let mut pulled_so_far = 0usize;
                loop {
                    let b = run_with_cancel(
                        chan.write_message(&WireMessage::PullDeltaReq {
                            domain_id: dom_id.clone(),
                            cursor: cursor.clone(),
                            limit: self.batch_limit,
                        }),
                        &mut global_rx,
                        &mut peer_rx,
                        SESSION_IDLE_TIMEOUT,
                    )
                    .await?;
                    outcome.sent_bytes += b;
                    let (resp, rb) = run_with_cancel(
                        chan.read_message(),
                        &mut global_rx,
                        &mut peer_rx,
                        SESSION_IDLE_TIMEOUT,
                    )
                    .await?;
                    outcome.recv_bytes += rb;
                    match resp {
                        WireMessage::PolicyDenied { .. } => break,
                        WireMessage::PullDeltaResp {
                            envelopes,
                            next_cursor,
                            has_more,
                            ..
                        } => {
                            let recv_n = envelopes.len();
                            if recv_n > 0 {
                                let (report, rollbackable) = self
                                    .apply_inbound_envelopes(
                                        &peer,
                                        &dom_id,
                                        envelopes,
                                        next_cursor.clone(),
                                        has_more,
                                        policy.force_inbound_staging,
                                    )
                                    .await?;
                                let applied_total = report.applied
                                    + report.staged_for_review
                                    + report.conflicts_preserved;
                                outcome.recv_items += applied_total;
                                pulled_so_far += recv_n;
                                if let Some(bid) = report.batch_id {
                                    outcome.batch_ids.push(bid.clone());
                                    self.emit(DaemonEvent::SyncBatchCompleted {
                                        peer_id: cert_peer_id.clone(),
                                        peer_name: peer.device_name.clone(),
                                        domain: dom_id.clone(),
                                        batch_id: Some(bid),
                                        applied: report.applied,
                                        staged: report.staged_for_review,
                                        conflicts: report.conflicts_preserved,
                                        sanitized_count: outcome.sanitized_count,
                                        blocked_count: report.blocked_dlp,
                                        skipped_local_only: outcome.skipped_local_only,
                                        rollbackable,
                                    });
                                }
                                self.emit_progress_throttled(
                                    &cert_peer_id,
                                    &peer.device_name,
                                    &dom_id,
                                    pulled_so_far,
                                    if has_more { pulled_so_far + self.batch_limit } else { pulled_so_far },
                                    outcome.recv_bytes,
                                );
                            }
                            if let Some(ref nc) = next_cursor {
                                let _ = self.store.set_cursor(&cert_peer_id, &pull_cursor_key, nc);
                                cursor = Some(nc.clone());
                            }
                            if !has_more || recv_n == 0 {
                                break;
                            }
                        }
                        _ => break,
                    }
                }

                // RBSR lightweight fingerprint reconciliation check to catch any missed gap (multi-hop mesh).
                let full_range = KeyRange {
                    start_inclusive: None,
                    end_exclusive: None,
                };
                if let Ok(local_fp) = adp.range_fingerprint(&full_range).await {
                    let b = run_with_cancel(
                        chan.write_message(&WireMessage::RbsrFingerprintReq {
                            domain_id: dom_id.clone(),
                            range: full_range.clone(),
                        }),
                        &mut global_rx,
                        &mut peer_rx,
                        SESSION_IDLE_TIMEOUT,
                    )
                    .await?;
                    outcome.sent_bytes += b;
                    if let Ok((WireMessage::RbsrFingerprintResp { fingerprint: remote_fp, .. }, rb)) =
                        run_with_cancel(chan.read_message(), &mut global_rx, &mut peer_rx, SESSION_IDLE_TIMEOUT).await
                    {
                        outcome.recv_bytes += rb;
                        if remote_fp != local_fp && remote_fp.item_count > 0 {
                            let b2 = run_with_cancel(
                                chan.write_message(&WireMessage::RbsrListIdsReq {
                                    domain_id: dom_id.clone(),
                                    range: full_range.clone(),
                                    limit: 500,
                                }),
                                &mut global_rx,
                                &mut peer_rx,
                                SESSION_IDLE_TIMEOUT,
                            )
                            .await?;
                            outcome.sent_bytes += b2;
                            if let Ok((WireMessage::RbsrListIdsResp { ids: remote_ids, .. }, rb2)) =
                                run_with_cancel(chan.read_message(), &mut global_rx, &mut peer_rx, SESSION_IDLE_TIMEOUT).await
                            {
                                outcome.recv_bytes += rb2;
                                let local_ids = adp
                                    .list_ids_in_range(&full_range, 10_000)
                                    .await
                                    .unwrap_or_default();
                                let local_set: std::collections::HashSet<&str> =
                                    local_ids.iter().map(String::as_str).collect();
                                let missing: Vec<String> = remote_ids
                                    .into_iter()
                                    .filter(|id| !local_set.contains(id.as_str()))
                                    .collect();
                                if !missing.is_empty() {
                                    let b3 = run_with_cancel(
                                        chan.write_message(&WireMessage::ExportByIdsReq {
                                            domain_id: dom_id.clone(),
                                            ids: missing,
                                        }),
                                        &mut global_rx,
                                        &mut peer_rx,
                                        SESSION_IDLE_TIMEOUT,
                                    )
                                    .await?;
                                    outcome.sent_bytes += b3;
                                    if let Ok((WireMessage::ExportByIdsResp { envelopes, .. }, rb3)) =
                                        run_with_cancel(chan.read_message(), &mut global_rx, &mut peer_rx, SESSION_IDLE_TIMEOUT).await
                                    {
                                        outcome.recv_bytes += rb3;
                                        if !envelopes.is_empty() {
                                            let (report, _) = self
                                                .apply_inbound_envelopes(
                                                    &peer,
                                                    &dom_id,
                                                    envelopes,
                                                    None,
                                                    false,
                                                    policy.force_inbound_staging,
                                                )
                                                .await?;
                                            outcome.recv_items += report.applied
                                                + report.staged_for_review
                                                + report.conflicts_preserved;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let _ = chan.write_message(&WireMessage::Done).await;
        let _ = self.store.record_peer_transfer(
            &cert_peer_id,
            outcome.sent_items,
            outcome.sent_bytes,
            outcome.recv_items,
            outcome.recv_bytes,
        );
        Ok(outcome)
    }

    pub async fn send_revocation_notice(
        &self,
        peer: &TrustedPeerRecord,
        tombstone: &RevocationTombstone,
    ) -> Result<()> {
        let (mut chan, cert_peer_id, mut global_rx, mut peer_rx) =
            self.open_outbound_secure_channel(peer).await?;
        let settings = self.store.get_settings()?;
        run_with_cancel(
            chan.write_message(&WireMessage::Hello {
                peer_id_hex: self.identity.peer_id_hex(),
                device_name: settings.device_name,
                os: std::env::consts::OS.to_string(),
                policies: Vec::new(),
            }),
            &mut global_rx,
            &mut peer_rx,
            Duration::from_secs(5),
        )
        .await?;
        let (ack, _) = run_with_cancel(chan.read_message(), &mut global_rx, &mut peer_rx, Duration::from_secs(5)).await?;
        if let WireMessage::HelloAck { peer_id_hex, .. } = ack {
            if !constant_time_eq(peer_id_hex.as_bytes(), cert_peer_id.as_bytes()) {
                return Err(CoreError::IdentityMismatch("ERR_IDENTITY_MISMATCH".to_string()));
            }
        }
        run_with_cancel(
            chan.write_message(&WireMessage::RevocationNotice {
                tombstone: tombstone.clone(),
            }),
            &mut global_rx,
            &mut peer_rx,
            Duration::from_secs(5),
        )
        .await?;
        let _ = chan.write_message(&WireMessage::Done).await;
        Ok(())
    }

    /// Push a single previously-held envelope after user chose `send_redacted`.
    pub async fn push_single_envelope_to_peer(
        &self,
        peer_id_hex: &str,
        domain_id: &str,
        env: SyncEnvelope,
    ) -> Result<()> {
        let peer = self
            .store
            .get_peer(peer_id_hex)?
            .ok_or_else(|| CoreError::NotFound("Peer not found".to_string()))?;
        let (mut chan, cert_peer_id, mut global_rx, mut peer_rx) =
            self.open_outbound_secure_channel(&peer).await?;
        let settings = self.store.get_settings()?;
        let adverts = self.build_local_adverts(&peer).await;
        run_with_cancel(
            chan.write_message(&WireMessage::Hello {
                peer_id_hex: self.identity.peer_id_hex(),
                device_name: settings.device_name,
                os: std::env::consts::OS.to_string(),
                policies: adverts,
            }),
            &mut global_rx,
            &mut peer_rx,
            SESSION_IDLE_TIMEOUT,
        )
        .await?;
        let (ack, _) = run_with_cancel(chan.read_message(), &mut global_rx, &mut peer_rx, SESSION_IDLE_TIMEOUT).await?;
        if let WireMessage::HelloAck { peer_id_hex, .. } = ack {
            if !constant_time_eq(peer_id_hex.as_bytes(), cert_peer_id.as_bytes()) {
                return Err(CoreError::IdentityMismatch("ERR_IDENTITY_MISMATCH".to_string()));
            }
        }
        run_with_cancel(
            chan.write_message(&WireMessage::PushBatch {
                domain_id: domain_id.to_string(),
                envelopes: vec![env],
                next_cursor: None,
                has_more: false,
            }),
            &mut global_rx,
            &mut peer_rx,
            SESSION_IDLE_TIMEOUT,
        )
        .await?;
        let _ = run_with_cancel(chan.read_message(), &mut global_rx, &mut peer_rx, SESSION_IDLE_TIMEOUT).await?;
        let _ = chan.write_message(&WireMessage::Done).await;
        Ok(())
    }

    fn handle_revocation_notice(&self, cert_peer_id: &str, tombstone: RevocationTombstone) {
        if !tombstone.verify() {
            return;
        }
        // Issuer MUST match TLS-authenticated certificate PeerId.
        let Some(sender) = self.store.get_peer(cert_peer_id).ok().flatten() else {
            return;
        };
        if tombstone.issuer_peer_id != cert_peer_id {
            return;
        }
        // Monotonic seq anti-replay check per issuer.
        match self.store.check_and_advance_revocation_seq(cert_peer_id, tombstone.seq) {
            Ok(true) => {}
            _ => {
                let _ = self.store.append_audit(
                    Some(cert_peer_id),
                    Some(&sender.device_name),
                    None,
                    "revocation_replay_rejected",
                    &[],
                    1,
                    0,
                    None,
                    false,
                    "stale_or_zero_revocation_seq",
                );
                return;
            }
        }

        let my_hex = self.identity.peer_id_hex();
        if tombstone.revoked_peer_id == my_hex {
            let _ = self.store.mark_peer_revoked_by_remote(cert_peer_id);
            let _ = delete_pair_psk(self.secret_store.as_ref(), cert_peer_id);
            self.cancel_peer_sessions(cert_peer_id);
            let _ = self.store.append_audit(
                Some(cert_peer_id),
                Some(&sender.device_name),
                None,
                "revoked_by_remote",
                &[],
                1,
                0,
                None,
                false,
                &tombstone.reason,
            );
            self.emit(DaemonEvent::SyncPeerRevoked {
                peer_id: cert_peer_id.to_string(),
                peer_name: sender.device_name,
                initiated_by: "remote".to_string(),
                reason: tombstone.reason,
            });
        } else {
            let target_name = self
                .store
                .get_peer(&tombstone.revoked_peer_id)
                .ok()
                .flatten()
                .map(|p| p.device_name)
                .unwrap_or_else(|| tombstone.revoked_peer_id.chars().take(8).collect());
            let _ = self.store.revoke_peer_local(
                &tombstone.revoked_peer_id,
                &tombstone.reason,
                Some(&tombstone),
                &tombstone.issuer_peer_id,
                tombstone.seq,
            );
            let _ = delete_pair_psk(self.secret_store.as_ref(), &tombstone.revoked_peer_id);
            self.cancel_peer_sessions(&tombstone.revoked_peer_id);
            let _ = self.store.append_audit(
                Some(&tombstone.revoked_peer_id),
                Some(&target_name),
                None,
                "peer_revoked_cascade",
                &[],
                1,
                0,
                None,
                false,
                &tombstone.reason,
            );
            self.emit(DaemonEvent::SyncPeerRevoked {
                peer_id: tombstone.revoked_peer_id,
                peer_name: target_name,
                initiated_by: "cascade".to_string(),
                reason: tombstone.reason,
            });
        }
    }

    fn filter_outbound_batch(
        &self,
        peer: &TrustedPeerRecord,
        domain_id: &str,
        envelopes: Vec<SyncEnvelope>,
        force_hold: bool,
    ) -> (Vec<SyncEnvelope>, usize, usize, usize, usize) {
        let configured_mode = self
            .store
            .get_settings()
            .map(|s| s.outbound_secret_mode)
            .unwrap_or_else(|_| "hold".to_string());
        let secret_mode = if force_hold {
            "hold".to_string()
        } else {
            configured_mode
        };
        let mut allowed = Vec::new();
        let mut sanitized = 0usize;
        let mut blocked = 0usize;
        let mut held = 0usize;
        let mut skipped_local_only = 0usize;

        for env in envelopes {
            // Never echo an envelope directly back to its originating peer.
            if hex::encode(env.origin_peer) == peer.peer_id {
                continue;
            }
            let rec_id = env.record_id.clone();
            match gate_outbound_envelope(env, &secret_mode) {
                OutboundGateOutcome::Allow {
                    envelope,
                    was_redacted,
                    rule_categories,
                } => {
                    if was_redacted {
                        sanitized += 1;
                        let _ = self.store.append_audit(
                            Some(&peer.peer_id),
                            Some(&peer.device_name),
                            Some(domain_id),
                            "outbound_redacted",
                            &rule_categories,
                            1,
                            0,
                            None,
                            false,
                            "redacted_secret_before_send",
                        );
                        self.emit(DaemonEvent::SyncOutboundSanitized {
                            peer_id: peer.peer_id.clone(),
                            domain: domain_id.to_string(),
                            action: "redacted".to_string(),
                            rule_categories,
                            count: 1,
                        });
                    }
                    allowed.push(envelope);
                }
                OutboundGateOutcome::SkipLocalOnly => {
                    skipped_local_only += 1;
                }
                OutboundGateOutcome::HardBlocked { rule_categories } => {
                    blocked += 1;
                    let _ = self.store.append_audit(
                        Some(&peer.peer_id),
                        Some(&peer.device_name),
                        Some(domain_id),
                        "outbound_blocked",
                        &rule_categories,
                        1,
                        0,
                        None,
                        false,
                        "hard_blocked_secret_or_cred_ref",
                    );
                    self.emit(DaemonEvent::SyncOutboundSanitized {
                        peer_id: peer.peer_id.clone(),
                        domain: domain_id.to_string(),
                        action: "blocked".to_string(),
                        rule_categories,
                        count: 1,
                    });
                }
                OutboundGateOutcome::HoldForReview {
                    rule_categories,
                    preview_redacted,
                    redacted_envelope,
                } => {
                    held += 1;
                    if let Ok(env_json) = serde_json::to_string(&redacted_envelope) {
                        let _ = self.store.insert_held_item(
                            &peer.peer_id,
                            domain_id,
                            &rec_id,
                            &rule_categories,
                            &preview_redacted,
                            &env_json,
                        );
                    }
                    let _ = self.store.append_audit(
                        Some(&peer.peer_id),
                        Some(&peer.device_name),
                        Some(domain_id),
                        "outbound_held",
                        &rule_categories,
                        1,
                        0,
                        None,
                        false,
                        "held_strict_mode_pending_decision",
                    );
                    self.emit(DaemonEvent::SyncOutboundSanitized {
                        peer_id: peer.peer_id.clone(),
                        domain: domain_id.to_string(),
                        action: "held".to_string(),
                        rule_categories,
                        count: 1,
                    });
                }
            }
        }
        if skipped_local_only > 0 {
            let _ = self.store.append_audit(
                Some(&peer.peer_id),
                Some(&peer.device_name),
                Some(domain_id),
                "outbound_skipped_local_only",
                &[],
                skipped_local_only,
                0,
                None,
                false,
                "filtered_local_only_records",
            );
        }
        (allowed, sanitized, blocked, held, skipped_local_only)
    }

    async fn apply_inbound_envelopes(
        &self,
        peer: &TrustedPeerRecord,
        domain_id: &str,
        envelopes: Vec<SyncEnvelope>,
        next_cursor: Option<DomainCursor>,
        has_more: bool,
        force_staging: bool,
    ) -> Result<(ApplyReport, bool)> {
        let adapter = { self.adapters.read().await.get(domain_id).cloned() }
            .ok_or_else(|| CoreError::NotFound(format!("No adapter registered for domain: {domain_id}")))?;

        let my_peer_id = self.identity.peer_id();
        let peer_bytes: PeerId = hex::decode(&peer.peer_id)
            .ok()
            .and_then(|v| v.try_into().ok())
            .unwrap_or([0u8; 32]);

        let mut fresh = Vec::new();
        for env in envelopes {
            // Multi-hop anti-loop: skip own-origin envelopes echoed back and already-seen hashes.
            if env.origin_peer == my_peer_id {
                continue;
            }
            let hash_hex = hex::encode(env.content_hash);
            if self
                .store
                .is_envelope_seen(domain_id, &env.record_id, &hash_hex)
            {
                continue;
            }
            fresh.push((env, hash_hex));
        }

        if fresh.is_empty() {
            return Ok((ApplyReport::default(), false));
        }

        let base_mode = if domain_id == "memory" {
            if force_staging {
                InboundApplyMode::StageToInbox
            } else if peer.inbound_memory_mode == "auto_merge" {
                InboundApplyMode::DirectMerge
            } else {
                InboundApplyMode::StageToInbox
            }
        } else {
            InboundApplyMode::DirectMerge // Sessions are strictly append-only.
        };

        // Even when auto_merge is enabled, prompt injection heuristics force StageToInbox!
        let mut has_injection = false;
        if domain_id == "memory" {
            for (env, _) in &fresh {
                if !scan_prompt_injection(&env.sanitable_text_view).is_empty() {
                    has_injection = true;
                    break;
                }
            }
        }
        let effective_mode = if has_injection {
            InboundApplyMode::StageToInbox
        } else {
            base_mode
        };

        let to_apply: Vec<SyncEnvelope> = fresh.iter().map(|(e, _)| e.clone()).collect();
        let report = adapter
            .apply_incoming(
                &peer_bytes,
                SyncBatch {
                    domain: domain_id_from_str(domain_id),
                    envelopes: to_apply,
                    next_cursor,
                    has_more,
                },
                effective_mode,
            )
            .await
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

        for (env, hash_hex) in &fresh {
            let _ = self.store.mark_envelope_seen(
                domain_id,
                &env.record_id,
                hash_hex,
                &env.origin_peer,
                &env.hlc,
            );
        }

        let rollbackable = report.batch_id.is_some()
            && matches!(effective_mode, InboundApplyMode::DirectMerge);
        let total = report.applied + report.staged_for_review + report.conflicts_preserved;
        let inj_cats = if has_injection {
            vec!["prompt_injection_downgraded".to_string()]
        } else {
            Vec::new()
        };
        let _ = self.store.append_audit(
            Some(&peer.peer_id),
            Some(&peer.device_name),
            Some(domain_id),
            if report.staged_for_review > 0 {
                "inbound_staged"
            } else {
                "inbound_applied"
            },
            &inj_cats,
            total,
            0,
            report.batch_id.as_deref(),
            rollbackable,
            if has_injection {
                "injection_heuristic_downgraded_to_staging"
            } else {
                "batch_processed"
            },
        );
        if report.staged_for_review > 0 {
            self.emit(DaemonEvent::SyncInboundStaged {
                peer_id: peer.peer_id.clone(),
                peer_name: peer.device_name.clone(),
                domain: domain_id.to_string(),
                count: report.staged_for_review,
            });
        }
        Ok((report, rollbackable))
    }

    pub fn progress_emit_count(&self) -> usize {
        self.progress_emit_counter
            .lock()
            .map(|c| *c)
            .unwrap_or(0)
    }
}
