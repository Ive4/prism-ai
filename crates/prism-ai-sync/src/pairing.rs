// SPDX-License-Identifier: MIT

use crate::direction::{preset_to_directions, DirectionPreset};
use crate::identity::{derive_pair_psk, peer_id_from_pubkey, store_pair_psk, DeviceIdentity};
use crate::store::{SyncStore, TrustedPeerRecord};
use crate::tls::{
    build_pairing_client_config, build_pairing_server_config, export_tls_channel_binding_client,
    export_tls_channel_binding_server, NEUTRAL_TLS_SNI,
};
use crate::wire::{constant_time_eq, read_frame, write_frame, WireMessage, PROTO_PAIRING_TLS};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use hkdf::Hkdf;
use pakery_core::crypto::CpaceGroup;
use pakery_crypto::{Ristretto255Group, Spake2Ristretto255};
use pakery_spake2::{PartyA, PartyB};
use prism_ai_core::{CoreError, DaemonEvent, Result, SecretStore};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{broadcast, oneshot, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

const PAIR_ID_JOINER: &[u8] = b"prism-ai-pair-joiner-v1";
const PAIR_ID_HOST: &[u8] = b"prism-ai-pair-host-v1";
const SAS_CHARS: &[u8] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";
const SAS_WORDS: &[&str] = &[
    "amber", "anchor", "birch", "breeze", "cedar", "cloud", "cobalt", "coral",
    "dawn", "delta", "ember", "falcon", "fjord", "forest", "glacier", "harbor",
    "indigo", "island", "jasper", "kernel", "lantern", "linden", "maple", "meadow",
    "nebula", "oak", "orbit", "pebble", "quartz", "river", "silver", "willow",
];

/// Adapter bridging `rand 0.8`'s `OsRng` to `rand_core 0.10`'s `CryptoRng` required by `pakery-spake2`.
struct OsRng10;

impl rand_core_10::TryRng for OsRng10 {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        Ok(OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        Ok(OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        OsRng.fill_bytes(dst);
        Ok(())
    }
}

impl rand_core_10::TryCryptoRng for OsRng10 {}

#[derive(Debug, Clone)]
pub struct PairingConfig {
    pub ttl: Duration,
    pub max_pin_failures: u32,
    pub pin_cooldown: Duration,
    pub ip_backoffs: [Duration; 3],
    pub ip_lockout_threshold: u32,
    pub ip_lockout_duration: Duration,
    pub argon2_m_cost_kib: u32,
    pub argon2_t_cost: u32,
}

impl Default for PairingConfig {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(120), // Hardened 2-minute window
            max_pin_failures: 3,
            pin_cooldown: Duration::from_secs(120), // Hardened 2-minute cooldown
            ip_backoffs: [
                Duration::from_secs(1),
                Duration::from_secs(5),
                Duration::from_secs(30),
            ],
            ip_lockout_threshold: 5,
            ip_lockout_duration: Duration::from_secs(900),
            argon2_m_cost_kib: 19_456,
            argon2_t_cost: 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingHostResponse {
    pub session_id: String,
    pub pin: String,
    pub qr_payload: String,
    pub qr_secret: String,
    pub expires_at: String,
    pub listen_port: u16,
    #[serde(default)]
    pub strict_pairing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingJoinResponse {
    pub session_id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub peer_os: String,
    pub sas_code: String,
    pub sas_words: Vec<String>,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingConfirmResponse {
    pub confirmed: bool,
    pub peer: Option<TrustedPeerRecord>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairingIdentityBlob {
    long_term_pk: [u8; 32],
    device_name: String,
    os: String,
    tls_exporter: [u8; 32],
    sync_port: u16,
    #[serde(default)]
    qr_secret: Option<String>,
}

struct HostWindow {
    session_id: String,
    pin: String,
    qr_secret: String,
    strict_mode: bool,
    expires_at: Instant,
    expires_at_rfc3339: String,
    failures: u32,
}

struct ConfirmDecision {
    confirmed: bool,
    preset: String,
}

struct PendingConfirm {
    decision_tx: Option<oneshot::Sender<ConfirmDecision>>,
    done_rx: Option<oneshot::Receiver<std::result::Result<TrustedPeerRecord, String>>>,
    expires_at: Instant,
}

#[derive(Default)]
struct IpPenalty {
    failures: u32,
    next_allowed: Option<Instant>,
    locked_until: Option<Instant>,
}

#[derive(Default)]
struct PairingStateInner {
    host_window: Option<HostWindow>,
    pin_cooldown_until: Option<Instant>,
    ip_penalties: HashMap<IpAddr, IpPenalty>,
    pending: HashMap<String, PendingConfirm>,
}

#[derive(Clone)]
pub struct PairingManager {
    config: PairingConfig,
    identity: DeviceIdentity,
    store: SyncStore,
    secret_store: Arc<dyn SecretStore>,
    events: Option<broadcast::Sender<DaemonEvent>>,
    state: Arc<Mutex<PairingStateInner>>,
    handshake_sem: Arc<Semaphore>,
}

impl PairingManager {
    pub fn new(
        config: PairingConfig,
        identity: DeviceIdentity,
        store: SyncStore,
        secret_store: Arc<dyn SecretStore>,
        events: Option<broadcast::Sender<DaemonEvent>>,
    ) -> Self {
        Self {
            config,
            identity,
            store,
            secret_store,
            events,
            state: Arc::new(Mutex::new(PairingStateInner::default())),
            handshake_sem: Arc::new(Semaphore::new(1)), // Strictly 1 concurrent pairing handshake
        }
    }

    fn emit(&self, ev: DaemonEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(ev);
        }
    }

    pub fn is_host_window_open(&self) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        if let Some(ref w) = guard.host_window {
            if Instant::now() < w.expires_at {
                return true;
            }
            guard.host_window = None;
        }
        false
    }

    pub fn open_host_window(
        &self,
        listen_port: u16,
        force_strict: bool,
        suggested_endpoint: Option<String>,
    ) -> Result<PairingHostResponse> {
        let strict_pairing = force_strict || self.store.get_settings()?.strict_pairing;
        let now = Instant::now();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::Runtime("Pairing mutex poisoned".to_string()))?;
        if let Some(cd) = guard.pin_cooldown_until {
            if now < cd {
                let secs = cd.saturating_duration_since(now).as_secs().max(1);
                return Err(CoreError::PairingCooldown(format!(
                    "Pairing cooldown active; retry in {secs}s"
                )));
            }
            guard.pin_cooldown_until = None;
        }

        let mut raw = [0u8; 20];
        OsRng.fill_bytes(&mut raw);
        let pin_num = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) % 1_000_000;
        let pin = format!("{pin_num:06}");
        let qr_secret = hex::encode(&raw[4..20]); // 128-bit high-entropy secret
        let session_id = Uuid::new_v4().to_string();
        let expires_at_inst = now + self.config.ttl;
        let expires_dt: DateTime<Utc> =
            Utc::now() + ChronoDuration::milliseconds(self.config.ttl.as_millis() as i64);
        let expires_at = expires_dt.to_rfc3339();
        let clean_ep = suggested_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let qr_payload = if let Some(ref ep) = clean_ep {
            format!(
                "prism-ai-pair://v2?id={}&ep={ep}&port={listen_port}&pin={pin}&qr={qr_secret}",
                self.identity.peer_id_short()
            )
        } else {
            format!(
                "prism-ai-pair://v2?id={}&port={listen_port}&pin={pin}&qr={qr_secret}",
                self.identity.peer_id_short()
            )
        };

        guard.host_window = Some(HostWindow {
            session_id: session_id.clone(),
            pin: pin.clone(),
            qr_secret: qr_secret.clone(),
            strict_mode: strict_pairing,
            expires_at: expires_at_inst,
            expires_at_rfc3339: expires_at.clone(),
            failures: 0,
        });
        drop(guard);

        self.emit(DaemonEvent::SyncPairingState {
            session_id: session_id.clone(),
            phase: "hosting".to_string(),
            peer_name: None,
            sas_code: None,
            sas_words: Vec::new(),
            expires_at: Some(expires_at.clone()),
            cooldown_until: None,
            error: None,
        });

        Ok(PairingHostResponse {
            session_id,
            pin,
            qr_payload,
            qr_secret,
            expires_at,
            listen_port,
            strict_pairing,
            suggested_endpoint: clean_ep,
        })
    }

    pub fn cancel_all(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let sid = guard.host_window.take().map(|w| w.session_id);
            for (_, mut p) in guard.pending.drain() {
                if let Some(tx) = p.decision_tx.take() {
                    let _ = tx.send(ConfirmDecision {
                        confirmed: false,
                        preset: "memory_only".to_string(),
                    });
                }
            }
            if let Some(session_id) = sid {
                self.emit(DaemonEvent::SyncPairingState {
                    session_id,
                    phase: "cancelled".to_string(),
                    peer_name: None,
                    sas_code: None,
                    sas_words: Vec::new(),
                    expires_at: None,
                    cooldown_until: None,
                    error: None,
                });
            }
        }
    }

    fn check_ip_rate_limit(&self, ip: IpAddr) -> Result<()> {
        let now = Instant::now();
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::Runtime("Pairing mutex poisoned".to_string()))?;
        if let Some(cd) = guard.pin_cooldown_until {
            if now < cd {
                let secs = cd.saturating_duration_since(now).as_secs().max(1);
                return Err(CoreError::PairingCooldown(format!(
                    "Pairing cooldown active; retry in {secs}s"
                )));
            }
        }
        if let Some(pen) = guard.ip_penalties.get(&ip) {
            if let Some(lock) = pen.locked_until {
                if now < lock {
                    let secs = lock.saturating_duration_since(now).as_secs().max(1);
                    return Err(CoreError::PairingCooldown(format!(
                        "Source IP temporarily locked for {secs}s"
                    )));
                }
            }
            if let Some(next) = pen.next_allowed {
                if now < next {
                    let secs = next.saturating_duration_since(now).as_secs().max(1);
                    return Err(CoreError::PairingCooldown(format!(
                        "Source IP backoff active; retry in {secs}s"
                    )));
                }
            }
        }
        Ok(())
    }

    fn record_failure(&self, ip: IpAddr, session_id: &str) -> Option<String> {
        let now = Instant::now();
        let mut guard = self.state.lock().ok()?;
        let pen = guard.ip_penalties.entry(ip).or_default();
        pen.failures = pen.failures.saturating_add(1);
        let backoff_idx = (pen.failures.saturating_sub(1) as usize).min(2);
        pen.next_allowed = Some(now + self.config.ip_backoffs[backoff_idx]);
        if pen.failures >= self.config.ip_lockout_threshold {
            pen.locked_until = Some(now + self.config.ip_lockout_duration);
        }

        let mut destroyed_cd = None;
        if let Some(ref mut w) = guard.host_window {
            if w.session_id == session_id {
                w.failures = w.failures.saturating_add(1);
                if w.failures >= self.config.max_pin_failures {
                    let cd_inst = now + self.config.pin_cooldown;
                    guard.pin_cooldown_until = Some(cd_inst);
                    let cd_rfc = (Utc::now()
                        + ChronoDuration::milliseconds(self.config.pin_cooldown.as_millis() as i64))
                    .to_rfc3339();
                    destroyed_cd = Some(cd_rfc);
                    guard.host_window = None;
                }
            }
        }
        destroyed_cd
    }

    fn clear_ip_penalty(&self, ip: IpAddr) {
        if let Ok(mut guard) = self.state.lock() {
            guard.ip_penalties.remove(&ip);
        }
    }

    /// Host side handler for an incoming `PROTO_PAIRING_TLS` TCP stream.
    pub async fn handle_host_stream(
        &self,
        stream: TcpStream,
        peer_ip: IpAddr,
        sync_port: u16,
    ) -> Result<()> {
        let _permit = self
            .handshake_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::PairingBusy("Another pairing handshake is active".to_string()))?;

        if let Err(err) = self.check_ip_rate_limit(peer_ip) {
            return Err(err);
        }

        let (session_id, pin, expected_qr, host_strict, expires_at_inst, expires_rfc) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::Runtime("Pairing mutex poisoned".to_string()))?;
            let Some(ref w) = guard.host_window else {
                return Err(CoreError::PairingExpired("No active pairing window".to_string()));
            };
            if Instant::now() >= w.expires_at {
                guard.host_window = None;
                return Err(CoreError::PairingExpired("Pairing code expired".to_string()));
            }
            (
                w.session_id.clone(),
                w.pin.clone(),
                w.qr_secret.clone(),
                w.strict_mode,
                w.expires_at,
                w.expires_at_rfc3339.clone(),
            )
        };

        let server_cfg = build_pairing_server_config()?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let mut tls = acceptor
            .accept(stream)
            .await
            .map_err(|e| CoreError::Runtime(format!("Pairing TLS accept failed: {e}")))?;

        let tls_exporter = export_tls_channel_binding_server(tls.get_ref().1)?;

        let (init_msg, _) = read_frame(&mut tls).await?;
        let WireMessage::PairInit {
            spake_msg_a,
            salt,
            strict_mode: joiner_strict,
        } = init_msg
        else {
            let _ = write_frame(
                &mut tls,
                &WireMessage::PairAbort {
                    code: "ERR_BAD_MESSAGE".to_string(),
                    message: "Expected PairInit".to_string(),
                },
            )
            .await;
            return Err(CoreError::InvalidInput("Expected PairInit".to_string()));
        };

        if host_strict && !joiner_strict {
            let cd = self.record_failure(peer_ip, &session_id);
            let msg = "ERR_STRICT_PAIRING_REQUIRED: 128-bit invite secret required";
            let _ = write_frame(
                &mut tls,
                &WireMessage::PairAbort {
                    code: "ERR_STRICT_PAIRING_REQUIRED".to_string(),
                    message: msg.to_string(),
                },
            )
            .await;
            self.emit_failure(&session_id, cd, msg);
            return Err(CoreError::InvalidInput(msg.to_string()));
        }

        // In strict mode bind BOTH 6-digit PIN and 128-bit invite secret into Argon2id -> SPAKE2.
        let pake_secret = if host_strict {
            format!("{pin}:{expected_qr}")
        } else {
            pin.clone()
        };
        let wide = derive_pin_scalar_bytes(
            &pake_secret,
            &salt,
            self.config.argon2_m_cost_kib,
            self.config.argon2_t_cost,
        )
        .await?;
        let w = Ristretto255Group::scalar_from_wide_bytes(&wide)
            .map_err(|e| CoreError::Runtime(format!("SPAKE2 scalar error: {e}")))?;

        let mut rng = OsRng10;
        let (spake_msg_b, state_b) =
            PartyB::<Spake2Ristretto255>::start(&w, PAIR_ID_JOINER, PAIR_ID_HOST, &tls_exporter, &mut rng)
                .map_err(|e| CoreError::Runtime(format!("SPAKE2 host start failed: {e}")))?;
        let out_b = state_b
            .finish(&spake_msg_a)
            .map_err(|e| CoreError::Runtime(format!("SPAKE2 host finish failed: {e}")))?;

        let k_aead = derive_aead_key(out_b.session_key.as_bytes(), &tls_exporter, &salt)?;
        let my_settings = self.store.get_settings()?;
        let host_blob = PairingIdentityBlob {
            long_term_pk: self.identity.verifying_key_bytes(),
            device_name: my_settings.device_name.clone(),
            os: std::env::consts::OS.to_string(),
            tls_exporter,
            sync_port,
            qr_secret: None,
        };
        let (nonce_b, ct_b) = encrypt_blob(&k_aead, &host_blob)?;

        write_frame(
            &mut tls,
            &WireMessage::PairReply {
                spake_msg_b,
                confirmation_b: out_b.confirmation_mac.clone(),
                nonce: nonce_b,
                ciphertext_b: ct_b,
            },
        )
        .await?;

        let (finish_msg, _) = read_frame(&mut tls).await?;
        let WireMessage::PairFinish {
            confirmation_a,
            nonce: nonce_a,
            ciphertext_a,
        } = finish_msg
        else {
            let cd = self.record_failure(peer_ip, &session_id);
            self.emit_failure(&session_id, cd, "Pairing protocol aborted");
            return Err(CoreError::InvalidInput("Expected PairFinish".to_string()));
        };

        if out_b.verify_peer_confirmation(&confirmation_a).is_err() {
            let cd = self.record_failure(peer_ip, &session_id);
            let msg = if cd.is_some() {
                "ERR_PAIRING_COOLDOWN: 3 wrong PIN attempts; session destroyed"
            } else {
                "Invalid pairing code (SPAKE2 key confirmation failed)"
            };
            let _ = write_frame(
                &mut tls,
                &WireMessage::PairAbort {
                    code: if cd.is_some() {
                        "ERR_PAIRING_COOLDOWN"
                    } else {
                        "ERR_INVALID_PIN"
                    }
                    .to_string(),
                    message: msg.to_string(),
                },
            )
            .await;
            self.emit_failure(&session_id, cd, msg);
            return Err(CoreError::InvalidInput(msg.to_string()));
        }

        let joiner_blob: PairingIdentityBlob = decrypt_blob(&k_aead, &nonce_a, &ciphertext_a)
            .map_err(|_| {
                let cd = self.record_failure(peer_ip, &session_id);
                self.emit_failure(&session_id, cd, "AEAD decrypt failed");
                CoreError::InvalidInput("Pairing payload authentication failed".to_string())
            })?;

        if joiner_blob.tls_exporter != tls_exporter {
            let cd = self.record_failure(peer_ip, &session_id);
            self.emit_failure(&session_id, cd, "TLS channel binding mismatch");
            return Err(CoreError::InvalidInput("TLS channel binding mismatch".to_string()));
        }

        if host_strict {
            let Some(ref provided_qr) = joiner_blob.qr_secret else {
                let cd = self.record_failure(peer_ip, &session_id);
                let msg = "ERR_QR_SECRET_REQUIRED: strict pairing forbids omitting invite secret";
                let _ = write_frame(
                    &mut tls,
                    &WireMessage::PairAbort {
                        code: "ERR_QR_SECRET_REQUIRED".to_string(),
                        message: msg.to_string(),
                    },
                )
                .await;
                self.emit_failure(&session_id, cd, msg);
                return Err(CoreError::InvalidInput(msg.to_string()));
            };
            if !constant_time_eq(provided_qr.as_bytes(), expected_qr.as_bytes()) {
                let cd = self.record_failure(peer_ip, &session_id);
                let msg = "QR secret mismatch";
                let _ = write_frame(
                    &mut tls,
                    &WireMessage::PairAbort {
                        code: "ERR_QR_SECRET_MISMATCH".to_string(),
                        message: msg.to_string(),
                    },
                )
                .await;
                self.emit_failure(&session_id, cd, msg);
                return Err(CoreError::InvalidInput(msg.to_string()));
            }
        } else if let Some(ref provided_qr) = joiner_blob.qr_secret {
            if !constant_time_eq(provided_qr.as_bytes(), expected_qr.as_bytes()) {
                let cd = self.record_failure(peer_ip, &session_id);
                self.emit_failure(&session_id, cd, "QR secret mismatch");
                return Err(CoreError::InvalidInput("QR secret mismatch".to_string()));
            }
        }

        let pair_psk = derive_pair_psk(
            out_b.session_key.as_bytes(),
            &tls_exporter,
            &self.identity.verifying_key_bytes(),
            &joiner_blob.long_term_pk,
        )?;
        let (sas_code, sas_words) = compute_sas(
            out_b.session_key.as_bytes(),
            &tls_exporter,
            &self.identity.verifying_key_bytes(),
            &joiner_blob.long_term_pk,
        )?;
        let peer_id = peer_id_from_pubkey(&joiner_blob.long_term_pk);
        let peer_id_hex = hex::encode(peer_id);
        let peer_pk_hex = hex::encode(joiner_blob.long_term_pk);
        let peer_ep = if joiner_blob.sync_port > 0 {
            Some(if peer_ip.is_ipv6() {
                format!("[{peer_ip}]:{}", joiner_blob.sync_port)
            } else {
                format!("{peer_ip}:{}", joiner_blob.sync_port)
            })
        } else {
            None
        };

        let (decision_tx, decision_rx) = oneshot::channel::<ConfirmDecision>();
        let (done_tx, done_rx) =
            oneshot::channel::<std::result::Result<TrustedPeerRecord, String>>();

        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::Runtime("Pairing mutex poisoned".to_string()))?;
            guard.pending.insert(
                session_id.clone(),
                PendingConfirm {
                    decision_tx: Some(decision_tx),
                    done_rx: Some(done_rx),
                    expires_at: expires_at_inst,
                },
            );
        }

        self.emit(DaemonEvent::SyncPairingState {
            session_id: session_id.clone(),
            phase: "awaiting_confirmation".to_string(),
            peer_name: Some(joiner_blob.device_name.clone()),
            sas_code: Some(sas_code),
            sas_words,
            expires_at: Some(expires_rfc),
            cooldown_until: None,
            error: None,
        });

        // Signal joiner AFTER pending state is registered so neither side can race confirm().
        write_frame(&mut tls, &WireMessage::PairReady).await?;

        let remaining = expires_at_inst.saturating_duration_since(Instant::now());
        let local_decision = tokio::time::timeout(remaining, decision_rx)
            .await
            .ok()
            .and_then(std::result::Result::ok)
            .unwrap_or(ConfirmDecision {
                confirmed: false,
                preset: "memory_only".to_string(),
            });

        let _ = write_frame(
            &mut tls,
            &WireMessage::PairConfirmDecision {
                confirmed: local_decision.confirmed,
            },
        )
        .await;

        let remote_confirmed = match tokio::time::timeout(Duration::from_secs(30), read_frame(&mut tls)).await {
            Ok(Ok((WireMessage::PairConfirmDecision { confirmed }, _))) => confirmed,
            _ => false,
        };

        // STRICT: Persist BOTH `pair_psk` and `trusted_peers` ONLY AFTER mutual SAS agreement!
        let result = if local_decision.confirmed && remote_confirmed {
            self.clear_ip_penalty(peer_ip);
            if let Ok(mut guard) = self.state.lock() {
                if guard
                    .host_window
                    .as_ref()
                    .is_some_and(|w| w.session_id == session_id)
                {
                    guard.host_window = None;
                }
            }
            let dirs: DirectionPreset = preset_to_directions(&local_decision.preset);
            let default_inbound = self
                .store
                .get_settings()
                .map(|s| s.inbound_memory_mode)
                .unwrap_or_else(|_| "staging".to_string());
            let peer_rec = TrustedPeerRecord {
                peer_id: peer_id_hex.clone(),
                public_key_hex: peer_pk_hex,
                device_name: joiner_blob.device_name.clone(),
                os: joiner_blob.os.clone(),
                last_endpoint: peer_ep,
                memory_direction: dirs.memory,
                sessions_direction: dirs.sessions,
                inbound_memory_mode: default_inbound,
                remote_memory_direction: None,
                remote_sessions_direction: None,
                paused_manual: false,
                bytes_sent: 0,
                bytes_received: 0,
                items_sent: 0,
                items_received: 0,
                last_sync_at: None,
                paired_at: Utc::now().to_rfc3339(),
                revoked_by_remote: false,
            };
            match store_pair_psk(self.secret_store.as_ref(), &peer_id_hex, &pair_psk)
                .and_then(|_| self.store.upsert_trusted_peer(&peer_rec))
            {
                Ok(()) => {
                    let _ = self.store.append_audit(
                        Some(&peer_rec.peer_id),
                        Some(&peer_rec.device_name),
                        None,
                        "peer_paired",
                        &[],
                        1,
                        0,
                        None,
                        false,
                        "paired_via_spake2_sas_v2",
                    );
                    Ok(peer_rec)
                }
                Err(e) => Err(format!("Failed to persist paired peer: {e}")),
            }
        } else {
            Err("Pairing rejected or timed out during SAS verification".to_string())
        };

        if let Ok(ref peer) = result {
            self.emit(DaemonEvent::SyncPairingState {
                session_id: session_id.clone(),
                phase: "completed".to_string(),
                peer_name: Some(peer.device_name.clone()),
                sas_code: None,
                sas_words: Vec::new(),
                expires_at: None,
                cooldown_until: None,
                error: None,
            });
        } else if let Err(ref e) = result {
            self.emit(DaemonEvent::SyncPairingState {
                session_id: session_id.clone(),
                phase: "failed".to_string(),
                peer_name: None,
                sas_code: None,
                sas_words: Vec::new(),
                expires_at: None,
                cooldown_until: None,
                error: Some(e.clone()),
            });
        }

        let _ = done_tx.send(result);
        Ok(())
    }

    /// Joiner side initiation: connects to host, completes SPAKE2 + `tls-exporter`, returns SAS.
    pub async fn join(
        &self,
        target: SocketAddr,
        pin: &str,
        qr_secret: Option<String>,
        local_sync_port: u16,
        force_strict: bool,
    ) -> Result<PairingJoinResponse> {
        let strict_mode = force_strict || self.store.get_settings()?.strict_pairing;
        let qr_clean = qr_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if strict_mode && qr_clean.is_none() {
            return Err(CoreError::InvalidInput(
                "ERR_QR_SECRET_REQUIRED: strict pairing requires 128-bit invite secret".to_string(),
            ));
        }

        let mut tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target))
            .await
            .map_err(|_| CoreError::Runtime(format!("Pairing connect timed out: {target}")))??;
        tcp.write_all(&[PROTO_PAIRING_TLS]).await?;
        tcp.flush().await?;

        let client_cfg = build_pairing_client_config()?;
        let connector = TlsConnector::from(client_cfg);
        let server_name = ServerName::try_from(NEUTRAL_TLS_SNI.to_string())
            .map_err(|_| CoreError::Runtime("Invalid pairing SNI".to_string()))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| CoreError::Runtime(format!("Pairing TLS connect failed: {e}")))?;
        let tls_exporter = export_tls_channel_binding_client(tls.get_ref().1)?;

        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        let pake_secret = if strict_mode {
            format!("{}:{}", pin.trim(), qr_clean.as_deref().unwrap_or(""))
        } else {
            pin.trim().to_string()
        };
        let wide = derive_pin_scalar_bytes(
            &pake_secret,
            &salt,
            self.config.argon2_m_cost_kib,
            self.config.argon2_t_cost,
        )
        .await?;
        let w = Ristretto255Group::scalar_from_wide_bytes(&wide)
            .map_err(|e| CoreError::Runtime(format!("SPAKE2 scalar error: {e}")))?;

        let mut rng = OsRng10;
        let (spake_msg_a, state_a) =
            PartyA::<Spake2Ristretto255>::start(&w, PAIR_ID_JOINER, PAIR_ID_HOST, &tls_exporter, &mut rng)
                .map_err(|e| CoreError::Runtime(format!("SPAKE2 joiner start failed: {e}")))?;
        write_frame(
            &mut tls,
            &WireMessage::PairInit {
                spake_msg_a,
                salt,
                strict_mode,
            },
        )
        .await?;

        let (reply_msg, _) = read_frame(&mut tls).await?;
        let WireMessage::PairReply {
            spake_msg_b,
            confirmation_b,
            nonce: nonce_b,
            ciphertext_b,
        } = reply_msg
        else {
            if let WireMessage::PairAbort { code, message } = reply_msg {
                if code == "ERR_PAIRING_COOLDOWN" {
                    return Err(CoreError::PairingCooldown(message));
                }
                return Err(CoreError::InvalidInput(message));
            }
            return Err(CoreError::InvalidInput("Expected PairReply".to_string()));
        };

        let out_a = state_a
            .finish(&spake_msg_b)
            .map_err(|e| CoreError::Runtime(format!("SPAKE2 joiner finish failed: {e}")))?;
        let k_aead = derive_aead_key(out_a.session_key.as_bytes(), &tls_exporter, &salt)?;
        let my_settings = self.store.get_settings()?;
        let my_blob = PairingIdentityBlob {
            long_term_pk: self.identity.verifying_key_bytes(),
            device_name: my_settings.device_name,
            os: std::env::consts::OS.to_string(),
            tls_exporter,
            sync_port: local_sync_port,
            qr_secret: qr_clean,
        };
        let (nonce_a, ct_a) = encrypt_blob(&k_aead, &my_blob)?;
        write_frame(
            &mut tls,
            &WireMessage::PairFinish {
                confirmation_a: out_a.confirmation_mac.clone(),
                nonce: nonce_a,
                ciphertext_a: ct_a,
            },
        )
        .await?;

        if out_a.verify_peer_confirmation(&confirmation_b).is_err() {
            // Wait for host's PairAbort so host records the PIN failure & cooldown before we return.
            if let Ok(Ok((WireMessage::PairAbort { code, message }, _))) =
                tokio::time::timeout(Duration::from_secs(3), read_frame(&mut tls)).await
            {
                if code == "ERR_PAIRING_COOLDOWN" {
                    return Err(CoreError::PairingCooldown(message));
                }
                return Err(CoreError::InvalidInput(message));
            }
            return Err(CoreError::InvalidInput(
                "Pairing code mismatch or MITM detected (SPAKE2 confirmation failed)".to_string(),
            ));
        }

        // Wait for host PairReady (guarantees host registered pending confirm state & passed checks).
        match tokio::time::timeout(Duration::from_secs(5), read_frame(&mut tls)).await {
            Ok(Ok((WireMessage::PairReady, _))) => {}
            Ok(Ok((WireMessage::PairAbort { code, message }, _))) => {
                if code == "ERR_PAIRING_COOLDOWN" {
                    return Err(CoreError::PairingCooldown(message));
                }
                return Err(CoreError::InvalidInput(message));
            }
            _ => {
                return Err(CoreError::InvalidInput(
                    "Host aborted or timed out during pairing verification".to_string(),
                ));
            }
        }

        let host_blob: PairingIdentityBlob = decrypt_blob(&k_aead, &nonce_b, &ciphertext_b)
            .map_err(|_| CoreError::InvalidInput("Host pairing payload authentication failed".to_string()))?;
        if host_blob.tls_exporter != tls_exporter {
            return Err(CoreError::InvalidInput(
                "MITM detected: TLS channel binding mismatch".to_string(),
            ));
        }

        let pair_psk = derive_pair_psk(
            out_a.session_key.as_bytes(),
            &tls_exporter,
            &host_blob.long_term_pk,
            &self.identity.verifying_key_bytes(),
        )?;
        let (sas_code, sas_words) = compute_sas(
            out_a.session_key.as_bytes(),
            &tls_exporter,
            &host_blob.long_term_pk,
            &self.identity.verifying_key_bytes(),
        )?;
        let peer_id = peer_id_from_pubkey(&host_blob.long_term_pk);
        let peer_id_hex = hex::encode(peer_id);
        let peer_pk_hex = hex::encode(host_blob.long_term_pk);
        let peer_name_bg = host_blob.device_name.clone();
        let peer_os_bg = host_blob.os.clone();
        let peer_ep_bg = target.to_string();
        let session_id = Uuid::new_v4().to_string();
        let expires_at_inst = Instant::now() + self.config.ttl;
        let expires_rfc = (Utc::now()
            + ChronoDuration::milliseconds(self.config.ttl.as_millis() as i64))
        .to_rfc3339();

        let (decision_tx, decision_rx) = oneshot::channel::<ConfirmDecision>();
        let (done_tx, done_rx) =
            oneshot::channel::<std::result::Result<TrustedPeerRecord, String>>();

        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::Runtime("Pairing mutex poisoned".to_string()))?;
            guard.pending.insert(
                session_id.clone(),
                PendingConfirm {
                    decision_tx: Some(decision_tx),
                    done_rx: Some(done_rx),
                    expires_at: expires_at_inst,
                },
            );
        }

        let store = self.store.clone();
        let secret_store = self.secret_store.clone();
        let events = self.events.clone();
        let sid_bg = session_id.clone();
        let peer_id_bg = peer_id_hex.clone();
        tokio::spawn(async move {
            let remaining = expires_at_inst.saturating_duration_since(Instant::now());
            let local_decision = tokio::time::timeout(remaining, decision_rx)
                .await
                .ok()
                .and_then(std::result::Result::ok)
                .unwrap_or(ConfirmDecision {
                    confirmed: false,
                    preset: "memory_only".to_string(),
                });
            let _ = write_frame(
                &mut tls,
                &WireMessage::PairConfirmDecision {
                    confirmed: local_decision.confirmed,
                },
            )
            .await;
            let remote_ok = match tokio::time::timeout(Duration::from_secs(30), read_frame(&mut tls)).await {
                Ok(Ok((WireMessage::PairConfirmDecision { confirmed }, _))) => confirmed,
                _ => false,
            };
            // STRICT: Persist BOTH `pair_psk` and `trusted_peers` ONLY AFTER mutual SAS agreement!
            let result = if local_decision.confirmed && remote_ok {
                let dirs: DirectionPreset = preset_to_directions(&local_decision.preset);
                let default_inbound = store
                    .get_settings()
                    .map(|s| s.inbound_memory_mode)
                    .unwrap_or_else(|_| "staging".to_string());
                let peer_rec = TrustedPeerRecord {
                    peer_id: peer_id_bg.clone(),
                    public_key_hex: peer_pk_hex,
                    device_name: peer_name_bg,
                    os: peer_os_bg,
                    last_endpoint: Some(peer_ep_bg),
                    memory_direction: dirs.memory,
                    sessions_direction: dirs.sessions,
                    inbound_memory_mode: default_inbound,
                    remote_memory_direction: None,
                    remote_sessions_direction: None,
                    paused_manual: false,
                    bytes_sent: 0,
                    bytes_received: 0,
                    items_sent: 0,
                    items_received: 0,
                    last_sync_at: None,
                    paired_at: Utc::now().to_rfc3339(),
                    revoked_by_remote: false,
                };
                match store_pair_psk(secret_store.as_ref(), &peer_id_bg, &pair_psk)
                    .and_then(|_| store.upsert_trusted_peer(&peer_rec))
                {
                    Ok(()) => {
                        let _ = store.append_audit(
                            Some(&peer_rec.peer_id),
                            Some(&peer_rec.device_name),
                            None,
                            "peer_paired",
                            &[],
                            1,
                            0,
                            None,
                            false,
                            "paired_via_spake2_sas_v2",
                        );
                        Ok(peer_rec)
                    }
                    Err(e) => Err(format!("Failed to persist paired peer: {e}")),
                }
            } else {
                Err("Pairing cancelled or rejected by peer".to_string())
            };
            if let Some(tx) = events {
                let (phase, peer_name, error) = match &result {
                    Ok(p) => ("completed".to_string(), Some(p.device_name.clone()), None),
                    Err(e) => ("failed".to_string(), None, Some(e.clone())),
                };
                let _ = tx.send(DaemonEvent::SyncPairingState {
                    session_id: sid_bg,
                    phase,
                    peer_name,
                    sas_code: None,
                    sas_words: Vec::new(),
                    expires_at: None,
                    cooldown_until: None,
                    error,
                });
            }
            let _ = done_tx.send(result);
        });

        self.emit(DaemonEvent::SyncPairingState {
            session_id: session_id.clone(),
            phase: "awaiting_confirmation".to_string(),
            peer_name: Some(host_blob.device_name.clone()),
            sas_code: Some(sas_code.clone()),
            sas_words: sas_words.clone(),
            expires_at: Some(expires_rfc.clone()),
            cooldown_until: None,
            error: None,
        });

        Ok(PairingJoinResponse {
            session_id,
            peer_id: peer_id_hex,
            peer_name: host_blob.device_name,
            peer_os: host_blob.os,
            sas_code,
            sas_words,
            expires_at: expires_rfc,
        })
    }

    pub async fn confirm(
        &self,
        session_id: &str,
        sas_confirmed: bool,
        preset: &str,
    ) -> Result<PairingConfirmResponse> {
        let (decision_tx, done_rx) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CoreError::Runtime("Pairing mutex poisoned".to_string()))?;
            let Some(mut pending) = guard.pending.remove(session_id) else {
                return Err(CoreError::PairingExpired(
                    "Pairing session not found or already completed".to_string(),
                ));
            };
            if Instant::now() >= pending.expires_at {
                if let Some(tx) = pending.decision_tx.take() {
                    let _ = tx.send(ConfirmDecision {
                        confirmed: false,
                        preset: preset.to_string(),
                    });
                }
                return Err(CoreError::PairingExpired("Pairing session expired".to_string()));
            }
            (pending.decision_tx, pending.done_rx)
        };

        if !sas_confirmed {
            if let Some(tx) = decision_tx {
                let _ = tx.send(ConfirmDecision {
                    confirmed: false,
                    preset: preset.to_string(),
                });
            }
            return Ok(PairingConfirmResponse {
                confirmed: false,
                peer: None,
                message: "Pairing aborted: SAS not confirmed".to_string(),
            });
        }

        // Wait for mutual agreement before ANY peer/PSK persistence happens.
        if let Some(tx) = decision_tx {
            let _ = tx.send(ConfirmDecision {
                confirmed: true,
                preset: preset.to_string(),
            });
        }
        if let Some(rx) = done_rx {
            match tokio::time::timeout(Duration::from_secs(35), rx).await {
                Ok(Ok(Ok(peer))) => {
                    return Ok(PairingConfirmResponse {
                        confirmed: true,
                        peer: Some(peer),
                        message: "Device paired and pinned".to_string(),
                    });
                }
                Ok(Ok(Err(err))) => {
                    return Err(CoreError::InvalidInput(err));
                }
                _ => {
                    return Err(CoreError::PairingExpired(
                        "Timed out waiting for peer confirmation".to_string(),
                    ));
                }
            }
        }
        Err(CoreError::PairingExpired(
            "Pairing channel closed before mutual confirmation".to_string(),
        ))
    }

    fn emit_failure(&self, session_id: &str, cooldown_until: Option<String>, error: &str) {
        self.emit(DaemonEvent::SyncPairingState {
            session_id: session_id.to_string(),
            phase: if cooldown_until.is_some() {
                "cooldown".to_string()
            } else {
                "failed".to_string()
            },
            peer_name: None,
            sas_code: None,
            sas_words: Vec::new(),
            expires_at: None,
            cooldown_until,
            error: Some(error.to_string()),
        });
    }
}

async fn derive_pin_scalar_bytes(
    pin: &str,
    salt: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
) -> Result<[u8; 64]> {
    let pin_owned = pin.trim().to_string();
    let salt_copy = *salt;
    tokio::task::spawn_blocking(move || {
        let params = Params::new(m_cost_kib.max(8), t_cost.max(1), 1, Some(64))
            .map_err(|e| CoreError::Runtime(format!("Argon2 params error: {e}")))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 64];
        argon
            .hash_password_into(pin_owned.as_bytes(), &salt_copy, &mut out)
            .map_err(|e| CoreError::Runtime(format!("Argon2id failed: {e}")))?;
        Ok(out)
    })
    .await
    .map_err(|e| CoreError::Runtime(format!("Argon2 task join failed: {e}")))?
}

fn derive_aead_key(pake_key: &[u8], tls_exporter: &[u8; 32], salt: &[u8; 32]) -> Result<[u8; 32]> {
    let mut ikm = Vec::with_capacity(pake_key.len() + 32);
    ikm.extend_from_slice(pake_key);
    ikm.extend_from_slice(tls_exporter);
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(b"prism-ai-pair-aead-v1", &mut okm)
        .map_err(|_| CoreError::Runtime("HKDF AEAD key expand failed".to_string()))?;
    Ok(okm)
}

fn compute_sas(
    pake_key: &[u8],
    tls_exporter: &[u8; 32],
    pk_1: &[u8; 32],
    pk_2: &[u8; 32],
) -> Result<(String, Vec<String>)> {
    let (lo, hi) = if pk_1 <= pk_2 { (pk_1, pk_2) } else { (pk_2, pk_1) };
    let mut ikm = Vec::with_capacity(pake_key.len() + 32 + 64);
    ikm.extend_from_slice(pake_key);
    ikm.extend_from_slice(tls_exporter);
    ikm.extend_from_slice(lo);
    ikm.extend_from_slice(hi);
    let hk = Hkdf::<Sha256>::new(Some(b"prism-ai-sync-sas-salt-v1"), &ikm);
    let mut okm = [0u8; 10];
    hk.expand(b"prism-ai-sync-sas-v1", &mut okm)
        .map_err(|_| CoreError::Runtime("HKDF SAS expand failed".to_string()))?;
    let chars: Vec<char> = okm[..6]
        .iter()
        .map(|b| SAS_CHARS[(*b as usize) % SAS_CHARS.len()] as char)
        .collect();
    let code = format!(
        "{}{}{}-{}{}{}",
        chars[0], chars[1], chars[2], chars[3], chars[4], chars[5]
    );
    let words: Vec<String> = okm[6..10]
        .iter()
        .map(|b| SAS_WORDS[(*b as usize) % SAS_WORDS.len()].to_string())
        .collect();
    Ok((code, words))
}

fn encrypt_blob(key: &[u8; 32], blob: &PairingIdentityBlob) -> Result<([u8; 12], Vec<u8>)> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| CoreError::Runtime("Invalid AEAD key".to_string()))?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let plain = serde_json::to_vec(blob)?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
        .map_err(|_| CoreError::Runtime("AEAD encrypt failed".to_string()))?;
    Ok((nonce, ct))
}

fn decrypt_blob(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8]) -> Result<PairingIdentityBlob> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| CoreError::Runtime("Invalid AEAD key".to_string()))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| CoreError::InvalidInput("AEAD decrypt failed".to_string()))?;
    let blob: PairingIdentityBlob = serde_json::from_slice(&plain)?;
    Ok(blob)
}
