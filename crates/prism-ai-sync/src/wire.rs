// SPDX-License-Identifier: MIT

use crate::identity::RevocationTombstone;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use prism_ai_core::sync_contract::{
    DomainCursor, KeyRange, PeerId, RangeFingerprint, RecordId, SyncDirection, SyncEnvelope,
};
use prism_ai_core::{CoreError, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const PROTO_SYNC_KNOCK_V2: u8 = b'K';
pub const PROTO_PAIRING_TLS: u8 = b'P';
pub const KNOCK_BODY_LEN: usize = 56; // 8B epoch_30s BE + 16B client_nonce + 32B keyed blake3 MAC
pub const KNOCK_PACKET_LEN: usize = 1 + KNOCK_BODY_LEN; // 57B including 'K'
pub const KNOCK_REPLAY_TTL: Duration = Duration::from_secs(120);
pub const KNOCK_REPLAY_MAX_ENTRIES: usize = 4096;
pub const AEAD_TAG_LEN: usize = 16;
const DIR_C2S: u8 = 0x01;
const DIR_S2C: u8 = 0x02;

pub const PADDING_BUCKETS: &[usize] = &[
    1024,
    4096,
    16 * 1024,
    64 * 1024,
    256 * 1024,
    1024 * 1024,
    4 * 1024 * 1024,
    16 * 1024 * 1024,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainPolicyAdvert {
    pub domain_id: String,
    pub schema_version: u16,
    pub direction: SyncDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WireMessage {
    // Pairing protocol frames (sent over ephemeral TLS 1.3 stream).
    PairInit {
        spake_msg_a: Vec<u8>,
        salt: [u8; 32],
        #[serde(default)]
        strict_mode: bool,
    },
    PairReply {
        spake_msg_b: Vec<u8>,
        confirmation_b: Vec<u8>,
        nonce: [u8; 12],
        ciphertext_b: Vec<u8>,
    },
    PairFinish {
        confirmation_a: Vec<u8>,
        nonce: [u8; 12],
        ciphertext_a: Vec<u8>,
    },
    PairReady,
    PairConfirmDecision {
        confirmed: bool,
    },
    PairAbort {
        code: String,
        message: String,
    },

    // mTLS Sync protocol frames.
    Hello {
        peer_id_hex: String,
        device_name: String,
        os: String,
        policies: Vec<DomainPolicyAdvert>,
    },
    HelloAck {
        peer_id_hex: String,
        device_name: String,
        os: String,
        policies: Vec<DomainPolicyAdvert>,
    },
    PushBatch {
        domain_id: String,
        envelopes: Vec<SyncEnvelope>,
        next_cursor: Option<DomainCursor>,
        has_more: bool,
    },
    PushBatchAck {
        domain_id: String,
        applied: usize,
        staged: usize,
        conflicts: usize,
        blocked: usize,
    },
    PullDeltaReq {
        domain_id: String,
        cursor: Option<DomainCursor>,
        limit: usize,
    },
    PullDeltaResp {
        domain_id: String,
        envelopes: Vec<SyncEnvelope>,
        next_cursor: Option<DomainCursor>,
        has_more: bool,
    },
    RbsrFingerprintReq {
        domain_id: String,
        range: KeyRange,
    },
    RbsrFingerprintResp {
        domain_id: String,
        fingerprint: RangeFingerprint,
    },
    RbsrListIdsReq {
        domain_id: String,
        range: KeyRange,
        limit: usize,
    },
    RbsrListIdsResp {
        domain_id: String,
        ids: Vec<RecordId>,
    },
    ExportByIdsReq {
        domain_id: String,
        ids: Vec<RecordId>,
    },
    ExportByIdsResp {
        domain_id: String,
        envelopes: Vec<SyncEnvelope>,
    },
    RevocationNotice {
        tombstone: RevocationTombstone,
    },
    PolicyDenied {
        domain_id: String,
        reason: String,
    },
    Done,
}

pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, msg: &WireMessage) -> Result<u64> {
    let raw = postcard::to_stdvec(msg)
        .map_err(|e| CoreError::Serde(format!("postcard encode failed: {e}")))?;
    let compressed = zstd::bulk::compress(&raw, 3)
        .map_err(|e| CoreError::Runtime(format!("zstd compress failed: {e}")))?;
    if compressed.len() > MAX_WIRE_FRAME_BYTES {
        return Err(CoreError::InvalidInput("Wire frame exceeds 16 MiB limit".to_string()));
    }
    let len_buf = (compressed.len() as u32).to_be_bytes();
    writer.write_all(&len_buf).await?;
    writer.write_all(&compressed).await?;
    writer.flush().await?;
    Ok((4 + compressed.len()) as u64)
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(WireMessage, u64)> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(crate::tls::map_tls_io_error)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_WIRE_FRAME_BYTES {
        return Err(CoreError::InvalidInput(format!("Invalid wire frame size: {len}")));
    }
    let mut compressed = vec![0u8; len];
    reader
        .read_exact(&mut compressed)
        .await
        .map_err(crate::tls::map_tls_io_error)?;
    let raw = zstd::bulk::decompress(&compressed, MAX_WIRE_FRAME_BYTES)
        .map_err(|e| CoreError::Runtime(format!("zstd decompress failed: {e}")))?;
    let msg: WireMessage = postcard::from_bytes(&raw)
        .map_err(|e| CoreError::Serde(format!("postcard decode failed: {e}")))?;
    Ok((msg, (4 + len) as u64))
}

// MARK: - Layer 0: Pairwise Rotating Knock MAC

pub fn current_epoch_30s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 30
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn compute_knock_mac(
    pair_psk: &[u8; 32],
    epoch_30s: u64,
    client_nonce: &[u8; 16],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(pair_psk);
    hasher.update(b"prism-ai-knock-v2");
    hasher.update(&epoch_30s.to_be_bytes());
    hasher.update(client_nonce);
    *hasher.finalize().as_bytes()
}

pub fn build_knock_packet(
    pair_psk: &[u8; 32],
    epoch_30s: u64,
    client_nonce: [u8; 16],
) -> [u8; KNOCK_PACKET_LEN] {
    let mac = compute_knock_mac(pair_psk, epoch_30s, &client_nonce);
    let mut pkt = [0u8; KNOCK_PACKET_LEN];
    pkt[0] = PROTO_SYNC_KNOCK_V2;
    pkt[1..9].copy_from_slice(&epoch_30s.to_be_bytes());
    pkt[9..25].copy_from_slice(&client_nonce);
    pkt[25..57].copy_from_slice(&mac);
    pkt
}

#[derive(Clone, Default)]
pub struct KnockReplayCache {
    seen: Arc<Mutex<HashMap<(u64, [u8; 16]), Instant>>>,
}

impl KnockReplayCache {
    /// Returns `true` if fresh (and recorded), `false` if replayed within 120s TTL.
    pub fn check_and_record(&self, epoch_30s: u64, nonce: [u8; 16]) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = self.seen.lock() else {
            return false;
        };
        guard.retain(|_, ts| now.duration_since(*ts) < KNOCK_REPLAY_TTL);
        let key = (epoch_30s, nonce);
        if guard.contains_key(&key) {
            return false;
        }
        if guard.len() >= KNOCK_REPLAY_MAX_ENTRIES {
            // Evict oldest entry to bound memory under hostile flood.
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| *k)
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(key, now);
        true
    }
}

// MARK: - Layer 2: Application-Layer ChaCha20-Poly1305 E2EE + Bucketed Random Padding

pub fn padded_bucket_size(compressed_len: usize) -> Result<usize> {
    let need = compressed_len
        .checked_add(4)
        .ok_or_else(|| CoreError::InvalidInput("Wire frame length overflow".to_string()))?;
    for &bucket in PADDING_BUCKETS {
        if bucket >= need {
            return Ok(bucket);
        }
    }
    Err(CoreError::InvalidInput("Wire frame exceeds 16 MiB bucket limit".to_string()))
}

pub fn derive_sync_session_keys(
    pair_psk: &[u8; 32],
    sync_tls_exporter: &[u8; 32],
    client_nonce: &[u8; 16],
) -> Result<([u8; 32], [u8; 32])> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(pair_psk);
    ikm[32..].copy_from_slice(sync_tls_exporter);
    let hk = Hkdf::<Sha256>::new(Some(client_nonce), &ikm);
    let mut k_c2s = [0u8; 32];
    let mut k_s2c = [0u8; 32];
    hk.expand(b"prism-ai-sync-c2s-v2", &mut k_c2s)
        .map_err(|_| CoreError::Runtime("HKDF c2s expand failed".to_string()))?;
    hk.expand(b"prism-ai-sync-s2c-v2", &mut k_s2c)
        .map_err(|_| CoreError::Runtime("HKDF s2c expand failed".to_string()))?;
    Ok((k_c2s, k_s2c))
}

fn frame_nonce(dir: u8, seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = dir;
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

fn frame_aad(dir: u8, seq: u64, client_peer_id: &PeerId, server_peer_id: &PeerId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(22 + 1 + 8 + 32 + 32);
    aad.extend_from_slice(b"prism-ai-sync-frame-v2");
    aad.push(dir);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(client_peer_id);
    aad.extend_from_slice(server_peer_id);
    aad
}

pub struct EncryptedFrameChannel<S> {
    stream: S,
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_dir: u8,
    recv_dir: u8,
    send_seq: u64,
    recv_seq: u64,
    client_peer_id: PeerId,
    server_peer_id: PeerId,
}

impl<S: AsyncRead + AsyncWrite + Unpin> EncryptedFrameChannel<S> {
    pub fn new_client(
        stream: S,
        k_c2s: &[u8; 32],
        k_s2c: &[u8; 32],
        client_peer_id: PeerId,
        server_peer_id: PeerId,
    ) -> Result<Self> {
        let send_cipher = ChaCha20Poly1305::new_from_slice(k_c2s)
            .map_err(|_| CoreError::Runtime("Invalid c2s AEAD key".to_string()))?;
        let recv_cipher = ChaCha20Poly1305::new_from_slice(k_s2c)
            .map_err(|_| CoreError::Runtime("Invalid s2c AEAD key".to_string()))?;
        Ok(Self {
            stream,
            send_cipher,
            recv_cipher,
            send_dir: DIR_C2S,
            recv_dir: DIR_S2C,
            send_seq: 0,
            recv_seq: 0,
            client_peer_id,
            server_peer_id,
        })
    }

    pub fn new_server(
        stream: S,
        k_c2s: &[u8; 32],
        k_s2c: &[u8; 32],
        client_peer_id: PeerId,
        server_peer_id: PeerId,
    ) -> Result<Self> {
        let send_cipher = ChaCha20Poly1305::new_from_slice(k_s2c)
            .map_err(|_| CoreError::Runtime("Invalid s2c AEAD key".to_string()))?;
        let recv_cipher = ChaCha20Poly1305::new_from_slice(k_c2s)
            .map_err(|_| CoreError::Runtime("Invalid c2s AEAD key".to_string()))?;
        Ok(Self {
            stream,
            send_cipher,
            recv_cipher,
            send_dir: DIR_S2C,
            recv_dir: DIR_C2S,
            send_seq: 0,
            recv_seq: 0,
            client_peer_id,
            server_peer_id,
        })
    }

    pub async fn write_message(&mut self, msg: &WireMessage) -> Result<u64> {
        let raw = postcard::to_stdvec(msg)
            .map_err(|e| CoreError::Serde(format!("postcard encode failed: {e}")))?;
        let compressed = zstd::bulk::compress(&raw, 3)
            .map_err(|e| CoreError::Runtime(format!("zstd compress failed: {e}")))?;
        let bucket = padded_bucket_size(compressed.len())?;
        let mut plaintext = vec![0u8; bucket];
        plaintext[..4].copy_from_slice(&(compressed.len() as u32).to_be_bytes());
        plaintext[4..4 + compressed.len()].copy_from_slice(&compressed);
        if 4 + compressed.len() < bucket {
            OsRng.fill_bytes(&mut plaintext[4 + compressed.len()..]);
        }

        let seq = self.send_seq;
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::Runtime("AEAD sequence overflow".to_string()))?;
        let nonce_bytes = frame_nonce(self.send_dir, seq);
        let aad = frame_aad(self.send_dir, seq, &self.client_peer_id, &self.server_peer_id);
        let ct = self
            .send_cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Runtime("Sync frame AEAD encrypt failed".to_string()))?;
        let len_buf = (ct.len() as u32).to_be_bytes();
        self.stream.write_all(&len_buf).await?;
        self.stream.write_all(&ct).await?;
        self.stream.flush().await?;
        Ok((4 + ct.len()) as u64)
    }

    pub async fn read_message(&mut self) -> Result<(WireMessage, u64)> {
        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .await
            .map_err(crate::tls::map_tls_io_error)?;
        let ct_len = u32::from_be_bytes(len_buf) as usize;
        let is_valid_bucket = PADDING_BUCKETS
            .iter()
            .any(|&b| b + AEAD_TAG_LEN == ct_len);
        if !is_valid_bucket {
            return Err(CoreError::InvalidInput(format!(
                "Invalid encrypted frame bucket length: {ct_len}"
            )));
        }
        let mut ct = vec![0u8; ct_len];
        self.stream
            .read_exact(&mut ct)
            .await
            .map_err(crate::tls::map_tls_io_error)?;

        let seq = self.recv_seq;
        self.recv_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::Runtime("AEAD receive sequence overflow".to_string()))?;
        let nonce_bytes = frame_nonce(self.recv_dir, seq);
        let aad = frame_aad(self.recv_dir, seq, &self.client_peer_id, &self.server_peer_id);
        let plaintext = self
            .recv_cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Runtime("Sync frame AEAD authentication failed".to_string()))?;
        if plaintext.len() < 4 {
            return Err(CoreError::InvalidInput("Truncated decrypted frame".to_string()));
        }
        let comp_len = u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
        if comp_len == 0 || 4 + comp_len > plaintext.len() {
            return Err(CoreError::InvalidInput("Invalid padded payload length".to_string()));
        }
        let raw = zstd::bulk::decompress(&plaintext[4..4 + comp_len], MAX_WIRE_FRAME_BYTES)
            .map_err(|e| CoreError::Runtime(format!("zstd decompress failed: {e}")))?;
        let msg: WireMessage = postcard::from_bytes(&raw)
            .map_err(|e| CoreError::Serde(format!("postcard decode failed: {e}")))?;
        Ok((msg, (4 + ct_len) as u64))
    }
}
