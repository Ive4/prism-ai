// SPDX-License-Identifier: MIT

use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use prism_ai_core::sync_contract::PeerId;
use prism_ai_core::{CoreError, Result, SecretStore};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls_pki_types::PrivateKeyDer;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;

pub const SYNC_SECRET_SERVER: &str = "lan_sync";
pub const SYNC_PSK_SECRET_SERVER: &str = "lan_sync_psk";
pub const SYNC_SEED_KEY: &str = "ed25519_seed_hex";

/// RFC 8410 Ed25519 PKCS#8 v1 prefix (16 bytes) + 32-byte raw seed = 48 bytes DER.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

#[derive(Clone)]
pub struct DeviceIdentity {
    signing_key: Arc<SigningKey>,
    verifying_key: VerifyingKey,
    peer_id: PeerId,
    cert_der: Vec<u8>,
    pkcs8_der: Arc<Vec<u8>>,
}

impl DeviceIdentity {
    /// Load or generate the long-term 32-byte Ed25519 seed strictly via `SecretStore`.
    /// Private key material is NEVER written to disk or logged.
    pub fn load_or_create(secret_store: &dyn SecretStore) -> Result<Self> {
        let seed_bytes: [u8; 32] = match secret_store.get(SYNC_SECRET_SERVER, SYNC_SEED_KEY)? {
            Some(hex_str) => {
                let raw = hex::decode(hex_str.trim()).map_err(|_| {
                    CoreError::Runtime("Stored LAN sync Ed25519 seed is invalid hex".to_string())
                })?;
                raw.try_into().map_err(|_| {
                    CoreError::Runtime("Stored LAN sync Ed25519 seed must be 32 bytes".to_string())
                })?
            }
            None => {
                let mut seed = [0u8; 32];
                OsRng.fill_bytes(&mut seed);
                let encoded = hex::encode(seed);
                secret_store.set(SYNC_SECRET_SERVER, SYNC_SEED_KEY, &encoded)?;
                seed
            }
        };
        Self::from_seed_bytes(seed_bytes)
    }

    pub fn from_seed_bytes(seed: [u8; 32]) -> Result<Self> {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let peer_id = peer_id_from_pubkey(verifying_key.as_bytes());
        let pkcs8_der = build_ed25519_pkcs8_der(&seed);
        let cert_der = generate_self_signed_cert_der(&pkcs8_der, &hex::encode(&peer_id[..4]))?;
        Ok(Self {
            signing_key: Arc::new(signing_key),
            verifying_key,
            peer_id,
            cert_der,
            pkcs8_der: Arc::new(pkcs8_der),
        })
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn peer_id_hex(&self) -> String {
        hex::encode(self.peer_id)
    }

    pub fn peer_id_short(&self) -> String {
        hex::encode(&self.peer_id[..4])
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key.as_bytes())
    }

    pub fn cert_der(&self) -> Vec<u8> {
        self.cert_der.clone()
    }

    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8((*self.pkcs8_der).clone().into())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    pub fn create_revocation_tombstone(
        &self,
        revoked_peer_id: PeerId,
        seq: u64,
        reason: &str,
    ) -> RevocationTombstone {
        let issued_at = Utc::now().to_rfc3339();
        let mut tomb = RevocationTombstone {
            revoked_peer_id: hex::encode(revoked_peer_id),
            issuer_peer_id: self.peer_id_hex(),
            issuer_pubkey_hex: self.verifying_key_hex(),
            seq,
            issued_at,
            reason: reason.to_string(),
            signature_hex: String::new(),
        };
        let msg = tomb.signing_bytes();
        tomb.signature_hex = hex::encode(self.sign(&msg));
        tomb
    }
}

pub fn peer_id_from_pubkey(ed25519_pubkey: &[u8]) -> PeerId {
    *blake3::hash(ed25519_pubkey).as_bytes()
}

pub fn build_ed25519_pkcs8_der(seed: &[u8; 32]) -> Vec<u8> {
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&ED25519_PKCS8_PREFIX);
    der.extend_from_slice(seed);
    der
}

pub fn derive_pair_psk(
    spake2_session_key: &[u8],
    tls_exporter: &[u8; 32],
    pk_a: &[u8; 32],
    pk_b: &[u8; 32],
) -> Result<[u8; 32]> {
    let (lo, hi) = if pk_a <= pk_b { (pk_a, pk_b) } else { (pk_b, pk_a) };
    let mut ikm = Vec::with_capacity(spake2_session_key.len() + 32 + 64);
    ikm.extend_from_slice(spake2_session_key);
    ikm.extend_from_slice(tls_exporter);
    ikm.extend_from_slice(lo);
    ikm.extend_from_slice(hi);
    let hk = Hkdf::<Sha256>::new(Some(b"prism-ai-pair-psk-v2"), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(b"pairwise-knock-and-e2ee-v2", &mut okm)
        .map_err(|_| CoreError::Runtime("HKDF pair PSK expand failed".to_string()))?;
    Ok(okm)
}

pub fn store_pair_psk(
    secret_store: &dyn SecretStore,
    peer_id_hex: &str,
    psk: &[u8; 32],
) -> Result<()> {
    secret_store.set(SYNC_PSK_SECRET_SERVER, peer_id_hex, &hex::encode(psk))
}

pub fn load_pair_psk(
    secret_store: &dyn SecretStore,
    peer_id_hex: &str,
) -> Result<Option<[u8; 32]>> {
    let Some(raw_hex) = secret_store.get(SYNC_PSK_SECRET_SERVER, peer_id_hex)? else {
        return Ok(None);
    };
    let bytes = hex::decode(raw_hex.trim())
        .map_err(|_| CoreError::Runtime("Stored pair PSK is invalid hex".to_string()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CoreError::Runtime("Stored pair PSK must be 32 bytes".to_string()))?;
    Ok(Some(arr))
}

pub fn delete_pair_psk(secret_store: &dyn SecretStore, peer_id_hex: &str) -> Result<()> {
    let _ = secret_store.delete(SYNC_PSK_SECRET_SERVER, peer_id_hex);
    Ok(())
}

pub fn generate_self_signed_cert_der(pkcs8_der: &[u8], _cn_short: &str) -> Result<Vec<u8>> {
    let key_der = PrivateKeyDer::try_from(pkcs8_der.to_vec())
        .map_err(|e| CoreError::Runtime(format!("Invalid Ed25519 PKCS#8 DER: {e}")))?;
    let key_pair = rcgen::KeyPair::try_from(&key_der)
        .map_err(|e| CoreError::Runtime(format!("rcgen KeyPair failed: {e}")))?;
    // Neutral SAN eliminates any PrismAI fingerprint inside the X.509 certificate.
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| CoreError::Runtime(format!("rcgen CertificateParams failed: {e}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CoreError::Runtime(format!("rcgen self_signed failed: {e}")))?;
    Ok(cert.der().to_vec())
}

pub fn generate_ephemeral_identity_der() -> Result<(Vec<u8>, PrivateKeyDer<'static>)> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let pkcs8 = build_ed25519_pkcs8_der(&seed);
    let cert = generate_self_signed_cert_der(&pkcs8, "pair")?;
    Ok((cert, PrivateKeyDer::Pkcs8(pkcs8.into())))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationTombstone {
    pub revoked_peer_id: String,
    pub issuer_peer_id: String,
    pub issuer_pubkey_hex: String,
    pub seq: u64,
    pub issued_at: String,
    pub reason: String,
    pub signature_hex: String,
}

impl RevocationTombstone {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "prism-ai-sync-revoke-v1|{}|{}|{}|{}|{}",
            self.revoked_peer_id, self.issuer_peer_id, self.seq, self.issued_at, self.reason
        )
        .into_bytes()
    }

    pub fn verify(&self) -> bool {
        let Ok(pk_bytes) = hex::decode(&self.issuer_pubkey_hex) else {
            return false;
        };
        let Ok(pk_arr): std::result::Result<[u8; 32], _> = pk_bytes.try_into() else {
            return false;
        };
        if hex::encode(peer_id_from_pubkey(&pk_arr)) != self.issuer_peer_id {
            return false;
        }
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&self.signature_hex) else {
            return false;
        };
        let Ok(sig_arr): std::result::Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(&self.signing_bytes(), &sig).is_ok()
    }
}
