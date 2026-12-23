// SPDX-License-Identifier: MIT

use crate::identity::{generate_ephemeral_identity_der, peer_id_from_pubkey, DeviceIdentity};
use crate::store::SyncStore;
use prism_ai_core::sync_contract::PeerId;
use prism_ai_core::{CoreError, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    ServerConfig, SignatureScheme,
};
use std::sync::Arc;
use x509_parser::prelude::parse_x509_certificate;

pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-prism-ai-sync-pair-v1";
pub const SYNC_TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-prism-ai-sync-session-v2";
pub const NEUTRAL_TLS_SNI: &str = "localhost";

pub fn ensure_crypto_provider() {
    let _ = aws_lc_rs::default_provider().install_default();
}

/// Extract raw 32-byte Ed25519 SPKI public key and derive `PeerId = blake3(ed25519_pubkey)`.
/// Explicitly ignores CA chains and certificate expiration — trust is strictly pinned by pubkey.
pub fn extract_ed25519_pubkey(cert_der: &[u8]) -> Result<([u8; 32], PeerId)> {
    let (_, cert) = parse_x509_certificate(cert_der)
        .map_err(|e| CoreError::Runtime(format!("X.509 DER parse failed: {e}")))?;
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != "1.3.101.112" {
        return Err(CoreError::Runtime(
            "Peer certificate is not Ed25519 (OID 1.3.101.112)".to_string(),
        ));
    }
    let pk_bytes = &spki.subject_public_key.data;
    let pk_arr: [u8; 32] = pk_bytes
        .as_ref()
        .try_into()
        .map_err(|_| CoreError::Runtime("Ed25519 SPKI public key must be 32 bytes".to_string()))?;
    Ok((pk_arr, peer_id_from_pubkey(&pk_arr)))
}

/// Extract authenticated `PeerId` hex strictly from the peer's verified TLS 1.3 certificate chain.
pub fn authenticated_peer_id_from_certs(certs: Option<&[CertificateDer<'_>]>) -> Result<String> {
    let first = certs
        .and_then(|list| list.first())
        .ok_or_else(|| CoreError::IdentityMismatch("ERR_IDENTITY_MISMATCH: missing peer certificate".to_string()))?;
    let (_pk, peer_id) = extract_ed25519_pubkey(first.as_ref())
        .map_err(|e| CoreError::IdentityMismatch(format!("ERR_IDENTITY_MISMATCH: {e}")))?;
    Ok(hex::encode(peer_id))
}

#[derive(Debug)]
struct PinnedPeerVerifier {
    store: SyncStore,
    expected_peer_id: Option<String>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for SyncStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncStore").finish()
    }
}

impl PinnedPeerVerifier {
    fn check_peer_cert(&self, end_entity: &CertificateDer<'_>) -> std::result::Result<(), RustlsError> {
        let (_pk, peer_id) = extract_ed25519_pubkey(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let peer_hex = hex::encode(peer_id);

        if self.store.is_peer_revoked(&peer_hex) {
            return Err(RustlsError::InvalidCertificate(CertificateError::Revoked));
        }
        if let Some(ref expected) = self.expected_peer_id {
            if &peer_hex != expected {
                return Err(RustlsError::InvalidCertificate(CertificateError::UnknownIssuer));
            }
        }
        if !self.store.is_peer_trusted_and_not_revoked(&peer_hex) {
            return Err(RustlsError::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        Ok(())
    }
}

impl ServerCertVerifier for PinnedPeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        self.check_peer_cert(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ClientCertVerifier for PinnedPeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, RustlsError> {
        self.check_peer_cert(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Ephemeral pairing transport verifier: accepts any self-signed Ed25519 cert ONLY on the
/// temporary pairing stream, because mutual authentication + MITM defense happen via
/// SPAKE2 + RFC 9266 `tls-exporter` channel binding + visual SAS confirmation.
#[derive(Debug)]
struct EphemeralPairingVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for EphemeralPairingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        extract_ed25519_pubkey(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_mtls_server_config_for_peer(
    identity: &DeviceIdentity,
    store: SyncStore,
    expected_peer_id: Option<String>,
) -> Result<Arc<ServerConfig>> {
    ensure_crypto_provider();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedPeerVerifier {
        store,
        expected_peer_id,
        provider: provider.clone(),
    });
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Runtime(format!("TLS1.3 server version error: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(identity.cert_der())],
            identity.private_key_der(),
        )
        .map_err(|e| CoreError::Runtime(format!("TLS server cert error: {e}")))?;
    Ok(Arc::new(cfg))
}

pub fn build_mtls_server_config(identity: &DeviceIdentity, store: SyncStore) -> Result<Arc<ServerConfig>> {
    build_mtls_server_config_for_peer(identity, store, None)
}

pub fn build_mtls_client_config(
    identity: &DeviceIdentity,
    store: SyncStore,
    expected_peer_id: String,
) -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedPeerVerifier {
        store,
        expected_peer_id: Some(expected_peer_id),
        provider: provider.clone(),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Runtime(format!("TLS1.3 client version error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(
            vec![CertificateDer::from(identity.cert_der())],
            identity.private_key_der(),
        )
        .map_err(|e| CoreError::Runtime(format!("TLS client cert error: {e}")))?;
    Ok(Arc::new(cfg))
}

pub fn build_pairing_server_config() -> Result<Arc<ServerConfig>> {
    ensure_crypto_provider();
    let (cert_der, key_der) = generate_ephemeral_identity_der()?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Runtime(format!("Pairing TLS1.3 server error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der)], key_der)
        .map_err(|e| CoreError::Runtime(format!("Pairing server cert error: {e}")))?;
    Ok(Arc::new(cfg))
}

pub fn build_pairing_client_config() -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(EphemeralPairingVerifier {
        provider: provider.clone(),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CoreError::Runtime(format!("Pairing TLS1.3 client error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub fn export_tls_channel_binding_server(
    conn: &rustls::ServerConnection,
) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, TLS_EXPORTER_LABEL, None)
        .map_err(|e| CoreError::Runtime(format!("TLS exporter failed: {e}")))?;
    Ok(out)
}

pub fn export_tls_channel_binding_client(
    conn: &rustls::ClientConnection,
) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, TLS_EXPORTER_LABEL, None)
        .map_err(|e| CoreError::Runtime(format!("TLS exporter failed: {e}")))?;
    Ok(out)
}

pub fn export_sync_session_binding_server(
    conn: &rustls::ServerConnection,
) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, SYNC_TLS_EXPORTER_LABEL, None)
        .map_err(|e| CoreError::Runtime(format!("Sync TLS exporter failed: {e}")))?;
    Ok(out)
}

pub fn export_sync_session_binding_client(
    conn: &rustls::ClientConnection,
) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, SYNC_TLS_EXPORTER_LABEL, None)
        .map_err(|e| CoreError::Runtime(format!("Sync TLS exporter failed: {e}")))?;
    Ok(out)
}

pub fn map_tls_connect_error(err: std::io::Error) -> CoreError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("revoked") || lower.contains("certificaterevoked") {
        CoreError::PeerRevoked("ERR_PEER_REVOKED: peer certificate has been revoked".to_string())
    } else {
        CoreError::Runtime(format!("TLS connection error: {msg}"))
    }
}

pub fn map_tls_io_error(err: std::io::Error) -> CoreError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("revoked") || lower.contains("certificaterevoked") {
        CoreError::PeerRevoked("ERR_PEER_REVOKED: peer certificate has been revoked".to_string())
    } else {
        CoreError::Io(err)
    }
}
