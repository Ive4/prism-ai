// SPDX-License-Identifier: MIT

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("Ollama CLI is not installed or could not be found")]
    NotInstalled,

    #[error("Ollama is externally managed (attached); refusing to stop external process")]
    AlreadyRunningExternal,

    #[error("Insufficient disk space: required {required_bytes} bytes, available {available_bytes} bytes")]
    InsufficientDisk {
        required_bytes: u64,
        available_bytes: u64,
    },

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Local edits present: {0}")]
    LocalEditsPresent(String),

    #[error("Rate limited: {0}")]
    RateLimited(String),

    #[error("Format incompatible: {0}")]
    FormatIncompatible(String),

    #[error("Target is read-only: {0}")]
    TargetReadOnly(String),

    #[error("Cross-volume copy requires confirmation: {0}")]
    CrossVolumeCopy(String),

    #[error("Asset is active or in use: {0}")]
    AssetActiveInUse(String),

    #[error("Volume offline: {0}")]
    VolumeOffline(String),

    #[error("Confirmation token required: {0}")]
    ConfirmTokenRequired(String),

    #[error("Private key blocked by DLP policy: {0}")]
    PrivateKeyBlocked(String),

    #[error("Core memory budget exceeded: {0}")]
    CoreBudgetExceeded(String),

    #[error("OpenBot is read-only: {0}")]
    OpenBotReadOnly(String),

    #[error("Wiki path is protected: {0}")]
    WikiProtected(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Public IP address is forbidden for LAN sync: {0}")]
    PublicIpForbidden(String),

    #[error("Current network is not trusted: {0}")]
    UntrustedNetwork(String),

    #[error("Peer has been revoked: {0}")]
    PeerRevoked(String),

    #[error("Pairing rate limited / cooldown active: {0}")]
    PairingCooldown(String),

    #[error("Pairing session expired: {0}")]
    PairingExpired(String),

    #[error("Another pairing handshake is already in progress: {0}")]
    PairingBusy(String),

    #[error("Sync policy denied: {0}")]
    PolicyDenied(String),

    #[error("Peer identity mismatch: {0}")]
    IdentityMismatch(String),

    #[error("Pairing forbidden on untrusted network: {0}")]
    PairingUntrustedNetwork(String),

    #[error("Operation cancelled")]
    Cancelled,

    #[error("Ollama API error ({status}): {message}")]
    OllamaApi { status: u16, message: String },

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serde(String),

    #[error("Runtime error: {0}")]
    Runtime(String),
}

impl CoreError {
    pub fn status_code(&self) -> u16 {
        match self {
            CoreError::NotInstalled => 503,
            CoreError::AlreadyRunningExternal => 409,
            CoreError::InsufficientDisk { .. } => 507,
            CoreError::InvalidInput(_) => 400,
            CoreError::NotFound(_) => 404,
            CoreError::LocalEditsPresent(_) => 409,
            CoreError::RateLimited(_) => 429,
            CoreError::FormatIncompatible(_) => 400,
            CoreError::TargetReadOnly(_) => 403,
            CoreError::CrossVolumeCopy(_) => 409,
            CoreError::AssetActiveInUse(_) => 409,
            CoreError::VolumeOffline(_) => 503,
            CoreError::ConfirmTokenRequired(_) => 400,
            CoreError::PrivateKeyBlocked(_) => 422,
            CoreError::CoreBudgetExceeded(_) => 400,
            CoreError::OpenBotReadOnly(_) => 403,
            CoreError::WikiProtected(_) => 403,
            CoreError::Conflict(_) => 409,
            CoreError::PublicIpForbidden(_) => 400,
            CoreError::UntrustedNetwork(_) => 409,
            CoreError::PeerRevoked(_) => 403,
            CoreError::PairingCooldown(_) => 429,
            CoreError::PairingExpired(_) => 410,
            CoreError::PairingBusy(_) => 409,
            CoreError::PolicyDenied(_) => 403,
            CoreError::IdentityMismatch(_) => 403,
            CoreError::PairingUntrustedNetwork(_) => 409,
            CoreError::Cancelled => 499,
            CoreError::OllamaApi { status, .. } => *status,
            CoreError::Http(_) => 502,
            CoreError::Io(_) => 500,
            CoreError::Serde(_) => 500,
            CoreError::Runtime(_) => 500,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            CoreError::NotInstalled => "not_installed",
            CoreError::AlreadyRunningExternal => "attached_external",
            CoreError::InsufficientDisk { .. } => "insufficient_disk",
            CoreError::InvalidInput(_) => "invalid_input",
            CoreError::NotFound(_) => "not_found",
            CoreError::LocalEditsPresent(_) => "local_edits_present",
            CoreError::RateLimited(_) => "rate_limited",
            CoreError::FormatIncompatible(_) => "ERR_FORMAT_INCOMPATIBLE",
            CoreError::TargetReadOnly(_) => "ERR_TARGET_READONLY",
            CoreError::CrossVolumeCopy(_) => "ERR_CROSS_VOLUME_COPY",
            CoreError::AssetActiveInUse(_) => "ERR_ASSET_ACTIVE_IN_USE",
            CoreError::VolumeOffline(_) => "ERR_VOLUME_OFFLINE",
            CoreError::ConfirmTokenRequired(_) => "ERR_CONFIRM_TOKEN_REQUIRED",
            CoreError::PrivateKeyBlocked(_) => "ERR_PRIVATE_KEY_BLOCKED",
            CoreError::CoreBudgetExceeded(_) => "ERR_CORE_BUDGET_EXCEEDED",
            CoreError::OpenBotReadOnly(_) => "ERR_OPENBOT_READONLY",
            CoreError::WikiProtected(_) => "ERR_WIKI_PROTECTED",
            CoreError::Conflict(_) => "ERR_CONFLICT",
            CoreError::PublicIpForbidden(_) => "ERR_PUBLIC_IP_FORBIDDEN",
            CoreError::UntrustedNetwork(_) => "ERR_UNTRUSTED_NETWORK",
            CoreError::PeerRevoked(_) => "ERR_PEER_REVOKED",
            CoreError::PairingCooldown(_) => "ERR_PAIRING_COOLDOWN",
            CoreError::PairingExpired(_) => "ERR_PAIRING_EXPIRED",
            CoreError::PairingBusy(_) => "ERR_PAIRING_BUSY",
            CoreError::PolicyDenied(_) => "ERR_POLICY_DENIED",
            CoreError::IdentityMismatch(_) => "ERR_IDENTITY_MISMATCH",
            CoreError::PairingUntrustedNetwork(_) => "ERR_PAIRING_UNTRUSTED_NETWORK",
            CoreError::Cancelled => "cancelled",
            CoreError::OllamaApi { .. } => "ollama_api_error",
            CoreError::Http(_) => "http_error",
            CoreError::Io(_) => "io_error",
            CoreError::Serde(_) => "serde_error",
            CoreError::Runtime(_) => "runtime_error",
        }
    }
}

impl From<reqwest::Error> for CoreError {
    fn from(err: reqwest::Error) -> Self {
        CoreError::Http(crate::redact::redact_sensitive(&err.to_string()))
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(err: serde_json::Error) -> Self {
        CoreError::Serde(err.to_string())
    }
}

pub type Result<T> = std::result::Result<T, CoreError>;
