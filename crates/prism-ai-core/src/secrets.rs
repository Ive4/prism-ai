// SPDX-License-Identifier: MIT

use crate::error::{CoreError, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const KEYCHAIN_SERVICE: &str = "com.prismai.mcp";
pub const MASKED_SECRET: &str = "••••••••";
pub const WINCRED_CHUNK_BYTES: usize = 2048;
pub const WINCRED_MAX_CHUNKS: usize = 16;
const WINCRED_CHUNK_MANIFEST_PREFIX: &str = "__PRISM_CHUNKED__:";

pub trait SecretStore: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn get(&self, server_id: &str, key: &str) -> Result<Option<String>>;
    fn set(&self, server_id: &str, key: &str, value: &str) -> Result<()>;
    fn delete(&self, server_id: &str, key: &str) -> Result<()>;
    fn exists(&self, server_id: &str, key: &str) -> bool {
        self.get(server_id, key)
            .ok()
            .flatten()
            .is_some_and(|v| !v.is_empty())
    }
}

#[derive(Debug, Default, Clone)]
pub struct InMemorySecretStore {
    inner: Arc<Mutex<HashMap<String, String>>>,
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn account(server_id: &str, key: &str) -> String {
        format!("{server_id}.{key}")
    }
}

impl SecretStore for InMemorySecretStore {
    fn backend_name(&self) -> &'static str {
        "memory"
    }

    fn get(&self, server_id: &str, key: &str) -> Result<Option<String>> {
        let map = self
            .inner
            .lock()
            .map_err(|_| CoreError::Runtime("Secret store lock poisoned".to_string()))?;
        Ok(map.get(&Self::account(server_id, key)).cloned())
    }

    fn set(&self, server_id: &str, key: &str, value: &str) -> Result<()> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| CoreError::Runtime("Secret store lock poisoned".to_string()))?;
        map.insert(Self::account(server_id, key), value.to_string());
        Ok(())
    }

    fn delete(&self, server_id: &str, key: &str) -> Result<()> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| CoreError::Runtime("Secret store lock poisoned".to_string()))?;
        map.remove(&Self::account(server_id, key));
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct SystemSecretStore;

impl SystemSecretStore {
    pub fn new() -> Self {
        Self
    }

    pub fn from_env() -> Arc<dyn SecretStore> {
        if std::env::var("PRISM_AI_SECRET_BACKEND")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case("memory"))
        {
            Arc::new(InMemorySecretStore::new())
        } else {
            Arc::new(Self::new())
        }
    }

    #[cfg(target_os = "macos")]
    fn account(server_id: &str, key: &str) -> String {
        format!("{server_id}.{key}")
    }
}

#[cfg(target_os = "macos")]
impl SecretStore for SystemSecretStore {
    fn backend_name(&self) -> &'static str {
        "keychain"
    }

    fn get(&self, server_id: &str, key: &str) -> Result<Option<String>> {
        let account = Self::account(server_id, key);
        match security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, &account) {
            Ok(bytes) => {
                let s = String::from_utf8(bytes)
                    .map_err(|_| CoreError::Runtime("Keychain item is not valid UTF-8".to_string()))?;
                Ok(Some(s))
            }
            Err(err) if err.code() == -25300 => Ok(None), // errSecItemNotFound
            Err(err) => Err(CoreError::Runtime(format!(
                "Keychain read error ({}): {}",
                err.code(),
                key
            ))),
        }
    }

    fn set(&self, server_id: &str, key: &str, value: &str) -> Result<()> {
        let account = Self::account(server_id, key);
        security_framework::passwords::set_generic_password(
            KEYCHAIN_SERVICE,
            &account,
            value.as_bytes(),
        )
        .map_err(|err| {
            CoreError::Runtime(format!("Keychain write error ({}): {}", err.code(), key))
        })
    }

    fn delete(&self, server_id: &str, key: &str) -> Result<()> {
        let account = Self::account(server_id, key);
        match security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, &account) {
            Ok(()) => Ok(()),
            Err(err) if err.code() == -25300 => Ok(()),
            Err(err) => Err(CoreError::Runtime(format!(
                "Keychain delete error ({}): {}",
                err.code(),
                key
            ))),
        }
    }
}

#[cfg(target_os = "windows")]
impl SecretStore for SystemSecretStore {
    fn backend_name(&self) -> &'static str {
        "windows_credential_manager"
    }

    fn get(&self, server_id: &str, key: &str) -> Result<Option<String>> {
        let _guard = wincred_lock()
            .lock()
            .map_err(|_| CoreError::Runtime("Windows Credential Manager lock poisoned".to_string()))?;
        let base = wincred_target_name(server_id, key);
        let Some(raw) = read_wincred_blob(&base)? else {
            return Ok(None);
        };
        if let Some(chunk_count) = parse_wincred_chunk_manifest(&raw) {
            let mut combined = Vec::new();
            for idx in 0..chunk_count {
                let chunk_target = wincred_chunk_target_name(&base, idx);
                let Some(part) = read_wincred_blob(&chunk_target)? else {
                    return Err(CoreError::Runtime(format!(
                        "Windows Credential Manager chunk {idx} missing for {key}"
                    )));
                };
                combined.extend_from_slice(&part);
            }
            let s = String::from_utf8(combined).map_err(|_| {
                CoreError::Runtime("Windows Credential Manager item is not valid UTF-8".to_string())
            })?;
            Ok(Some(s))
        } else {
            let s = String::from_utf8(raw).map_err(|_| {
                CoreError::Runtime("Windows Credential Manager item is not valid UTF-8".to_string())
            })?;
            Ok(Some(s))
        }
    }

    fn set(&self, server_id: &str, key: &str, value: &str) -> Result<()> {
        let _guard = wincred_lock()
            .lock()
            .map_err(|_| CoreError::Runtime("Windows Credential Manager lock poisoned".to_string()))?;
        let base = wincred_target_name(server_id, key);
        let entries = encode_wincred_payload(value)?;
        let chunk_count = entries.iter().filter(|(idx, _)| idx.is_some()).count();
        for (idx_opt, blob) in &entries {
            let target = match idx_opt {
                Some(idx) => wincred_chunk_target_name(&base, *idx),
                None => base.clone(),
            };
            write_wincred_blob(&target, blob)?;
        }
        // Clean up any stale chunks left by a previously longer secret.
        for idx in chunk_count..WINCRED_MAX_CHUNKS {
            let _ = delete_wincred_blob(&wincred_chunk_target_name(&base, idx));
        }
        Ok(())
    }

    fn delete(&self, server_id: &str, key: &str) -> Result<()> {
        let _guard = wincred_lock()
            .lock()
            .map_err(|_| CoreError::Runtime("Windows Credential Manager lock poisoned".to_string()))?;
        let base = wincred_target_name(server_id, key);
        delete_wincred_blob(&base)?;
        for idx in 0..WINCRED_MAX_CHUNKS {
            let _ = delete_wincred_blob(&wincred_chunk_target_name(&base, idx));
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn wincred_lock() -> &'static Mutex<()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(target_os = "windows")]
fn to_wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(target_os = "windows")]
fn write_wincred_blob(target: &str, blob: &[u8]) -> Result<()> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    let mut target_w = to_wide_null(target);
    let mut blob_buf = blob.to_vec();
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_mut_ptr(),
        Comment: std::ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: blob_buf.len() as u32,
        CredentialBlob: blob_buf.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: std::ptr::null_mut(),
    };
    let ok = unsafe { CredWriteW(&cred, 0) } != 0;
    if !ok {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(CoreError::Runtime(format!(
            "Windows Credential Manager write error ({code})"
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn read_wincred_blob(target: &str) -> Result<Option<Vec<u8>>> {
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target_w = to_wide_null(target);
    let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) } != 0;
    if !ok {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if code == ERROR_NOT_FOUND as i32 {
            return Ok(None);
        }
        return Err(CoreError::Runtime(format!(
            "Windows Credential Manager read error ({code})"
        )));
    }
    if cred_ptr.is_null() {
        return Ok(None);
    }
    let out = unsafe {
        let cred = &*cred_ptr;
        let bytes = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize).to_vec()
        };
        CredFree(cred_ptr as *const _);
        bytes
    };
    Ok(Some(out))
}

#[cfg(target_os = "windows")]
fn delete_wincred_blob(target: &str) -> Result<()> {
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};

    let target_w = to_wide_null(target);
    let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) } != 0;
    if !ok {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if code == ERROR_NOT_FOUND as i32 {
            return Ok(());
        }
        return Err(CoreError::Runtime(format!(
            "Windows Credential Manager delete error ({code})"
        )));
    }
    Ok(())
}

pub fn wincred_target_name(server_id: &str, key: &str) -> String {
    format!("{KEYCHAIN_SERVICE}:{server_id}.{key}")
}

pub fn wincred_chunk_target_name(base: &str, idx: usize) -> String {
    format!("{base}#chunk{idx}")
}

pub fn encode_wincred_payload(value: &str) -> Result<Vec<(Option<usize>, Vec<u8>)>> {
    let bytes = value.as_bytes();
    let max_bytes = WINCRED_CHUNK_BYTES * WINCRED_MAX_CHUNKS;
    if bytes.len() > max_bytes {
        return Err(CoreError::InvalidInput(format!(
            "Secret exceeds {max_bytes} B Windows Credential Manager limit ({WINCRED_MAX_CHUNKS} chunks); reference ${{ENV_VAR}} instead."
        )));
    }
    if bytes.len() <= WINCRED_CHUNK_BYTES {
        return Ok(vec![(None, bytes.to_vec())]);
    }
    let chunks: Vec<&[u8]> = bytes.chunks(WINCRED_CHUNK_BYTES).collect();
    let mut out = Vec::with_capacity(chunks.len() + 1);
    for (idx, chunk) in chunks.iter().enumerate() {
        out.push((Some(idx), chunk.to_vec()));
    }
    let manifest = format!("{WINCRED_CHUNK_MANIFEST_PREFIX}{}", chunks.len());
    out.push((None, manifest.into_bytes()));
    Ok(out)
}

pub fn parse_wincred_chunk_manifest(raw: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(raw).ok()?;
    let count_str = text.strip_prefix(WINCRED_CHUNK_MANIFEST_PREFIX)?;
    let count = count_str.parse::<usize>().ok()?;
    if (1..=WINCRED_MAX_CHUNKS).contains(&count) {
        Some(count)
    } else {
        None
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
impl SecretStore for SystemSecretStore {
    fn backend_name(&self) -> &'static str {
        "env_only"
    }

    fn get(&self, _server_id: &str, _key: &str) -> Result<Option<String>> {
        Ok(None)
    }

    fn set(&self, _server_id: &str, key: &str, _value: &str) -> Result<()> {
        Err(CoreError::InvalidInput(format!(
            "Native secret store is not available on this platform; reference ${{ENV_VAR}} for {key}."
        )))
    }

    fn delete(&self, _server_id: &str, _key: &str) -> Result<()> {
        Ok(())
    }
}

pub fn secret_placeholder(server_id: &str, key: &str) -> String {
    format!("${{secret:{server_id}.{key}}}")
}

pub fn parse_secret_placeholder(value: &str) -> Option<(String, String)> {
    let trimmed = value.trim();
    let inner = trimmed.strip_prefix("${secret:")?.strip_suffix('}')?;
    let (server_id, key) = inner.split_once('.')?;
    if server_id.is_empty() || key.is_empty() {
        return None;
    }
    Some((server_id.to_string(), key.to_string()))
}

pub fn is_placeholder_value(value: &str) -> bool {
    let t = value.trim();
    if t.is_empty() {
        return false;
    }
    (t.starts_with("${") && t.ends_with('}'))
        || t == MASKED_SECRET
        || t == "<SET_IN_OPENBOT>"
        || t == "[REDACTED]"
}

pub fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("api-key")
        || lower.contains("access_key")
        || lower.contains("private_key")
        || lower == "authorization"
        || lower == "proxy-authorization"
        || lower == "cookie"
        || lower.contains("auth")
        || lower.contains("credential")
        || lower.ends_with("_key")
        || lower.ends_with("-key")
}

pub fn looks_like_plaintext_secret(key: &str, value: &str) -> bool {
    let t = value.trim();
    if t.is_empty() || is_placeholder_value(t) {
        return false;
    }
    if is_sensitive_key_name(key) {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    lower.starts_with("bearer ")
        || t.starts_with("sk-")
        || t.starts_with("ghp_")
        || t.starts_with("gho_")
        || t.starts_with("github_pat_")
        || t.starts_with("hf_")
        || t.starts_with("ms-")
        || t.starts_with("xoxb-")
        || t.starts_with("xoxp-")
}

/// Mask known secret values and key-value assignments inside diff text.
pub fn mask_secret_values_in_text(text: &str, known_secrets: &[String]) -> String {
    let mut masked = text.to_string();
    for secret in known_secrets {
        if secret.len() >= 4 {
            masked = masked.replace(secret, MASKED_SECRET);
        }
    }
    let mut out_lines = Vec::new();
    for line in masked.lines() {
        out_lines.push(mask_sensitive_line(line));
    }
    if masked.ends_with('\n') {
        format!("{}\n", out_lines.join("\n"))
    } else {
        out_lines.join("\n")
    }
}

fn mask_sensitive_line(line: &str) -> String {
    let (prefix, rest) = if let Some(r) = line.strip_prefix('+') {
        ("+", r)
    } else if let Some(r) = line.strip_prefix('-') {
        ("-", r)
    } else if let Some(r) = line.strip_prefix(' ') {
        (" ", r)
    } else {
        ("", line)
    };

    if rest.starts_with("++ ") || rest.starts_with("-- ") || rest.starts_with("@@ ") {
        return line.to_string();
    }

    // Match JSON `"KEY": "VALUE"` or TOML `KEY = "VALUE"`
    if let Some((lhs, rhs)) = split_kv(rest) {
        let key_clean = lhs.trim().trim_matches('"').trim_matches('\'');
        let rhs_trim = rhs.trim();
        let has_comma = rhs_trim.ends_with(',');
        let val_raw = rhs_trim.trim_end_matches(',').trim();
        if let Some(unquoted) = unquote(val_raw) {
            if !is_placeholder_value(unquoted) && looks_like_plaintext_secret(key_clean, unquoted) {
                let sep = if rest.contains(':') && lhs.trim().starts_with('"') {
                    ": "
                } else {
                    " = "
                };
                let comma = if has_comma { "," } else { "" };
                let leading_ws: String = rest.chars().take_while(|c| c.is_whitespace()).collect();
                let key_part = lhs.trim();
                return format!("{prefix}{leading_ws}{key_part}{sep}\"{MASKED_SECRET}\"{comma}");
            }
        }
    }

    crate::redact::redact_sensitive(line)
}

fn split_kv(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim();
    if trimmed.starts_with('"') {
        if let Some(idx) = s.find(':') {
            return Some((&s[..idx], &s[idx + 1..]));
        }
    }
    if let Some(idx) = s.find('=') {
        return Some((&s[..idx], &s[idx + 1..]));
    }
    None
}

fn unquote(s: &str) -> Option<&str> {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Some(&s[1..s.len() - 1])
    } else if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_secret_store_round_trips() {
        let store = InMemorySecretStore::new();
        assert!(!store.exists("srv", "GITHUB_TOKEN"));
        store.set("srv", "GITHUB_TOKEN", "abc12345").unwrap();
        assert!(store.exists("srv", "GITHUB_TOKEN"));
        assert_eq!(
            store.get("srv", "GITHUB_TOKEN").unwrap().as_deref(),
            Some("abc12345")
        );
        store.delete("srv", "GITHUB_TOKEN").unwrap();
        assert_eq!(store.get("srv", "GITHUB_TOKEN").unwrap(), None);
    }

    #[test]
    fn placeholder_and_masking_work() {
        let ph = secret_placeholder("gh", "GITHUB_TOKEN");
        assert_eq!(ph, "${secret:gh.GITHUB_TOKEN}");
        assert_eq!(
            parse_secret_placeholder(&ph),
            Some(("gh".to_string(), "GITHUB_TOKEN".to_string()))
        );
        assert!(is_placeholder_value(&ph));
        assert!(is_placeholder_value("${GITHUB_TOKEN}"));
        assert!(looks_like_plaintext_secret("GITHUB_TOKEN", "ghp_1234567890"));
        assert!(!looks_like_plaintext_secret("GITHUB_TOKEN", "${GITHUB_TOKEN}"));

        let diff = "+    \"GITHUB_TOKEN\": \"supersecret99\",\n+    \"MODE\": \"read\",\n";
        let masked = mask_secret_values_in_text(diff, &[]);
        assert!(!masked.contains("supersecret99"));
        assert!(masked.contains(MASKED_SECRET));
        assert!(masked.contains("\"MODE\": \"read\""));
    }

    #[test]
    fn wincred_payload_single_chunk_and_overflow() {
        assert_eq!(
            wincred_target_name("gh", "TOKEN"),
            "com.prismai.mcp:gh.TOKEN"
        );
        assert_eq!(
            wincred_chunk_target_name("com.prismai.mcp:gh.TOKEN", 2),
            "com.prismai.mcp:gh.TOKEN#chunk2"
        );

        let small = encode_wincred_payload("short-secret").unwrap();
        assert_eq!(small.len(), 1);
        assert_eq!(small[0].0, None);
        assert_eq!(parse_wincred_chunk_manifest(&small[0].1), None);

        let long_val = "A".repeat(WINCRED_CHUNK_BYTES * 2 + 123);
        let chunked = encode_wincred_payload(&long_val).unwrap();
        assert_eq!(chunked.len(), 4);
        let manifest = chunked.last().unwrap();
        assert_eq!(manifest.0, None);
        let count = parse_wincred_chunk_manifest(&manifest.1).unwrap();
        assert_eq!(count, 3);
        let mut rebuilt = Vec::new();
        for idx in 0..count {
            let part = chunked.iter().find(|(i, _)| *i == Some(idx)).unwrap();
            rebuilt.extend_from_slice(&part.1);
        }
        assert_eq!(String::from_utf8(rebuilt).unwrap(), long_val);

        let huge = "B".repeat(WINCRED_CHUNK_BYTES * WINCRED_MAX_CHUNKS + 1);
        assert!(encode_wincred_payload(&huge).is_err());
        assert_eq!(parse_wincred_chunk_manifest(b"__PRISM_CHUNKED__:0"), None);
        assert_eq!(parse_wincred_chunk_manifest(b"__PRISM_CHUNKED__:17"), None);
    }
}
