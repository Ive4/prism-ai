// SPDX-License-Identifier: MIT

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use prism_ai_core::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MDNS_SERVICE_TYPE: &str = "_prism-ai-sync._tcp.local.";
pub const MDNS_PROTO_VERSION: &str = "1";
pub const MDNS_CAPABILITIES: &str = "mem,sess";

/// Strictly whitelisted mDNS TXT record keys.
/// NEVER emits memory counts, session titles, usernames, model lists, or local paths.
pub fn build_mdns_txt_properties(
    peer_id_short: &str,
    device_name: &str,
    os: &str,
    pairing_open: bool,
) -> HashMap<String, String> {
    let safe_name: String = device_name
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    let safe_os = match os {
        "macos" | "windows" | "linux" => os,
        _ => "other",
    };
    let mut map = HashMap::new();
    map.insert("v".to_string(), MDNS_PROTO_VERSION.to_string());
    map.insert("id".to_string(), peer_id_short.chars().take(8).collect());
    map.insert("name".to_string(), safe_name);
    map.insert("os".to_string(), safe_os.to_string());
    map.insert("pair".to_string(), if pairing_open { "1" } else { "0" }.to_string());
    map.insert("cap".to_string(), MDNS_CAPABILITIES.to_string());
    map
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NearbyDevice {
    pub peer_id_short: String,
    pub device_name: String,
    pub os: String,
    pub endpoint: String,
    pub pairing_open: bool,
    pub protocol_version: String,
    pub compatible: bool,
    pub last_seen_at: String,
}

#[derive(Clone)]
pub struct MdnsService {
    enabled: bool,
    daemon: Arc<Mutex<Option<ServiceDaemon>>>,
    registered_fullname: Arc<Mutex<Option<String>>>,
    nearby: Arc<Mutex<BTreeMap<String, NearbyDevice>>>,
    local_peer_short: String,
}

impl MdnsService {
    pub fn new(enabled: bool, local_peer_short: String) -> Self {
        Self {
            enabled,
            daemon: Arc::new(Mutex::new(None)),
            registered_fullname: Arc::new(Mutex::new(None)),
            nearby: Arc::new(Mutex::new(BTreeMap::new())),
            local_peer_short,
        }
    }

    fn ensure_daemon(&self) -> Result<ServiceDaemon> {
        let mut guard = self
            .daemon
            .lock()
            .map_err(|_| CoreError::Runtime("mDNS mutex poisoned".to_string()))?;
        if let Some(ref d) = *guard {
            return Ok(d.clone());
        }
        let d = ServiceDaemon::new()
            .map_err(|e| CoreError::Runtime(format!("mDNS daemon init failed: {e}")))?;
        *guard = Some(d.clone());
        Ok(d)
    }

    pub fn register(&self, device_name: &str, os: &str, port: u16, pairing_open: bool) -> Result<()> {
        if !self.enabled || port == 0 {
            return Ok(());
        }
        let daemon = self.ensure_daemon()?;
        self.unregister();

        let instance_name = format!("prism-{}", self.local_peer_short);
        let host_name = format!("prism-{}.local.", self.local_peer_short);
        let props = build_mdns_txt_properties(&self.local_peer_short, device_name, os, pairing_open);
        let info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            "",
            port,
            props,
        )
        .map_err(|e| CoreError::Runtime(format!("mDNS ServiceInfo failed: {e}")))?
        .enable_addr_auto();

        let fullname = info.get_fullname().to_string();
        daemon
            .register(info)
            .map_err(|e| CoreError::Runtime(format!("mDNS register failed: {e}")))?;
        if let Ok(mut reg) = self.registered_fullname.lock() {
            *reg = Some(fullname);
        }
        Ok(())
    }

    pub fn unregister(&self) {
        if !self.enabled {
            return;
        }
        let fullname = self
            .registered_fullname
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let (Some(fn_str), Ok(guard)) = (fullname, self.daemon.lock()) {
            if let Some(ref d) = *guard {
                let _ = d.unregister(&fn_str);
            }
        }
    }

    pub fn list_nearby(&self) -> Vec<NearbyDevice> {
        self.nearby
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn scan_once(&self, duration: Duration) -> Result<Vec<NearbyDevice>> {
        if !self.enabled {
            return Ok(self.list_nearby());
        }
        let daemon = self.ensure_daemon()?;
        let rx = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| CoreError::Runtime(format!("mDNS browse failed: {e}")))?;
        let deadline = std::time::Instant::now() + duration;
        let local_short = self.local_peer_short.clone();

        while std::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let wait = remaining.min(Duration::from_millis(250));
            match rx.recv_timeout(wait) {
                Ok(ServiceEvent::ServiceResolved(info)) => {
                    let props = info.get_properties();
                    let id = props
                        .get_property_val_str("id")
                        .unwrap_or("")
                        .to_string();
                    if id.is_empty() || id == local_short {
                        continue;
                    }
                    let ip_opt = info
                        .get_addresses_v4()
                        .into_iter()
                        .next()
                        .map(|ip| ip.to_string())
                        .or_else(|| {
                            info.get_addresses()
                                .into_iter()
                                .next()
                                .map(|ip| ip.to_string())
                        });
                    let Some(ip) = ip_opt else { continue };
                    let endpoint = if ip.contains(':') {
                        format!("[{ip}]:{}", info.get_port())
                    } else {
                        format!("{ip}:{}", info.get_port())
                    };
                    let ver = props
                        .get_property_val_str("v")
                        .unwrap_or("1")
                        .to_string();
                    let dev = NearbyDevice {
                        peer_id_short: id.clone(),
                        device_name: props
                            .get_property_val_str("name")
                            .unwrap_or("PrismAI Device")
                            .to_string(),
                        os: props
                            .get_property_val_str("os")
                            .unwrap_or("other")
                            .to_string(),
                        endpoint,
                        pairing_open: props.get_property_val_str("pair") == Some("1"),
                        compatible: ver == MDNS_PROTO_VERSION,
                        protocol_version: ver,
                        last_seen_at: chrono::Utc::now().to_rfc3339(),
                    };
                    if let Ok(mut map) = self.nearby.lock() {
                        map.insert(id, dev);
                    }
                }
                Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                    if let Ok(mut map) = self.nearby.lock() {
                        map.retain(|id, _| !fullname.contains(id));
                    }
                }
                Ok(_) => {}
                Err(_) => continue,
            }
        }
        let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
        Ok(self.list_nearby())
    }

    pub fn shutdown(&self) {
        self.unregister();
        if let Ok(mut guard) = self.daemon.lock() {
            if let Some(d) = guard.take() {
                let _ = d.shutdown();
            }
        }
    }
}
