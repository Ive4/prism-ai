// SPDX-License-Identifier: MIT

use prism_ai_core::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkFingerprint {
    pub gateway_mac: String,
    pub gateway_ip: String,
    pub subnet_cidr: String,
    pub interface_kind: String,
    pub fingerprint_hash: String,
}

impl NetworkFingerprint {
    pub fn build(
        gateway_mac: String,
        gateway_ip: String,
        subnet_cidr: String,
        interface_kind: String,
    ) -> Self {
        let canonical = format!(
            "{}|{}|{}|{}",
            gateway_mac.to_ascii_lowercase(),
            gateway_ip,
            subnet_cidr,
            interface_kind.to_ascii_lowercase()
        );
        let hash = blake3::hash(canonical.as_bytes()).to_hex().to_string();
        Self {
            gateway_mac: gateway_mac.to_ascii_lowercase(),
            gateway_ip,
            subnet_cidr,
            interface_kind,
            fingerprint_hash: hash,
        }
    }

    pub fn is_valid_non_zero_mac(&self) -> bool {
        normalize_mac_addr(&self.gateway_mac).is_some()
    }

    pub fn is_vpn_interface(&self) -> bool {
        if self
            .gateway_ip
            .parse::<IpAddr>()
            .ok()
            .is_some_and(is_proxy_fake_ip)
            || is_proxy_fake_cidr(&self.subnet_cidr)
        {
            return false;
        }
        let k = self.interface_kind.to_ascii_lowercase();
        k.contains("tun")
            || k.contains("vpn")
            || k.contains("wireguard")
            || k.contains("tailscale")
            || k.contains("ppp")
    }
}

/// Normalize MAC addresses (including macOS `arp -n` single-digit hex octets like `10:24:7:c5:57:97`)
/// to canonical zero-padded lowercase `xx:xx:xx:xx:xx:xx`. Rejects all-zero and `(incomplete)`.
pub fn normalize_mac_addr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("(incomplete)") {
        return None;
    }
    let sep = if trimmed.contains(':') && !trimmed.contains('-') {
        ':'
    } else if trimmed.contains('-') && !trimmed.contains(':') {
        '-'
    } else {
        return None;
    };
    let mut octets = [0u8; 6];
    let mut count = 0usize;
    for part in trimmed.split(sep) {
        if count >= 6 || part.is_empty() || part.len() > 2 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        octets[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count != 6 || octets == [0u8; 6] {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

/// RFC 2544 benchmarking / Fake-IP range (`198.18.0.0/15`) used by local proxy TUNs (Clash/Surge/Sing-box).
pub fn is_proxy_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

pub fn is_proxy_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_proxy_fake_ip_v4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(is_proxy_fake_ip_v4),
    }
}

pub fn is_proxy_fake_cidr(cidr: &str) -> bool {
    let prefix = cidr.split('/').next().unwrap_or(cidr).trim();
    prefix.parse::<IpAddr>().ok().is_some_and(is_proxy_fake_ip)
}

/// Parse `/sbin/route -n get default` (or `-ifscope <if>`) output into `(gateway_ip, interface_name)`.
/// Rejects `link#...` non-IP gateways and `198.18.0.0/15` proxy Fake-IP TUN gateways.
pub fn parse_macos_route_output(output: &str) -> Option<(String, String)> {
    let mut gateway: Option<String> = None;
    let mut interface: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            let val = rest.trim();
            if let Ok(ip) = val.parse::<IpAddr>() {
                if !is_proxy_fake_ip(ip) {
                    gateway = Some(ip.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("interface:") {
            let val = rest.trim();
            if !val.is_empty() {
                interface = Some(val.to_string());
            }
        }
    }
    Some((gateway?, interface?))
}

/// Parse `/usr/sbin/arp -n <gateway>` output and return a normalized non-zero MAC address.
pub fn parse_macos_arp_output(output: &str, expected_ip: &str) -> Option<String> {
    let needle = format!("({})", expected_ip.trim());
    for line in output.lines() {
        if !expected_ip.trim().is_empty() && !line.contains(&needle) {
            continue;
        }
        let Some(idx) = line.find(" at ") else {
            continue;
        };
        let after = line[idx + 4..].trim();
        let token = after.split_whitespace().next()?;
        if let Some(mac) = normalize_mac_addr(token) {
            return Some(mac);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosScutilIpv4 {
    pub interface_name: String,
    pub router_ip: String,
    pub gateway_mac: String,
    pub subnet_cidr: Option<String>,
}

/// Parse `PrimaryService : <uuid>` from `scutil` `show State:/Network/Global/IPv4`.
pub fn parse_macos_scutil_global_ipv4(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("PrimaryService") {
            let val = rest.trim_start().strip_prefix(':')?.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Parse `subKey [N] = State:/Network/Service/<uuid>/IPv4` lines from `scutil` `list`.
pub fn parse_macos_scutil_service_keys(output: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for line in output.lines() {
        if let Some(idx) = line.find('=') {
            let key = line[idx + 1..].trim();
            if key.starts_with("State:/Network/Service/") && key.ends_with("/IPv4") {
                keys.push(key.to_string());
            }
        }
    }
    keys
}

/// Parse `scutil` `show State:/Network/Service/<uuid>/IPv4` dictionary output.
/// Strictly reads IPv4 fields only; never accesses Wi-Fi SSID / AirPort / location APIs.
pub fn parse_macos_scutil_ipv4_output(output: &str) -> Option<MacosScutilIpv4> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ArraySection {
        None,
        Addresses,
        SubnetMasks,
        Other,
    }

    let mut interface_name: Option<String> = None;
    let mut confirmed_interface: Option<String> = None;
    let mut router_ip: Option<String> = None;
    let mut arp_ip: Option<String> = None;
    let mut arp_mac: Option<String> = None;
    let mut sig_mac: Option<String> = None;
    let mut first_addr: Option<Ipv4Addr> = None;
    let mut first_mask: Option<Ipv4Addr> = None;

    let mut section = ArraySection::None;
    let mut section_depth: usize = 0;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if section != ArraySection::None {
            if line.ends_with('{') {
                section_depth += 1;
            }
            if line == "}" {
                if section_depth <= 1 {
                    section = ArraySection::None;
                    section_depth = 0;
                } else {
                    section_depth -= 1;
                }
                continue;
            }
            if section_depth == 1 {
                if let Some(rest) = line.strip_prefix("0 :") {
                    let val = rest.trim();
                    match section {
                        ArraySection::Addresses if first_addr.is_none() => {
                            first_addr = val.parse::<Ipv4Addr>().ok();
                        }
                        ArraySection::SubnetMasks if first_mask.is_none() => {
                            first_mask = val.parse::<Ipv4Addr>().ok();
                        }
                        _ => {}
                    }
                }
            }
            continue;
        }

        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();

        if val.ends_with('{') {
            section = match key {
                "Addresses" => ArraySection::Addresses,
                "SubnetMasks" => ArraySection::SubnetMasks,
                _ => ArraySection::Other,
            };
            section_depth = 1;
            continue;
        }

        match key {
            "InterfaceName" if !val.is_empty() => interface_name = Some(val.to_string()),
            "ConfirmedInterfaceName" if !val.is_empty() => {
                confirmed_interface = Some(val.to_string())
            }
            "Router" if !val.is_empty() => router_ip = Some(val.to_string()),
            "ARPResolvedIPAddress" if !val.is_empty() => arp_ip = Some(val.to_string()),
            "ARPResolvedHardwareAddress" => {
                if let Some(mac) = normalize_mac_addr(val) {
                    arp_mac = Some(mac);
                }
            }
            "NetworkSignature" => {
                for part in val.split(';') {
                    if let Some(raw_mac) = part.trim().strip_prefix("IPv4.RouterHardwareAddress=") {
                        if let Some(mac) = normalize_mac_addr(raw_mac) {
                            sig_mac = Some(mac);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let iface = interface_name.or(confirmed_interface)?;
    let router_raw = router_ip.or(arp_ip)?;
    let router_addr = router_raw.parse::<IpAddr>().ok()?;
    if is_proxy_fake_ip(router_addr) {
        return None;
    }
    let gateway_mac = arp_mac.or(sig_mac)?;

    let subnet_cidr = match (first_addr, first_mask) {
        (Some(addr), Some(mask)) if !is_proxy_fake_ip_v4(addr) && !addr.is_link_local() => {
            let addr_u32 = u32::from(addr);
            let mask_u32 = u32::from(mask);
            let network = Ipv4Addr::from(addr_u32 & mask_u32);
            let prefix = mask_u32.count_ones();
            Some(format!("{network}/{prefix}"))
        }
        _ => None,
    };

    Some(MacosScutilIpv4 {
        interface_name: iface,
        router_ip: router_addr.to_string(),
        gateway_mac,
        subnet_cidr,
    })
}

fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_virtual_ifname(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["bridge", "utun", "awdl", "llw", "anpi", "vmenet", "lo", "ap"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Pure selector for the best local LAN IPv4 address for pairing invites (`ep=<ip>:<port>`).
/// Candidates are `(if_name, ip, subnet_cidr, is_vpn)`.
pub fn select_best_lan_ipv4(
    candidates: &[(&str, Ipv4Addr, String, bool)],
    preferred_cidr: Option<&str>,
    allow_vpn: bool,
) -> Option<Ipv4Addr> {
    let eligible: Vec<&(&str, Ipv4Addr, String, bool)> = candidates
        .iter()
        .filter(|(_, ip, _, is_vpn)| {
            if ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || is_proxy_fake_ip_v4(*ip)
            {
                return false;
            }
            if *is_vpn && !allow_vpn {
                return false;
            }
            ip.is_private() || (allow_vpn && is_cgnat_v4(*ip))
        })
        .collect();

    if let Some(pref) = preferred_cidr {
        if let Some((_, ip, _, _)) = eligible
            .iter()
            .copied()
            .find(|(_, _, cidr, _)| cidr == pref)
        {
            return Some(*ip);
        }
    }

    if let Some((_, ip, _, _)) = eligible
        .iter()
        .copied()
        .find(|(name, ip, _, is_vpn)| !is_vpn && name.starts_with("en") && ip.is_private())
    {
        return Some(*ip);
    }

    if let Some((_, ip, _, _)) = eligible
        .iter()
        .copied()
        .find(|(name, ip, _, is_vpn)| !is_vpn && !is_virtual_ifname(name) && ip.is_private())
    {
        return Some(*ip);
    }

    if allow_vpn {
        if let Some((_, ip, _, _)) = eligible.iter().copied().find(|(_, _, _, is_vpn)| *is_vpn) {
            return Some(*ip);
        }
    }

    if let Some((_, ip, _, _)) = eligible
        .iter()
        .copied()
        .find(|(name, ip, _, _)| !name.to_ascii_lowercase().starts_with("bridge") && ip.is_private())
    {
        return Some(*ip);
    }

    eligible
        .iter()
        .copied()
        .find(|(_, ip, _, _)| ip.is_private())
        .map(|(_, ip, _, _)| *ip)
}

/// Detect the local machine's best physical private LAN (or authorized VPN) IPv4 address.
pub fn detect_local_lan_ipv4(preferred_cidr: Option<&str>, allow_vpn: bool) -> Option<Ipv4Addr> {
    let interfaces = netdev::get_interfaces();
    let mut rows: Vec<(String, Ipv4Addr, String, bool)> = Vec::new();
    for iface in interfaces {
        let kind = format!("{:?}", iface.if_type).to_ascii_lowercase();
        let is_vpn = kind.contains("tun")
            || kind.contains("vpn")
            || kind.contains("wireguard")
            || kind.contains("tailscale")
            || kind.contains("ppp");
        for net in &iface.ipv4 {
            rows.push((
                iface.name.clone(),
                net.addr(),
                format!("{}/{}", net.network(), net.prefix_len()),
                is_vpn,
            ));
        }
    }
    let borrowed: Vec<(&str, Ipv4Addr, String, bool)> = rows
        .iter()
        .map(|(n, ip, cidr, vpn)| (n.as_str(), *ip, cidr.clone(), *vpn))
        .collect();
    select_best_lan_ipv4(&borrowed, preferred_cidr, allow_vpn)
}

fn poke_gateway_arp(ip_str: &str) {
    if let Ok(ip) = ip_str.parse::<IpAddr>() {
        let bind_addr = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        if let Ok(sock) = UdpSocket::bind(bind_addr) {
            let _ = sock.set_nonblocking(true);
            let _ = sock.send_to(&[0u8], (ip, 9));
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

fn iface_uses_proxy_fake_ip(iface: &netdev::Interface, gw_ip: Option<&str>) -> bool {
    if gw_ip
        .and_then(|s| s.parse::<IpAddr>().ok())
        .is_some_and(is_proxy_fake_ip)
    {
        return true;
    }
    iface
        .ipv4
        .iter()
        .any(|n| is_proxy_fake_ip_v4(n.addr()) || is_proxy_fake_ip_v4(n.network()))
}

pub trait NetworkProbe: Send + Sync {
    /// Returns `None` on Fail-Closed states (no default gateway, cold zero ARP MAC, probe error).
    /// Zero location permission required: NEVER calls Wi-Fi SSID APIs.
    fn current_fingerprint(&self) -> Option<NetworkFingerprint>;
}

#[derive(Default)]
pub struct SystemNetworkProbe;

impl SystemNetworkProbe {
    pub fn new() -> Self {
        Self
    }

    fn read_once() -> Option<(netdev::Interface, Option<String>, Option<String>)> {
        let iface = netdev::get_default_interface().ok()?;
        let gw = iface.gateway.clone()?;
        let gw_ip = gw
            .ipv4
            .first()
            .map(ToString::to_string)
            .or_else(|| gw.ipv6.first().map(ToString::to_string));
        let gw_mac = Some(gw.mac_addr.to_string());
        Some((iface, gw_ip, gw_mac))
    }

    fn netdev_fingerprint() -> Option<NetworkFingerprint> {
        let (mut iface, mut gw_ip_opt, mut gw_mac_opt) = Self::read_once()?;
        if iface_uses_proxy_fake_ip(&iface, gw_ip_opt.as_deref()) {
            return None;
        }

        // Cold ARP cache mitigation: gently poke gateway UDP port 9 once and retry briefly.
        let mut normalized_mac = gw_mac_opt.as_deref().and_then(normalize_mac_addr);
        if normalized_mac.is_none() {
            if let Some(ip_str) = gw_ip_opt.as_deref() {
                poke_gateway_arp(ip_str);
                if let Some((i2, g2, m2)) = Self::read_once() {
                    if iface_uses_proxy_fake_ip(&i2, g2.as_deref()) {
                        return None;
                    }
                    iface = i2;
                    gw_ip_opt = g2;
                    gw_mac_opt = m2;
                    normalized_mac = gw_mac_opt.as_deref().and_then(normalize_mac_addr);
                }
            }
        }

        let gw_ip = gw_ip_opt?;
        let gw_mac = normalized_mac.unwrap_or_else(|| "00:00:00:00:00:00".to_string());
        let subnet_cidr = iface
            .ipv4
            .iter()
            .find(|n| !is_proxy_fake_ip_v4(n.addr()) && !n.addr().is_link_local())
            .map(|n| format!("{}/{}", n.network(), n.prefix_len()))
            .or_else(|| {
                iface
                    .ipv6
                    .first()
                    .map(|n| format!("{}/{}", n.network(), n.prefix_len()))
            })
            .unwrap_or_else(|| "unknown/0".to_string());
        let kind = format!("{:?}", iface.if_type);
        let fp = NetworkFingerprint::build(gw_mac, gw_ip, subnet_cidr, kind);
        // Fail-Closed: if ARP MAC is still all-zero, treat as untrusted until resolved.
        if !fp.is_valid_non_zero_mac() && !fp.is_vpn_interface() {
            return None;
        }
        Some(fp)
    }

    #[cfg(target_os = "macos")]
    fn run_scutil(command: &str) -> Option<String> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut child = Command::new("/usr/sbin/scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(command.as_bytes());
        }
        let output = child.wait_with_output().ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    #[cfg(target_os = "macos")]
    fn macos_scutil_fallback() -> Option<NetworkFingerprint> {
        let global = Self::run_scutil("show State:/Network/Global/IPv4\n");
        let primary_info = global
            .as_deref()
            .and_then(parse_macos_scutil_global_ipv4)
            .and_then(|uuid| {
                let text = Self::run_scutil(&format!("show State:/Network/Service/{uuid}/IPv4\n"))?;
                parse_macos_scutil_ipv4_output(&text)
            })
            .filter(|info| !is_virtual_ifname(&info.interface_name));

        let info = primary_info.or_else(|| {
            let list_out = Self::run_scutil("list State:/Network/Service/.*/IPv4\n")?;
            let keys = parse_macos_scutil_service_keys(&list_out);
            let mut candidates: Vec<MacosScutilIpv4> = Vec::new();
            for key in keys {
                if let Some(text) = Self::run_scutil(&format!("show {key}\n")) {
                    if let Some(parsed) = parse_macos_scutil_ipv4_output(&text) {
                        if !is_virtual_ifname(&parsed.interface_name) {
                            candidates.push(parsed);
                        }
                    }
                }
            }
            candidates
                .iter()
                .find(|c| c.interface_name.starts_with("en"))
                .cloned()
                .or_else(|| candidates.into_iter().next())
        })?;

        let interfaces = netdev::get_interfaces();
        let matched = interfaces
            .iter()
            .find(|iface| iface.name == info.interface_name);
        let subnet_cidr = info
            .subnet_cidr
            .or_else(|| {
                matched.and_then(|iface| {
                    iface
                        .ipv4
                        .iter()
                        .find(|n| !is_proxy_fake_ip_v4(n.addr()) && !n.addr().is_link_local())
                        .map(|n| format!("{}/{}", n.network(), n.prefix_len()))
                })
            })
            .unwrap_or_else(|| "unknown/0".to_string());
        let kind = matched
            .map(|iface| format!("{:?}", iface.if_type))
            .unwrap_or_else(|| "Ethernet".to_string());
        let fp = NetworkFingerprint::build(info.gateway_mac, info.router_ip, subnet_cidr, kind);
        if !fp.is_valid_non_zero_mac() && !fp.is_vpn_interface() {
            return None;
        }
        Some(fp)
    }

    #[cfg(target_os = "macos")]
    fn macos_route_arp_fallback() -> Option<NetworkFingerprint> {
        use std::process::Command;

        let route_default = Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_macos_route_output(&String::from_utf8_lossy(&o.stdout)));

        let interfaces = netdev::get_interfaces();
        let (gw_ip, ifname) = route_default.or_else(|| {
            for iface in &interfaces {
                if is_virtual_ifname(&iface.name) {
                    continue;
                }
                let has_lan_ip = iface
                    .ipv4
                    .iter()
                    .any(|n| n.addr().is_private() && !is_proxy_fake_ip_v4(n.addr()));
                if !has_lan_ip {
                    continue;
                }
                let scoped = Command::new("/sbin/route")
                    .args(["-n", "get", "-ifscope", &iface.name, "default"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| parse_macos_route_output(&String::from_utf8_lossy(&o.stdout)));
                if let Some(hit) = scoped {
                    return Some(hit);
                }
            }
            None
        })?;

        let read_arp = |ip: &str| -> Option<String> {
            let out = Command::new("/usr/sbin/arp").args(["-n", ip]).output().ok()?;
            parse_macos_arp_output(&String::from_utf8_lossy(&out.stdout), ip)
        };

        let gw_mac = match read_arp(&gw_ip) {
            Some(mac) => mac,
            None => {
                poke_gateway_arp(&gw_ip);
                read_arp(&gw_ip)?
            }
        };

        let matched = interfaces.iter().find(|iface| iface.name == ifname);
        let subnet_cidr = matched
            .and_then(|iface| {
                iface
                    .ipv4
                    .iter()
                    .find(|n| !is_proxy_fake_ip_v4(n.addr()) && !n.addr().is_link_local())
                    .map(|n| format!("{}/{}", n.network(), n.prefix_len()))
            })
            .or_else(|| {
                matched.and_then(|iface| {
                    iface
                        .ipv6
                        .first()
                        .map(|n| format!("{}/{}", n.network(), n.prefix_len()))
                })
            })
            .unwrap_or_else(|| "unknown/0".to_string());
        let kind = matched
            .map(|iface| format!("{:?}", iface.if_type))
            .unwrap_or_else(|| "Ethernet".to_string());
        let fp = NetworkFingerprint::build(gw_mac, gw_ip, subnet_cidr, kind);
        if !fp.is_valid_non_zero_mac() && !fp.is_vpn_interface() {
            return None;
        }
        Some(fp)
    }

    #[cfg(target_os = "windows")]
    fn windows_route_arp_fallback() -> Option<NetworkFingerprint> {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let route_out = Command::new("route")
            .args(["print", "0.0.0.0"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !route_out.status.success() {
            return None;
        }
        let (gw_ip, iface_ip) = parse_windows_route_output(&String::from_utf8_lossy(&route_out.stdout))?;

        let read_arp = |ip: &str| -> Option<String> {
            let out = Command::new("arp")
                .args(["-a", ip])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .ok()?;
            parse_windows_arp_output(&String::from_utf8_lossy(&out.stdout), ip)
        };

        let gw_mac = match read_arp(&gw_ip) {
            Some(mac) => mac,
            None => {
                poke_gateway_arp(&gw_ip);
                read_arp(&gw_ip)?
            }
        };

        let parsed_iface_ip = iface_ip.parse::<IpAddr>().ok();
        let interfaces = netdev::get_interfaces();
        let matched = interfaces.iter().find(|iface| {
            parsed_iface_ip.is_some_and(|ip| match ip {
                IpAddr::V4(v4) => iface.ipv4.iter().any(|n| n.addr() == v4),
                IpAddr::V6(v6) => iface.ipv6.iter().any(|n| n.addr() == v6),
            })
        });
        let subnet_cidr = matched
            .and_then(|iface| {
                iface
                    .ipv4
                    .iter()
                    .find(|n| !is_proxy_fake_ip_v4(n.addr()) && !n.addr().is_link_local())
                    .map(|n| format!("{}/{}", n.network(), n.prefix_len()))
            })
            .unwrap_or_else(|| "unknown/0".to_string());
        let kind = matched
            .map(|iface| format!("{:?}", iface.if_type))
            .unwrap_or_else(|| "Ethernet".to_string());
        let fp = NetworkFingerprint::build(gw_mac, gw_ip, subnet_cidr, kind);
        if !fp.is_valid_non_zero_mac() && !fp.is_vpn_interface() {
            return None;
        }
        Some(fp)
    }
}

/// Parse Windows `route print 0.0.0.0` output into `(gateway_ip, interface_ip)`.
/// Ignores `On-link` / localized entries and proxy Fake-IP gateways, choosing the lowest metric.
pub fn parse_windows_route_output(output: &str) -> Option<(String, String)> {
    let mut best: Option<(u32, String, String)> = None;
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        if cols[0] != "0.0.0.0" || cols[1] != "0.0.0.0" {
            continue;
        }
        let gw_str = cols[2];
        let iface_str = cols[3];
        if gw_str.eq_ignore_ascii_case("on-link") || gw_str.contains("链路") {
            continue;
        }
        let Ok(gw_addr) = gw_str.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(iface_addr) = iface_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if gw_addr.is_unspecified()
            || is_proxy_fake_ip_v4(gw_addr)
            || is_proxy_fake_ip_v4(iface_addr)
        {
            continue;
        }
        let metric = cols[4].parse::<u32>().unwrap_or(u32::MAX);
        match &best {
            None => best = Some((metric, gw_str.to_string(), iface_str.to_string())),
            Some((cur_m, _, _)) if metric < *cur_m => {
                best = Some((metric, gw_str.to_string(), iface_str.to_string()));
            }
            _ => {}
        }
    }
    best.map(|(_, gw, iface)| (gw, iface))
}

/// Parse Windows `arp -a <ip>` output and return normalized colon-separated lowercase MAC.
pub fn parse_windows_arp_output(output: &str, expected_ip: &str) -> Option<String> {
    let expected = expected_ip.trim();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        if cols[0] != expected {
            continue;
        }
        let raw_mac = cols[1].replace('-', ":");
        if let Some(mac) = normalize_mac_addr(&raw_mac) {
            if mac != "ff:ff:ff:ff:ff:ff" && mac != "00:00:00:00:00:00" {
                return Some(mac);
            }
        }
    }
    None
}

impl NetworkProbe for SystemNetworkProbe {
    fn current_fingerprint(&self) -> Option<NetworkFingerprint> {
        if let Some(fp) = Self::netdev_fingerprint() {
            return Some(fp);
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(fp) = Self::macos_scutil_fallback() {
                return Some(fp);
            }
            return Self::macos_route_arp_fallback();
        }
        #[cfg(target_os = "windows")]
        {
            return Self::windows_route_arp_fallback();
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            None
        }
    }
}

#[derive(Clone)]
pub struct MockNetworkProbe {
    inner: Arc<Mutex<Option<NetworkFingerprint>>>,
}

impl MockNetworkProbe {
    pub fn new(initial: Option<NetworkFingerprint>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(initial)),
        }
    }

    pub fn set(&self, next: Option<NetworkFingerprint>) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = next;
        }
    }
}

impl NetworkProbe for MockNetworkProbe {
    fn current_fingerprint(&self) -> Option<NetworkFingerprint> {
        let fp = self.inner.lock().ok()?.clone()?;
        if !fp.is_valid_non_zero_mac() && !fp.is_vpn_interface() {
            return None;
        }
        Some(fp)
    }
}

/// Strictly validate manual `IP:Port` endpoints.
/// Allows ONLY RFC1918, link-local, CGNAT `100.64.0.0/10`, and IPv6 ULA `fc00::/7`.
/// Loopback is allowed ONLY when `allow_loopback == true` (explicit local integration test flag).
/// Public IPs are ALWAYS rejected with `400 ERR_PUBLIC_IP_FORBIDDEN`.
pub fn validate_manual_endpoint(raw: &str, allow_loopback: bool) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    let addr: SocketAddr = trimmed.parse().map_err(|_| {
        CoreError::InvalidInput(format!(
            "Invalid endpoint '{trimmed}': expected IP:Port (e.g. 192.168.1.42:9443)"
        ))
    })?;
    if addr.port() == 0 {
        return Err(CoreError::InvalidInput("Endpoint port must be > 0".to_string()));
    }
    if !is_allowed_lan_ip(addr.ip(), allow_loopback) {
        return Err(CoreError::PublicIpForbidden(format!(
            "Address {} is not a private LAN / VPN tunnel address",
            addr.ip()
        )));
    }
    Ok(addr)
}

pub fn is_allowed_lan_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                is_allowed_ipv4(mapped, allow_loopback)
            } else {
                is_allowed_ipv6(v6, allow_loopback)
            }
        }
    }
}

fn is_allowed_ipv4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return allow_loopback;
    }
    if ip.is_private() || ip.is_link_local() {
        return true;
    }
    // CGNAT 100.64.0.0/10 (Tailscale / private mesh VPN tunnels)
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_allowed_ipv6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return allow_loopback;
    }
    let seg0 = ip.segments()[0];
    // IPv6 ULA fc00::/7 or link-local fe80::/10
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_mac_addr_pads_and_rejects_invalid() {
        assert_eq!(
            normalize_mac_addr("10:24:7:c5:57:97").as_deref(),
            Some("10:24:07:c5:57:97")
        );
        assert_eq!(
            normalize_mac_addr("AA-0B-C-DD-EE-FF").as_deref(),
            Some("aa:0b:0c:dd:ee:ff")
        );
        assert_eq!(normalize_mac_addr("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac_addr("0:0:0:0:0:0"), None);
        assert_eq!(normalize_mac_addr("(incomplete)"), None);
        assert_eq!(normalize_mac_addr(""), None);
        assert_eq!(normalize_mac_addr("10:24:zz:c5:57:97"), None);
        assert_eq!(normalize_mac_addr("10:24:07:c5:57"), None);
    }

    #[test]
    fn parse_macos_route_output_skips_fake_ip_tun() {
        let physical = r#"
   route to: default
destination: default
       mask: default
    gateway: 192.168.11.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
"#;
        assert_eq!(
            parse_macos_route_output(physical),
            Some(("192.168.11.1".to_string(), "en0".to_string()))
        );

        let fake_tun = r#"
   route to: default
    gateway: 198.18.0.1
  interface: utun5
"#;
        assert_eq!(parse_macos_route_output(fake_tun), None);

        let link_gw = r#"
   route to: default
    gateway: link#11
  interface: utun4
"#;
        assert_eq!(parse_macos_route_output(link_gw), None);
    }

    #[test]
    fn parse_macos_arp_output_normalizes_single_digit_octet() {
        let arp_ok = "? (192.168.11.1) at 10:24:7:c5:57:97 on en0 ifscope [ethernet]\n";
        assert_eq!(
            parse_macos_arp_output(arp_ok, "192.168.11.1").as_deref(),
            Some("10:24:07:c5:57:97")
        );
        assert_eq!(parse_macos_arp_output(arp_ok, "192.168.11.2"), None);
        assert_eq!(
            parse_macos_arp_output("? (192.168.11.1) at (incomplete) on en0 ifscope [ethernet]", "192.168.11.1"),
            None
        );
        assert_eq!(
            parse_macos_arp_output("192.168.11.1 (192.168.11.1) -- no entry", "192.168.11.1"),
            None
        );
    }

    #[test]
    fn proxy_fake_ip_never_treated_as_trusted_vpn() {
        assert!(is_proxy_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_proxy_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_proxy_fake_ip_v4(Ipv4Addr::new(198, 20, 0, 1)));

        let fake_fp = NetworkFingerprint::build(
            "00:00:00:00:00:00".to_string(),
            "198.18.0.1".to_string(),
            "198.18.0.0/15".to_string(),
            "Tun".to_string(),
        );
        assert!(!fake_fp.is_vpn_interface());

        let vpn_fp = NetworkFingerprint::build(
            "00:00:00:00:00:00".to_string(),
            "100.64.0.1".to_string(),
            "100.64.0.0/10".to_string(),
            "Tun".to_string(),
        );
        assert!(vpn_fp.is_vpn_interface());
    }

    #[test]
    fn select_best_lan_ipv4_prefers_physical_and_excludes_fake_ip() {
        let candidates = vec![
            ("lo0", Ipv4Addr::new(127, 0, 0, 1), "127.0.0.0/8".to_string(), false),
            ("utun5", Ipv4Addr::new(198, 18, 0, 1), "198.18.0.0/15".to_string(), true),
            ("en5", Ipv4Addr::new(169, 254, 1, 2), "169.254.0.0/16".to_string(), false),
            ("bridge100", Ipv4Addr::new(192, 168, 64, 1), "192.168.64.0/24".to_string(), false),
            ("utun8", Ipv4Addr::new(100, 64, 1, 9), "100.64.0.0/10".to_string(), true),
            ("en0", Ipv4Addr::new(192, 168, 11, 31), "192.168.11.0/24".to_string(), false),
        ];
        assert_eq!(
            select_best_lan_ipv4(&candidates, Some("192.168.11.0/24"), false),
            Some(Ipv4Addr::new(192, 168, 11, 31))
        );
        assert_eq!(
            select_best_lan_ipv4(&candidates, None, false),
            Some(Ipv4Addr::new(192, 168, 11, 31))
        );
        let vpn_only = vec![
            ("utun5", Ipv4Addr::new(198, 18, 0, 1), "198.18.0.0/15".to_string(), true),
            ("utun8", Ipv4Addr::new(100, 64, 1, 9), "100.64.0.0/10".to_string(), true),
        ];
        assert_eq!(select_best_lan_ipv4(&vpn_only, None, false), None);
        assert_eq!(
            select_best_lan_ipv4(&vpn_only, None, true),
            Some(Ipv4Addr::new(100, 64, 1, 9))
        );
    }

    #[test]
    fn parse_macos_scutil_parsers_extract_physical_gateway_and_ignore_nested_or_fake_ip() {
        let global = r#"
<dictionary> {
  PrimaryInterface : en0
  PrimaryService : CE27AF14-91FB-4676-BF27-37D1D921F746
  Router : 192.168.11.1
}
"#;
        assert_eq!(
            parse_macos_scutil_global_ipv4(global).as_deref(),
            Some("CE27AF14-91FB-4676-BF27-37D1D921F746")
        );

        let list_out = r#"
  subKey [0] = State:/Network/Service/19974FC2-FBCB-4D1C-A1A5-1F70F0B7CCC5
  subKey [1] = State:/Network/Service/CE27AF14-91FB-4676-BF27-37D1D921F746/IPv4
"#;
        assert_eq!(
            parse_macos_scutil_service_keys(list_out),
            vec!["State:/Network/Service/CE27AF14-91FB-4676-BF27-37D1D921F746/IPv4".to_string()]
        );

        let svc = r#"
<dictionary> {
  ARPResolvedHardwareAddress : 10:24:07:c5:57:97
  ARPResolvedIPAddress : 192.168.11.1
  AdditionalRoutes : <array> {
    0 : <dictionary> {
      DestinationAddress : 192.168.11.31
      SubnetMask : 255.255.255.255
    }
    1 : <dictionary> {
      DestinationAddress : 169.254.0.0
      SubnetMask : 255.255.0.0
    }
  }
  Addresses : <array> {
    0 : 192.168.11.31
  }
  ConfirmedInterfaceName : en0
  InterfaceName : en0
  NetworkSignature : IPv4.Router=192.168.11.1;IPv4.RouterHardwareAddress=10:24:07:c5:57:97
  Router : 192.168.11.1
  SubnetMasks : <array> {
    0 : 255.255.255.0
  }
}
"#;
        assert_eq!(
            parse_macos_scutil_ipv4_output(svc),
            Some(MacosScutilIpv4 {
                interface_name: "en0".to_string(),
                router_ip: "192.168.11.1".to_string(),
                gateway_mac: "10:24:07:c5:57:97".to_string(),
                subnet_cidr: Some("192.168.11.0/24".to_string()),
            })
        );

        let sig_only = r#"
<dictionary> {
  Addresses : <array> {
    0 : 10.0.0.12
  }
  InterfaceName : en1
  NetworkSignature : IPv4.Router=10.0.0.1;IPv4.RouterHardwareAddress=aa:b:cc:dd:ee:f
  Router : 10.0.0.1
  SubnetMasks : <array> {
    0 : 255.255.0.0
  }
}
"#;
        assert_eq!(
            parse_macos_scutil_ipv4_output(sig_only),
            Some(MacosScutilIpv4 {
                interface_name: "en1".to_string(),
                router_ip: "10.0.0.1".to_string(),
                gateway_mac: "aa:0b:cc:dd:ee:0f".to_string(),
                subnet_cidr: Some("10.0.0.0/16".to_string()),
            })
        );

        let fake_tun = r#"
<dictionary> {
  ARPResolvedHardwareAddress : 10:24:07:c5:57:97
  InterfaceName : utun5
  Router : 198.18.0.1
}
"#;
        assert_eq!(parse_macos_scutil_ipv4_output(fake_tun), None);
    }

    #[test]
    fn parse_windows_route_and_arp_extract_lowest_metric_real_gateway() {
        let route_en = r#"
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       198.18.0.1      198.18.0.10      5
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.88     35
          0.0.0.0          0.0.0.0         10.0.0.1        10.0.0.21     25
          0.0.0.0          0.0.0.0          On-link        127.0.0.1    331
"#;
        assert_eq!(
            parse_windows_route_output(route_en),
            Some(("10.0.0.1".to_string(), "10.0.0.21".to_string()))
        );

        let route_zh = r#"
活动路由:
网络目标        网络掩码          网关       接口   跃点数
          0.0.0.0          0.0.0.0         在链路上     192.168.3.10     25
          0.0.0.0          0.0.0.0      192.168.3.1     192.168.3.10     50
"#;
        assert_eq!(
            parse_windows_route_output(route_zh),
            Some(("192.168.3.1".to_string(), "192.168.3.10".to_string()))
        );

        let arp_out = r#"
接口: 10.0.0.21 --- 0xb
  Internet 地址         物理地址              类型
  10.0.0.1              AA-0B-CC-DD-EE-0F     动态
  10.0.0.255            ff-ff-ff-ff-ff-ff     静态
"#;
        assert_eq!(
            parse_windows_arp_output(arp_out, "10.0.0.1").as_deref(),
            Some("aa:0b:cc:dd:ee:0f")
        );
        assert_eq!(parse_windows_arp_output(arp_out, "10.0.0.255"), None);
        assert_eq!(parse_windows_arp_output(arp_out, "10.0.0.9"), None);
    }
}
