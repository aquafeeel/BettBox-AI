//! Persistent application-scoped direct-egress blocking through Windows Firewall COM.
//!
//! No process-lifetime cleanup and no broad removal during synchronization. COM firewall
//! loopback exemptions mean these rules cannot isolate the approved listener from other
//! local processes. They protect direct non-loopback egress, including LAN, IPv6 and UDP.

#[cfg(any(windows, test))]
use crate::traits::{PlatformError, PlatformResult};
#[cfg(any(windows, test))]
use std::path::{Path, PathBuf};

pub const STRICT_EGRESS_RULE_PREFIX: &str = "BettBoxAI-StrictEgress-";
pub const LOOPBACK_LIMITATION: &str =
    "Windows Firewall COM 无法隔离本机回环服务，其他本地代理属于信任边界之外";

#[cfg(any(windows, test))]
#[derive(Clone, Debug)]
struct Spec {
    name: String,
    program: PathBuf,
    protocol: i32,
    addresses: String,
    ports: Option<String>,
}

#[cfg(any(windows, test))]
fn build_specs(programs: &[PathBuf], port: u16) -> PlatformResult<Vec<Spec>> {
    if programs.is_empty() || port == 0 {
        return Err(PlatformError::InvalidInput(
            "strict egress requires executable paths and a nonzero loopback port".into(),
        ));
    }
    let mut specs = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in programs {
        // Reject relative/empty paths before any OS mutation to avoid wildcard rules.
        if !raw.is_absolute() || raw.as_os_str().is_empty() {
            return Err(PlatformError::InvalidInput(
                "strict egress requires absolute executable paths".into(),
            ));
        }
        let program = crate::firewall_com::resolve_program_path_for_firewall(raw);
        let normalized = crate::firewall_com::normalize_program_path(&program.to_string_lossy());
        if !seen.insert(normalized.clone()) {
            continue;
        }
        let tag = stable_path_tag(Path::new(&normalized));
        // Exclude precisely 127.0.0.1 and ::1. All LAN, mapped IPv6, and multicast remain blocked.
        specs.push(Spec { name: format!("{STRICT_EGRESS_RULE_PREFIX}{tag}-Direct"), program: program.clone(), protocol: 256,
            addresses: "0.0.0.0-127.0.0.0,127.0.0.2-255.255.255.255,::,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into(), ports: None });
        specs.push(Spec {
            name: format!("{STRICT_EGRESS_RULE_PREFIX}{tag}-UDP"),
            program: program.clone(),
            protocol: 17,
            addresses: "*".into(),
            ports: None,
        });
        let ports = match port {
            1 => "2-65535".into(),
            65535 => "1-65534".into(),
            p => format!("1-{},{}-65535", p - 1, p + 1),
        };
        specs.push(Spec {
            name: format!("{STRICT_EGRESS_RULE_PREFIX}{tag}-OtherTCP-{port}"),
            program,
            protocol: 6,
            addresses: "*".into(),
            ports: Some(ports),
        });
    }
    Ok(specs)
}

#[cfg(any(windows, test))]
fn stable_path_tag(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(path.to_string_lossy().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// Compare address scope semantically because COM may normalize ranges into host/CIDR forms.
#[cfg(any(windows, test))]
fn address_ranges(raw: &str) -> Option<Vec<(u8, u128, u128)>> {
    use std::net::IpAddr;
    fn address(raw: &str) -> Option<(u8, u128)> {
        match raw.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(ip) => Some((4, u32::from(ip) as u128)),
            IpAddr::V6(ip) => Some((6, u128::from(ip))),
        }
    }
    let mut ranges = Vec::new();
    for token in raw.split(',').map(str::trim) {
        if token == "*" {
            ranges.extend([(4, 0, u32::MAX as u128), (6, 0, u128::MAX)]);
        } else if let Some((first, last)) = token.split_once('-') {
            let (family, first) = address(first)?;
            let (last_family, last) = address(last)?;
            if family != last_family || first > last {
                return None;
            }
            ranges.push((family, first, last));
        } else if let Some((ip, prefix)) = token.split_once('/') {
            let (family, ip) = address(ip)?;
            let bits = if family == 4 { 32 } else { 128 };
            let prefix = if let Ok(prefix) = prefix.parse::<u32>() {
                prefix
            } else {
                let mask = prefix.parse::<std::net::Ipv4Addr>().ok()?;
                let mask = u32::from(mask);
                let ones = mask.leading_ones();
                if family != 4 || mask != u32::MAX.checked_shl(32 - ones).unwrap_or(0) {
                    return None;
                }
                ones
            };
            if prefix > bits {
                return None;
            }
            let host_mask = if prefix == 0 && bits == 128 {
                u128::MAX
            } else {
                (1u128.checked_shl(bits - prefix).unwrap_or(0)).wrapping_sub(1)
            };
            ranges.push((family, ip & !host_mask, ip | host_mask));
        } else {
            let (family, ip) = address(token)?;
            ranges.push((family, ip, ip));
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u8, u128, u128)> = Vec::new();
    for (family, first, last) in ranges {
        if let Some(previous) = merged.last_mut() {
            if previous.0 == family && first <= previous.2.saturating_add(1) {
                previous.2 = previous.2.max(last);
                continue;
            }
        }
        merged.push((family, first, last));
    }
    (!merged.is_empty()).then_some(merged)
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::com::{map_win_err, ComGuard};
    use crate::firewall_com::{normalize_program_path, ComFirewallEngine};
    use crate::traits::{Coverage, FirewallEngine, FW_PROFILE_ALL};
    use windows::core::{Interface, BSTR};
    use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
    use windows::Win32::NetworkManagement::WindowsFirewall::*;
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};

    fn open() -> PlatformResult<(ComGuard, INetFwPolicy2, INetFwRules)> {
        let guard = ComGuard::init_mta()?;
        let policy: INetFwPolicy2 = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL) }
            .map_err(|e| map_win_err(e, "strict egress policy"))?;
        let rules = unsafe { policy.Rules() }.map_err(|e| map_win_err(e, "strict egress rules"))?;
        Ok((guard, policy, rules))
    }

    fn normalized_tokens(raw: &str) -> Vec<String> {
        let mut tokens: Vec<_> = raw
            .split(',')
            .map(|s| {
                let s = s.trim().to_ascii_lowercase();
                // Defender can canonicalize host ranges to CIDR notation on readback.
                match s.as_str() {
                    "127.0.0.1/255.255.255.255" => "127.0.0.1".into(),
                    _ => s,
                }
            })
            .collect();
        tokens.sort();
        tokens
    }

    fn matches(rule: &INetFwRule, spec: &Spec) -> PlatformResult<bool> {
        let result = unsafe {
            (|| -> windows::core::Result<bool> {
                if rule.Name()?.to_string() != spec.name
                    || normalize_program_path(&rule.ApplicationName()?.to_string())
                        != normalize_program_path(&spec.program.to_string_lossy())
                    || rule.Direction()? != NET_FW_RULE_DIR_OUT
                    || rule.Action()? != NET_FW_ACTION_BLOCK
                    || rule.Enabled()? != VARIANT_TRUE
                    || rule.Profiles()? != FW_PROFILE_ALL
                    || rule.Protocol()? != spec.protocol
                    || address_ranges(&rule.RemoteAddresses()?.to_string())
                        != address_ranges(&spec.addresses)
                    || rule.LocalAddresses()?.to_string() != "*"
                    || !rule.ServiceName()?.is_empty()
                    || !rule
                        .InterfaceTypes()?
                        .to_string()
                        .eq_ignore_ascii_case("All")
                    || rule.Interfaces()?.as_raw().Anonymous.Anonymous.vt != 0
                    || rule.EdgeTraversal()? != VARIANT_FALSE
                {
                    return Ok(false);
                }
                if let Some(ports) = &spec.ports {
                    if normalized_tokens(&rule.RemotePorts()?.to_string())
                        != normalized_tokens(ports)
                        || rule.LocalPorts()?.to_string() != "*"
                    {
                        return Ok(false);
                    }
                }
                if spec.protocol == 17
                    && (rule.RemotePorts()?.to_string() != "*"
                        || rule.LocalPorts()?.to_string() != "*")
                {
                    return Ok(false);
                }
                let rule3: INetFwRule3 = rule.cast()?;
                Ok(rule3.LocalAppPackageId()?.is_empty()
                    && rule3.LocalUserOwner()?.is_empty()
                    && rule3.LocalUserAuthorizedList()?.is_empty()
                    && rule3.RemoteUserAuthorizedList()?.is_empty()
                    && rule3.RemoteMachineAuthorizedList()?.is_empty()
                    && rule3.SecureFlags()? == 0)
            })()
        };
        result.map_err(|e| map_win_err(e, "strict egress rule readback"))
    }

    fn readback(
        policy: &INetFwPolicy2,
        rules: &INetFwRules,
        specs: &[Spec],
        added: usize,
    ) -> PlatformResult<Coverage> {
        let engine = ComFirewallEngine::new();
        if !engine.profile_status()?.all_enabled()
            || unsafe { policy.LocalPolicyModifyState() }
                .map_err(|e| map_win_err(e, "strict egress policy state"))?
                != NET_FW_MODIFY_STATE_OK
        {
            return Err(PlatformError::AccessDenied(
                "strict egress firewall profiles or local policy are ineffective".into(),
            ));
        }
        // A disabled interface bypasses rules even when the profile itself is enabled.
        for profile in [
            NET_FW_PROFILE2_DOMAIN,
            NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE2_PUBLIC,
        ] {
            let excluded = unsafe { policy.get_ExcludedInterfaces(profile) }
                .map_err(|e| map_win_err(e, "strict egress excluded interfaces"))?;
            if unsafe { excluded.as_raw().Anonymous.Anonymous.vt } != 0 {
                return Err(PlatformError::AccessDenied(
                    "strict egress refuses firewall interface exclusions".into(),
                ));
            }
        }
        let actual =
            ComFirewallEngine::enumerate_com_rules_with_prefix(rules, STRICT_EGRESS_RULE_PREFIX)?;
        let mut verified = 0;
        for spec in specs {
            let mut found = false;
            for (rule, _) in &actual {
                if matches(rule, spec)? {
                    found = true;
                    break;
                }
            }
            verified += usize::from(found);
        }
        Ok(Coverage {
            desired: specs.len(),
            verified,
            added,
            query_ok: true,
        })
    }

    pub fn verify(programs: &[PathBuf], port: u16) -> PlatformResult<Coverage> {
        let specs = build_specs(programs, port)?;
        let (_guard, policy, rules) = open()?;
        readback(&policy, &rules, &specs, 0)
    }

    pub fn apply(programs: &[PathBuf], port: u16) -> PlatformResult<Coverage> {
        let specs = build_specs(programs, port)?;
        let (_guard, policy, rules) = open()?;
        if !ComFirewallEngine::new().ensure_profiles_enabled()? {
            return Err(PlatformError::AccessDenied(
                "strict egress requires every firewall profile enabled".into(),
            ));
        }
        let actual =
            ComFirewallEngine::enumerate_com_rules_with_prefix(&rules, STRICT_EGRESS_RULE_PREFIX)?;
        let mut added = 0;
        for spec in &specs {
            let mut found = false;
            for (rule, _) in &actual {
                if matches(rule, spec)? {
                    found = true;
                    break;
                }
            }
            if found {
                continue;
            }
            let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_ALL) }
                .map_err(|e| map_win_err(e, "strict egress new rule"))?;
            // All scope setters are fallible and must succeed before Add. Never create wildcard app rules.
            unsafe {
                (|| -> windows::core::Result<()> {
                    rule.SetName(&BSTR::from(spec.name.as_str()))?;
                    rule.SetApplicationName(&BSTR::from(spec.program.to_string_lossy().as_ref()))?;
                    rule.SetProtocol(spec.protocol)?;
                    rule.SetRemoteAddresses(&BSTR::from(spec.addresses.as_str()))?;
                    rule.SetLocalAddresses(&BSTR::from("*"))?;
                    if let Some(ports) = &spec.ports {
                        rule.SetRemotePorts(&BSTR::from(ports.as_str()))?;
                    }
                    rule.SetDirection(NET_FW_RULE_DIR_OUT)?;
                    rule.SetAction(NET_FW_ACTION_BLOCK)?;
                    rule.SetProfiles(FW_PROFILE_ALL)?;
                    rule.SetInterfaceTypes(&BSTR::from("All"))?;
                    rule.SetEdgeTraversal(VARIANT_FALSE)?;
                    rule.SetGrouping(&BSTR::from("ClaudeGuard Strict Egress"))?;
                    rule.SetEnabled(VARIANT_TRUE)?;
                    rules.Add(&rule)
                })()
            }
            .map_err(|e| map_win_err(e, "strict egress install"))?;
            added += 1;
        }
        // Change proxy ports only after replacement protection is verified. Old executable
        // restrictions persist until explicit disarm, including upgraded/removed paths.
        let verified = readback(&policy, &rules, &specs, added)?;
        if verified.complete() {
            let mut obsolete = Vec::new();
            for spec in specs.iter().filter(|s| s.protocol == 6) {
                let prefix = spec.name.rsplit_once('-').expect("generated port suffix").0;
                for (_, old) in &actual {
                    if old.name.starts_with(&format!("{prefix}-")) && old.name != spec.name {
                        obsolete.push(old.name.clone());
                    }
                }
            }
            if !obsolete.is_empty()
                && !ComFirewallEngine::new()
                    .remove_rules_by_name(&obsolete)?
                    .clean()
            {
                return Err(PlatformError::Io(
                    "strict egress old proxy port cleanup could not be verified".into(),
                ));
            }
        }
        readback(&policy, &rules, &specs, added)
    }
}

#[cfg(windows)]
pub use native::{apply, verify};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_scope_rejected_before_mutation() {
        assert!(build_specs(&[], 8080).is_err());
        assert!(build_specs(&[PathBuf::from("relative.exe")], 8080).is_err());
        assert!(build_specs(&[std::env::current_exe().unwrap()], 0).is_err());
    }
    #[test]
    fn rules_cover_ipv4_ipv6_udp_and_other_tcp_ports() {
        let exe = std::env::current_exe().unwrap();
        let specs = build_specs(&[exe.clone(), exe], 8080).unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].protocol, 256);
        assert!(specs[0].addresses.contains("127.0.0.2-255.255.255.255"));
        assert!(specs[0].addresses.contains("::2-ffff:"));
        assert_eq!(specs[1].protocol, 17);
        assert_eq!(specs[1].addresses, "*");
        assert_eq!(specs[2].ports.as_deref(), Some("1-8079,8081-65535"));
    }
    #[test]
    fn address_readback_accepts_equivalent_scope_and_rejects_narrowed_rules() {
        assert_eq!(address_ranges("::/127"), address_ranges("::-::1"));
        assert_eq!(
            address_ranges("127.0.0.1/255.255.255.255"),
            address_ranges("127.0.0.1")
        );
        assert_eq!(address_ranges("*"), address_ranges("0.0.0.0/0,::/0"));
        assert_ne!(address_ranges("0.0.0.0/0"), address_ranges("0.0.0.0/1"));
        assert_ne!(
            address_ranges("::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            address_ranges("2000::/3")
        );
        assert!(address_ranges("127.0.0.2-127.0.0.1").is_none());
        assert!(address_ranges("::/129").is_none());
        assert!(address_ranges("10.0.0.1/255.0.255.0").is_none());
    }
    #[test]
    fn direct_scope_excludes_only_approved_loopback_addresses() {
        let specs = build_specs(&[std::env::current_exe().unwrap()], 8080).unwrap();
        let ipv4_loopback = u32::from(std::net::Ipv4Addr::LOCALHOST) as u128;
        assert_eq!(
            address_ranges(&specs[0].addresses),
            Some(vec![
                (4, 0, ipv4_loopback - 1),
                (4, ipv4_loopback + 1, u32::MAX as u128),
                (6, 0, 0),
                (6, 2, u128::MAX),
            ])
        );
        assert_eq!(
            address_ranges("10.0.0.1/255.0.0.0,11.0.0.0/8"),
            address_ranges("10.0.0.0-11.255.255.255")
        );
        assert_eq!(
            address_ranges("0.0.0.0/0.0.0.0"),
            address_ranges("0.0.0.0/0")
        );
    }
    #[test]
    fn unsupported_backend_never_reports_enforcement_success() {
        use crate::traits::{FirewallEngine, UnsupportedFirewallEngine};
        let engine = UnsupportedFirewallEngine;
        let exe = std::env::current_exe().unwrap();
        assert!(engine.apply_strict_egress(&[exe.clone()], 8080).is_err());
        assert!(engine.verify_strict_egress(&[exe], 8080).is_err());
        assert!(engine.remove_strict_egress().is_err());
    }

    #[test]
    fn port_boundaries_and_deterministic_names() {
        let exe = std::env::current_exe().unwrap();
        let a = build_specs(&[exe.clone()], 1).unwrap();
        let b = build_specs(&[exe.clone()], 65535).unwrap();
        assert_eq!(a[2].ports.as_deref(), Some("2-65535"));
        assert_eq!(b[2].ports.as_deref(), Some("1-65534"));
        assert_eq!(a[0].name, b[0].name);
        assert_ne!(a[2].name, b[2].name);
        assert_eq!(a[0].name, build_specs(&[exe], 1).unwrap()[0].name);
    }
}
