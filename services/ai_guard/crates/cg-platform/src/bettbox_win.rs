//! Bettbox 与 Mihomo 外部控制器深度联动引擎。
//!
//! 设计职责：
//! 1. 自动扫描 Bettbox 原生运行目录（`Bettbox.control.port`、`config.json`、`profiles/*.yaml`）并合并 DPAPI 自定义凭据。
//! 2. 通过回环安全通道读取与校准运行时配置（`mixed-port`、`tun.enable`、`find-process-mode`）。
//! 3. 实时审计 `/connections` 链路并精准切断受保护 AI 进程落入 `DIRECT` 的公网连接。
//! 4. 提供智能故障转移候选节点排序与兼容 `Compatible_With_Bettbox` 协议的 AI 防护覆写脚本生成。

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use cg_protocol::{LandingChainTopology, LandingSlotPublic, MihomoNodeInfo, MihomoStatus};

use crate::mihomo_win::{
    apply_auth, build_loopback_agent, default_loopback_ports, discover_legacy_endpoints_and_pipe,
    format_pipe_only_note, normalize_loopback_controller, parse_clash_yaml_controller,
    parse_proxies_json_with_pref, percent_encode_segment, switch_mihomo_node_on_endpoints,
    ControllerEndpoint,
};

/// 默认生成的 Bettbox AI 专属策略组名称。
pub const DEFAULT_AI_GROUP_NAME: &str = "AI";

/// 固定的 5 条链式落地槽位代号（A~E），与 Bettbox 链式落地覆写模板严格一一对应。
pub const LANDING_SLOT_CODES: [&str; 5] = ["A", "B", "C", "D", "E"];

/// 单个静态落地在判定本身故障前，最多尝试切换前置机场中转节点的次数（一级自愈）。
pub const MAX_RELAY_RETRIES_PER_LANDING: usize = 2;

/// 内置 Bettbox 链式覆写黄金模板版本号（用于检测本地覆写脚本是否落后于最新防直连规则）。
pub const BETTBOX_TEMPLATE_VERSION: &str = "2026121801";

const BETTBOX_CHAIN_TEMPLATE_JS: &str = include_str!("../assets/bettbox-chain-template.js");
const TEMPLATE_SLOTS_START: &str = "/*__CLAUDEGUARD_LANDING_TEMPLATES__*/";
const TEMPLATE_SLOTS_END: &str = "/*__END_CLAUDEGUARD_LANDING_TEMPLATES__*/";

/// 按槽位代号生成对应的 Bettbox 链式落地中转池名称（例如 `"链式落地A"`）。
pub fn landing_group_for_slot(slot: &str) -> String {
    format!("链式落地{}", slot.trim().to_ascii_uppercase())
}

/// 内存中用于本地渲染 Bettbox JS 覆写脚本的完整落地节点配置（含明文密码，绝不进入快照或日志）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LandingSlotSecret {
    pub slot: String,
    pub group: String,
    pub name: String,
    pub enabled: bool,
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub udp: bool,
}

impl LandingSlotSecret {
    /// 转换为不包含明文密码的公开展示视图。
    pub fn to_public(&self) -> LandingSlotPublic {
        LandingSlotPublic {
            slot: self.slot.clone(),
            group: self.group.clone(),
            name: self.name.clone(),
            enabled: self.enabled,
            server: self.server.clone(),
            port: self.port,
            username: self.username.clone(),
            has_password: !self.password.trim().is_empty(),
            udp: self.udp,
        }
    }
}

/// 返回按 `A`~`E` 排序的默认 5 个未启用占位落地槽位（公开视图）。
pub fn default_landing_slots_public() -> Vec<LandingSlotPublic> {
    default_landing_slots_secret()
        .into_iter()
        .map(|s| s.to_public())
        .collect()
}

/// 返回按 `A`~`E` 排序的默认 5 个未启用占位落地槽位（脚本渲染视图）。
pub fn default_landing_slots_secret() -> Vec<LandingSlotSecret> {
    LANDING_SLOT_CODES
        .iter()
        .map(|code| LandingSlotSecret {
            slot: (*code).to_string(),
            group: landing_group_for_slot(code),
            name: format!("落地{code}"),
            enabled: false,
            server: String::new(),
            port: 443,
            username: String::new(),
            password: String::new(),
            udp: true,
        })
        .collect()
}

/// 两级链式故障自愈决策结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailoverPlan {
    /// 一级自愈：只切换前置机场中转节点，保持静态住宅落地 IP 100% 不变。
    SwitchRelay {
        selector_group: String,
        target_relay_node: String,
        landing_node: String,
        slot: String,
    },
    /// 二级自愈：当前落地节点连续换中转仍异常，切换至另一条已启用的备用静态落地节点。
    SwitchLanding {
        ai_group: String,
        target_landing_node: String,
        target_slot: String,
    },
    /// 常规模式（未启用链式落地或未开启严守落地底线时）的合规低延迟节点切换。
    SwitchRegular {
        ai_group: String,
        target_node: String,
    },
    /// 严守静态落地底线：所有已配置静态落地均已尝试失效，拒绝降级普通机场节点！
    HoldBottomLine { reason: String },
    /// 当前无可切换的候选节点。
    NoCandidate,
}

/// 用户通过守护进程 DPAPI 存储配置的自定义连接器参数。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustomControllerOverride {
    pub controller_url: Option<String>,
    pub secret: Option<String>,
}

/// 从 `GET /configs` 提取的核心运行时配置摘要。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeClashConfigs {
    pub mixed_port: Option<u16>,
    pub tun_enabled: bool,
    pub find_process_mode: String,
}

/// 被精准切断的单条受保护进程公网直连记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedDirectLeak {
    pub conn_id: String,
    pub process_path: String,
    pub destination: String,
}

/// 校验并规范化用户输入的外部控制地址（支持纯端口号如 `9090` 或回环 `host:port`）。
pub fn normalize_user_controller_input(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(port) = trimmed.parse::<u16>() {
        if port > 0 {
            return Some(format!("http://127.0.0.1:{port}"));
        }
        return None;
    }
    normalize_loopback_controller(trimmed)
}

/// 枚举给定用户主目录下所有可能的 Bettbox 数据目录。
pub fn bettbox_dirs_for_homes(homes: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for home in homes {
        let roaming = home.join("AppData").join("Roaming");
        let local = home.join("AppData").join("Local");
        for base in [&roaming, &local] {
            dirs.push(base.join("com.appshub").join("Bettbox"));
            dirs.push(base.join("com.appshub.bettbox"));
            dirs.push(base.join("appshubcc").join("Bettbox"));
            dirs.push(base.join("Bettbox"));
        }
    }
    dirs
}

fn extract_json_controller_and_secret(val: &serde_json::Value) -> (Option<String>, Option<String>) {
    let mut ctrl: Option<String> = None;
    let mut secret: Option<String> = None;

    fn visit(
        v: &serde_json::Value,
        depth: usize,
        ctrl: &mut Option<String>,
        secret: &mut Option<String>,
    ) {
        if depth > 4 {
            return;
        }
        let Some(obj) = v.as_object() else {
            return;
        };
        for (k, child) in obj {
            let kl = k.to_ascii_lowercase();
            if ctrl.is_none()
                && matches!(
                    kl.as_str(),
                    "external-controller" | "externalcontroller" | "controller_address"
                )
            {
                if let Some(s) = child.as_str().and_then(normalize_user_controller_input) {
                    *ctrl = Some(s);
                } else if let Some(p) = child.as_u64().filter(|p| (1..=65535).contains(p)) {
                    *ctrl = Some(format!("http://127.0.0.1:{p}"));
                }
            }
            if ctrl.is_none() && matches!(kl.as_str(), "controlport" | "externalcontrollerport") {
                if let Some(p) = child.as_u64().filter(|p| (1..=65535).contains(p)) {
                    *ctrl = Some(format!("http://127.0.0.1:{p}"));
                } else if let Some(s) = child.as_str().and_then(normalize_user_controller_input) {
                    *ctrl = Some(s);
                }
            }
            if secret.is_none()
                && matches!(
                    kl.as_str(),
                    "secret"
                        | "externalcontrollersecret"
                        | "external-controller-secret"
                        | "controlsecret"
                        | "control_password"
                )
            {
                if let Some(s) = child.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    *secret = Some(s.to_string());
                }
            }
            if child.is_object() {
                visit(child, depth + 1, ctrl, secret);
            }
        }
    }

    visit(val, 0, &mut ctrl, &mut secret);
    (ctrl, secret)
}

/// 从单个 Bettbox 数据目录发现外部控制器候选端点。
pub fn discover_bettbox_endpoints_in_dir(dir: &Path) -> Vec<ControllerEndpoint> {
    if !dir.exists() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut discovered_secret: Option<String> = None;
    let mut json_ctrl: Option<String> = None;

    let cfg_json_path = dir.join("config.json");
    if let Ok(raw_json) = fs::read_to_string(&cfg_json_path) {
        let trimmed = raw_json.trim_start_matches('\u{feff}');
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let (c, s) = extract_json_controller_and_secret(&parsed);
            json_ctrl = c;
            discovered_secret = s;
        }
    }

    // 优先读取 Bettbox 实时写出的 `Bettbox.control.port`
    let port_file = dir.join("Bettbox.control.port");
    if let Ok(raw_port) = fs::read_to_string(&port_file) {
        if let Some(url) = normalize_user_controller_input(&raw_port) {
            found.push(ControllerEndpoint {
                base_url: url.clone(),
                secret: discovered_secret.clone(),
            });
            if discovered_secret.is_some() {
                found.push(ControllerEndpoint {
                    base_url: url,
                    secret: None,
                });
            }
        }
    }

    if let Some(url) = json_ctrl {
        let ep = ControllerEndpoint {
            base_url: url,
            secret: discovered_secret.clone(),
        };
        if !found.contains(&ep) {
            found.push(ep);
        }
    }

    // 兜底扫描 `profiles/*.yaml` 中的顶层 external-controller 与 secret
    let profiles_dir = dir.join("profiles");
    if let Ok(entries) = fs::read_dir(&profiles_dir) {
        let mut yaml_files: Vec<(std::time::SystemTime, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let ext = p.extension()?.to_str()?;
                if !ext.eq_ignore_ascii_case("yaml") && !ext.eq_ignore_ascii_case("yml") {
                    return None;
                }
                let mtime = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                Some((mtime, p))
            })
            .collect();
        yaml_files.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, yaml_path) in yaml_files.into_iter().take(5) {
            if let Ok(raw_yaml) = fs::read_to_string(&yaml_path) {
                if let Some(mut ep) = parse_clash_yaml_controller(&raw_yaml) {
                    if ep.secret.is_none() {
                        ep.secret = discovered_secret.clone();
                    }
                    if !found.contains(&ep) {
                        found.push(ep);
                    }
                }
            }
        }
    }

    found
}

fn push_unique_tagged(
    list: &mut Vec<(ControllerEndpoint, &'static str)>,
    ep: ControllerEndpoint,
    source: &'static str,
) {
    if !list.iter().any(|(existing, _)| existing == &ep) {
        list.push((ep, source));
    }
}

/// 合并手动覆盖配置、Bettbox 目录自动发现、常规 Clash 配置与默认回环端口。
pub fn resolve_ordered_endpoints(
    override_cfg: Option<&CustomControllerOverride>,
) -> (
    Vec<(ControllerEndpoint, &'static str)>,
    Option<String>,
    bool,
) {
    let custom_url = override_cfg
        .and_then(|o| o.controller_url.as_deref())
        .and_then(normalize_user_controller_input);
    let custom_secret = override_cfg
        .and_then(|o| o.secret.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let has_custom_secret = custom_secret.is_some();

    let mut ordered: Vec<(ControllerEndpoint, &'static str)> = Vec::new();

    // 1. 用户手动指定的外部控制地址优先级最高
    if let Some(ref url) = custom_url {
        push_unique_tagged(
            &mut ordered,
            ControllerEndpoint {
                base_url: url.clone(),
                secret: custom_secret.clone(),
            },
            "手动配置",
        );
    }

    // 2. Bettbox 原生运行目录自动发现
    let homes = crate::process_win::user_home_dirs();
    for dir in bettbox_dirs_for_homes(&homes) {
        for ep in discover_bettbox_endpoints_in_dir(&dir) {
            if let Some(ref sec) = custom_secret {
                push_unique_tagged(
                    &mut ordered,
                    ControllerEndpoint {
                        base_url: ep.base_url.clone(),
                        secret: Some(sec.clone()),
                    },
                    "Bettbox 自动发现",
                );
            }
            push_unique_tagged(&mut ordered, ep, "Bettbox 自动发现");
        }
    }

    // 3. 兼容其他 Mihomo / Clash 客户端配置
    let (legacy_eps, pipe_hint) = discover_legacy_endpoints_and_pipe();
    for ep in legacy_eps {
        if let Some(ref sec) = custom_secret {
            push_unique_tagged(
                &mut ordered,
                ControllerEndpoint {
                    base_url: ep.base_url.clone(),
                    secret: Some(sec.clone()),
                },
                "本地配置发现",
            );
        }
        push_unique_tagged(&mut ordered, ep, "本地配置发现");
    }

    // 4. 默认回环端口兜底（若设置了控制密码，优先携带控制密码握手）
    for port in default_loopback_ports() {
        let base_url = format!("http://127.0.0.1:{port}");
        if let Some(ref sec) = custom_secret {
            push_unique_tagged(
                &mut ordered,
                ControllerEndpoint {
                    base_url: base_url.clone(),
                    secret: Some(sec.clone()),
                },
                "回环端口探测",
            );
        }
        push_unique_tagged(
            &mut ordered,
            ControllerEndpoint {
                base_url,
                secret: None,
            },
            "回环端口探测",
        );
    }

    (ordered, pipe_hint, has_custom_secret)
}

/// 解析 `GET /configs` 响应 JSON 中的代理端口、TUN 与进程查找状态。
pub fn parse_runtime_configs_json(body: &str) -> Option<RuntimeClashConfigs> {
    let root: serde_json::Value = serde_json::from_str(body).ok()?;
    let mixed = root
        .get("mixed-port")
        .and_then(|v| v.as_u64())
        .filter(|p| (1..=65535).contains(p))
        .or_else(|| {
            root.get("port")
                .and_then(|v| v.as_u64())
                .filter(|p| (1..=65535).contains(p))
        })
        .map(|p| p as u16);

    let tun_enabled = root
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let find_process_mode = root
        .get("find-process-mode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    Some(RuntimeClashConfigs {
        mixed_port: mixed,
        tun_enabled,
        find_process_mode,
    })
}

/// 从已验证的外部控制端点拉取实时 `GET /configs`。
pub fn fetch_runtime_configs(
    agent: &ureq::Agent,
    ep: &ControllerEndpoint,
) -> Option<RuntimeClashConfigs> {
    let cfg_url = format!("{}/configs", ep.base_url);
    let resp = apply_auth(agent.get(&cfg_url), ep.secret.as_deref())
        .call()
        .ok()?;
    if resp.status() != 200 {
        return None;
    }
    let body = resp.into_string().ok()?;
    parse_runtime_configs_json(&body)
}

fn verify_mihomo_endpoint(
    agent: &ureq::Agent,
    ep: &ControllerEndpoint,
) -> Result<String, &'static str> {
    let ver_url = format!("{}/version", ep.base_url);
    let ver_resp = match apply_auth(agent.get(&ver_url), ep.secret.as_deref()).call() {
        Ok(r) if r.status() == 200 => r,
        Err(ureq::Error::Status(401 | 403, _)) => return Err("auth_failed"),
        _ => return Err("unreachable"),
    };
    let ver_text = ver_resp.into_string().unwrap_or_default();
    let ver_json: serde_json::Value =
        serde_json::from_str(&ver_text).map_err(|_| "invalid_json")?;
    let ver_str = ver_json
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if ver_str.is_empty() && ver_json.get("meta").is_none() {
        return Err("not_mihomo");
    }
    let is_meta = ver_json
        .get("meta")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let core_name = if is_meta {
        format!("Mihomo {ver_str}").trim().to_string()
    } else if !ver_str.is_empty() {
        format!("Clash {ver_str}")
    } else {
        "Clash / Mihomo".into()
    };
    Ok(core_name)
}

fn extract_node_delay(
    proxies: &serde_json::Map<String, serde_json::Value>,
    node_name: &str,
) -> Option<u32> {
    let history = proxies.get(node_name)?.get("history")?.as_array()?;
    let last = history.last()?;
    let d = last.get("delay")?.as_u64()?;
    if d > 0 {
        Some(d as u32)
    } else {
        None
    }
}

/// 从 `GET /proxies` 原始 JSON 解析当前活跃节点的链式落地拨号拓扑（AI -> 落地 -> 链式落地X -> 地区副组 -> 前置中转）。
pub fn resolve_active_chain_topology(
    proxies_json: &str,
    active_node: &str,
    configured_slots: &[LandingSlotPublic],
) -> Option<LandingChainTopology> {
    let cur = active_node.trim();
    if cur.is_empty() {
        return None;
    }
    let root: serde_json::Value = serde_json::from_str(proxies_json).ok()?;
    let proxies = root.get("proxies")?.as_object()?;

    // 通过三种线索定位该节点对应的链式槽位与中转池组：
    // 1. 精确匹配用户在 ClaudeGuard 表单中保存的槽位名称；
    // 2. 读取内核返回节点上的 `dialer-proxy` 字段（如 `链式落地A`）；
    // 3. 兜底匹配默认名称 `落地A`..`落地E`。
    let mut matched_slot: Option<(String, String)> = None;
    for s in configured_slots {
        if !s.name.trim().is_empty() && s.name.trim() == cur {
            let group = if s.group.trim().is_empty() {
                landing_group_for_slot(&s.slot)
            } else {
                s.group.clone()
            };
            matched_slot = Some((s.slot.to_ascii_uppercase(), group));
            break;
        }
    }
    if matched_slot.is_none() {
        if let Some(dp) = proxies
            .get(cur)
            .and_then(|v| v.get("dialer-proxy"))
            .and_then(|v| v.as_str())
        {
            if let Some(code) = dp.trim().strip_prefix("链式落地") {
                let upper = code.trim().to_ascii_uppercase();
                if LANDING_SLOT_CODES.contains(&upper.as_str()) {
                    matched_slot = Some((upper, dp.trim().to_string()));
                }
            }
        }
    }
    if matched_slot.is_none() {
        for code in LANDING_SLOT_CODES {
            if cur == format!("落地{code}") {
                matched_slot = Some((code.to_string(), landing_group_for_slot(code)));
                break;
            }
        }
    }

    let (slot, chain_group) = matched_slot?;
    let chain_val = proxies.get(&chain_group)?;
    let chain_now = chain_val
        .get("now")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // 若 `链式落地X` 当前选中的是一个隐藏地区副组（Selector，例如 `美国-A`），则真正切中转应操作该地区副组
    let is_nested_selector = proxies
        .get(&chain_now)
        .and_then(|v| v.get("type"))
        .and_then(|t| t.as_str())
        .is_some_and(|t| t.eq_ignore_ascii_case("Selector"));

    let (region_slot_group, relay_selector_group, relay_val) = if is_nested_selector {
        (
            chain_now.clone(),
            chain_now.clone(),
            proxies.get(&chain_now)?,
        )
    } else {
        (String::new(), chain_group.clone(), chain_val)
    };

    let relay_node = relay_val
        .get("now")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let relay_delay_ms = extract_node_delay(proxies, &relay_node);

    let mut relay_candidates = Vec::new();
    if let Some(all) = relay_val.get("all").and_then(|v| v.as_array()) {
        for item in all {
            if let Some(name) = item.as_str() {
                if name.eq_ignore_ascii_case("DIRECT") || name.eq_ignore_ascii_case("REJECT") {
                    continue;
                }
                relay_candidates.push(MihomoNodeInfo {
                    name: name.to_string(),
                    delay_ms: extract_node_delay(proxies, name),
                });
                if relay_candidates.len() >= 64 {
                    break;
                }
            }
        }
    }

    Some(LandingChainTopology {
        slot,
        landing_node: cur.to_string(),
        chain_group,
        region_slot_group,
        relay_selector_group,
        relay_node,
        relay_delay_ms,
        relay_candidates,
    })
}

/// Concrete outbound nodes across every group/provider, excluding policy groups and managed landings.
pub fn parse_setup_nodes(body: &str, excluded: &[String]) -> Result<Vec<MihomoNodeInfo>, String> {
    let root: serde_json::Value = serde_json::from_str(body).map_err(|_| "节点列表格式无效")?;
    let proxies = root
        .get("proxies")
        .and_then(|v| v.as_object())
        .ok_or("节点列表缺少 proxies")?;
    let mut nodes = Vec::new();
    for (name, value) in proxies {
        let kind = value
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            kind.as_str(),
            "ss" | "shadowsocks"
                | "ssr"
                | "shadowsocksr"
                | "vmess"
                | "vless"
                | "trojan"
                | "hysteria"
                | "hysteria2"
                | "tuic"
                | "wireguard"
                | "socks5"
                | "http"
                | "ssh"
                | "mieru"
                | "snell"
                | "anytls"
        ) || value.get("all").is_some()
            || excluded.contains(name)
            || name.starts_with("__ClaudeGuard_")
            || name.contains(['\r', '\n', ','])
        {
            continue;
        }
        let delay_ms = value
            .get("history")
            .and_then(|v| v.as_array())
            .and_then(|a| a.last())
            .and_then(|v| v.get("delay"))
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok());
        nodes.push(MihomoNodeInfo {
            name: name.clone(),
            delay_ms,
        });
    }
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(nodes)
}

/// Read only, with the same loopback validation and authentication as connector inspection.
pub fn discover_setup_nodes(
    override_cfg: Option<&CustomControllerOverride>,
    excluded: &[String],
) -> Result<Vec<MihomoNodeInfo>, String> {
    let agent = build_loopback_agent();
    let (endpoints, _, _) = resolve_ordered_endpoints(override_cfg);
    for (ep, _) in endpoints {
        if verify_mihomo_endpoint(&agent, &ep).is_err() {
            continue;
        }
        if let Ok(response) = apply_auth(
            agent.get(&format!("{}/proxies", ep.base_url)),
            ep.secret.as_deref(),
        )
        .call()
        {
            if let Ok(body) = response.into_string() {
                return parse_setup_nodes(&body, excluded);
            }
        }
    }
    Err("无法读取本机 Bettbox 节点，请先启动 Bettbox 并检查外部控制器连接".into())
}

/// Generate an independent additive script. Every selected process has one fixed SOCKS5 outbound.
pub fn generate_unified_setup_js(
    relay: &str,
    slot: &LandingSlotSecret,
    processes: &[String],
) -> Result<String, String> {
    if relay.trim().is_empty()
        || relay.len() > 512
        || relay.contains(['\r', '\n', ','])
        || relay.starts_with("__ClaudeGuard_")
        || matches!(
            relay.to_ascii_uppercase().as_str(),
            "DIRECT" | "REJECT" | "GLOBAL"
        )
    {
        return Err("请选择具体机场节点".into());
    }
    if !slot.enabled
        || slot.server.trim().is_empty()
        || slot.port == 0
        || slot.server.chars().any(char::is_whitespace)
        || slot.server.contains(['/', '\\', ','])
        || slot.server.eq_ignore_ascii_case("localhost")
        || slot
            .server
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
    {
        return Err("请填写有效的固定住宅 SOCKS5 服务器和端口".into());
    }
    if processes.is_empty() || processes.len() > 64 {
        return Err("请选择 1~64 个应用进程".into());
    }
    let mut names = Vec::new();
    for name in processes {
        let name = name.trim();
        if name.len() > 128
            || !name.to_ascii_lowercase().ends_with(".exe")
            || name.len() <= 4
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
        {
            return Err("进程名称必须是 .exe 文件名，不能包含路径或规则分隔符".into());
        }
        if !names.iter().any(|n: &String| n.eq_ignore_ascii_case(name)) {
            names.push(name.to_string());
        }
    }
    let proxy = serde_json::json!({"name":"__ClaudeGuard_Residential", "type":"socks5", "server":slot.server.trim(), "port":slot.port,
        "username":slot.username, "password":slot.password, "udp":slot.udp, "dialer-proxy":relay});
    Ok(include_str!("../assets/bettbox-unified-setup.js")
        .replace(
            "/*__CG_PROXY__*/null",
            &serde_json::to_string(&proxy).map_err(|_| "无法生成代理配置")?,
        )
        .replace(
            "/*__CG_PROCESSES__*/[]",
            &serde_json::to_string(&names).map_err(|_| "无法生成进程规则")?,
        ))
}

/// Export only. Script registration and runtime activation are deliberately left unchanged.
pub fn export_unified_setup_to_dirs(
    data_dir: &Path,
    bettbox_dirs: &[PathBuf],
    content: &str,
) -> Result<Vec<PathBuf>, String> {
    let local = data_dir.join("claudeguard-unified-setup.js");
    write_text_atomic(&local, content)?;
    if fs::read_to_string(&local).map_err(|_| "无法回读导出的脚本")? != content {
        return Err("脚本回读校验失败".into());
    }
    let mut paths = vec![local];
    for dir in bettbox_dirs {
        let target = dir.join("scripts").join("claudeguard-unified-setup.js");
        if dir.join("scripts").is_dir() && write_text_atomic(&target, content).is_ok() {
            paths.push(target);
        }
    }
    Ok(paths)
}

pub fn export_unified_setup(data_dir: &Path, content: &str) -> Result<Vec<PathBuf>, String> {
    let dirs = bettbox_dirs_for_homes(&crate::process_win::user_home_dirs());
    export_unified_setup_to_dirs(data_dir, &dirs, content)
}

/// 巡检 Bettbox / Mihomo 连接器实时状态（含策略组、延迟、端口、`find-process-mode` 及链式落地拓扑）。
pub fn inspect_connector(
    override_cfg: Option<&CustomControllerOverride>,
    preferred_group: Option<&str>,
) -> MihomoStatus {
    inspect_connector_with_slots(override_cfg, preferred_group, &[])
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedEndpointEntry {
    override_snapshot: Option<CustomControllerOverride>,
    endpoint: ControllerEndpoint,
    source_kind: &'static str,
}

fn endpoint_cache() -> &'static Mutex<Option<CachedEndpointEntry>> {
    static CACHE: OnceLock<Mutex<Option<CachedEndpointEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn try_inspect_single_endpoint(
    agent: &ureq::Agent,
    ep: &ControllerEndpoint,
    source_kind: &'static str,
    has_custom_secret: bool,
    preferred_group: Option<&str>,
    configured_slots: &[LandingSlotPublic],
) -> Result<MihomoStatus, &'static str> {
    let core_name = verify_mihomo_endpoint(agent, ep)?;
    let prox_url = format!("{}/proxies", ep.base_url);
    let prox_resp = apply_auth(agent.get(&prox_url), ep.secret.as_deref())
        .call()
        .map_err(|_| "proxies_failed")?;
    let body = prox_resp.into_string().map_err(|_| "read_failed")?;
    let mut status = parse_proxies_json_with_pref(&ep.base_url, &core_name, &body, preferred_group)
        .ok_or("parse_failed")?;
    status.source_kind = source_kind.to_string();
    status.has_custom_secret = has_custom_secret;
    status.active_chain =
        resolve_active_chain_topology(&body, &status.active_node, configured_slots);
    if let Some(rt_cfg) = fetch_runtime_configs(agent, ep) {
        status.mixed_port = rt_cfg.mixed_port;
        status.tun_enabled = rt_cfg.tun_enabled;
        status.find_process_mode = rt_cfg.find_process_mode;
    }
    Ok(status)
}

/// 巡检 Bettbox / Mihomo 连接器并结合已保存的 5 槽位落地配置解析链式拨号拓扑。
pub fn inspect_connector_with_slots(
    override_cfg: Option<&CustomControllerOverride>,
    preferred_group: Option<&str>,
    configured_slots: &[LandingSlotPublic],
) -> MihomoStatus {
    let agent = build_loopback_agent();
    let ov_cloned = override_cfg.cloned();
    let has_custom_secret_fast = override_cfg
        .and_then(|o| o.secret.as_deref())
        .is_some_and(|s| !s.trim().is_empty());

    // 快速通道：若上次握手成功的回环端点在相同覆盖凭据下仍然健康，直接查询无需重扫磁盘与 YAML
    let cached = endpoint_cache().lock().ok().and_then(|g| g.clone());
    if let Some(hit) = cached {
        if hit.override_snapshot == ov_cloned {
            if let Ok(status) = try_inspect_single_endpoint(
                &agent,
                &hit.endpoint,
                hit.source_kind,
                has_custom_secret_fast,
                preferred_group,
                configured_slots,
            ) {
                return status;
            }
        }
    }

    let (ordered, pipe_hint, has_custom_secret) = resolve_ordered_endpoints(override_cfg);
    let mut saw_auth_error: Option<String> = None;

    for (ep, source_kind) in ordered {
        match try_inspect_single_endpoint(
            &agent,
            &ep,
            source_kind,
            has_custom_secret,
            preferred_group,
            configured_slots,
        ) {
            Ok(status) => {
                if let Ok(mut guard) = endpoint_cache().lock() {
                    *guard = Some(CachedEndpointEntry {
                        override_snapshot: ov_cloned,
                        endpoint: ep,
                        source_kind,
                    });
                }
                return status;
            }
            Err("auth_failed") => {
                if saw_auth_error.is_none() {
                    saw_auth_error = Some(ep.base_url.clone());
                }
            }
            Err(_) => continue,
        }
    }

    let note = if let Some(locked_url) = saw_auth_error {
        format!(
            "已检测到外部控制端口（{locked_url}），但控制密码不匹配，请在连接器设置中填写控制密码"
        )
    } else if let Some(pipe_name) = pipe_hint {
        format_pipe_only_note(&pipe_name)
    } else {
        "未检测到本机 Bettbox / Mihomo 外部控制接口（请在 Bettbox「设置 -> 常规」开启外部控制）"
            .into()
    };

    MihomoStatus {
        available: false,
        has_custom_secret,
        note,
        ..MihomoStatus::default()
    }
}

/// 切换策略组节点（支持携带自定义连接器凭据）。
pub fn switch_connector_node(
    override_cfg: Option<&CustomControllerOverride>,
    group: &str,
    node: &str,
    close_connections: bool,
) -> Result<String, String> {
    if group.trim().is_empty() || node.trim().is_empty() {
        return Err("策略组名称与目标节点名称均不能为空".into());
    }
    let (ordered, pipe_hint, _) = resolve_ordered_endpoints(override_cfg);
    let plain_eps: Vec<ControllerEndpoint> = ordered.into_iter().map(|(ep, _)| ep).collect();
    switch_mihomo_node_on_endpoints(
        &plain_eps,
        pipe_hint.as_deref(),
        group,
        node,
        close_connections,
    )
}

/// 在给定端点列表上将 `find-process-mode` 修补为目标值（如 `"strict"`）。
pub fn patch_find_process_mode_on_endpoints(
    endpoints: &[ControllerEndpoint],
    mode: &str,
) -> Result<String, String> {
    let target_mode = mode.trim();
    if target_mode.is_empty() {
        return Err("目标进程查找模式不能为空".into());
    }
    let agent = build_loopback_agent();
    let mut last_err = "未检测到可用的 Bettbox 外部控制接口".to_string();

    for ep in endpoints {
        match verify_mihomo_endpoint(&agent, ep) {
            Ok(_) => {}
            Err("auth_failed") => {
                last_err = "外部控制密码鉴权失败，无法修改进程查找配置".to_string();
                continue;
            }
            Err(_) => continue,
        }

        let cfg_url = format!("{}/configs", ep.base_url);
        let payload = serde_json::json!({ "find-process-mode": target_mode }).to_string();
        match apply_auth(agent.request("PATCH", &cfg_url), ep.secret.as_deref())
            .set("Content-Type", "application/json")
            .send_string(&payload)
        {
            Ok(resp) if (200..300).contains(&resp.status()) => {
                if let Some(rt) = fetch_runtime_configs(&agent, ep) {
                    if !rt.find_process_mode.is_empty()
                        && !rt.find_process_mode.eq_ignore_ascii_case(target_mode)
                    {
                        last_err =
                            format!("已发送修改请求，但内核当前仍为 {}", rt.find_process_mode);
                        continue;
                    }
                }
                return Ok(format!(
                    "已通过外部控制接口将 Bettbox 进程查找模式设为「{target_mode}」"
                ));
            }
            Ok(resp) => {
                last_err = format!("修改进程查找模式返回 HTTP {}", resp.status());
            }
            Err(ureq::Error::Status(code, _)) => {
                last_err = format!("外部控制接口拒绝修改配置（HTTP {code}）");
            }
            Err(_) => continue,
        }
    }

    Err(last_err)
}

/// 通过连接器开启 Bettbox 的 `find-process-mode: strict`。
pub fn fix_bettbox_process_mode(
    override_cfg: Option<&CustomControllerOverride>,
) -> Result<String, String> {
    let (ordered, _, _) = resolve_ordered_endpoints(override_cfg);
    let eps: Vec<ControllerEndpoint> = ordered.into_iter().map(|(ep, _)| ep).collect();
    patch_find_process_mode_on_endpoints(&eps, "strict")
}

fn is_exempt_local_or_private_dest(host: &str, dest_ip: &str) -> bool {
    let hl = host.trim().to_ascii_lowercase();
    if hl == "localhost" || hl.ends_with(".local") || hl.ends_with(".lan") {
        return true;
    }
    let ip_trimmed = dest_ip.trim();
    if ip_trimmed.is_empty() {
        return hl.is_empty();
    }
    let Ok(ip) = ip_trimmed.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                // Mihomo Fake-IP 段 198.18.0.0/15
                || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// 解析 `/connections` JSON，找出命中受保护进程且走 `DIRECT` 出公网的违规连接。
pub fn find_direct_leak_connections<F>(body: &str, is_guarded_proc: &F) -> Vec<ClosedDirectLeak>
where
    F: Fn(&str, &str) -> bool,
{
    let Ok(root) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(conns) = root.get("connections").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut leaks = Vec::new();
    for conn in conns {
        let Some(id) = conn
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(chains) = conn.get("chains").and_then(|v| v.as_array()) else {
            continue;
        };
        if chains.is_empty() {
            continue;
        }
        let is_direct_only = chains
            .first()
            .and_then(|v| v.as_str())
            .is_some_and(|c| c.eq_ignore_ascii_case("DIRECT"));
        if !is_direct_only {
            continue;
        }

        let Some(meta) = conn.get("metadata") else {
            continue;
        };
        let raw_path = meta
            .get("processPath")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let raw_proc = meta.get("process").and_then(|v| v.as_str()).unwrap_or("");
        let path_l = raw_path.to_lowercase();
        let name_l = if !raw_proc.is_empty() {
            raw_proc.to_lowercase()
        } else {
            Path::new(raw_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase()
        };
        if name_l.is_empty() && path_l.is_empty() {
            continue;
        }

        let host = meta.get("host").and_then(|v| v.as_str()).unwrap_or("");
        let dest_ip = meta
            .get("destinationIP")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if is_exempt_local_or_private_dest(host, dest_ip) {
            continue;
        }

        if is_guarded_proc(&name_l, &path_l) {
            let port = meta
                .get("destinationPort")
                .and_then(|v| {
                    v.as_str()
                        .map(ToString::to_string)
                        .or_else(|| v.as_u64().map(|n| n.to_string()))
                })
                .unwrap_or_default();
            let target_host = if !host.is_empty() { host } else { dest_ip };
            let destination = if port.is_empty() {
                target_host.to_string()
            } else {
                format!("{target_host}:{port}")
            };
            let display_proc = if !raw_path.is_empty() {
                raw_path.to_string()
            } else {
                raw_proc.to_string()
            };
            leaks.push(ClosedDirectLeak {
                conn_id: id.to_string(),
                process_path: display_proc,
                destination,
            });
        }
    }
    leaks
}

/// 扫描当前活跃连接并通过 `DELETE /connections/{id}` 秒断受保护 AI 进程的公网 `DIRECT` 连接。
pub fn audit_and_close_direct_leaks<F>(
    override_cfg: Option<&CustomControllerOverride>,
    is_guarded_proc: F,
) -> Vec<ClosedDirectLeak>
where
    F: Fn(&str, &str) -> bool,
{
    let cached_ep = endpoint_cache()
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .filter(|hit| hit.override_snapshot.as_ref() == override_cfg)
        .map(|hit| hit.endpoint);
    if let Some(ep) = cached_ep {
        return audit_and_close_direct_leaks_on_endpoints(&[ep], is_guarded_proc);
    }
    audit_and_close_direct_leaks_on_endpoints(
        &resolve_ordered_endpoints(override_cfg)
            .0
            .into_iter()
            .map(|(ep, _)| ep)
            .collect::<Vec<_>>(),
        is_guarded_proc,
    )
}

/// 在指定端点列表上执行受保护进程公网直连审计与秒断（便于单测注入回环测试服务）。
pub fn audit_and_close_direct_leaks_on_endpoints<F>(
    endpoints: &[ControllerEndpoint],
    is_guarded_proc: F,
) -> Vec<ClosedDirectLeak>
where
    F: Fn(&str, &str) -> bool,
{
    let agent = build_loopback_agent();
    for ep in endpoints {
        if verify_mihomo_endpoint(&agent, ep).is_err() {
            continue;
        }
        let conn_url = format!("{}/connections", ep.base_url);
        let Ok(resp) = apply_auth(agent.get(&conn_url), ep.secret.as_deref()).call() else {
            continue;
        };
        if resp.status() != 200 {
            continue;
        }
        let Ok(body) = resp.into_string() else {
            continue;
        };
        let detected = find_direct_leak_connections(&body, &is_guarded_proc);
        let mut closed = Vec::new();
        for item in detected {
            let del_url = format!(
                "{}/connections/{}",
                ep.base_url,
                percent_encode_segment(&item.conn_id)
            );
            if let Ok(del_resp) = apply_auth(agent.delete(&del_url), ep.secret.as_deref()).call() {
                if (200..300).contains(&del_resp.status()) {
                    closed.push(item);
                }
            }
        }
        return closed;
    }
    Vec::new()
}

fn is_info_banner_node(name: &str) -> bool {
    let low = name.to_lowercase();
    [
        "剩余流量",
        "套餐到期",
        "到期时间",
        "距离下次重置",
        "官网",
        "网址",
        "群组",
        "频道",
        "公告",
        "traffic",
        "expire",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn infer_node_region_code(name: &str) -> Option<&'static str> {
    let upper = name.to_uppercase();
    let table: &[(&str, &[&str])] = &[
        ("HK", &["香港", "HONG KONG", "HONGKONG", "🇭🇰"]),
        ("MO", &["澳门", "MACAU", "MACAO", "🇲🇴"]),
        (
            "CN",
            &["中国", "回国", "内地", "上海", "北京", "深圳", "广州", "🇨🇳"],
        ),
        ("RU", &["俄罗斯", "莫斯科", "RUSSIA", "🇷🇺"]),
        (
            "US",
            &[
                "美国",
                "洛杉矶",
                "圣何塞",
                "西雅图",
                "硅谷",
                "纽约",
                "达拉斯",
                "芝加哥",
                "UNITED STATES",
                "🇺🇸",
            ],
        ),
        ("SG", &["新加坡", "狮城", "SINGAPORE", "🇸🇬"]),
        (
            "JP",
            &["日本", "东京", "大阪", "JAPAN", "TOKYO", "OSAKA", "🇯🇵"],
        ),
        ("TW", &["台湾", "台北", "彰化", "TAIWAN", "TAIPEI", "🇹🇼"]),
        ("KR", &["韩国", "首尔", "春川", "KOREA", "SEOUL", "🇰🇷"]),
        ("GB", &["英国", "伦敦", "UNITED KINGDOM", "LONDON", "🇬🇧"]),
        ("DE", &["德国", "法兰克福", "GERMANY", "FRANKFURT", "🇩🇪"]),
        ("NL", &["荷兰", "阿姆斯特丹", "NETHERLANDS", "🇳🇱"]),
        ("CA", &["加拿大", "多伦多", "温哥华", "CANADA", "🇨🇦"]),
        ("AU", &["澳大利亚", "澳洲", "悉尼", "AUSTRALIA", "🇦🇺"]),
    ];
    for (code, keywords) in table {
        if keywords.iter().any(|kw| upper.contains(kw)) {
            return Some(*code);
        }
    }
    // 检查独立的双字母代码词边界（如 `US-01`、`[SG]`、`HK_BGP`）
    for code in [
        "HK", "MO", "CN", "RU", "US", "SG", "JP", "TW", "KR", "GB", "UK", "DE", "NL", "CA", "AU",
    ] {
        let bytes = upper.as_bytes();
        let cb = code.as_bytes();
        if bytes.len() >= cb.len() {
            for i in 0..=(bytes.len() - cb.len()) {
                if &bytes[i..i + cb.len()] == cb {
                    let prev_alpha = i > 0 && bytes[i - 1].is_ascii_alphabetic();
                    let end = i + cb.len();
                    let next_alpha = end < bytes.len() && bytes[end].is_ascii_alphabetic();
                    if !prev_alpha && !next_alpha {
                        return Some(if code == "UK" { "GB" } else { code });
                    }
                }
            }
        }
    }
    None
}

/// 为熔断前自动故障转移挑选最优的下一个候选节点。
///
/// 排序与过滤为什么这样设计：
/// - 剔除机场订阅中常见的“剩余流量/到期公告”伪节点以及已尝试失败的节点；
/// - 默认拦截 `CN` / `HK` / `MO` / `RU` 等高风控地区（除非用户白名单显式放行该地区）；
/// - 优先选择符合用户白名单地区且具有实测低延迟的节点，最大化单次切流恢复成功率。
pub fn pick_failover_candidate(
    candidates: &[MihomoNodeInfo],
    current_node: &str,
    tried_nodes: &[String],
    allowed_regions: &[String],
) -> Option<String> {
    let normalized_allowed: Vec<String> = allowed_regions
        .iter()
        .map(|r| {
            let u = r.trim().to_ascii_uppercase();
            if u == "UK" {
                "GB".into()
            } else {
                u
            }
        })
        .filter(|r| !r.is_empty())
        .collect();

    let mut scored: Vec<(u8, u32, usize, &str)> = Vec::new();
    for (idx, item) in candidates.iter().enumerate() {
        let name = item.name.trim();
        if name.is_empty()
            || name == current_node.trim()
            || name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("REJECT")
            || tried_nodes.iter().any(|t| t == &item.name)
            || is_info_banner_node(name)
        {
            continue;
        }

        let inferred = infer_node_region_code(name);
        if let Some(code) = inferred {
            if matches!(code, "CN" | "HK" | "MO" | "RU")
                && !normalized_allowed.iter().any(|a| a == code)
            {
                continue;
            }
        }

        let region_rank = match (normalized_allowed.is_empty(), inferred) {
            (false, Some(code)) if normalized_allowed.iter().any(|a| a == code) => 0u8,
            (false, None) => 1u8,
            (false, Some(_)) => continue,
            (true, Some(_)) => 0u8,
            (true, None) => 1u8,
        };

        let delay_rank = item.delay_ms.unwrap_or(9_999);
        let untested_penalty = if item.delay_ms.is_some() { 0u8 } else { 2u8 };
        scored.push((
            region_rank.saturating_add(untested_penalty),
            delay_rank,
            idx,
            item.name.as_str(),
        ));
    }

    scored.sort_by_key(|(tier, delay, idx, _)| (*tier, *delay, *idx));
    scored.first().map(|(_, _, _, name)| (*name).to_string())
}

/// 专为前置机场中转池挑选最优备选中转节点（一级自愈）。
///
/// 为什么不按目标出口白名单地区过滤中转节点：
/// - 链式拨号的最终出口 IP 由静态住宅落地节点决定，前置机场只负责加速中转；
/// - 香港/新加坡/日本专线中转连接美国住宅落地往往延迟最低且最稳，只需排除当前中转、已试中转与信息横幅节点。
pub fn pick_relay_candidate(
    candidates: &[MihomoNodeInfo],
    current_relay: &str,
    tried_relays: &[String],
) -> Option<String> {
    let mut scored: Vec<(u8, u32, usize, &str)> = Vec::new();
    for (idx, item) in candidates.iter().enumerate() {
        let name = item.name.trim();
        if name.is_empty()
            || name == current_relay.trim()
            || name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("REJECT")
            || tried_relays.iter().any(|t| t == &item.name)
            || is_info_banner_node(name)
        {
            continue;
        }
        if infer_node_region_code(name) == Some("CN") {
            continue;
        }
        let untested_penalty = if item.delay_ms.is_some() { 0u8 } else { 1u8 };
        let delay_rank = item.delay_ms.unwrap_or(9_999);
        scored.push((untested_penalty, delay_rank, idx, item.name.as_str()));
    }
    scored.sort_by_key(|(tier, delay, idx, _)| (*tier, *delay, *idx));
    scored.first().map(|(_, _, _, name)| (*name).to_string())
}

/// 规划两级链式故障自愈动作：
/// 1. 一级自愈（保静态 IP）：当前正在链式落地且前置中转重试未达上限 -> 仅切换前置中转节点；
/// 2. 二级自愈（切备用静态落地）：当前落地不可用 -> 切向另一条已启用且已配置的静态落地槽位；
/// 3. 严守底线：开启 `strict_landing_only` 且配置了落地槽位（或处于链式落地）时，全部落地耗尽直接拒降级返回 `HoldBottomLine`。
pub fn plan_chain_failover(
    mihomo: &MihomoStatus,
    configured_slots: &[LandingSlotPublic],
    tried_relays: &[String],
    tried_landings: &[String],
    allowed_regions: &[String],
    strict_landing_only: bool,
) -> FailoverPlan {
    if !mihomo.available || mihomo.active_group.trim().is_empty() {
        return FailoverPlan::NoCandidate;
    }

    let active_slots: Vec<&LandingSlotPublic> = configured_slots
        .iter()
        .filter(|s| s.is_active_configured())
        .collect();

    // 情况 A：当前 AI 策略组正在使用某条链式落地
    if let Some(ref chain) = mihomo.active_chain {
        if tried_relays.len() < MAX_RELAY_RETRIES_PER_LANDING
            && !chain.relay_selector_group.trim().is_empty()
        {
            if let Some(next_relay) =
                pick_relay_candidate(&chain.relay_candidates, &chain.relay_node, tried_relays)
            {
                return FailoverPlan::SwitchRelay {
                    selector_group: chain.relay_selector_group.clone(),
                    target_relay_node: next_relay,
                    landing_node: chain.landing_node.clone(),
                    slot: chain.slot.clone(),
                };
            }
        }

        // 一级换中转已耗尽 -> 进入二级自愈：挑选下一条已配置的备用静态落地节点
        for slot in &active_slots {
            let candidate_name = slot.name.trim();
            if candidate_name == chain.landing_node.trim()
                || tried_landings.iter().any(|t| t == candidate_name)
            {
                continue;
            }
            if mihomo.candidates.iter().any(|c| c.name == candidate_name) {
                return FailoverPlan::SwitchLanding {
                    ai_group: mihomo.active_group.clone(),
                    target_landing_node: candidate_name.to_string(),
                    target_slot: slot.slot.clone(),
                };
            }
        }

        if strict_landing_only {
            return FailoverPlan::HoldBottomLine {
                reason: "严守静态落地底线：当前及所有已配置静态落地节点均不可用，拒绝降级回普通机场节点，维持防火墙隔离保护".into(),
            };
        }
    } else if !active_slots.is_empty() {
        // 情况 B：配置了静态落地但当前未落在链式节点上，优先切回未尝试的静态落地节点
        for slot in &active_slots {
            let candidate_name = slot.name.trim();
            if candidate_name == mihomo.active_node.trim()
                || tried_landings.iter().any(|t| t == candidate_name)
            {
                continue;
            }
            if mihomo.candidates.iter().any(|c| c.name == candidate_name) {
                return FailoverPlan::SwitchLanding {
                    ai_group: mihomo.active_group.clone(),
                    target_landing_node: candidate_name.to_string(),
                    target_slot: slot.slot.clone(),
                };
            }
        }
        if strict_landing_only {
            return FailoverPlan::HoldBottomLine {
                reason: "严守静态落地底线：所有已配置静态落地节点均已尝试或未在策略组就绪，拒绝使用普通机场节点".into(),
            };
        }
    }

    // 常规模式（未配置任何静态落地，或用户主动关闭了严守落地底线）
    if let Some(next_node) = pick_failover_candidate(
        &mihomo.candidates,
        &mihomo.active_node,
        tried_landings,
        allowed_regions,
    ) {
        return FailoverPlan::SwitchRegular {
            ai_group: mihomo.active_group.clone(),
            target_node: next_node,
        };
    }

    FailoverPlan::NoCandidate
}

fn format_js_string(raw: &str) -> String {
    serde_json::to_string(raw).unwrap_or_else(|_| "\"\"".to_string())
}

/// 将 5 槽位链式落地配置安全注入内置完整版 Bettbox 官方兼容模板（`@version 2026112003`）。
pub fn generate_bettbox_override_js_with_slots(slots: &[LandingSlotSecret]) -> String {
    let mut normalized = default_landing_slots_secret();
    for item in normalized.iter_mut() {
        if let Some(found) = slots
            .iter()
            .find(|s| s.slot.trim().eq_ignore_ascii_case(&item.slot))
        {
            item.name = if found.name.trim().is_empty() {
                format!("落地{}", item.slot)
            } else {
                found.name.trim().to_string()
            };
            item.enabled = found.enabled;
            item.server = found.server.trim().to_string();
            item.port = if found.port == 0 { 443 } else { found.port };
            item.username = found.username.trim().to_string();
            item.password = found.password.clone();
            item.udp = found.udp;
        }
    }

    let mut array_lines = Vec::with_capacity(normalized.len() + 2);
    array_lines.push("[".to_string());
    for s in &normalized {
        let srv = if s.server.is_empty() {
            "127.0.0.1"
        } else {
            s.server.as_str()
        };
        let usr = if s.username.is_empty() && !s.enabled {
            "REPLACE_ME"
        } else {
            s.username.as_str()
        };
        let pwd = if s.password.is_empty() && !s.enabled {
            "REPLACE_ME"
        } else {
            s.password.as_str()
        };
        array_lines.push(format!(
            "  {{ name: {}, group: {}, slot: {}, enabled: {}, server: {}, port: {}, username: {}, password: {}, udp: {} }},",
            format_js_string(&s.name),
            format_js_string(&s.group),
            format_js_string(&s.slot),
            if s.enabled { "true" } else { "false" },
            format_js_string(srv),
            s.port,
            format_js_string(usr),
            format_js_string(pwd),
            if s.udp { "true" } else { "false" },
        ));
    }
    array_lines.push("]".to_string());
    let rendered_block = format!(
        "{TEMPLATE_SLOTS_START} {} {TEMPLATE_SLOTS_END}",
        array_lines.join("\n")
    );

    if let (Some(start), Some(end)) = (
        BETTBOX_CHAIN_TEMPLATE_JS.find(TEMPLATE_SLOTS_START),
        BETTBOX_CHAIN_TEMPLATE_JS.find(TEMPLATE_SLOTS_END),
    ) {
        let after_end = end + TEMPLATE_SLOTS_END.len();
        let mut out = String::with_capacity(BETTBOX_CHAIN_TEMPLATE_JS.len() + rendered_block.len());
        out.push_str(&BETTBOX_CHAIN_TEMPLATE_JS[..start]);
        out.push_str(&rendered_block);
        out.push_str(&BETTBOX_CHAIN_TEMPLATE_JS[after_end..]);
        out
    } else {
        BETTBOX_CHAIN_TEMPLATE_JS.to_string()
    }
}

/// 生成默认占位槽位的 Bettbox AI 防护覆写 JS 脚本（兼容无槽位调用）。
pub fn generate_bettbox_override_js(_group_name: &str) -> String {
    generate_bettbox_override_js_with_slots(&default_landing_slots_secret())
}

fn write_text_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建脚本目录 {} 失败：{e}", parent.display()))?;
    }
    let tmp_path = path.with_extension("js.tmp");
    let mut file = fs::File::create(&tmp_path)
        .map_err(|e| format!("创建临时脚本文件 {} 失败：{e}", tmp_path.display()))?;
    file.write_all(content.as_bytes())
        .map_err(|e| format!("写入脚本内容失败：{e}"))?;
    file.sync_all()
        .map_err(|e| format!("同步脚本文件落盘失败：{e}"))?;
    drop(file);
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("替换目标脚本文件 {} 失败：{e}", path.display()))
}

/// 使用默认槽位导出 Bettbox 覆写脚本。
pub fn export_bettbox_override_script(
    data_dir: &Path,
    _group_name: &str,
) -> Result<Vec<PathBuf>, String> {
    export_bettbox_override_script_with_slots(data_dir, &default_landing_slots_secret())
}

/// 将带有用户 5 槽位落地节点配置的完整版 Bettbox 覆写脚本原子写入数据目录及本机 Bettbox `scripts` 目录。
pub fn export_bettbox_override_script_with_slots(
    data_dir: &Path,
    slots: &[LandingSlotSecret],
) -> Result<Vec<PathBuf>, String> {
    let homes = crate::process_win::user_home_dirs();
    let bb_dirs = bettbox_dirs_for_homes(&homes);
    export_bettbox_override_script_to_dirs(data_dir, &bb_dirs, slots)
}

/// 按给定的 Bettbox 根目录列表与守护数据目录导出完整版链式覆写脚本（供单测隔离宿主机真实目录使用）。
pub fn export_bettbox_override_script_to_dirs(
    data_dir: &Path,
    bettbox_dirs: &[PathBuf],
    slots: &[LandingSlotSecret],
) -> Result<Vec<PathBuf>, String> {
    let content = generate_bettbox_override_js_with_slots(slots);
    let mut written = Vec::new();

    // 优先将本机 Bettbox `scripts\claudeguard-ai-guard.js` 放在返回列表首位，方便用户直接复制导入或定位目录
    for bb_dir in bettbox_dirs {
        let scripts_dir = bb_dir.join("scripts");
        if scripts_dir.is_dir() {
            let target = scripts_dir.join("claudeguard-ai-guard.js");
            if write_text_atomic(&target, &content).is_ok() && !written.contains(&target) {
                written.push(target);
            }
        }
    }

    let fallback_copy = data_dir.join("claudeguard-bettbox-override.js");
    write_text_atomic(&fallback_copy, &content)?;
    if !written.contains(&fallback_copy) {
        written.push(fallback_copy);
    }

    Ok(written)
}

/// 检测本机 Bettbox 覆写脚本是否需要用户重新生成并同步（例如槽位变更尚未导出，或旧脚本缺少最新 AI 进程防直连最高优先级规则）。
pub fn inspect_bettbox_script_sync_needed(
    data_dir: &Path,
    has_active_slots: bool,
    slots_dirty_since_export: bool,
    last_exported_version: &str,
) -> Option<String> {
    let homes = crate::process_win::user_home_dirs();
    let bb_dirs = bettbox_dirs_for_homes(&homes);
    inspect_bettbox_script_sync_needed_in_dirs(
        data_dir,
        &bb_dirs,
        has_active_slots,
        slots_dirty_since_export,
        last_exported_version,
    )
}

/// 在给定目录集合下检测 Bettbox 覆写脚本是否需要重新生成同步（支持单测隔离宿主机环境）。
pub fn inspect_bettbox_script_sync_needed_in_dirs(
    data_dir: &Path,
    bettbox_dirs: &[PathBuf],
    has_active_slots: bool,
    slots_dirty_since_export: bool,
    last_exported_version: &str,
) -> Option<String> {
    if slots_dirty_since_export {
        return Some(
            "链式落地槽位配置已变更但尚未同步到覆写脚本，请点击「生成并同步 Bettbox 脚本」使最新节点生效"
                .to_string(),
        );
    }

    let mut candidate_files: Vec<PathBuf> = Vec::new();
    for bb_dir in bettbox_dirs {
        candidate_files.push(bb_dir.join("scripts").join("claudeguard-ai-guard.js"));
    }
    candidate_files.push(data_dir.join("claudeguard-bettbox-override.js"));

    for path in candidate_files {
        if let Ok(raw) = fs::read_to_string(&path) {
            if !raw.contains(BETTBOX_TEMPLATE_VERSION)
                || !raw.contains("aiGuardPriorityRules")
                || !raw.contains("fixedLandingTemplate")
            {
                return Some(format!(
                    "检测到已导出的覆写脚本可升级至 v{BETTBOX_TEMPLATE_VERSION}（AI 固定住宅出口与故障拒绝），请重新点击「生成并同步 Bettbox 脚本」"
                ));
            }
        }
    }

    if has_active_slots && last_exported_version.trim() != BETTBOX_TEMPLATE_VERSION {
        for bb_dir in bettbox_dirs {
            if active_chain_script_lacks_fixed_guard(bb_dir) {
                return Some(format!(
                    "检测到当前 Bettbox 链式脚本缺少 AI 固定住宅出口与故障拒绝规则（v{BETTBOX_TEMPLATE_VERSION}），建议点击「生成并同步 Bettbox 脚本」生成最新防护脚本"
                ));
            }
        }
    }

    None
}

fn active_chain_script_lacks_fixed_guard(bettbox_dir: &Path) -> bool {
    let cfg_path = bettbox_dir.join("config.json");
    let Ok(cfg_raw) = fs::read_to_string(&cfg_path) else {
        return false;
    };
    let Ok(cfg_val) = serde_json::from_str::<serde_json::Value>(&cfg_raw) else {
        return false;
    };
    let cur_pid = cfg_val
        .get("currentProfileId")
        .and_then(|v| {
            v.as_str()
                .map(ToString::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_default();
    if cur_pid.is_empty() {
        return false;
    }
    let Some(script_id) = cfg_val
        .get("profiles")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter().find(|p| {
                p.get("id")
                    .and_then(|v| {
                        v.as_str()
                            .map(ToString::to_string)
                            .or_else(|| v.as_i64().map(|n| n.to_string()))
                    })
                    .as_deref()
                    == Some(cur_pid.as_str())
            })
        })
        .and_then(|p| p.get("scriptId"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };

    let disk_path = bettbox_dir.join("scripts").join(format!("{script_id}.js"));
    let content_opt = fs::read_to_string(&disk_path).ok().or_else(|| {
        cfg_val
            .get("scriptProps")
            .and_then(|sp| sp.get("scripts"))
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|item| item.get("id").and_then(|v| v.as_str()) == Some(script_id))
            })
            .and_then(|item| item.get("content"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
    });

    match content_opt {
        Some(js) => {
            js.contains("landingTemplates")
                && (!js.contains(BETTBOX_TEMPLATE_VERSION)
                    || !js.contains("aiGuardPriorityRules")
                    || !js.contains("fixedLandingTemplate"))
        }
        None => false,
    }
}

/// 从本机 Bettbox 活跃覆写脚本中回读到的 5 槽位链式落地配置结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedBettboxSlots {
    pub slots: Vec<LandingSlotSecret>,
    pub source_label: String,
    pub imported_count: usize,
}

/// 判断落地服务器地址是否为空或模板占位符（如 `127.0.0.1`、`localhost`、`你的ip`、`REPLACE_ME`）。
pub fn is_placeholder_landing_server(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return true;
    }
    let low = s.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "127.0.0.1"
            | "0.0.0.0"
            | "::1"
            | "localhost"
            | "replace_me"
            | "example.com"
            | "your_ip"
            | "your-ip"
    ) || s == "你的ip"
        || s == "你的IP"
}

fn is_placeholder_cred(raw: &str) -> bool {
    let s = raw.trim();
    s.eq_ignore_ascii_case("REPLACE_ME") || s == "你的账号" || s == "你的用户名" || s == "你的密码"
}

fn strip_js_comments_preserving_strings(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if let Some(q) = in_quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' || ch == '`' {
            in_quote = Some(ch);
            out.push(ch);
            continue;
        }
        if ch == '/' {
            if let Some(&'/') = chars.peek() {
                chars.next();
                for c2 in chars.by_ref() {
                    if c2 == '\n' {
                        out.push('\n');
                        break;
                    }
                }
                continue;
            }
            if let Some(&'*') = chars.peek() {
                chars.next();
                let mut prev_star = false;
                for c2 in chars.by_ref() {
                    if prev_star && c2 == '/' {
                        break;
                    }
                    prev_star = c2 == '*';
                }
                out.push(' ');
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn extract_balanced_bracket_slice(
    src: &str,
    open_byte_idx: usize,
    open: char,
    close: char,
) -> Option<&str> {
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    for (rel_idx, ch) in src[open_byte_idx..].char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' || ch == '`' {
            in_quote = Some(ch);
            continue;
        }
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                let end = open_byte_idx + rel_idx + ch.len_utf8();
                return Some(&src[open_byte_idx..end]);
            }
        }
    }
    None
}

fn split_top_level_js_objects(array_body: &str) -> Vec<&str> {
    let mut objects = Vec::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut obj_start: Option<usize> = None;

    for (idx, ch) in array_body.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' || ch == '`' {
            in_quote = Some(ch);
            continue;
        }
        if ch == '{' {
            if depth == 0 {
                obj_start = Some(idx);
            }
            depth += 1;
        } else if ch == '}' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                if let Some(start) = obj_start.take() {
                    objects.push(&array_body[start..=idx]);
                }
            }
        }
    }
    objects
}

fn unescape_js_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if let Ok(code) = u32::from_str_radix(&hex, 16) {
                    if let Some(decoded) = char::from_u32(code) {
                        out.push(decoded);
                    }
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
}

fn parse_js_object_kv(obj_literal: &str) -> Vec<(String, String)> {
    let trimmed = obj_literal.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);

    let mut pairs = Vec::new();
    let bytes = inner.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        // 解析 key（支持无引号标识符或单/双/反引号键名）
        let key = if bytes[pos] == b'\'' || bytes[pos] == b'"' || bytes[pos] == b'`' {
            let quote = bytes[pos] as char;
            pos += 1;
            let start = pos;
            let mut esc = false;
            let mut end_raw = start;
            for (rel, ch) in inner[start..].char_indices() {
                if esc {
                    esc = false;
                    end_raw = start + rel + ch.len_utf8();
                    continue;
                }
                if ch == '\\' {
                    esc = true;
                    end_raw = start + rel + ch.len_utf8();
                } else if ch == quote {
                    end_raw = start + rel;
                    pos = start + rel + 1;
                    break;
                } else {
                    end_raw = start + rel + ch.len_utf8();
                    pos = end_raw;
                }
            }
            unescape_js_string(inner.get(start..end_raw).unwrap_or(""))
        } else {
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b':' && bytes[pos] != b',' {
                pos += 1;
            }
            inner[start..pos].trim().to_string()
        };

        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b':' {
            while pos < bytes.len() && bytes[pos] != b',' {
                pos += 1;
            }
            continue;
        }
        pos += 1; // 跳过 ':'
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        // 解析 value（字符串字面量或数字/布尔原语，支持反引号模板字符串）
        let val = if bytes[pos] == b'\'' || bytes[pos] == b'"' || bytes[pos] == b'`' {
            let quote = bytes[pos] as char;
            pos += 1;
            let start = pos;
            let mut esc = false;
            let mut end_raw = start;
            for (rel, ch) in inner[start..].char_indices() {
                if esc {
                    esc = false;
                    end_raw = start + rel + ch.len_utf8();
                    continue;
                }
                if ch == '\\' {
                    esc = true;
                    end_raw = start + rel + ch.len_utf8();
                } else if ch == quote {
                    end_raw = start + rel;
                    pos = start + rel + 1;
                    break;
                } else {
                    end_raw = start + rel + ch.len_utf8();
                    pos = end_raw;
                }
            }
            unescape_js_string(inner.get(start..end_raw).unwrap_or(""))
        } else {
            let start = pos;
            let mut nested = 0usize;
            while pos < bytes.len() {
                match bytes[pos] {
                    b'[' | b'{' | b'(' => nested += 1,
                    b']' | b'}' | b')' => nested = nested.saturating_sub(1),
                    b',' if nested == 0 => break,
                    _ => {}
                }
                pos += 1;
            }
            inner[start..pos].trim().to_string()
        };

        if !key.is_empty() {
            pairs.push((key, val));
        }
    }

    pairs
}

/// 从 Bettbox 覆写 JS 文本中解析 `landingTemplates` 数组并还原为规范的 5 槽位配置（A~E）。
///
/// 为什么这样设计：
/// - 仅当脚本确实包含 `landingTemplates` 声明时返回 `Some((slots, active_count))`；
/// - 若用户使用的是不含 `landingTemplates` 的自定义脚本，返回 `None`，避免干扰或破坏高阶用户自有配置；
/// - 自动跳过 `127.0.0.1` / `localhost` / `你的ip` / `REPLACE_ME` 等占位槽位，确保顶部标签只点亮真实配置。
pub fn parse_landing_templates_from_js(js_source: &str) -> Option<(Vec<LandingSlotSecret>, usize)> {
    let cleaned = strip_js_comments_preserving_strings(js_source);
    let marker = "landingTemplates";
    let mut search_from = 0usize;
    let mut array_slice: Option<&str> = None;

    while let Some(rel) = cleaned[search_from..].find(marker) {
        let idx = search_from + rel;
        let prev_ok = idx == 0
            || !cleaned[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$');
        let after_idx = idx + marker.len();
        let rest = cleaned[after_idx..].trim_start();
        if prev_ok && rest.starts_with('=') {
            let after_eq = rest[1..].trim_start();
            if let Some(open_rel) = after_eq.find('[') {
                // 仅允许等号和 '[' 之间是空白或标记，不跨越语句分号
                if !after_eq[..open_rel].contains(';') {
                    let abs_open = cleaned.len() - after_eq.len() + open_rel;
                    if let Some(slice) =
                        extract_balanced_bracket_slice(&cleaned, abs_open, '[', ']')
                    {
                        array_slice = Some(slice);
                        break;
                    }
                }
            }
        }
        search_from = after_idx;
    }

    let array_body = array_slice?;
    let inner = array_body
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(array_body);

    let mut result = default_landing_slots_secret();
    let mut active_count = 0usize;

    for (idx, obj_str) in split_top_level_js_objects(inner).into_iter().enumerate() {
        let kvs = parse_js_object_kv(obj_str);
        if kvs.is_empty() {
            continue;
        }
        let get = |k: &str| -> Option<&str> {
            kvs.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };

        let slot_code = get("slot")
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| LANDING_SLOT_CODES.contains(&s.as_str()))
            .or_else(|| {
                get("group")
                    .or_else(|| get("dialer-proxy"))
                    .and_then(|g| g.trim().strip_prefix("链式落地"))
                    .map(|c| c.trim().to_ascii_uppercase())
                    .filter(|s| LANDING_SLOT_CODES.contains(&s.as_str()))
            })
            .or_else(|| LANDING_SLOT_CODES.get(idx).map(|s| (*s).to_string()));

        let Some(code) = slot_code else {
            continue;
        };
        let Some(target) = result
            .iter_mut()
            .find(|s| s.slot.eq_ignore_ascii_case(&code))
        else {
            continue;
        };

        let explicit_enabled = get("enabled")
            .map(|v| !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let server = get("server").unwrap_or("").trim().to_string();
        let port = get("port")
            .and_then(|p| p.trim().parse::<u16>().ok())
            .unwrap_or(0);
        let raw_user = get("username").unwrap_or("").trim();
        let raw_pass = get("password").unwrap_or("").trim();
        let udp = get("udp")
            .map(|v| !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let name = get("name").unwrap_or("").trim();

        let is_valid_active = explicit_enabled
            && !is_placeholder_landing_server(&server)
            && port > 0
            && !is_placeholder_cred(raw_user);

        if is_valid_active {
            target.name = if name.is_empty() {
                format!("落地{code}")
            } else {
                name.to_string()
            };
            target.enabled = true;
            target.server = server;
            target.port = port;
            target.username = if is_placeholder_cred(raw_user) {
                String::new()
            } else {
                raw_user.to_string()
            };
            target.password = if is_placeholder_cred(raw_pass) {
                String::new()
            } else {
                raw_pass.to_string()
            };
            target.udp = udp;
            active_count += 1;
        }
    }

    Some((result, active_count))
}

fn json_value_id_string(val: &serde_json::Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    } else if let Some(n) = val.as_i64() {
        return Some(n.to_string());
    } else if let Some(n) = val.as_u64() {
        return Some(n.to_string());
    }
    None
}

fn read_script_source_for_id(
    dir: &Path,
    script_id: &str,
    script_obj: Option<&serde_json::Value>,
) -> Option<String> {
    let file_path = dir.join("scripts").join(format!("{script_id}.js"));
    if let Ok(raw) = fs::read_to_string(&file_path) {
        if !raw.trim().is_empty() {
            return Some(raw);
        }
    }
    script_obj
        .and_then(|o| o.get("content"))
        .and_then(|c| c.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
}

/// 从单个 Bettbox 数据目录自动回读当前生效覆写脚本中已填好的链式落地节点（兼容三类用户场景）。
///
/// 规则说明：
/// 1. 优先沿 `config.json -> currentProfileId -> profiles[].scriptId -> scripts/<id>.js` 定位当前生效脚本；
/// 2. 若当前订阅明确绑定了脚本但脚本里没有 `landingTemplates`（用户自有自定义脚本），返回 `None` 保持零打扰；
/// 3. 若当前订阅尚未绑定 `scriptId`，再检查 `claudeguard-ai-guard.js` 或 `scriptProps.scripts[]` 中含有效槽位的脚本。
pub fn discover_landing_slots_in_dir(dir: &Path) -> Option<ImportedBettboxSlots> {
    if !dir.exists() {
        return None;
    }

    let cfg_path = dir.join("config.json");
    let cfg_json: Option<serde_json::Value> = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|raw| serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok());

    if let Some(ref cfg) = cfg_json {
        let cur_profile_id = cfg.get("currentProfileId").and_then(json_value_id_string);
        let active_script_id = cfg
            .get("profiles")
            .and_then(|p| p.as_array())
            .and_then(|profiles| {
                if let Some(ref pid) = cur_profile_id {
                    profiles.iter().find(|item| {
                        item.get("id").and_then(json_value_id_string).as_deref()
                            == Some(pid.as_str())
                    })
                } else {
                    profiles.first()
                }
            })
            .and_then(|prof| prof.get("scriptId"))
            .and_then(json_value_id_string);

        let scripts_arr = cfg
            .get("scriptProps")
            .and_then(|sp| sp.get("scripts"))
            .and_then(|arr| arr.as_array());

        if let Some(sid) = active_script_id {
            let script_meta = scripts_arr.and_then(|arr| {
                arr.iter().find(|s| {
                    s.get("id").and_then(json_value_id_string).as_deref() == Some(sid.as_str())
                })
            });
            let label = script_meta
                .and_then(|m| m.get("label"))
                .and_then(|l| l.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("当前活跃脚本");

            if let Some(js_src) = read_script_source_for_id(dir, &sid, script_meta) {
                if let Some((slots, count)) = parse_landing_templates_from_js(&js_src) {
                    if count > 0 {
                        return Some(ImportedBettboxSlots {
                            slots,
                            source_label: format!("Bettbox 活跃脚本「{label}」"),
                            imported_count: count,
                        });
                    }
                }
            }
            // 当前订阅已明确绑定自定义脚本且不含有效链式落地模板，尊重原配置直接返回 None
            return None;
        }

        // 未绑定 scriptId 时，按脚本列表顺序尝试发现含有效落地槽位的脚本
        if let Some(arr) = scripts_arr {
            for item in arr {
                if let Some(sid) = item.get("id").and_then(json_value_id_string) {
                    let label = item
                        .get("label")
                        .and_then(|l| l.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Bettbox 脚本");
                    if let Some(js_src) = read_script_source_for_id(dir, &sid, Some(item)) {
                        if let Some((slots, count)) = parse_landing_templates_from_js(&js_src) {
                            if count > 0 {
                                return Some(ImportedBettboxSlots {
                                    slots,
                                    source_label: format!("Bettbox 脚本「{label}」"),
                                    imported_count: count,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 兜底检查 ClaudeGuard 已同步过的脚本
    let cg_js = dir.join("scripts").join("claudeguard-ai-guard.js");
    if let Ok(raw) = fs::read_to_string(&cg_js) {
        if let Some((slots, count)) = parse_landing_templates_from_js(&raw) {
            if count > 0 {
                return Some(ImportedBettboxSlots {
                    slots,
                    source_label: "Bettbox 脚本「claudeguard-ai-guard.js」".into(),
                    imported_count: count,
                });
            }
        }
    }

    None
}

/// 扫描本机所有用户目录下的 Bettbox 数据目录，回读当前活跃脚本中的 5 槽位链式落地配置。
pub fn discover_landing_slots_from_bettbox() -> Option<ImportedBettboxSlots> {
    let homes = crate::process_win::user_home_dirs();
    for bb_dir in bettbox_dirs_for_homes(&homes) {
        if let Some(found) = discover_landing_slots_in_dir(&bb_dir) {
            return Some(found);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn discovers_bettbox_control_port_and_config_secret() {
        let tmp = std::env::temp_dir().join(format!("cg-bettbox-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("profiles")).unwrap();

        fs::write(tmp.join("Bettbox.control.port"), "9093\n").unwrap();
        fs::write(
            tmp.join("config.json"),
            r#"{"clashConfig":{"externalControllerSecret":"bb-sec-123","mixedPort":7890}}"#,
        )
        .unwrap();

        let eps = discover_bettbox_endpoints_in_dir(&tmp);
        let _ = fs::remove_dir_all(&tmp);

        assert!(eps.contains(&ControllerEndpoint {
            base_url: "http://127.0.0.1:9093".into(),
            secret: Some("bb-sec-123".into()),
        }));
        assert_eq!(
            normalize_user_controller_input("9090").as_deref(),
            Some("http://127.0.0.1:9090")
        );
        assert!(normalize_user_controller_input("198.51.100.10:9090").is_none());
    }

    #[test]
    fn parses_runtime_configs_and_patches_find_process_mode() {
        let cfg_body = r#"{
            "port": 0,
            "mixed-port": 7890,
            "find-process-mode": "off",
            "tun": { "enable": true }
        }"#;
        let parsed = parse_runtime_configs_json(cfg_body).expect("parse configs");
        assert_eq!(parsed.mixed_port, Some(7890));
        assert!(parsed.tun_enabled);
        assert_eq!(parsed.find_process_mode, "off");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut patch_seen = String::new();
            for step in 0..3 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut raw_bytes = Vec::new();
                    let mut buf = [0u8; 2048];
                    loop {
                        match sock.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                raw_bytes.extend_from_slice(&buf[..n]);
                                let cur = String::from_utf8_lossy(&raw_bytes);
                                if step != 1 && cur.contains("\r\n\r\n") {
                                    break;
                                }
                                if step == 1 && cur.contains("\r\n\r\n") && cur.ends_with('}') {
                                    break;
                                }
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&raw_bytes).into_owned();
                    let resp = match step {
                        0 => {
                            let b = r#"{"meta":true,"version":"v1.19.12"}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        }
                        1 => {
                            patch_seen = req;
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        }
                        _ => {
                            let b = r#"{"mixed-port":7890,"find-process-mode":"strict","tun":{"enable":false}}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes());
                }
            }
            patch_seen
        });

        let ep = ControllerEndpoint {
            base_url: format!("http://{addr}"),
            secret: Some("demo-token".into()),
        };
        let msg = patch_find_process_mode_on_endpoints(&[ep], "strict").expect("patch strict");
        assert!(msg.contains("strict"));
        let captured = server.join().unwrap();
        assert!(captured.starts_with("PATCH /configs "));
        assert!(captured.contains(r#"{"find-process-mode":"strict"}"#));
    }

    #[test]
    fn detects_and_closes_only_public_direct_leaks_for_guarded_processes() {
        let conns_json = r#"{
            "connections": [
                {
                    "id": "leak-ag-1",
                    "chains": ["DIRECT"],
                    "metadata": {
                        "processPath": "C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe",
                        "host": "daily-cloudcode-pa.googleapis.com",
                        "destinationIP": "198.51.100.42",
                        "destinationPort": "443"
                    }
                },
                {
                    "id": "local-ag-loopback",
                    "chains": ["DIRECT"],
                    "metadata": {
                        "processPath": "C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe",
                        "host": "localhost",
                        "destinationIP": "127.0.0.1",
                        "destinationPort": "51234"
                    }
                },
                {
                    "id": "proxied-ag-ok",
                    "chains": ["US-LAX-01", "🛡️ AI 静态严选"],
                    "metadata": {
                        "processPath": "C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe",
                        "host": "daily-cloudcode-pa.googleapis.com",
                        "destinationIP": "198.51.100.42",
                        "destinationPort": "443"
                    }
                }
            ]
        }"#;

        let leaks = find_direct_leak_connections(conns_json, &|name_l, path_l| {
            name_l == "antigravity.exe" || path_l.contains(r"\programs\antigravity\")
        });
        assert_eq!(leaks.len(), 1);
        assert_eq!(leaks[0].conn_id, "leak-ag-1");
        assert_eq!(
            leaks[0].destination,
            "daily-cloudcode-pa.googleapis.com:443"
        );
    }

    #[test]
    fn picks_best_failover_candidate_and_generates_bettbox_override() {
        let candidates = vec![
            MihomoNodeInfo {
                name: "剩余流量：88.5 GB".into(),
                delay_ms: Some(10),
            },
            MihomoNodeInfo {
                name: "🇭🇰 香港 BGP 01".into(),
                delay_ms: Some(25),
            },
            MihomoNodeInfo {
                name: "🇺🇸 美国 洛杉矶 01".into(),
                delay_ms: Some(130),
            },
            MihomoNodeInfo {
                name: "🇸🇬 新加坡 02".into(),
                delay_ms: Some(52),
            },
        ];

        let next = pick_failover_candidate(
            &candidates,
            "🇺🇸 美国 洛杉矶 01",
            &[],
            &["US".into(), "SG".into()],
        );
        assert_eq!(next.as_deref(), Some("🇸🇬 新加坡 02"));

        let script = generate_bettbox_override_js("");
        assert!(script.contains("const Compatible_With_Bettbox"));
        assert!(script.contains("newConfig['find-process-mode'] = 'strict'"));
        assert!(script.contains("PROCESS-NAME,Antigravity.exe,AI"));
        assert!(script.contains("daily-cloudcode-pa.googleapis.com,AI"));
    }

    #[test]
    fn resolves_chain_topology_plans_two_stage_failover_and_holds_bottom_line() {
        let slots = vec![
            LandingSlotPublic {
                slot: "A".into(),
                group: "链式落地A".into(),
                name: "美国住宅-A".into(),
                enabled: true,
                server: "198.51.100.11".into(),
                port: 443,
                username: "user-a".into(),
                has_password: true,
                udp: true,
            },
            LandingSlotPublic {
                slot: "B".into(),
                group: "链式落地B".into(),
                name: "美国住宅-B".into(),
                enabled: true,
                server: "203.0.113.22".into(),
                port: 9868,
                username: "user-b".into(),
                has_password: true,
                udp: true,
            },
        ];

        let proxies_json = r#"{
            "proxies": {
                "AI": {
                    "type": "Selector",
                    "now": "美国住宅-A",
                    "all": ["美国住宅-A", "美国住宅-B", "🇺🇸 普通机场01"]
                },
                "美国住宅-A": { "type": "Socks5", "dialer-proxy": "链式落地A" },
                "美国住宅-B": { "type": "Socks5", "dialer-proxy": "链式落地B" },
                "链式落地A": { "type": "Selector", "now": "美国-A", "all": ["美国-A", "香港-A"] },
                "美国-A": {
                    "type": "Selector",
                    "now": "🇺🇸 中转01",
                    "all": ["🇺🇸 中转01", "🇭🇰 专线中转02", "🇯🇵 东京中转03"]
                },
                "🇺🇸 中转01": { "type": "VLESS", "history": [{"delay": 140}] },
                "🇭🇰 专线中转02": { "type": "VLESS", "history": [{"delay": 38}] },
                "🇯🇵 东京中转03": { "type": "VLESS", "history": [{"delay": 62}] },
                "🇺🇸 普通机场01": { "type": "VLESS", "history": [{"delay": 90}] }
            }
        }"#;

        let chain = resolve_active_chain_topology(proxies_json, "美国住宅-A", &slots)
            .expect("must resolve active landing chain");
        assert_eq!(chain.slot, "A");
        assert_eq!(chain.chain_group, "链式落地A");
        assert_eq!(chain.region_slot_group, "美国-A");
        assert_eq!(chain.relay_selector_group, "美国-A");
        assert_eq!(chain.relay_node, "🇺🇸 中转01");

        let mihomo = MihomoStatus {
            available: true,
            active_group: "AI".into(),
            active_node: "美国住宅-A".into(),
            candidates: vec![
                MihomoNodeInfo {
                    name: "美国住宅-A".into(),
                    delay_ms: Some(120),
                },
                MihomoNodeInfo {
                    name: "美国住宅-B".into(),
                    delay_ms: Some(150),
                },
                MihomoNodeInfo {
                    name: "🇺🇸 普通机场01".into(),
                    delay_ms: Some(90),
                },
            ],
            active_chain: Some(chain),
            ..MihomoStatus::default()
        };

        // 1. 一级自愈：优先切最低延迟前置中转（含香港专线中转），保持静态住宅落地 A 不变！
        let stage1 = plan_chain_failover(&mihomo, &slots, &[], &[], &["US".into()], true);
        assert_eq!(
            stage1,
            FailoverPlan::SwitchRelay {
                selector_group: "美国-A".into(),
                target_relay_node: "🇭🇰 专线中转02".into(),
                landing_node: "美国住宅-A".into(),
                slot: "A".into(),
            }
        );

        // 2. 二级自愈：当前落地已连续更换 2 次中转仍失败 -> 切至备用静态落地 B！
        let stage2 = plan_chain_failover(
            &mihomo,
            &slots,
            &["🇭🇰 专线中转02".into(), "🇯🇵 东京中转03".into()],
            &["美国住宅-A".into()],
            &["US".into()],
            true,
        );
        assert_eq!(
            stage2,
            FailoverPlan::SwitchLanding {
                ai_group: "AI".into(),
                target_landing_node: "美国住宅-B".into(),
                target_slot: "B".into(),
            }
        );

        // 3. 严守底线：A 和 B 全部尝试失效后，绝不降级回 `🇺🇸 普通机场01`！
        let bottom_line = plan_chain_failover(
            &mihomo,
            &slots,
            &["🇭🇰 专线中转02".into(), "🇯🇵 东京中转03".into()],
            &["美国住宅-A".into(), "美国住宅-B".into()],
            &["US".into()],
            true,
        );
        assert!(matches!(bottom_line, FailoverPlan::HoldBottomLine { .. }));

        // 4. 完整模板渲染验证：正确注入自定义落地 A/B 并自动转义字符
        let rendered = generate_bettbox_override_js_with_slots(&[LandingSlotSecret {
            slot: "A".into(),
            group: "链式落地A".into(),
            name: "美国静态-A".into(),
            enabled: true,
            server: "198.51.100.11".into(),
            port: 9868,
            username: "u_demo".into(),
            password: "p\"demo\\1".into(),
            udp: true,
        }]);
        assert!(rendered.contains("\"美国静态-A\""));
        assert!(rendered.contains("\"198.51.100.11\""));
        assert!(rendered.contains("\"p\\\"demo\\\\1\""));
        assert!(rendered.contains("activeLandingTemplates"));
    }

    #[test]
    fn parses_landing_templates_and_handles_all_three_bettbox_cohorts() {
        // 1. 场景 B：老用户活跃脚本含 2 条真实落地 + 3 条占位符
        let js = r#"
        // 顶部注释
        const landingTemplates = [
          { name: '美国住宅-测试A', group: '链式落地A', slot: 'A', server: '198.51.100.11', port: 9868, username: 'user_a', password: 'pw\'a\\1', udp: true },
          { name: "美国住宅-测试B", group: "链式落地B", slot: "B", server: "203.0.113.22", port: 8443, username: "user_b", password: "pw\"b", udp: false },
          { name: '落地C', group: '链式落地C', slot: 'C', server: '127.0.0.1', port: 443, username: 'REPLACE_ME', password: 'REPLACE_ME', udp: true },
          { name: '落地D', group: '链式落地D', slot: 'D', server: '你的ip', port: 443, username: '你的账号', password: '你的密码', udp: true },
          { name: '落地E', group: '链式落地E', slot: 'E', enabled: false, server: '192.0.2.55', port: 443, username: 'u', password: 'p', udp: true },
        ];
        "#;
        let (slots, count) = parse_landing_templates_from_js(js).expect("must parse templates");
        assert_eq!(count, 2);
        assert_eq!(slots.len(), 5);
        assert!(slots[0].enabled);
        assert_eq!(slots[0].name, "美国住宅-测试A");
        assert_eq!(slots[0].server, "198.51.100.11");
        assert_eq!(slots[0].port, 9868);
        assert_eq!(slots[0].username, "user_a");
        assert_eq!(slots[0].password, "pw'a\\1");
        assert!(slots[0].udp);

        assert!(slots[1].enabled);
        assert_eq!(slots[1].name, "美国住宅-测试B");
        assert_eq!(slots[1].server, "203.0.113.22");
        assert_eq!(slots[1].port, 8443);
        assert_eq!(slots[1].password, "pw\"b");
        assert!(!slots[1].udp);

        // 占位与显式禁用槽位保持关闭空白
        assert!(!slots[2].enabled);
        assert!(!slots[3].enabled);
        assert!(!slots[4].enabled);

        // 2. 从模拟 Bettbox 目录沿 currentProfileId -> scriptId -> scripts/<id>.js 精准导入
        let tmp = std::env::temp_dir().join(format!("cg-bettbox-import-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("scripts")).unwrap();

        // 场景 A：新装 Bettbox 无任何配置 -> None
        assert!(discover_landing_slots_in_dir(&tmp).is_none());

        fs::write(tmp.join("scripts").join("sid-1.js"), js).unwrap();
        fs::write(
            tmp.join("scripts").join("sid-custom.js"),
            "function main(config) { return config; }",
        )
        .unwrap();
        fs::write(
            tmp.join("config.json"),
            r#"{
                "currentProfileId": "1001",
                "profiles": [
                    { "id": "1001", "label": "sub", "scriptId": "sid-1" }
                ],
                "scriptProps": {
                    "scripts": [
                        { "id": "sid-1", "label": "多IP融合" },
                        { "id": "sid-custom", "label": "极简自定义" }
                    ]
                }
            }"#,
        )
        .unwrap();

        let imported = discover_landing_slots_in_dir(&tmp).expect("must import active script");
        assert_eq!(imported.imported_count, 2);
        assert!(imported.source_label.contains("多IP融合"));
        assert_eq!(imported.slots[0].name, "美国住宅-测试A");

        // 3. 场景 C：当前订阅切到不含 landingTemplates 的自定义脚本 -> 返回 None 零打扰
        fs::write(
            tmp.join("config.json"),
            r#"{
                "currentProfileId": "1001",
                "profiles": [
                    { "id": "1001", "label": "sub", "scriptId": "sid-custom" }
                ],
                "scriptProps": {
                    "scripts": [
                        { "id": "sid-1", "label": "多IP融合" },
                        { "id": "sid-custom", "label": "极简自定义" }
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(discover_landing_slots_in_dir(&tmp).is_none());

        // 4. 导出覆写脚本时优先返回 Bettbox scripts\claudeguard-ai-guard.js
        let data_tmp = tmp.join("daemon-data");
        fs::create_dir_all(&data_tmp).unwrap();
        let exported = export_bettbox_override_script_to_dirs(
            &data_tmp,
            std::slice::from_ref(&tmp),
            &default_landing_slots_secret(),
        )
        .expect("export must succeed");
        assert_eq!(exported.len(), 2);
        assert!(exported[0].ends_with("claudeguard-ai-guard.js"));
        assert!(exported[1].ends_with("claudeguard-bettbox-override.js"));

        // 5. 脚本同步检测：导出最新模板并记录版本号后无需重复提醒；若槽位脏标记置位或脚本版本落后则立即触发提醒
        assert!(inspect_bettbox_script_sync_needed_in_dirs(
            &data_tmp,
            std::slice::from_ref(&tmp),
            true,
            false,
            BETTBOX_TEMPLATE_VERSION,
        )
        .is_none());
        assert!(inspect_bettbox_script_sync_needed_in_dirs(
            &data_tmp,
            std::slice::from_ref(&tmp),
            true,
            true,
            BETTBOX_TEMPLATE_VERSION,
        )
        .is_some());
        fs::write(
            tmp.join("scripts").join("claudeguard-ai-guard.js"),
            "// @version 2026112003\nconst landingTemplates = [];\n",
        )
        .unwrap();
        assert!(inspect_bettbox_script_sync_needed_in_dirs(
            &data_tmp,
            std::slice::from_ref(&tmp),
            true,
            false,
            BETTBOX_TEMPLATE_VERSION,
        )
        .is_some());

        // A version stamp and the legacy priority marker alone do not prove fixed routing.
        fs::write(
            tmp.join("scripts").join("claudeguard-ai-guard.js"),
            format!("// @version {BETTBOX_TEMPLATE_VERSION}\nconst landingTemplates = [];\n// aiGuardPriorityRules\n"),
        )
        .unwrap();
        assert!(inspect_bettbox_script_sync_needed_in_dirs(
            &data_tmp,
            std::slice::from_ref(&tmp),
            true,
            false,
            BETTBOX_TEMPLATE_VERSION,
        )
        .is_some());

        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod unified_setup_tests {
    use super::*;

    fn slot() -> LandingSlotSecret {
        LandingSlotSecret {
            enabled: true,
            server: "residential.example".into(),
            port: 1080,
            username: " user ".into(),
            password: " pass ".into(),
            ..Default::default()
        }
    }

    #[test]
    fn discovers_concrete_nodes_outside_selected_group_and_excludes_policies() {
        let nodes = parse_setup_nodes(
            r#"{"proxies":{
            "DIRECT":{"type":"Direct"},"REJECT":{"type":"Reject"},
            "AI":{"type":"Selector","all":["node-a"]},
            "automatic":{"type":"URLTest","all":["node-b"]},
            "node-b":{"type":"Vless","history":[{"delay":21}]},
            "node-a":{"type":"Shadowsocks"},
            "residential":{"type":"Socks5"},"unknown":{"type":"mystery"}
        }}"#,
            &["residential".into()],
        )
        .unwrap();
        assert_eq!(
            nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            vec!["node-a", "node-b"]
        );
        assert_eq!(nodes[1].delay_ms, Some(21));
        assert!(parse_setup_nodes("{}", &[]).is_err());
    }

    #[test]
    fn renderer_validates_before_export_and_preserves_authentication_bytes() {
        let names = vec!["Claude.exe".into(), "claude.exe".into()];
        let js = generate_unified_setup_js("airport", &slot(), &names).unwrap();
        assert!(js.contains(r#""username":" user ""#));
        assert!(js.contains(r#""password":" pass ""#));
        assert!(js.contains(r#""dialer-proxy":"airport""#));
        assert!(js.contains(r#"const cgProcesses = ["Claude.exe"]"#));
        assert!(!js.contains("/*__CG_PROXY__*/null"));
        for process in ["C:\\Claude.exe", "a.exe,DIRECT", "bad\n.exe", ".exe"] {
            assert!(generate_unified_setup_js("airport", &slot(), &[process.into()]).is_err());
        }
        assert!(generate_unified_setup_js("DIRECT", &slot(), &names).is_err());
        let mut local = slot();
        local.server = "::1".into();
        assert!(generate_unified_setup_js("airport", &local, &names).is_err());
    }

    #[test]
    fn export_is_isolated_and_preserves_existing_bettbox_configuration() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("guard");
        let bb = tmp.path().join("bettbox");
        fs::create_dir_all(bb.join("scripts")).unwrap();
        fs::write(bb.join("config.json"), "original config").unwrap();
        fs::write(bb.join("scripts/original.js"), "original script").unwrap();
        let js = generate_unified_setup_js("airport", &slot(), &["Claude.exe".into()]).unwrap();
        let paths = export_unified_setup_to_dirs(&data, &[bb.clone()], &js).unwrap();
        assert_eq!(paths.len(), 2);
        assert_eq!(fs::read_to_string(&paths[0]).unwrap(), js);
        assert_eq!(
            fs::read_to_string(bb.join("config.json")).unwrap(),
            "original config"
        );
        assert_eq!(
            fs::read_to_string(bb.join("scripts/original.js")).unwrap(),
            "original script"
        );
    }
}
