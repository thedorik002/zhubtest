//! Combined routing has its own policy. The ordinary VPN's "direct" rules never participate.
use crate::{vpn, AppRouteRule, ZhubError, ZhubResult};
use std::collections::HashSet;

pub(crate) fn validate(
    rules: Vec<AppRouteRule>,
    default_route: &str,
) -> ZhubResult<Vec<AppRouteRule>> {
    if !matches!(default_route, "zapret" | "vpn" | "direct") || rules.len() > 4096 {
        return Err(ZhubError::validation(
            "combined",
            "Invalid default route or too many rules",
        ));
    }
    let mut keys = HashSet::new();
    let mut clean = Vec::with_capacity(rules.len());
    for r in rules {
        let process = r.process.trim();
        if !matches!(r.route.as_str(), "zapret" | "vpn" | "direct")
            || process.len() > 512
            || r.process.chars().any(char::is_control)
            || matches!(process, "" | "." | "..")
            || process.ends_with(['/', '\\'])
            || process.contains(['*', '?', '"'])
        {
            return Err(ZhubError::validation(
                "combined_rules",
                "Invalid executable or route",
            ));
        }
        let (kind, normalized) =
            vpn::normalize_rule_process_for_platform(process, cfg!(target_os = "linux"))
                .ok_or_else(|| {
                    ZhubError::validation(
                        "combined_rules",
                        "Use a process name or an absolute path for this OS",
                    )
                })?;
        if kind == "process_name" && process.contains(['/', '\\', ':']) {
            return Err(ZhubError::validation(
                "combined_rules",
                "Relative paths are not supported",
            ));
        }
        let key = if cfg!(windows) {
            normalized.replace('/', "\\").to_lowercase()
        } else {
            process.to_owned()
        };
        if !keys.insert(key) {
            return Err(ZhubError::validation(
                "combined_rules",
                "Duplicate executable rule",
            ));
        }
        clean.push(AppRouteRule {
            process: process.into(),
            route: r.route,
        });
    }
    Ok(clean)
}

/// An absolute path on a different OS is not an executable name. Never broaden
/// a narrow rule during backup restore. Report omitted paths to the user.
pub(crate) fn restore_rules(
    mut rules: Vec<AppRouteRule>,
    default_route: &str,
) -> ZhubResult<(Vec<AppRouteRule>, usize)> {
    let count = rules.len();
    if count > 4096 {
        return Err(ZhubError::validation("combined_rules", "Too many rules"));
    }
    rules.retain(|rule| {
        let path = rule.process.trim();
        if cfg!(target_os = "linux") {
            !vpn::is_windows_abs_path(path)
        } else {
            !path.starts_with('/')
        }
    });
    let skipped = count - rules.len();
    Ok((validate(rules, default_route)?, skipped))
}

use crate::VpnProfileSecret;
use serde_json::{json, Value};

/// Capture restrictions live only for the lifetime of a combined session.
#[derive(Clone, Debug)]
pub(crate) struct CaptureScope {
    #[cfg(windows)]
    peers: Vec<std::net::IpAddr>,
    #[cfg(windows)]
    bypass: Option<std::sync::Arc<crate::direct_relay::Relay>>,
}

#[cfg(windows)]
impl CaptureScope {
    // WinDivert's network layer has no process identity. Keep both sides of the
    // TUN and every actual peer out of the strategy's native capture expression.
    pub(crate) fn windows_filter(&self, native: &str) -> String {
        let mut filter = format!("({})", native.trim());
        for ip in [
            "172.29.209.1".parse().unwrap(),
            "fd77:7a68:7562::1".parse().unwrap(),
        ]
        .iter()
        .chain(self.peers.iter())
        {
            let family = if ip.is_ipv4() { "ip" } else { "ipv6" };
            filter.push_str(&format!(
                " and (not {family} or ({family}.SrcAddr != {ip} and {family}.DstAddr != {ip}))"
            ));
        }
        if self.bypass.is_some() {
            filter.push_str(crate::direct_relay::FILTER);
        }
        filter
    }

    async fn for_config(cfg: &mut Value) -> ZhubResult<Self> {
        use std::{collections::BTreeSet, net::IpAddr, time::Duration};
        let hosts: Vec<String> =
            if let Some(peers) = cfg.pointer("/endpoints/0/peers").and_then(Value::as_array) {
                peers
                    .iter()
                    .filter_map(|p| p["address"].as_str().map(str::to_owned))
                    .collect()
            } else {
                cfg.pointer("/outbounds/1/server")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .into_iter()
                    .collect()
            };
        if hosts.is_empty() || hosts.len() > 16 {
            return Err(ZhubError::Config("Expected 1–16 VPN endpoints".into()));
        }
        let mut ips = BTreeSet::new();
        let mut predefined = serde_json::Map::new();
        for host in hosts {
            let host = host.trim_matches(['[', ']']);
            if let Ok(ip) = host.parse::<IpAddr>() {
                ips.insert(ip);
                continue;
            }
            let addrs: BTreeSet<_> =
                tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, 0)))
                    .await
                    .map_err(|_| ZhubError::Network("VPN server DNS lookup timed out".into()))??
                    .map(|s| s.ip())
                    .take(8)
                    .collect();
            if addrs.is_empty() {
                return Err(ZhubError::Network(
                    "No addresses found for VPN server".into(),
                ));
            }
            ips.extend(&addrs);
            predefined.insert(host.to_owned(), json!(addrs));
        }
        if !predefined.is_empty() {
            // Keep the hostname (TLS/SNI) while pinning DNS to the exact WinDivert exclusions.
            cfg["dns"]["servers"].as_array_mut().unwrap().push(json!({
                "type":"hosts", "tag":"combined-peers", "predefined": predefined
            }));
            if cfg.pointer("/endpoints/0/peers").is_some() {
                cfg["endpoints"][0]["domain_resolver"] = json!("combined-peers");
            } else {
                cfg["outbounds"][1]["domain_resolver"] = json!("combined-peers");
            }
        }
        Ok(Self {
            peers: ips.into_iter().collect(),
            bypass: None,
        })
    }
}

pub(crate) fn local_profile() -> VpnProfileSecret {
    VpnProfileSecret {
        id: String::new(),
        name: "Zapret".into(),
        kind: "local-split".into(),
        outbound: Some(json!({"type":"direct"})),
        endpoint: None,
        awg_config: None,
        ovpn_config: None,
        source_url: None,
        source_group: None,
    }
}

/// A disabled component cannot receive traffic. Explicit direct rules always
/// survive. The fallback moves to the only enabled component if necessary.
pub(crate) fn effective(
    mode: &str,
    fallback: &str,
    rules: &[AppRouteRule],
) -> (String, Vec<AppRouteRule>) {
    let pick = |route: &str| match (mode, route) {
        ("vpn", "zapret") => "vpn".to_string(),
        ("zapret", "vpn") => "zapret".to_string(),
        _ => route.to_string(),
    };
    (
        pick(fallback),
        rules
            .iter()
            .map(|r| AppRouteRule {
                process: r.process.clone(),
                route: pick(&r.route),
            })
            .collect(),
    )
}

pub(crate) fn vpn_only(
    profile: &VpnProfileSecret,
    rules: Vec<AppRouteRule>,
    fallback: &str,
) -> ZhubResult<Value> {
    let mut routes = validate(rules, fallback)?;
    routes.sort_by_key(|r| !r.process.contains(['/', '\\']));
    let mut cfg = vpn::build_singbox_config(profile, &[], None, fallback)?;
    // A killed auto_redirect process leaves nftables intercepting connections
    // after its TUN disappears. Use the same strict TUN routing as combined mode.
    #[cfg(target_os = "linux")]
    if let Some(tun) = cfg["inbounds"][1].as_object_mut() {
        tun.remove("auto_redirect");
    }
    add_process_rules(&mut cfg, routes, |r| {
        if r == "direct" {
            "direct"
        } else {
            "vpn"
        }
    });
    Ok(cfg)
}

pub(crate) fn process_match(process: String) -> (&'static str, String) {
    // sing-box compares process_name and process_path case-sensitively even on
    // Windows. Match the entire path or just its final component. All user
    // input is escaped, the user cannot provide executable regular expressions.
    #[cfg(windows)]
    let (key, value) = {
        let path = process.replace('/', "\\");
        let prefix = if path.contains('\\') {
            r"(?i)^"
        } else {
            r"(?i)(^|[\\/])"
        };
        (
            "process_path_regex",
            format!("{prefix}{}$", regex::escape(&path)),
        )
    };
    #[cfg(not(windows))]
    let (key, value) = (
        if process.starts_with('/') {
            "process_path"
        } else {
            "process_name"
        },
        process,
    );
    (key, value)
}

fn add_process_rules(
    cfg: &mut Value,
    routes: Vec<AppRouteRule>,
    output: impl Fn(&str) -> &'static str,
) {
    let generated = cfg["route"]["rules"]
        .as_array_mut()
        .expect("sing-box route template");
    for rule in routes {
        let outbound = output(&rule.route);
        let (key, value) = process_match(rule.process);
        generated.push(json!({ (key): [value], "action": "route", "outbound": outbound }));
    }
    cfg["route"]["find_process"] = json!(true);
}

pub(crate) async fn prepare(
    profile: &VpnProfileSecret,
    rules: Vec<AppRouteRule>,
    default_route: &str,
) -> ZhubResult<(Value, CaptureScope)> {
    if matches!(profile.kind.as_str(), "openvpn" | "amneziawg")
        || (profile.outbound.is_none() && profile.endpoint.is_none())
    {
        return Err(ZhubError::validation(
            "combined_profile",
            "Combined mode requires a sing-box profile",
        ));
    }
    let mut routes = validate(rules, default_route)?;
    // A precise path wins over the generic process name. Keep LAN and DNS rules first.
    routes.sort_by_key(|r| !r.process.contains(['/', '\\']));
    let output = |route: &str| match route {
        "vpn" => "vpn",
        "direct" => "bypass",
        _ => "direct", // The existing marked outbound belongs to Zapret.
    };
    // Reserve the direct output before starting capture: a later edit must not restart WinWS.
    let mut cfg = vpn::build_singbox_config(profile, &[], None, "direct")?;
    cfg["route"]["final"] = json!(output(default_route));
    cfg["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"direct", "tag":"bypass"}));
    add_process_rules(&mut cfg, routes, output);

    #[cfg(windows)]
    let scope = {
        let mut scope = if profile.kind == "local-split" {
            CaptureScope {
                peers: vec![],
                bypass: None,
            }
        } else {
            CaptureScope::for_config(&mut cfg).await?
        };
        let (relay, outbound) = crate::direct_relay::start().await?;
        *cfg["outbounds"].as_array_mut().unwrap().last_mut().unwrap() = outbound;
        scope.bypass = Some(relay);
        scope
    };
    #[cfg(not(windows))]
    let scope = {
        // auto_redirect reserves its own marks, so use auto_route + strict_route.
        cfg["inbounds"][1]
            .as_object_mut()
            .unwrap()
            .remove("auto_redirect");
        cfg["outbounds"][0]["routing_mark"] = json!(crate::linux_fw::COMBINED_MARK);
        CaptureScope {}
    };
    if profile.kind == "local-split" {
        // Routing-only TUN. There is no remote endpoint and no VPN DNS detour.
        cfg["outbounds"].as_array_mut().unwrap().remove(1);
        cfg["inbounds"].as_array_mut().unwrap().remove(0);
        cfg["route"]["rules"].as_array_mut().unwrap().remove(0);
        cfg["dns"]["servers"].as_array_mut().unwrap().remove(0);
        cfg["dns"]["final"] = json!("bootstrap");
    }
    Ok((cfg, scope))
}

/// Use a session-specific authenticated listener so probes never inherit
/// application rules, even if the default is VPN or zhub itself has a rule.
pub(crate) fn add_scan_listener(cfg: &mut Value) -> ZhubResult<String> {
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let password = uuid::Uuid::new_v4().simple().to_string();
    cfg["inbounds"].as_array_mut().unwrap().push(json!({
        "type":"mixed", "tag":"strategy-check", "listen":"127.0.0.1", "listen_port":port,
        "users":[{"username":"scan","password":password}]
    }));
    cfg["route"]["rules"].as_array_mut().unwrap().insert(
        0,
        json!({
            "inbound":["strategy-check"],"action":"route","outbound":"direct"
        }),
    );
    Ok(format!("http://scan:{password}@127.0.0.1:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(process: &str, route: &str) -> AppRouteRule {
        AppRouteRule {
            process: process.into(),
            route: route.into(),
        }
    }

    fn sample() -> crate::VpnProfileSecret {
        vpn::import_profiles_report("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab", None).unwrap().0.remove(0)
    }

    #[tokio::test]
    async fn combined_scans_override_vpn_default_and_accept_legacy_chrome() {
        let mut profile = sample();
        profile.outbound.as_mut().unwrap()["tls"]["utls"] =
            json!({"enabled":true,"fingerprint":"hellochrome_auto"});
        let plain = vpn::build_singbox_config(&profile, &[], None, "vpn").unwrap();
        assert_eq!(
            plain["outbounds"][1]["tls"]["utls"]["fingerprint"],
            "chrome"
        );
        let (mut cfg, _) = prepare(&profile, vec![rule("game", "zapret")], "vpn")
            .await
            .unwrap();
        let proxy = add_scan_listener(&mut cfg).unwrap();
        assert_eq!(cfg["route"]["final"], "vpn");
        assert_eq!(cfg["route"]["rules"][0]["outbound"], "direct");
        assert_eq!(cfg["route"]["rules"][0]["inbound"][0], "strategy-check");
        assert!(proxy.contains(cfg["inbounds"][2]["users"][0]["password"].as_str().unwrap()));
        if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.json");
            std::fs::write(&path, cfg.to_string()).unwrap();
            assert!(std::process::Command::new(bin)
                .args(["check", "-c"])
                .arg(path)
                .status()
                .unwrap()
                .success());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn combined_vpn_only_avoids_persistent_redirects() {
        let config = vpn_only(&sample(), vec![], "vpn").unwrap();
        let tun = &config["inbounds"][1];
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["strict_route"], true);
        assert!(tun.get("auto_redirect").is_none());
    }

    #[tokio::test]
    async fn combined_direct_is_distinct_from_marked_and_remote_outputs() {
        let (cfg, _guard) = prepare(
            &sample(),
            vec![rule("browser", "vpn"), rule("chat", "zapret")],
            "direct",
        )
        .await
        .unwrap();
        assert_eq!(cfg["route"]["final"], "bypass");
        assert_eq!(cfg["outbounds"][2]["tag"], "bypass");
        assert!(cfg["outbounds"][2].get("routing_mark").is_none());
        #[cfg(windows)]
        assert_eq!(cfg["outbounds"][2]["type"], "socks");
        let (local, _local_guard) =
            prepare(&local_profile(), vec![rule("browser", "direct")], "zapret")
                .await
                .unwrap();
        assert!(!local.to_string().contains("\"vpn\""));
        for config in [cfg, local] {
            if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
                let tmp = tempfile::tempdir().unwrap();
                let file = tmp.path().join("test.json");
                std::fs::write(&file, config.to_string()).unwrap();
                assert!(std::process::Command::new(bin)
                    .arg("check")
                    .arg("-c")
                    .arg(file)
                    .status()
                    .unwrap()
                    .success());
            }
        }
    }

    #[tokio::test]
    async fn combined_config_separates_processes_and_prioritizes_paths() {
        let path = if cfg!(windows) {
            r"C:\Apps\browser.exe"
        } else {
            "/opt/browser"
        };
        let rules = vec![rule("browser.exe", "vpn"), rule(path, "zapret")];
        let (cfg, scope) = prepare(&sample(), rules, "zapret").await.unwrap();
        assert_eq!(cfg["route"]["final"], "direct");
        let routes = cfg["route"]["rules"].as_array().unwrap();
        #[cfg(windows)]
        let (path_idx, name_idx) = {
            let indices = routes
                .iter()
                .enumerate()
                .filter_map(|(i, r)| r["process_path_regex"][0].as_str().map(|p| (i, p)))
                .collect::<Vec<_>>();
            assert_eq!(indices.len(), 2);
            let path_matcher = regex::Regex::new(indices[0].1).unwrap();
            let name_matcher = regex::Regex::new(indices[1].1).unwrap();
            assert!(
                path_matcher.is_match(&path.to_uppercase())
                    && name_matcher.is_match(&path.to_uppercase())
            );
            assert!(name_matcher.is_match(r"C:\Other\browser.exe"));
            assert!(!path_matcher.is_match(r"C:\Other\browser.exe"));
            assert!(!name_matcher.is_match(r"C:\Apps\BadBrowser.exe"));
            assert!(!name_matcher.is_match(r"C:\Apps\browserXexe"));
            (indices[0].0, indices[1].0)
        };
        #[cfg(not(windows))]
        let path_idx = routes
            .iter()
            .position(|v| v["process_path"][0] == path)
            .unwrap();
        #[cfg(not(windows))]
        let name_idx = routes
            .iter()
            .position(|v| v["process_name"].is_array())
            .unwrap();
        assert!(path_idx < name_idx);
        assert_eq!(routes[path_idx]["outbound"], "direct");
        assert_eq!(routes[name_idx]["outbound"], "vpn");
        assert_eq!(cfg["dns"]["servers"][0]["detour"], "vpn");
        assert_eq!(cfg["inbounds"][1]["strict_route"], true);
        #[cfg(windows)]
        {
            let f = scope.windows_filter("outbound or inbound");
            assert!(
                f.contains("192.0.2.1")
                    && f.contains("172.29.209.1")
                    && f.contains("fd77:7a68:7562::1")
            );
            assert!(f.contains("(outbound or inbound)"));
            // WinDivert's grammar can negate a field, but cannot negate a group.
            assert!(!f.contains("not ("));
            assert!(f.contains("not ip or (ip.SrcAddr != 172.29.209.1"));
        }
        #[cfg(target_os = "linux")]
        {
            let _ = scope;
            assert_eq!(cfg["outbounds"][0]["routing_mark"], 0x20000000);
            assert_ne!(cfg["inbounds"][1]["auto_redirect"], true);
        }
        let (reverse, _) = prepare(&sample(), vec![rule("chat", "zapret")], "vpn")
            .await
            .unwrap();
        assert_eq!(reverse["route"]["final"], "vpn");
        assert_eq!(
            reverse["route"]["rules"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["outbound"],
            "direct"
        );
        if let Ok(bin) = std::env::var("ZHUB_TEST_SING_BOX") {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("check.json");
            for config in [cfg, reverse] {
                std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
                assert!(std::process::Command::new(&bin)
                    .arg("check")
                    .arg("-c")
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success());
            }
        }
    }

    #[tokio::test]
    async fn combined_supports_default_only_and_rejects_external_clients() {
        let mut profile = sample();
        assert!(prepare(&profile, vec![], "zapret").await.is_ok());
        assert!(prepare(&profile, vec![rule("chat", "vpn")], "vpn")
            .await
            .is_ok());
        for kind in ["amneziawg", "openvpn"] {
            profile.kind = kind.into();
            assert!(prepare(&profile, vec![rule("chat", "vpn")], "zapret")
                .await
                .is_err());
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn combined_pins_only_the_peer_and_preserves_tls_and_default_dns() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let key = STANDARD.encode([7u8; 32]);
        let wg = format!("[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = localhost:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n");
        let vless = "vless://11111111-2222-3333-4444-555555555555@localhost:443?security=tls&sni=example.com#Lab";
        for input in [vless, &wg] {
            let profile = vpn::import_profiles_report(input, None)
                .unwrap()
                .0
                .remove(0);
            let (cfg, scope) = prepare(&profile, vec![rule("browser.exe", "vpn")], "zapret")
                .await
                .unwrap();
            assert!(scope.peers.iter().any(|ip| ip.is_loopback()));
            assert!(cfg["dns"]["servers"][2]["predefined"]["localhost"].is_array());
            assert_eq!(cfg["route"]["default_domain_resolver"], "bootstrap");
            if profile.kind == "wireguard" {
                assert_eq!(cfg["endpoints"][0]["domain_resolver"], "combined-peers");
            } else {
                assert_eq!(cfg["outbounds"][1]["domain_resolver"], "combined-peers");
                assert_eq!(cfg["outbounds"][1]["tls"]["server_name"], "example.com");
            }
            if let Ok(bin) = std::env::var("ZHUB_TEST_SING_BOX") {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("check.json");
                std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
                assert!(std::process::Command::new(bin)
                    .arg("check")
                    .arg("-c")
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success());
            }
        }
    }

    // Opt in with ZHUB_TEST_SING_BOX. Only localhost listeners are used.
    // Replace both egress transports with TCP recorders and the TUN with
    // a local proxy, preserving the actual generated process rules.
    #[tokio::test]
    async fn combined_loopback_routes_two_processes() {
        use std::{
            io::Write,
            net::{TcpListener, TcpStream},
            process::{Child, Command, Stdio},
            time::{Duration, Instant},
        };

        let Ok(bin) = std::env::var("ZHUB_TEST_SING_BOX") else {
            return;
        };
        struct Guard(Child);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let vpn = bind();
        let direct = bind();
        let port = |listener: &TcpListener| listener.local_addr().unwrap().port();
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap();
        let path = exe.to_str().unwrap().trim_start_matches(r"\\?\");
        for (fallback, rules, expected) in [
            ("zapret", vec![rule(name, "vpn")], "vpn"),
            #[cfg(windows)]
            ("zapret", vec![rule(&name.to_uppercase(), "vpn")], "vpn"),
            ("vpn", vec![rule(name, "zapret")], "direct"),
            (
                "zapret",
                vec![
                    rule(name, "vpn"),
                    rule(
                        &if cfg!(windows) {
                            path.to_uppercase()
                        } else {
                            path.to_owned()
                        },
                        "zapret",
                    ),
                ],
                "direct",
            ),
        ] {
            let (mut cfg, _) = prepare(&sample(), rules, fallback).await.unwrap();
            let local = bind().local_addr().unwrap();
            cfg["inbounds"] = json!([{"type":"mixed","tag":"app-test","listen":"127.0.0.1","listen_port":local.port()}]);
            cfg["outbounds"] = json!([
                {"type":"socks","tag":"direct","server":"127.0.0.1","server_port":port(&direct)},
                {"type":"socks","tag":"vpn","server":"127.0.0.1","server_port":port(&vpn)}
            ]);
            cfg["route"]
                .as_object_mut()
                .unwrap()
                .remove("auto_detect_interface");
            cfg["route"]["rules"].as_array_mut().unwrap().remove(0); // no hub-check inbound
            cfg["log"]["level"] = json!("fatal"); // local recorders intentionally close after accept
            cfg["dns"] = json!({"servers":[{"type":"hosts","tag":"bootstrap","path":[]}]});
            let mut child = Guard(
                Command::new(&bin)
                    .args(["run", "-c", "stdin"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            child
                .0
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&cfg).unwrap())
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut client = loop {
                if let Ok(stream) = TcpStream::connect_timeout(&local, Duration::from_millis(150)) {
                    break stream;
                }
                assert!(
                    Instant::now() < deadline && child.0.try_wait().unwrap().is_none(),
                    "local proxy failed to start"
                );
                std::thread::sleep(Duration::from_millis(25));
            };
            let route = || {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    for (name, listener) in [("direct", &direct), ("vpn", &vpn)] {
                        listener.set_nonblocking(true).unwrap();
                        if listener.accept().is_ok() {
                            return name;
                        }
                    }
                    assert!(
                        Instant::now() < deadline,
                        "proxy did not connect to either recorder"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            };
            client.write_all(b"GET http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.1\r\nConnection: close\r\n\r\n").unwrap();
            assert_eq!(route(), expected, "named client, fallback={fallback}");
            drop(client);
            let mut other = Guard(
                Command::new("curl")
                    .args([
                        "--disable",
                        "--max-time",
                        "4",
                        "--noproxy",
                        "",
                        "--proxy",
                        &format!("http://{local}"),
                        "http://192.0.2.1/",
                    ])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            assert_eq!(
                route(),
                if fallback == "vpn" { "vpn" } else { "direct" },
                "unlisted client"
            );
            let _ = other.0.wait();
        }
    }

    #[test]
    fn linux_rules_queue_only_marked_direct_connections_both_ways() {
        use crate::linux_fw::*;
        let spec = LinuxFirewallSpec {
            combined: true,
            ..Default::default()
        };
        let nft = render_nftables_script(&spec).unwrap();
        assert!(
            nft.find("meta mark != 0x20000000 accept").unwrap() < nft.find("queue num").unwrap()
        );
        assert!(nft.contains("ct mark set ct mark or 0x20000000"));
        assert!(nft.contains("ct mark and 0x20000000 == 0 accept"));
        let ipt: Vec<String> = render_iptables_commands(&spec)
            .unwrap()
            .into_iter()
            .map(|args| args.join(" "))
            .collect();
        assert!(ipt
            .iter()
            .any(|c| c.contains("CONNMARK --or-mark 0x20000000")));
        assert!(ipt
            .iter()
            .any(|c| c.contains("connmark ! --mark 0x20000000/0x20000000 -j RETURN")));
        assert!(!render_nftables_script(&LinuxFirewallSpec::default())
            .unwrap()
            .contains("0x20000000"));
    }
}
