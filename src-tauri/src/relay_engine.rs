use crate::config_store::PulseProxyConfig;
use crate::dns_intercept::is_dns_excluded;
use crate::fake_dns::FakeDnsResolver;
use crate::ppx_profile::evaluate_connection_with_default;
use crate::process_radar::build_pid_to_exe_map;
use crate::proxy_engine::{dial_direct, dial_through_chain_with_health, dial_through_node};
use crate::udp_relay::UdpRelayPool;
use crate::windivert_engine::{NatTable, probe_windivert, start_windivert_interceptor};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const LOCAL_PROXY_PORT: u16 = 10880;
pub const TRANSPARENT_RELAY_PORT: u16 = 10881;
const MAX_LOG_ENTRIES: usize = 250;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayLogEntry {
    pub id: u64,
    pub timestamp: u64,
    pub pid: u32,
    pub process_name: String,
    pub target: String,
    pub rule_name: String,
    pub route: String,
    pub protocol: String,
    pub status: String, // "ok" | "blocked" | "error"
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyHealthSnapshot {
    pub proxy_id: String,
    pub status: String, // "online" | "offline"
    pub latency_ms: Option<u32>,
    pub last_error: Option<String>,
    pub last_checked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub running: bool,
    pub mode: String, // "stopped" | "local_proxy_only" | "transparent_windivert"
    pub local_proxy_addr: String,
    pub transparent_port: u16,
    pub is_admin: bool,
    pub windivert_available: bool,
    pub windivert_path: Option<String>,
    pub windivert_notice: Option<String>,
    pub active_connections: u64,
    pub total_connections: u64,
    pub proxied_connections: u64,
    pub direct_connections: u64,
    pub blocked_connections: u64,
    pub failed_connections: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub proxy_health: Vec<ProxyHealthSnapshot>,
}

struct SharedRelayStats {
    active_connections: AtomicU64,
    total_connections: AtomicU64,
    proxied_connections: AtomicU64,
    direct_connections: AtomicU64,
    blocked_connections: AtomicU64,
    failed_connections: AtomicU64,
    total_rx_bytes: AtomicU64,
    total_tx_bytes: AtomicU64,
    next_log_id: AtomicU64,
    rr_counter: AtomicUsize,
    proxy_health: Mutex<HashMap<String, ProxyHealthSnapshot>>,
}

impl SharedRelayStats {
    fn new() -> Self {
        Self {
            active_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            proxied_connections: AtomicU64::new(0),
            direct_connections: AtomicU64::new(0),
            blocked_connections: AtomicU64::new(0),
            failed_connections: AtomicU64::new(0),
            total_rx_bytes: AtomicU64::new(0),
            total_tx_bytes: AtomicU64::new(0),
            next_log_id: AtomicU64::new(1),
            rr_counter: AtomicUsize::new(0),
            proxy_health: Mutex::new(HashMap::new()),
        }
    }

    fn record_proxy_result(&self, proxy_id: &str, ok: bool, latency_ms: Option<u32>, err: Option<String>) {
        if let Ok(mut map) = self.proxy_health.lock() {
            map.insert(
                proxy_id.to_string(),
                ProxyHealthSnapshot {
                    proxy_id: proxy_id.to_string(),
                    status: if ok { "online".to_string() } else { "offline".to_string() },
                    latency_ms: if ok { latency_ms } else { None },
                    last_error: if ok { None } else { err },
                    last_checked: now_unix_secs(),
                },
            );
        }
    }
}

pub struct RelayEngineManager {
    running: Arc<AtomicBool>,
    config: Arc<Mutex<PulseProxyConfig>>,
    logs: Arc<Mutex<VecDeque<RelayLogEntry>>>,
    stats: Arc<SharedRelayStats>,
    nat_table: NatTable,
    mode: Arc<Mutex<String>>,
    windivert_notice: Arc<Mutex<Option<String>>>,
    fake_dns: Arc<Mutex<FakeDnsResolver>>,
    udp_pool: UdpRelayPool,
}

impl RelayEngineManager {
    pub fn new(initial_config: PulseProxyConfig, fake_dns: Arc<Mutex<FakeDnsResolver>>) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            config: Arc::new(Mutex::new(initial_config)),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            stats: Arc::new(SharedRelayStats::new()),
            nat_table: Arc::new(Mutex::new(HashMap::new())),
            mode: Arc::new(Mutex::new("stopped".to_string())),
            windivert_notice: Arc::new(Mutex::new(None)),
            fake_dns,
            udp_pool: UdpRelayPool::new(),
        }
    }

    pub fn update_config(&self, cfg: PulseProxyConfig) {
        if let Ok(mut guard) = self.config.lock() {
            *guard = cfg;
        }
    }

    pub fn status(&self) -> EngineStatus {
        let probe = probe_windivert();
        let running = self.running.load(Ordering::Relaxed);
        let mode = if running {
            self.mode.lock().map(|m| m.clone()).unwrap_or_else(|_| "local_proxy_only".to_string())
        } else {
            "stopped".to_string()
        };
        let notice = self.windivert_notice.lock().ok().and_then(|n| n.clone());

        let proxy_health = self
            .stats
            .proxy_health
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();

        EngineStatus {
            running,
            mode,
            local_proxy_addr: format!("127.0.0.1:{}", LOCAL_PROXY_PORT),
            transparent_port: TRANSPARENT_RELAY_PORT,
            is_admin: probe.is_admin,
            windivert_available: probe.dll_available,
            windivert_path: probe.dll_path,
            windivert_notice: notice,
            active_connections: self.stats.active_connections.load(Ordering::Relaxed),
            total_connections: self.stats.total_connections.load(Ordering::Relaxed),
            proxied_connections: self.stats.proxied_connections.load(Ordering::Relaxed),
            direct_connections: self.stats.direct_connections.load(Ordering::Relaxed),
            blocked_connections: self.stats.blocked_connections.load(Ordering::Relaxed),
            failed_connections: self.stats.failed_connections.load(Ordering::Relaxed),
            total_rx_bytes: self.stats.total_rx_bytes.load(Ordering::Relaxed),
            total_tx_bytes: self.stats.total_tx_bytes.load(Ordering::Relaxed),
            proxy_health,
        }
    }

    pub fn logs(&self) -> Vec<RelayLogEntry> {
        self.logs
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_logs(&self) {
        if let Ok(mut q) = self.logs.lock() {
            q.clear();
        }
    }

    pub fn start(&self, cfg: PulseProxyConfig) -> EngineStatus {
        self.update_config(cfg);
        if self.running.load(Ordering::Relaxed) {
            return self.status();
        }

        self.running.store(true, Ordering::SeqCst);

        // 1. Start local explicit SOCKS5 + HTTP CONNECT proxy server on 127.0.0.1:10880
        let run_local = self.running.clone();
        let cfg_local = self.config.clone();
        let logs_local = self.logs.clone();
        let stats_local = self.stats.clone();
        let _ = std::thread::Builder::new()
            .name("pulseproxy-local-listener".to_string())
            .spawn(move || {
                let listener = match TcpListener::bind(("127.0.0.1", LOCAL_PROXY_PORT)) {
                    Ok(l) => {
                        crate::windivert_engine::log_engine(&format!(
                            "Local SOCKS5/HTTP listener bound on 127.0.0.1:{}",
                            LOCAL_PROXY_PORT
                        ));
                        l
                    }
                    Err(e) => {
                        crate::windivert_engine::log_engine(&format!(
                            "Local listener bind failed: {}",
                            e
                        ));
                        return;
                    }
                };
                let _ = listener.set_nonblocking(true);
                while run_local.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nonblocking(false);
                            let cfg_c = cfg_local.clone();
                            let logs_c = logs_local.clone();
                            let stats_c = stats_local.clone();
                            std::thread::spawn(move || {
                                handle_explicit_client(stream, peer.port(), cfg_c, logs_c, stats_c);
                            });
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            });

        // 2. Start transparent NAT relay listener on 0.0.0.0:10881 (used when WinDivert redirects packets)
        let run_trans = self.running.clone();
        let cfg_trans = self.config.clone();
        let logs_trans = self.logs.clone();
        let stats_trans = self.stats.clone();
        let nat_trans = self.nat_table.clone();
        let dns_trans = self.fake_dns.clone();
        let _ = std::thread::Builder::new()
            .name("pulseproxy-transparent-listener".to_string())
            .spawn(move || {
                let listener = match TcpListener::bind(("0.0.0.0", TRANSPARENT_RELAY_PORT)) {
                    Ok(l) => {
                        crate::windivert_engine::log_engine(&format!(
                            "Transparent listener bound on 0.0.0.0:{}",
                            TRANSPARENT_RELAY_PORT
                        ));
                        l
                    }
                    Err(e) => {
                        crate::windivert_engine::log_engine(&format!(
                            "Transparent listener bind FAILED: {}",
                            e
                        ));
                        return;
                    }
                };
                let _ = listener.set_nonblocking(true);
                while run_trans.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nonblocking(false);
                            let peer_port = peer.port();
                            let entry = nat_trans
                                .lock()
                                .ok()
                                .and_then(|m| m.get(&peer_port).cloned());
                            if let Some(e) = entry {
                                crate::windivert_engine::log_engine(&format!(
                                    "TRANS ACCEPT peer={} orig={}:{} exe={}",
                                    peer, e.orig_dst_ip, e.orig_dst_port, e.exe_name
                                ));
                                let cfg_c = cfg_trans.clone();
                                let logs_c = logs_trans.clone();
                                let stats_c = stats_trans.clone();
                                let dns_c = dns_trans.clone();
                                std::thread::spawn(move || {
                                    // Resolve FakeIP (198.18.x.x) back to original domain if allocated by active DNS intercept
                                    let resolved_target = dns_c
                                        .lock()
                                        .ok()
                                        .and_then(|d| d.lookup_domain(&e.orig_dst_ip.to_string()))
                                        .unwrap_or_else(|| e.orig_dst_ip.to_string());
                                    relay_resolved_target(
                                        stream,
                                        &resolved_target,
                                        e.orig_dst_port,
                                        e.pid,
                                        &e.exe_name,
                                        &e.full_path,
                                        "TCP",
                                        cfg_c,
                                        logs_c,
                                        stats_c,
                                    );
                                });
                            } else {
                                crate::windivert_engine::log_engine(&format!(
                                    "TRANS ACCEPT NO NAT ENTRY peer={}",
                                    peer
                                ));
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            });

        // 3. Try activating WinDivert 2.2 transparent interception (TCP + active DNS FakeIP + SOCKS5 UDP relay)
        let cfg_wd = self.config.clone();
        let cfg_dns = self.config.clone();
        let dns_wd = self.fake_dns.clone();
        let cfg_udp = self.config.clone();
        let udp_pool = self.udp_pool.clone();
        let stats_udp = self.stats.clone();
        let logs_udp = self.logs.clone();
        let self_pid = std::process::id();

        let wd_result = start_windivert_interceptor(
            TRANSPARENT_RELAY_PORT,
            self.nat_table.clone(),
            self.running.clone(),
            move |_src_ip, src_port, dst_ip, dst_port| {
                // Never intercept loopback
                if dst_ip.is_loopback() {
                    return None;
                }
                let cfg = cfg_wd.lock().ok()?.clone();
                // Loop detection: skip traffic directly targeting any configured proxy server
                if cfg.options.loop_detection {
                    for p in &cfg.proxies {
                        if p.port == dst_port && p.host == dst_ip.to_string() {
                            return None;
                        }
                    }
                }
                let (pid, exe_name) = lookup_pid_by_local_port(src_port);
                if pid == 0 || pid == self_pid {
                    return None;
                }
                let eval = evaluate_connection_with_default(
                    &exe_name,
                    &exe_name,
                    &dst_ip.to_string(),
                    dst_port,
                    "TCP",
                    &cfg.rules,
                    &cfg.options.dns_mode,
                    &cfg.default_rule_action,
                );
                Some((pid, exe_name.clone(), exe_name, eval.action, eval.matched_rule_name))
            },
            move |qname, _qtype| {
                let cfg = cfg_dns.lock().ok()?;
                if cfg.options.dns_mode != "remote_fakeip" {
                    return None;
                }
                if is_dns_excluded(qname, &cfg.options.dns_exclusion_list) {
                    return None;
                }
                let ip_str = dns_wd.lock().ok()?.allocate_or_get(qname);
                ip_str.parse::<Ipv4Addr>().ok()
            },
            move |src_ip, src_port, dst_ip, dst_port, payload, inject| {
                let cfg = match cfg_udp.lock() {
                    Ok(c) => c.clone(),
                    Err(_) => return false,
                };
                if cfg.options.loop_detection {
                    for p in &cfg.proxies {
                        if p.port == dst_port && p.host == dst_ip.to_string() {
                            return false;
                        }
                    }
                }
                let (pid, exe_name) = lookup_udp_pid_by_local_port(src_port);
                if pid == 0 || pid == self_pid {
                    return false;
                }
                let eval = evaluate_connection_with_default(
                    &exe_name,
                    &exe_name,
                    &dst_ip.to_string(),
                    dst_port,
                    "UDP",
                    &cfg.rules,
                    &cfg.options.dns_mode,
                    &cfg.default_rule_action,
                );
                let node = match cfg.proxies.iter().find(|p| p.id == eval.action) {
                    Some(n) if n.protocol.eq_ignore_ascii_case("SOCKS5") && n.udp_relay => n,
                    _ => return false,
                };
                let t0 = std::time::Instant::now();
                let res = udp_pool.forward_packet(
                    node,
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    payload,
                    move |rip, rport, data| inject(rip, rport, data),
                );
                match res {
                    Ok(()) => {
                        let rtt = (t0.elapsed().as_millis() as u32).max(1);
                        stats_udp.record_proxy_result(&node.id, true, Some(rtt), None);
                        stats_udp.total_tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                        true
                    }
                    Err(e) => {
                        stats_udp.record_proxy_result(&node.id, false, None, Some(e.clone()));
                        push_log(
                            &logs_udp,
                            RelayLogEntry {
                                id: stats_udp.next_log_id.fetch_add(1, Ordering::Relaxed),
                                timestamp: now_unix_secs(),
                                pid,
                                process_name: exe_name,
                                target: format!("{}:{}", dst_ip, dst_port),
                                rule_name: eval.matched_rule_name,
                                route: format!("UDP -> {}", node.name),
                                protocol: "UDP".to_string(),
                                status: "error".to_string(),
                                rx_bytes: 0,
                                tx_bytes: payload.len() as u64,
                                error: Some(e),
                            },
                        );
                        cfg.options.kill_switch_on_failure
                    }
                }
            },
        );

        match wd_result {
            Ok(()) => {
                if let Ok(mut m) = self.mode.lock() {
                    *m = "transparent_windivert".to_string();
                }
                if let Ok(mut n) = self.windivert_notice.lock() {
                    *n = None;
                }
            }
            Err(reason) => {
                if let Ok(mut m) = self.mode.lock() {
                    *m = "local_proxy_only".to_string();
                }
                if let Ok(mut n) = self.windivert_notice.lock() {
                    *n = Some(reason);
                }
            }
        }

        self.status()
    }

    pub fn stop(&self) -> EngineStatus {
        self.running.store(false, Ordering::SeqCst);
        if let Ok(mut m) = self.mode.lock() {
            *m = "stopped".to_string();
        }
        if let Ok(mut map) = self.nat_table.lock() {
            map.clear();
        }
        self.udp_pool.clear();
        self.status()
    }
}

fn push_log(logs: &Arc<Mutex<VecDeque<RelayLogEntry>>>, entry: RelayLogEntry) {
    if let Ok(mut q) = logs.lock() {
        q.push_front(entry);
        while q.len() > MAX_LOG_ENTRIES {
            q.pop_back();
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Handles an incoming explicit SOCKS5 or HTTP CONNECT connection on `127.0.0.1:10880`.
fn handle_explicit_client(
    mut client: TcpStream,
    peer_port: u16,
    config: Arc<Mutex<PulseProxyConfig>>,
    logs: Arc<Mutex<VecDeque<RelayLogEntry>>>,
    stats: Arc<SharedRelayStats>,
) {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(15)));

    let mut first = [0u8; 1];
    if client.read_exact(&mut first).is_err() {
        return;
    }

    let (pid, exe_name) = lookup_pid_by_local_port(peer_port);

    if first[0] == 0x05 {
        // SOCKS5 client request
        let mut nmethods_b = [0u8; 1];
        if client.read_exact(&mut nmethods_b).is_err() {
            return;
        }
        let mut methods = vec![0u8; nmethods_b[0] as usize];
        if client.read_exact(&mut methods).is_err() {
            return;
        }
        // Accept NO AUTH (0x00)
        if client.write_all(&[0x05, 0x00]).is_err() {
            return;
        }

        let mut hdr = [0u8; 4];
        if client.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 || hdr[1] != 0x01 {
            let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return;
        }

        let target_host = match hdr[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                if client.read_exact(&mut ip).is_err() {
                    return;
                }
                Ipv4Addr::from(ip).to_string()
            }
            0x04 => {
                let mut ip = [0u8; 16];
                if client.read_exact(&mut ip).is_err() {
                    return;
                }
                Ipv6Addr::from(ip).to_string()
            }
            0x03 => {
                let mut len_b = [0u8; 1];
                if client.read_exact(&mut len_b).is_err() {
                    return;
                }
                let mut dom = vec![0u8; len_b[0] as usize];
                if client.read_exact(&mut dom).is_err() {
                    return;
                }
                String::from_utf8_lossy(&dom).to_string()
            }
            _ => return,
        };
        let mut port_b = [0u8; 2];
        if client.read_exact(&mut port_b).is_err() {
            return;
        }
        let target_port = u16::from_be_bytes(port_b);

        // Reply success to SOCKS5 client only after upstream connects
        let cfg_snap = match config.lock() {
            Ok(c) => c.clone(),
            Err(_) => return,
        };
        let (upstream, rule_name, route_label, status, err_opt) =
            open_routed_upstream(&cfg_snap, &exe_name, &target_host, target_port, &stats);

        match upstream {
            Some(remote) => {
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .is_err()
                {
                    return;
                }
                pipe_and_log(
                    client,
                    remote,
                    pid,
                    &exe_name,
                    &target_host,
                    target_port,
                    &rule_name,
                    &route_label,
                    "SOCKS5",
                    logs,
                    stats,
                );
            }
            None => {
                let code = if status == "blocked" { 0x02 } else { 0x05 };
                let _ = client.write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                push_log(
                    &logs,
                    RelayLogEntry {
                        id: stats.next_log_id.fetch_add(1, Ordering::Relaxed),
                        timestamp: now_unix_secs(),
                        pid,
                        process_name: exe_name,
                        target: format!("{}:{}", target_host, target_port),
                        rule_name,
                        route: route_label,
                        protocol: "SOCKS5".to_string(),
                        status,
                        rx_bytes: 0,
                        tx_bytes: 0,
                        error: err_opt,
                    },
                );
            }
        }
    } else {
        // HTTP CONNECT / plain HTTP proxy request
        let mut req_buf = vec![first[0]];
        let mut b = [0u8; 1];
        while req_buf.len() < 16384 {
            if client.read_exact(&mut b).is_err() {
                return;
            }
            req_buf.push(b[0]);
            if req_buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let req_str = String::from_utf8_lossy(&req_buf);
        let first_line = req_str.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let uri = parts.next().unwrap_or("");

        if method.eq_ignore_ascii_case("CONNECT") {
            let (host, port) = parse_host_port(uri, 443);
            let cfg_snap = match config.lock() {
                Ok(c) => c.clone(),
                Err(_) => return,
            };
            let (upstream, rule_name, route_label, status, err_opt) =
                open_routed_upstream(&cfg_snap, &exe_name, &host, port, &stats);

            match upstream {
                Some(remote) => {
                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .is_err()
                    {
                        return;
                    }
                    pipe_and_log(
                        client,
                        remote,
                        pid,
                        &exe_name,
                        &host,
                        port,
                        &rule_name,
                        &route_label,
                        "HTTPS",
                        logs,
                        stats,
                    );
                }
                None => {
                    let msg = if status == "blocked" {
                        b"HTTP/1.1 403 Forbidden\r\n\r\n".as_slice()
                    } else {
                        b"HTTP/1.1 502 Bad Gateway\r\n\r\n".as_slice()
                    };
                    let _ = client.write_all(msg);
                    push_log(
                        &logs,
                        RelayLogEntry {
                            id: stats.next_log_id.fetch_add(1, Ordering::Relaxed),
                            timestamp: now_unix_secs(),
                            pid,
                            process_name: exe_name,
                            target: format!("{}:{}", host, port),
                            rule_name,
                            route: route_label,
                            protocol: "HTTPS".to_string(),
                            status,
                            rx_bytes: 0,
                            tx_bytes: 0,
                            error: err_opt,
                        },
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn relay_resolved_target(
    mut client: TcpStream,
    target_ip: &str,
    target_port: u16,
    pid: u32,
    exe_name: &str,
    _full_path: &str,
    proto: &str,
    config: Arc<Mutex<PulseProxyConfig>>,
    logs: Arc<Mutex<VecDeque<RelayLogEntry>>>,
    stats: Arc<SharedRelayStats>,
) {
    // Peek/read initial TLS ClientHello (e.g. port 443) so we can pass the real hostname (SNI)
    // to SOCKS5 remote DNS (ATYP=0x03) without DNS leaks.
    let mut initial_buf = Vec::new();
    let mut effective_host = target_ip.to_string();
    if target_port == 443 {
        let _ = client.set_read_timeout(Some(Duration::from_millis(350)));
        let mut tmp = [0u8; 4096];
        if let Ok(n) = client.read(&mut tmp) {
            if n > 0 {
                initial_buf.extend_from_slice(&tmp[..n]);
                if let Some(sni) = extract_tls_sni(&initial_buf) {
                    effective_host = sni;
                }
            }
        }
    }

    let cfg_snap = match config.lock() {
        Ok(c) => c.clone(),
        Err(_) => return,
    };
    let (upstream, rule_name, route_label, status, err_opt) =
        open_routed_upstream(&cfg_snap, exe_name, &effective_host, target_port, &stats);

    match upstream {
        Some(mut remote) => {
            crate::windivert_engine::log_engine(&format!(
                "TRANS OPEN exe={} target={}:{} route={}",
                exe_name, effective_host, target_port, route_label
            ));
            if !initial_buf.is_empty() && remote.write_all(&initial_buf).is_err() {
                return;
            }
            push_log(
                &logs,
                RelayLogEntry {
                    id: stats.next_log_id.fetch_add(1, Ordering::Relaxed),
                    timestamp: now_unix_secs(),
                    pid,
                    process_name: exe_name.to_string(),
                    target: format!("{}:{}", effective_host, target_port),
                    rule_name: rule_name.clone(),
                    route: format!("open -> {}", route_label),
                    protocol: proto.to_string(),
                    status: "ok".to_string(),
                    rx_bytes: 0,
                    tx_bytes: initial_buf.len() as u64,
                    error: None,
                },
            );
            pipe_and_log(
                client,
                remote,
                pid,
                exe_name,
                &effective_host,
                target_port,
                &rule_name,
                &route_label,
                proto,
                logs,
                stats,
            );
        }
        None => {
            crate::windivert_engine::log_engine(&format!(
                "RELAY FAIL exe={} target={}:{} route={} err={:?}",
                exe_name, effective_host, target_port, route_label, err_opt
            ));
            push_log(
                &logs,
                RelayLogEntry {
                    id: stats.next_log_id.fetch_add(1, Ordering::Relaxed),
                    timestamp: now_unix_secs(),
                    pid,
                    process_name: exe_name.to_string(),
                    target: format!("{}:{}", effective_host, target_port),
                    rule_name,
                    route: route_label,
                    protocol: proto.to_string(),
                    status,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    error: err_opt,
                },
            );
        }
    }
}

/// Extracts the SNI (Server Name Indication) hostname from a TLS ClientHello record.
fn extract_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + rec_len).min(data.len());
    if end < 43 || data[5] != 0x01 {
        return None; // Not ClientHello
    }
    let mut pos = 5 + 4 + 2 + 32; // record(5) + handshake(4) + version(2) + random(32)
    if pos >= end {
        return None;
    }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > end {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(end);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if ext_type == 0x0000 && pos + 5 <= ext_end {
            let mut p = pos + 2; // skip server_name_list length
            let name_type = data[p];
            p += 1;
            let name_len = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
            p += 2;
            if name_type == 0x00 && p + name_len <= ext_end {
                return std::str::from_utf8(&data[p..p + name_len])
                    .ok()
                    .map(|s| s.to_lowercase());
            }
        }
        pos += ext_len;
    }
    None
}

fn open_routed_upstream(
    cfg: &PulseProxyConfig,
    exe_name: &str,
    target_host: &str,
    target_port: u16,
    stats: &SharedRelayStats,
) -> (Option<TcpStream>, String, String, String, Option<String>) {
    stats.total_connections.fetch_add(1, Ordering::Relaxed);
    let timeout = Duration::from_secs(10);

    let eval = evaluate_connection_with_default(
        exe_name,
        exe_name,
        target_host,
        target_port,
        "TCP",
        &cfg.rules,
        &cfg.options.dns_mode,
        &cfg.default_rule_action,
    );

    if eval.action == "block" {
        stats.blocked_connections.fetch_add(1, Ordering::Relaxed);
        return (
            None,
            eval.matched_rule_name,
            "Block".to_string(),
            "blocked".to_string(),
            Some("Заблокировано правилом".to_string()),
        );
    }

    if eval.action == "direct" {
        match dial_direct(target_host, target_port, timeout) {
            Ok(s) => {
                stats.direct_connections.fetch_add(1, Ordering::Relaxed);
                return (Some(s), eval.matched_rule_name, "Direct".to_string(), "ok".to_string(), None);
            }
            Err(e) => {
                stats.failed_connections.fetch_add(1, Ordering::Relaxed);
                return (None, eval.matched_rule_name, "Direct".to_string(), "error".to_string(), Some(e));
            }
        }
    }

    // Try matching a ProxyChain
    if let Some(chain) = cfg.chains.iter().find(|c| c.id == eval.action && c.enabled) {
        let label = format!("Chain: {}", chain.name);
        match dial_through_chain_with_health(
            chain,
            &cfg.proxies,
            target_host,
            target_port,
            timeout,
            &stats.rr_counter,
            |pid, ok, rtt, err| stats.record_proxy_result(pid, ok, rtt, err),
        ) {
            Ok(s) => {
                stats.proxied_connections.fetch_add(1, Ordering::Relaxed);
                return (Some(s), eval.matched_rule_name, label, "ok".to_string(), None);
            }
            Err(e) => {
                if !cfg.options.kill_switch_on_failure {
                    if let Ok(s) = dial_direct(target_host, target_port, timeout) {
                        stats.direct_connections.fetch_add(1, Ordering::Relaxed);
                        return (
                            Some(s),
                            eval.matched_rule_name,
                            format!("{} -> Direct fallback", label),
                            "ok".to_string(),
                            Some(e),
                        );
                    }
                }
                stats.failed_connections.fetch_add(1, Ordering::Relaxed);
                return (None, eval.matched_rule_name, label, "error".to_string(), Some(e));
            }
        }
    }

    // Try matching a ProxyNode
    if let Some(node) = cfg.proxies.iter().find(|p| p.id == eval.action) {
        let hp = format!("{}:{}", node.host, node.port);
        let label = if node.name.contains(&hp) {
            node.name.clone()
        } else {
            format!("{} ({})", node.name, hp)
        };
        let dial_start = std::time::Instant::now();
        match dial_through_node(node, target_host, target_port, timeout) {
            Ok(s) => {
                let rtt = (dial_start.elapsed().as_millis() as u32).max(1);
                stats.record_proxy_result(&node.id, true, Some(rtt), None);
                stats.proxied_connections.fetch_add(1, Ordering::Relaxed);
                return (Some(s), eval.matched_rule_name, label, "ok".to_string(), None);
            }
            Err(e) => {
                stats.record_proxy_result(&node.id, false, None, Some(e.clone()));
                if !cfg.options.kill_switch_on_failure {
                    if let Ok(s) = dial_direct(target_host, target_port, timeout) {
                        stats.direct_connections.fetch_add(1, Ordering::Relaxed);
                        return (
                            Some(s),
                            eval.matched_rule_name,
                            format!("{} -> Direct fallback", label),
                            "ok".to_string(),
                            Some(e),
                        );
                    }
                }
                stats.failed_connections.fetch_add(1, Ordering::Relaxed);
                return (None, eval.matched_rule_name, label, "error".to_string(), Some(e));
            }
        }
    }

    // Unknown target proxy id: obey kill switch
    if cfg.options.kill_switch_on_failure {
        stats.blocked_connections.fetch_add(1, Ordering::Relaxed);
        (
            None,
            eval.matched_rule_name,
            eval.action,
            "blocked".to_string(),
            Some("Прокси не найден (Kill Switch заблокировал утечку)".to_string()),
        )
    } else {
        match dial_direct(target_host, target_port, timeout) {
            Ok(s) => {
                stats.direct_connections.fetch_add(1, Ordering::Relaxed);
                (Some(s), eval.matched_rule_name, "Direct".to_string(), "ok".to_string(), None)
            }
            Err(e) => {
                stats.failed_connections.fetch_add(1, Ordering::Relaxed);
                (None, eval.matched_rule_name, "Direct".to_string(), "error".to_string(), Some(e))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pipe_and_log(
    client: TcpStream,
    remote: TcpStream,
    pid: u32,
    exe_name: &str,
    target_host: &str,
    target_port: u16,
    rule_name: &str,
    route_label: &str,
    protocol: &str,
    logs: Arc<Mutex<VecDeque<RelayLogEntry>>>,
    stats: Arc<SharedRelayStats>,
) {
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = remote.set_read_timeout(None);
    let _ = remote.set_write_timeout(None);

    stats.active_connections.fetch_add(1, Ordering::Relaxed);

    let (mut c_read, mut c_write) = match (client.try_clone(), client) {
        (Ok(r), w) => (r, w),
        _ => {
            stats.active_connections.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    };
    let (mut r_read, mut r_write) = match (remote.try_clone(), remote) {
        (Ok(r), w) => (r, w),
        _ => {
            stats.active_connections.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    };

    let stats_tx = stats.clone();
    let tx_thread = std::thread::spawn(move || -> u64 {
        let mut buf = [0u8; 16384];
        let mut total = 0u64;
        loop {
            match c_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if r_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    total += n as u64;
                    stats_tx.total_tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = r_write.shutdown(Shutdown::Write);
        total
    });

    let mut buf = [0u8; 16384];
    let mut rx_total = 0u64;
    loop {
        match r_read.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if c_write.write_all(&buf[..n]).is_err() {
                    break;
                }
                rx_total += n as u64;
                stats.total_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
    let _ = c_write.shutdown(Shutdown::Write);
    let tx_total = tx_thread.join().unwrap_or(0);

    stats.active_connections.fetch_sub(1, Ordering::Relaxed);

    push_log(
        &logs,
        RelayLogEntry {
            id: stats.next_log_id.fetch_add(1, Ordering::Relaxed),
            timestamp: now_unix_secs(),
            pid,
            process_name: exe_name.to_string(),
            target: format!("{}:{}", target_host, target_port),
            rule_name: rule_name.to_string(),
            route: route_label.to_string(),
            protocol: protocol.to_string(),
            status: "ok".to_string(),
            rx_bytes: rx_total,
            tx_bytes: tx_total,
            error: None,
        },
    );
}

fn parse_host_port(uri: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = uri.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(['[', ']']).to_string(), port);
        }
    }
    (uri.trim_matches(['[', ']']).to_string(), default_port)
}

/// Resolves the owning PID and executable name for an outbound TCP connection by its local ephemeral port.
fn lookup_pid_by_local_port(local_port: u16) -> (u32, String) {
    #[cfg(target_os = "windows")]
    unsafe {
        use std::sync::OnceLock;
        use std::time::Instant;

        static PID_CACHE: OnceLock<Mutex<(Instant, HashMap<u32, String>)>> = OnceLock::new();

        #[repr(C)]
        struct MibTcpRowOwnerPid {
            dw_state: u32,
            dw_local_addr: u32,
            dw_local_port: u32,
            dw_remote_addr: u32,
            dw_remote_port: u32,
            dw_owning_pid: u32,
        }
        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn GetExtendedTcpTable(
                p_tcp_table: *mut u8,
                pdw_size: *mut u32,
                b_order: i32,
                ul_af: u32,
                table_class: u32,
                reserved: u32,
            ) -> u32;
        }

        // TCP_TABLE_OWNER_PID_ALL (5) ensures SYN_SENT sockets are always present
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, 2, 5, 0);
        if size > 0 {
            let mut buf = vec![0u8; size as usize];
            if GetExtendedTcpTable(buf.as_mut_ptr(), &mut size, 0, 2, 5, 0) == 0 {
                let count = *(buf.as_ptr() as *const u32) as usize;
                let rows = buf.as_ptr().add(4) as *const MibTcpRowOwnerPid;
                for i in 0..count {
                    let row = &*rows.add(i);
                    let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                    if port == local_port {
                        let pid = row.dw_owning_pid;
                        let cache = PID_CACHE.get_or_init(|| {
                            Mutex::new((Instant::now() - Duration::from_secs(10), HashMap::new()))
                        });
                        let name = if let Ok(mut guard) = cache.lock() {
                            if guard.0.elapsed() > Duration::from_millis(750) || !guard.1.contains_key(&pid) {
                                guard.1 = build_pid_to_exe_map();
                                guard.0 = Instant::now();
                            }
                            guard
                                .1
                                .get(&pid)
                                .cloned()
                                .unwrap_or_else(|| format!("PID:{}", pid))
                        } else {
                            format!("PID:{}", pid)
                        };
                        return (pid, name);
                    }
                }
            }
        }
    }

    (0, "unknown.exe".to_string())
}

/// Resolves the owning PID and executable name for an outbound UDP socket by its local port.
fn lookup_udp_pid_by_local_port(local_port: u16) -> (u32, String) {
    #[cfg(target_os = "windows")]
    unsafe {
        #[repr(C)]
        struct MibUdpRowOwnerPid {
            dw_local_addr: u32,
            dw_local_port: u32,
            dw_owning_pid: u32,
        }
        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn GetExtendedUdpTable(
                p_udp_table: *mut u8,
                pdw_size: *mut u32,
                b_order: i32,
                ul_af: u32,
                table_class: u32,
                reserved: u32,
            ) -> u32;
        }

        // UDP_TABLE_OWNER_PID = 1
        let mut size: u32 = 0;
        let _ = GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, 2, 1, 0);
        if size > 0 {
            let mut buf = vec![0u8; size as usize];
            if GetExtendedUdpTable(buf.as_mut_ptr(), &mut size, 0, 2, 1, 0) == 0 {
                let count = *(buf.as_ptr() as *const u32) as usize;
                let rows = buf.as_ptr().add(4) as *const MibUdpRowOwnerPid;
                for i in 0..count {
                    let row = &*rows.add(i);
                    let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                    if port == local_port {
                        let pid = row.dw_owning_pid;
                        let map = build_pid_to_exe_map();
                        let name = map
                            .get(&pid)
                            .cloned()
                            .unwrap_or_else(|| format!("PID:{}", pid));
                        return (pid, name);
                    }
                }
            }
        }
    }

    (0, "unknown.exe".to_string())
}
