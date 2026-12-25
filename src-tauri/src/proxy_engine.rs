use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNode {
    pub id: String,
    pub name: String,
    pub protocol: String, // "SOCKS5", "SOCKS4", "SOCKS4A", "HTTPS", "HTTP"
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub custom_user_agent: Option<String>,
    pub udp_relay: bool,
    pub latency_ms: Option<u32>,
    pub status: String, // "online", "offline", "untested"
    pub country: String,
}

/// Proxy Chain modes:
/// - "simple": Sequential Multi-hop (Proxy 1 -> Proxy 2 -> ... -> Target)
/// - "redundancy": Failover / Backup (Primary proxy; if down, next in list)
/// - "load_balancing": Distribute connections across healthy proxies in the chain
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyChain {
    pub id: String,
    pub name: String,
    pub chain_type: String, // "simple" | "redundancy" | "load_balancing"
    pub proxy_ids: Vec<String>,
    pub enabled: bool,
    pub timeout_sec: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticStage {
    pub stage_name: String,
    pub passed: bool,
    pub duration_ms: u32,
    pub detail: String,
}

/// Full 3-stage diagnostic report for Proxy Checker
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyDiagnosticReport {
    pub proxy_id: String,
    pub overall_passed: bool,
    pub total_latency_ms: u32,
    pub stages: Vec<DiagnosticStage>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProbeResult {
    pub id: String,
    pub reachable: bool,
    pub protocol_handshake_ok: bool,
    pub latency_ms: Option<u32>,
    pub status_message: String,
}

/// Simple RFC 4648 Base64 encoder for HTTP Proxy-Authorization Basic headers.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Connects directly to `target_host:target_port` with timeout.
pub fn dial_direct(target_host: &str, target_port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr_str = format!("{}:{}", target_host, target_port);
    let sock_addr: SocketAddr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("DNS error for {}: {}", addr_str, e))?
        .next()
        .ok_or_else(|| format!("No address resolved for {}", addr_str))?;

    let stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| format!("TCP connect failed to {}: {}", sock_addr, e))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

/// Performs SOCKS5 handshake, optional RFC 1929 auth, and CONNECT command on an existing stream.
pub fn perform_socks5_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), String> {
    let has_auth = username.map(|u| !u.is_empty()).unwrap_or(false);
    let greeting: Vec<u8> = if has_auth {
        vec![0x05, 0x02, 0x00, 0x02]
    } else {
        vec![0x05, 0x01, 0x00]
    };

    stream
        .write_all(&greeting)
        .map_err(|e| format!("SOCKS5 greeting write error: {}", e))?;

    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("SOCKS5 greeting read error: {}", e))?;

    if resp[0] != 0x05 {
        return Err(format!("Invalid SOCKS5 version byte: {}", resp[0]));
    }
    if resp[1] == 0xFF {
        return Err("SOCKS5 server rejected all authentication methods".to_string());
    }

    if resp[1] == 0x02 {
        let user = username.unwrap_or("");
        let pass = password.unwrap_or("");
        if user.len() > 255 || pass.len() > 255 {
            return Err("SOCKS5 username/password exceeds 255 bytes".to_string());
        }
        let mut auth_pkt = Vec::with_capacity(3 + user.len() + pass.len());
        auth_pkt.push(0x01);
        auth_pkt.push(user.len() as u8);
        auth_pkt.extend_from_slice(user.as_bytes());
        auth_pkt.push(pass.len() as u8);
        auth_pkt.extend_from_slice(pass.as_bytes());

        stream
            .write_all(&auth_pkt)
            .map_err(|e| format!("SOCKS5 auth write error: {}", e))?;

        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .map_err(|e| format!("SOCKS5 auth read error: {}", e))?;

        if auth_resp[1] != 0x00 {
            return Err("SOCKS5 authentication failed (invalid username or password)".to_string());
        }
    }

    let mut req = Vec::with_capacity(22 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0

    if let Ok(ip4) = target_host.parse::<Ipv4Addr>() {
        req.push(0x01); // IPv4
        req.extend_from_slice(&ip4.octets());
    } else if let Ok(ip6) = target_host.parse::<Ipv6Addr>() {
        req.push(0x04); // IPv6
        req.extend_from_slice(&ip6.octets());
    } else {
        let hb = target_host.as_bytes();
        if hb.len() > 255 {
            return Err("Domain name exceeds 255 bytes for SOCKS5".to_string());
        }
        req.push(0x03); // Domain
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&req)
        .map_err(|e| format!("SOCKS5 CONNECT write error: {}", e))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 CONNECT read error: {}", e))?;

    if hdr[0] != 0x05 {
        return Err(format!("Invalid SOCKS5 reply version: {}", hdr[0]));
    }
    if hdr[1] != 0x00 {
        let reason = match hdr[1] {
            0x01 => "General SOCKS server failure",
            0x02 => "Connection not allowed by ruleset",
            0x03 => "Network unreachable",
            0x04 => "Host unreachable",
            0x05 => "Connection refused by destination",
            0x06 => "TTL expired",
            0x07 => "Command not supported",
            0x08 => "Address type not supported",
            _ => "Unknown SOCKS5 error",
        };
        return Err(format!("SOCKS5 CONNECT failed ({:#x}): {}", hdr[1], reason));
    }

    // Drain BND.ADDR and BND.PORT from the stream so the tunnel starts clean.
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).map_err(|e| e.to_string())?;
            let mut rest = vec![0u8; len_b[0] as usize + 2];
            stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
        }
        _ => return Err(format!("Invalid SOCKS5 BND.ATYP: {}", hdr[3])),
    }

    Ok(())
}

/// Performs SOCKS4 / SOCKS4a CONNECT handshake and validates the 8-byte response.
pub fn perform_socks4_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    is_4a: bool,
) -> Result<(), String> {
    let mut pkt = Vec::new();
    pkt.push(0x04); // VN
    pkt.push(0x01); // CD = CONNECT
    pkt.extend_from_slice(&target_port.to_be_bytes());

    if let Ok(ip4) = target_host.parse::<Ipv4Addr>() {
        pkt.extend_from_slice(&ip4.octets());
        if let Some(u) = username {
            pkt.extend_from_slice(u.as_bytes());
        }
        pkt.push(0x00);
    } else if is_4a {
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        if let Some(u) = username {
            pkt.extend_from_slice(u.as_bytes());
        }
        pkt.push(0x00);
        pkt.extend_from_slice(target_host.as_bytes());
        pkt.push(0x00);
    } else {
        let resolved_ip = format!("{}:{}", target_host, target_port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| {
                it.find_map(|sa| match sa {
                    SocketAddr::V4(v4) => Some(*v4.ip()),
                    _ => None,
                })
            })
            .ok_or_else(|| format!("SOCKS4 requires IPv4 address for {}", target_host))?;
        pkt.extend_from_slice(&resolved_ip.octets());
        if let Some(u) = username {
            pkt.extend_from_slice(u.as_bytes());
        }
        pkt.push(0x00);
    }

    stream
        .write_all(&pkt)
        .map_err(|e| format!("SOCKS4 write error: {}", e))?;

    let mut resp = [0u8; 8];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("SOCKS4 response read error: {}", e))?;

    if resp[1] != 0x5A {
        let reason = match resp[1] {
            0x5B => "Request rejected or failed",
            0x5C => "Cannot connect to identd on client",
            0x5D => "Client identd mismatch",
            _ => "Unknown SOCKS4 error",
        };
        return Err(format!("SOCKS4 CONNECT failed ({:#x}): {}", resp[1], reason));
    }

    Ok(())
}

/// Performs HTTP / HTTPS CONNECT tunnel handshake and validates the `2xx` status line.
pub fn perform_http_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    custom_ua: Option<&str>,
) -> Result<(), String> {
    let ua = custom_ua.unwrap_or("PulseProxy/1.0 (Windows NT 10.0; Win64; x64)");
    let auth_header = match username {
        Some(u) if !u.is_empty() => {
            let creds = format!("{}:{}", u, password.unwrap_or(""));
            format!("Proxy-Authorization: Basic {}\r\n", base64_encode(creds.as_bytes()))
        }
        _ => String::new(),
    };

    let req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: {}\r\n{}Proxy-Connection: Keep-Alive\r\n\r\n",
        target_host, target_port, target_host, target_port, ua, auth_header
    );

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP CONNECT write error: {}", e))?;

    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        stream
            .read_exact(&mut byte)
            .map_err(|e| format!("HTTP CONNECT read error: {}", e))?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let resp_str = String::from_utf8_lossy(&buf);
    let first_line = resp_str.lines().next().unwrap_or("");
    let ok = first_line.contains(" 200 ") || first_line.ends_with(" 200");
    if !ok {
        return Err(format!("HTTP CONNECT rejected: {}", first_line.trim()));
    }

    Ok(())
}

/// Performs RFC 1928 SOCKS5 UDP ASSOCIATE handshake and returns `(control_stream, relay_addr)`.
/// Keep `control_stream` alive for the lifetime of the UDP association.
pub fn perform_socks5_udp_associate(
    node: &ProxyNode,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr), String> {
    let mut stream = dial_direct(&node.host, node.port, timeout)?;
    let has_auth = node.username.as_deref().map(|u| !u.is_empty()).unwrap_or(false);
    let greeting: Vec<u8> = if has_auth {
        vec![0x05, 0x02, 0x00, 0x02]
    } else {
        vec![0x05, 0x01, 0x00]
    };
    stream.write_all(&greeting).map_err(|e| e.to_string())?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).map_err(|e| e.to_string())?;
    if resp[0] != 0x05 || resp[1] == 0xFF {
        return Err("SOCKS5 UDP ASSOCIATE greeting rejected".to_string());
    }
    if resp[1] == 0x02 {
        let user = node.username.as_deref().unwrap_or("");
        let pass = node.password.as_deref().unwrap_or("");
        let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
        auth.push(0x01);
        auth.push(user.len() as u8);
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        stream.write_all(&auth).map_err(|e| e.to_string())?;
        let mut ar = [0u8; 2];
        stream.read_exact(&mut ar).map_err(|e| e.to_string())?;
        if ar[1] != 0x00 {
            return Err("SOCKS5 UDP ASSOCIATE auth failed".to_string());
        }
    }
    // CMD = 0x03 (UDP ASSOCIATE), DST = 0.0.0.0:0
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 UDP ASSOCIATE failed: {:#x}", hdr[1]));
    }
    let relay_addr = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).map_err(|e| e.to_string())?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            SocketAddr::new(ip.into(), port)
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).map_err(|e| e.to_string())?;
            let mut ip_b = [0u8; 16];
            ip_b.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(ip_b);
            let port = u16::from_be_bytes([b[16], b[17]]);
            SocketAddr::new(ip.into(), port)
        }
        _ => return Err("Unsupported ATYP in SOCKS5 UDP ASSOCIATE reply".to_string()),
    };
    Ok((stream, relay_addr))
}

/// Encapsulates a raw UDP payload in an RFC 1928 SOCKS5 UDP request header.
pub fn encode_socks5_udp_packet(dst_ip: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(10 + payload.len());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // RSV=0, FRAG=0, ATYP=IPv4
    pkt.extend_from_slice(&dst_ip.octets());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Decapsulates an RFC 1928 SOCKS5 UDP reply packet into `(src_ip, src_port, payload)`.
pub fn decode_socks5_udp_packet(pkt: &[u8]) -> Option<(Ipv4Addr, u16, &[u8])> {
    if pkt.len() < 10 || pkt[2] != 0x00 || pkt[3] != 0x01 {
        return None;
    }
    let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let port = u16::from_be_bytes([pkt[8], pkt[9]]);
    Some((ip, port, &pkt[10..]))
}

/// Performs the appropriate protocol handshake over an already-connected TCP stream.
pub fn handshake_on_stream(
    stream: &mut TcpStream,
    node: &ProxyNode,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    let proto = node.protocol.to_uppercase();
    match proto.as_str() {
        "SOCKS5" => perform_socks5_connect(
            stream,
            target_host,
            target_port,
            node.username.as_deref(),
            node.password.as_deref(),
        ),
        "SOCKS4" => perform_socks4_connect(
            stream,
            target_host,
            target_port,
            node.username.as_deref(),
            false,
        ),
        "SOCKS4A" => perform_socks4_connect(
            stream,
            target_host,
            target_port,
            node.username.as_deref(),
            true,
        ),
        _ => perform_http_connect(
            stream,
            target_host,
            target_port,
            node.username.as_deref(),
            node.password.as_deref(),
            node.custom_user_agent.as_deref(),
        ),
    }
}

/// Opens a TCP tunnel to `target_host:target_port` through a single `ProxyNode`.
pub fn dial_through_node(
    node: &ProxyNode,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut stream = dial_direct(&node.host, node.port, timeout)?;
    handshake_on_stream(&mut stream, node, target_host, target_port)?;
    Ok(stream)
}

/// Opens a TCP tunnel to `target_host:target_port` through a `ProxyChain`.
pub fn dial_through_chain(
    chain: &ProxyChain,
    proxies: &[ProxyNode],
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    rr_counter: &AtomicUsize,
) -> Result<TcpStream, String> {
    dial_through_chain_with_health(
        chain,
        proxies,
        target_host,
        target_port,
        timeout,
        rr_counter,
        |_, _, _, _| {},
    )
}

/// Opens a TCP tunnel through a `ProxyChain` and invokes `on_node_result(proxy_id, ok, latency_ms, err)`
/// for every hop attempted so live proxy health stays accurate across failover & multi-hop chains.
pub fn dial_through_chain_with_health<F>(
    chain: &ProxyChain,
    proxies: &[ProxyNode],
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    rr_counter: &AtomicUsize,
    mut on_node_result: F,
) -> Result<TcpStream, String>
where
    F: FnMut(&str, bool, Option<u32>, Option<String>),
{
    let nodes: Vec<&ProxyNode> = chain
        .proxy_ids
        .iter()
        .filter_map(|id| proxies.iter().find(|p| &p.id == id))
        .collect();

    if nodes.is_empty() {
        return Err(format!("Chain '{}' has no valid proxy nodes", chain.name));
    }

    let effective_timeout = if chain.timeout_sec > 0 {
        Duration::from_secs(chain.timeout_sec as u64)
    } else {
        timeout
    };

    match chain.chain_type.as_str() {
        "simple" => {
            let t0 = Instant::now();
            let mut stream = match dial_direct(&nodes[0].host, nodes[0].port, effective_timeout) {
                Ok(s) => s,
                Err(e) => {
                    on_node_result(&nodes[0].id, false, None, Some(e.clone()));
                    return Err(e);
                }
            };
            for i in 0..nodes.len() {
                let (next_host, next_port) = if i + 1 < nodes.len() {
                    (nodes[i + 1].host.as_str(), nodes[i + 1].port)
                } else {
                    (target_host, target_port)
                };
                let hop_start = Instant::now();
                match handshake_on_stream(&mut stream, nodes[i], next_host, next_port) {
                    Ok(()) => {
                        let rtt = (hop_start.elapsed().as_millis() as u32).max(1);
                        on_node_result(&nodes[i].id, true, Some(rtt), None);
                    }
                    Err(e) => {
                        on_node_result(&nodes[i].id, false, None, Some(e.clone()));
                        let _ = t0;
                        return Err(e);
                    }
                }
            }
            Ok(stream)
        }
        "load_balancing" => {
            let start = rr_counter.fetch_add(1, Ordering::Relaxed) % nodes.len();
            let mut last_err = String::new();
            for offset in 0..nodes.len() {
                let node = nodes[(start + offset) % nodes.len()];
                let hop_start = Instant::now();
                match dial_through_node(node, target_host, target_port, effective_timeout) {
                    Ok(s) => {
                        let rtt = (hop_start.elapsed().as_millis() as u32).max(1);
                        on_node_result(&node.id, true, Some(rtt), None);
                        return Ok(s);
                    }
                    Err(e) => {
                        on_node_result(&node.id, false, None, Some(e.clone()));
                        last_err = e;
                    }
                }
            }
            Err(format!("All load-balanced proxies in '{}' failed: {}", chain.name, last_err))
        }
        _ => {
            let mut last_err = String::new();
            for node in nodes {
                let hop_start = Instant::now();
                match dial_through_node(node, target_host, target_port, effective_timeout) {
                    Ok(s) => {
                        let rtt = (hop_start.elapsed().as_millis() as u32).max(1);
                        on_node_result(&node.id, true, Some(rtt), None);
                        return Ok(s);
                    }
                    Err(e) => {
                        on_node_result(&node.id, false, None, Some(e.clone()));
                        last_err = e;
                    }
                }
            }
            Err(format!("All failover proxies in '{}' failed: {}", chain.name, last_err))
        }
    }
}

/// Runs a 3-stage proxy diagnostic test with real response validation:
/// Stage 1: TCP Connection to Proxy Server
/// Stage 2: Protocol Handshake & Authentication (SOCKS5 / SOCKS4 / SOCKS4a / HTTP CONNECT)
/// Stage 3: Relay Test through Proxy to target host
pub fn run_full_proxy_diagnostics(
    node: &ProxyNode,
    test_target_host: &str,
    test_target_port: u16,
) -> ProxyDiagnosticReport {
    let mut stages = Vec::new();
    let total_start = Instant::now();
    let timeout = Duration::from_millis(4000);

    // STAGE 1: TCP Connect
    let stage1_start = Instant::now();
    let mut stream = match dial_direct(&node.host, node.port, timeout) {
        Ok(s) => {
            stages.push(DiagnosticStage {
                stage_name: "1. Подключение к прокси-серверу (TCP)".to_string(),
                passed: true,
                duration_ms: (stage1_start.elapsed().as_millis() as u32).max(1),
                detail: format!("Успешное TCP-соединение с {}:{}", node.host, node.port),
            });
            s
        }
        Err(e) => {
            stages.push(DiagnosticStage {
                stage_name: "1. Подключение к прокси-серверу (TCP)".to_string(),
                passed: false,
                duration_ms: stage1_start.elapsed().as_millis() as u32,
                detail: e.clone(),
            });
            return finalize_report(node, false, total_start, stages, &format!("Сервер недоступен ({})", e));
        }
    };

    // STAGE 2 & 3: Real Protocol Handshake & Tunnel Verification
    let proto = node.protocol.to_uppercase();
    let stage2_start = Instant::now();
    match handshake_on_stream(&mut stream, node, test_target_host, test_target_port) {
        Ok(()) => {
            let dur = (stage2_start.elapsed().as_millis() as u32).max(1);
            stages.push(DiagnosticStage {
                stage_name: format!("2. Рукопожатие протокола и авторизация ({})", proto),
                passed: true,
                duration_ms: dur,
                detail: format!("{} авторизация и handshake прошли успешно", proto),
            });
            stages.push(DiagnosticStage {
                stage_name: format!("3. Тестовый туннель до {}:{}", test_target_host, test_target_port),
                passed: true,
                duration_ms: dur,
                detail: format!("Реальный туннель через прокси до {}:{} подтверждён", test_target_host, test_target_port),
            });
            finalize_report(node, true, total_start, stages, "Все 3 этапа проверки пройдены успешно")
        }
        Err(err) => {
            let dur = (stage2_start.elapsed().as_millis() as u32).max(1);
            let is_auth_err = err.to_lowercase().contains("auth")
                || err.to_lowercase().contains("greeting")
                || err.to_lowercase().contains("rejected all");
            if is_auth_err {
                stages.push(DiagnosticStage {
                    stage_name: format!("2. Рукопожатие протокола и авторизация ({})", proto),
                    passed: false,
                    duration_ms: dur,
                    detail: err.clone(),
                });
            } else {
                stages.push(DiagnosticStage {
                    stage_name: format!("2. Рукопожатие протокола и авторизация ({})", proto),
                    passed: true,
                    duration_ms: dur,
                    detail: format!("{} handshake завершён", proto),
                });
                stages.push(DiagnosticStage {
                    stage_name: format!("3. Тестовый туннель до {}:{}", test_target_host, test_target_port),
                    passed: false,
                    duration_ms: dur,
                    detail: err.clone(),
                });
            }
            finalize_report(node, false, total_start, stages, &err)
        }
    }
}

fn finalize_report(
    node: &ProxyNode,
    passed: bool,
    total_start: Instant,
    stages: Vec<DiagnosticStage>,
    summary: &str,
) -> ProxyDiagnosticReport {
    ProxyDiagnosticReport {
        proxy_id: node.id.clone(),
        overall_passed: passed,
        total_latency_ms: (total_start.elapsed().as_millis() as u32).max(1),
        stages,
        summary: summary.to_string(),
    }
}

/// Fast single-probe check used by "Ping All"
pub fn probe_proxy_node(node: &ProxyNode) -> ProxyProbeResult {
    let report = run_full_proxy_diagnostics(node, "1.1.1.1", 443);
    ProxyProbeResult {
        id: node.id.clone(),
        reachable: report.overall_passed,
        protocol_handshake_ok: report.overall_passed,
        latency_ms: if report.overall_passed {
            Some(report.total_latency_ms)
        } else {
            None
        },
        status_message: report.summary,
    }
}

/// Parses bulk clipboard input in any common proxy format:
/// - `socks5://user:pass@ip:port#Name`
/// - `socks4://ip:port` / `socks4a://ip:port`
/// - `http://ip:port` / `https://ip:port`
/// - `ip:port:user:pass`
/// - `ip:port`
pub fn parse_clipboard_proxies(raw_text: &str) -> Vec<ProxyNode> {
    let mut parsed = Vec::new();

    for (idx, line) in raw_text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut protocol = "SOCKS5".to_string();
        let mut custom_name: Option<String> = None;
        let mut work = trimmed.to_string();

        if let Some((before_hash, after_hash)) = work.split_once('#') {
            let tag = after_hash.trim();
            if !tag.is_empty() {
                custom_name = Some(tag.to_string());
            }
            work = before_hash.trim().to_string();
        }

        if let Some((scheme, rest)) = work.split_once("://") {
            let s = scheme.to_uppercase();
            protocol = match s.as_str() {
                "SOCKS4" => "SOCKS4".to_string(),
                "SOCKS4A" => "SOCKS4A".to_string(),
                "HTTP" => "HTTP".to_string(),
                "HTTPS" => "HTTPS".to_string(),
                _ => "SOCKS5".to_string(),
            };
            work = rest.to_string();
        }

        let mut username = None;
        let mut password = None;
        let host_port_part = if let Some((auth, hp)) = work.rsplit_once('@') {
            if let Some((u, p)) = auth.split_once(':') {
                username = Some(u.to_string());
                password = Some(p.to_string());
            } else {
                username = Some(auth.to_string());
            }
            hp.to_string()
        } else {
            work
        };

        let parts: Vec<&str> = host_port_part.split(':').collect();
        if parts.len() >= 2 {
            let host = parts[0].trim().to_string();
            let port = parts[1].trim().parse::<u16>().unwrap_or(1080);
            if parts.len() >= 4 && username.is_none() {
                username = Some(parts[2].trim().to_string());
                password = Some(parts[3].trim().to_string());
            }

            if !host.is_empty() {
                let udp_relay = protocol == "SOCKS5";
                let name = custom_name.unwrap_or_else(|| format!("{} {}:{}", protocol, host, port));
                parsed.push(ProxyNode {
                    id: format!("proxy-{}-{}", idx + 1, port),
                    name,
                    protocol,
                    host,
                    port,
                    username,
                    password,
                    custom_user_agent: None,
                    udp_relay,
                    latency_ms: None,
                    status: "untested".to_string(),
                    country: "AUTO".to_string(),
                });
            }
        }
    }

    parsed
}
