use crate::proxy_engine::{
    ProxyNode, decode_socks5_udp_packet, encode_socks5_udp_packet, perform_socks5_udp_associate,
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct UdpSession {
    _control: TcpStream, // Keeps the RFC 1928 UDP association alive
    udp_sock: UdpSocket,
    relay_addr: SocketAddr,
    last_used: Instant,
}

/// Manages active SOCKS5 UDP ASSOCIATE sessions keyed by `(proxy_id, client_src_ip, client_src_port)`.
#[derive(Clone, Default)]
pub struct UdpRelayPool {
    sessions: Arc<Mutex<HashMap<(String, Ipv4Addr, u16), UdpSession>>>,
}

impl UdpRelayPool {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Forwards an outbound UDP datagram through a SOCKS5 proxy supporting `UDP ASSOCIATE`,
    /// returning the first reply datagram `(remote_ip, remote_port, payload)` if available.
    pub fn forward_packet<F>(
        &self,
        node: &ProxyNode,
        client_ip: Ipv4Addr,
        client_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
        on_reply: F,
    ) -> Result<(), String>
    where
        F: Fn(Ipv4Addr, u16, Vec<u8>) + Send + 'static,
    {
        let key = (node.id.clone(), client_ip, client_port);

        let (udp_sock, relay_addr, is_new) = {
            let mut map = self.sessions.lock().map_err(|_| "UDP pool poisoned".to_string())?;
            if map.len() > 512 {
                map.retain(|_, s| s.last_used.elapsed() < Duration::from_secs(120));
            }
            if let Some(sess) = map.get_mut(&key) {
                sess.last_used = Instant::now();
                let cloned = sess.udp_sock.try_clone().map_err(|e| e.to_string())?;
                (cloned, sess.relay_addr, false)
            } else {
                let (control, mut relay_addr) =
                    perform_socks5_udp_associate(node, Duration::from_secs(5))?;
                // Some SOCKS5 servers return 0.0.0.0 as relay IP; substitute proxy host IP
                if relay_addr.ip().is_unspecified() {
                    if let Ok(proxy_ip) = node.host.parse::<Ipv4Addr>() {
                        relay_addr.set_ip(proxy_ip.into());
                    }
                }
                let udp_sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
                let _ = udp_sock.set_read_timeout(Some(Duration::from_secs(30)));
                let cloned = udp_sock.try_clone().map_err(|e| e.to_string())?;
                map.insert(
                    key.clone(),
                    UdpSession {
                        _control: control,
                        udp_sock,
                        relay_addr,
                        last_used: Instant::now(),
                    },
                );
                (cloned, relay_addr, true)
            }
        };

        let wrapped = encode_socks5_udp_packet(dst_ip, dst_port, payload);
        udp_sock
            .send_to(&wrapped, relay_addr)
            .map_err(|e| format!("SOCKS5 UDP send error: {}", e))?;

        // One persistent reply loop per UDP association
        if is_new {
            let pool_sessions = self.sessions.clone();
            let sock_rx = udp_sock;
            std::thread::spawn(move || {
                let mut buf = [0u8; 65507];
                loop {
                    match sock_rx.recv_from(&mut buf) {
                        Ok((n, _)) => {
                            if let Some((rip, rport, data)) = decode_socks5_udp_packet(&buf[..n]) {
                                on_reply(rip, rport, data.to_vec());
                            }
                        }
                        Err(_) => break,
                    }
                }
                if let Ok(mut map) = pool_sessions.lock() {
                    map.remove(&key);
                }
            });
        }

        Ok(())
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.sessions.lock() {
            map.clear();
        }
    }
}
