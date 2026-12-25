use std::net::Ipv4Addr;

/// Parses a standard RFC 1035 DNS query payload (UDP port 53) and returns `(qname, qtype)`
/// if it is a valid single-question standard query (`QR == 0`, `QDCOUNT >= 1`).
pub fn parse_dns_query(payload: &[u8]) -> Option<(String, u16)> {
    if payload.len() < 17 {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if (flags & 0x8000) != 0 {
        return None; // Already a response
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < payload.len() {
        let len = payload[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > payload.len() {
            return None;
        }
        let label = std::str::from_utf8(&payload[pos..pos + len]).ok()?;
        labels.push(label.to_lowercase());
        pos += len;
    }

    if labels.is_empty() || pos + 4 > payload.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    let qclass = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
    if qclass != 1 {
        return None; // Only IN class
    }
    Some((labels.join("."), qtype))
}

/// Checks if a domain matches the semicolon-separated DNS exclusion list
/// (supports `*` wildcards, `localhost`, `*.local`, `%ComputerName%`).
pub fn is_dns_excluded(domain: &str, exclusion_list: &str) -> bool {
    let d = domain.trim().to_lowercase();
    let computer = std::env::var("COMPUTERNAME")
        .unwrap_or_default()
        .to_lowercase();

    for raw in exclusion_list.split(|c| c == ';' || c == ',') {
        let pat = raw.trim().to_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat == "%computername%" {
            if !computer.is_empty() && d == computer {
                return true;
            }
            continue;
        }
        if pat == d {
            return true;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if d.ends_with(&format!(".{}", suffix)) || d == suffix {
                return true;
            }
        }
    }
    false
}

/// Builds a valid RFC 1035 DNS response payload containing a single `A` record pointing to `fake_ip`.
pub fn build_fakeip_dns_response(query: &[u8], fake_ip: Ipv4Addr) -> Option<Vec<u8>> {
    if query.len() < 17 {
        return None;
    }
    // Find end of Question section
    let mut pos = 12usize;
    while pos < query.len() {
        let len = query[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > query.len() {
            return None;
        }
        pos += len;
    }
    let q_end = pos + 4;
    if q_end > query.len() {
        return None;
    }

    let mut resp = Vec::with_capacity(q_end + 16);
    // Transaction ID
    resp.extend_from_slice(&query[0..2]);
    // Flags: QR=1 (response), RD copied, RA=1, RCODE=0
    let rd = query[2] & 0x01;
    resp.push(0x81 | rd);
    resp.push(0x80);
    // QDCOUNT = 1, ANCOUNT = 1, NSCOUNT = 0, ARCOUNT = 0
    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    // Question section
    resp.extend_from_slice(&query[12..q_end]);
    // Answer section: name pointer to offset 12 (0xC00C)
    resp.extend_from_slice(&[0xC0, 0x0C]);
    // TYPE = A (1), CLASS = IN (1)
    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    // TTL = 30 seconds
    resp.extend_from_slice(&30u32.to_be_bytes());
    // RDLENGTH = 4, RDATA = fake_ip
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&fake_ip.octets());
    Some(resp)
}

/// Wraps a UDP payload inside a fresh IPv4 + UDP packet (caller recomputes checksums via WinDivert).
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + udp_len as usize) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);

    // IPv4 header (20 bytes)
    pkt.push(0x45); // version=4, IHL=5
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // ID
    pkt.extend_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt.push(64); // TTL
    pkt.push(17); // Protocol = UDP
    pkt.extend_from_slice(&[0x00, 0x00]); // IP checksum placeholder
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());

    // UDP header (8 bytes)
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // UDP checksum placeholder

    pkt.extend_from_slice(payload);
    pkt
}
