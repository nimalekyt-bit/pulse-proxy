use crate::proxy_engine::{ProxyChain, ProxyNode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub process_pattern: String, // e.g. "chrome.exe; firefox.exe; C:\\Games\\*"
    pub target_hosts: String,    // e.g. "*.openai.com; 192.168.0.0/16; 10.0.0.1-10.0.0.255"
    pub ports: String,           // e.g. "80; 443; 27015-27050"
    pub protocol: String,        // "ANY" | "TCP" | "UDP"
    pub action: String,          // proxy.id | chain.id | "direct" | "block"
    pub is_builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineAdvancedOptions {
    pub dns_mode: String, // "auto" | "remote_fakeip" | "local_first"
    pub dns_exclusion_list: String,
    pub fake_ip_subnet: String,
    pub proxify_services_and_users: bool,
    pub handle_direct_connections: bool,
    pub loop_detection: bool,
    pub http_proxy_all_ports: bool,
    pub kill_switch_on_failure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatchTestResult {
    pub matched_rule_id: String,
    pub matched_rule_name: String,
    pub action: String,
    pub dns_resolution: String,
    pub trace_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PpxImportResult {
    pub proxies: Vec<ProxyNode>,
    pub chains: Vec<ProxyChain>,
    pub rules: Vec<RoutingRule>,
    pub options: EngineAdvancedOptions,
    pub default_rule_action: String,
    pub has_encrypted_passwords: bool,
    pub warnings: Vec<String>,
}

/// Evaluates a connection against ordered rules (matching Proxifier's top-to-bottom rule engine).
pub fn evaluate_connection(
    process_name: &str,
    target_host: &str,
    target_port: u16,
    protocol: &str,
    rules: &[RoutingRule],
    dns_mode: &str,
) -> RuleMatchTestResult {
    evaluate_connection_with_default(
        process_name,
        process_name,
        target_host,
        target_port,
        protocol,
        rules,
        dns_mode,
        "direct",
    )
}

/// Full evaluator supporting both executable name and full image path, plus custom default action.
pub fn evaluate_connection_with_default(
    exe_name: &str,
    full_path: &str,
    target_host: &str,
    target_port: u16,
    protocol: &str,
    rules: &[RoutingRule],
    dns_mode: &str,
    default_action: &str,
) -> RuleMatchTestResult {
    let mut trace = Vec::new();
    let exe_lower = exe_name.trim().to_lowercase();
    let path_lower = full_path.trim().to_lowercase();
    let host_lower = target_host.trim().to_lowercase();
    let proto_upper = protocol.trim().to_uppercase();

    // 1. Check built-in Localhost check if no explicit rule overrides it first.
    if host_lower == "localhost"
        || host_lower == "127.0.0.1"
        || host_lower == "::1"
        || host_lower.starts_with("127.")
    {
        trace.push("Совпадение с системным правилом Localhost (127.0.0.1 / ::1)".to_string());
        return RuleMatchTestResult {
            matched_rule_id: "rule-localhost".to_string(),
            matched_rule_name: "Localhost (Встроенное правило)".to_string(),
            action: "direct".to_string(),
            dns_resolution: "Локальный (Localhost)".to_string(),
            trace_notes: trace,
        };
    }

    // 2. Evaluate user rules top-to-bottom
    for (idx, rule) in rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }

        let proc_ok = match_process_pattern_list(&exe_lower, &path_lower, &rule.process_pattern);
        let host_ok = match_host_pattern_list(&host_lower, &rule.target_hosts);
        let port_ok = match_port_list(target_port, &rule.ports);
        let proto_ok = rule.protocol == "ANY" || rule.protocol.to_uppercase() == proto_upper;

        if proc_ok && host_ok && port_ok && proto_ok {
            trace.push(format!(
                "Правило #{} «{}» совпало: процесс [{}], хост [{}], порт [{}]",
                idx + 1,
                rule.name,
                rule.process_pattern,
                rule.target_hosts,
                rule.ports
            ));
            let dns_desc = if rule.action == "direct" {
                "Локальный системный DNS".to_string()
            } else if dns_mode == "remote_fakeip" {
                "Через прокси (FakeIP 198.18.0.0/15 — без DNS-утечек)".to_string()
            } else {
                "Автоматическое определение DNS".to_string()
            };
            return RuleMatchTestResult {
                matched_rule_id: rule.id.clone(),
                matched_rule_name: rule.name.clone(),
                action: rule.action.clone(),
                dns_resolution: dns_desc,
                trace_notes: trace,
            };
        }
    }

    trace.push("Ни одно пользовательское правило не подошло → применено правило Default".to_string());
    RuleMatchTestResult {
        matched_rule_id: "rule-default".to_string(),
        matched_rule_name: "Default (По умолчанию)".to_string(),
        action: default_action.to_string(),
        dns_resolution: if default_action == "direct" {
            "Локальный системный DNS".to_string()
        } else {
            "Через прокси (Default rule)".to_string()
        },
        trace_notes: trace,
    }
}

fn match_process_pattern_list(exe_lower: &str, full_path_lower: &str, pattern_list: &str) -> bool {
    let trimmed = pattern_list.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
        return true;
    }

    for part in trimmed.split(|c| c == ';' || c == ',') {
        let p = part.trim().trim_matches('"').to_lowercase();
        if p.is_empty() {
            continue;
        }
        if p == "*" {
            return true;
        }
        if p.contains('\\') || p.contains('/') {
            let norm_p = p.replace('/', "\\");
            let norm_path = full_path_lower.replace('/', "\\");
            if wildcard_match(&norm_p, &norm_path) {
                return true;
            }
        } else if wildcard_match(&p, exe_lower) || wildcard_match(&p, full_path_lower) {
            return true;
        }
    }
    false
}

fn match_host_pattern_list(host_lower: &str, pattern_list: &str) -> bool {
    let trimmed = pattern_list.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
        return true;
    }

    let host_ipv4 = host_lower.parse::<Ipv4Addr>().ok();

    for part in trimmed.split(|c| c == ';' || c == ',') {
        let p = part.trim().to_lowercase();
        if p.is_empty() {
            continue;
        }
        if p == "*" || p == host_lower {
            return true;
        }
        if let Some(ip) = host_ipv4 {
            // CIDR check e.g. 192.168.0.0/16
            if let Some((base_s, bits_s)) = p.split_once('/') {
                if let (Ok(base_ip), Ok(bits)) = (base_s.trim().parse::<Ipv4Addr>(), bits_s.trim().parse::<u32>()) {
                    if bits <= 32 {
                        let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                        if (u32::from(ip) & mask) == (u32::from(base_ip) & mask) {
                            return true;
                        }
                    }
                }
                continue;
            }
            // IPv4 range check e.g. 10.0.0.1-10.0.0.255
            if let Some((start_s, end_s)) = p.split_once('-') {
                if let (Ok(start_ip), Ok(end_ip)) = (start_s.trim().parse::<Ipv4Addr>(), end_s.trim().parse::<Ipv4Addr>()) {
                    let ip_u = u32::from(ip);
                    if ip_u >= u32::from(start_ip) && ip_u <= u32::from(end_ip) {
                        return true;
                    }
                }
                continue;
            }
        }
        if wildcard_match(&p, host_lower) {
            return true;
        }
    }
    false
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut pos = 0usize;
    for (i, seg) in parts.iter().enumerate() {
        if seg.is_empty() {
            continue;
        }
        if i == 0 && !pattern.starts_with('*') {
            if !text.starts_with(seg) {
                return false;
            }
            pos = seg.len();
        } else if i == parts.len() - 1 && !pattern.ends_with('*') {
            if !text[pos..].ends_with(seg) {
                return false;
            }
            return true;
        } else if let Some(found) = text[pos..].find(seg) {
            pos += found + seg.len();
        } else {
            return false;
        }
    }
    true
}

fn match_port_list(port: u16, port_expr: &str) -> bool {
    let trimmed = port_expr.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
        return true;
    }

    for token in trimmed.split(|c| c == ';' || c == ',') {
        let t = token.trim();
        if t.is_empty() || t == "*" {
            return true;
        }
        if let Some((start_s, end_s)) = t.split_once('-') {
            if let (Ok(s), Ok(e)) = (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>()) {
                if port >= s && port <= e {
                    return true;
                }
            }
        } else if let Ok(single) = t.parse::<u16>() {
            if port == single {
                return true;
            }
        }
    }
    false
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn extract_tag_content(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{}", tag);
    let mut search = block;
    while let Some(pos) = search.find(&open) {
        let after = &search[pos + open.len()..];
        let next_ch = after.chars().next();
        if matches!(next_ch, Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r')) {
            if let Some(gt) = after.find('>') {
                if after[..gt].trim_end().ends_with('/') {
                    return Some(String::new());
                }
                let content_start = &after[gt + 1..];
                let close = format!("</{}>", tag);
                if let Some(end_pos) = content_start.find(&close) {
                    return Some(xml_unescape(content_start[..end_pos].trim()));
                }
            }
            return None;
        }
        search = after;
    }
    None
}

fn extract_attr(tag_header: &str, attr: &str) -> Option<String> {
    let needle = format!("{}=\"", attr);
    if let Some(pos) = tag_header.find(&needle) {
        let rest = &tag_header[pos + needle.len()..];
        if let Some(end) = rest.find('"') {
            return Some(xml_unescape(&rest[..end]));
        }
    }
    None
}

fn extract_all_blocks<'a>(xml: &'a str, tag: &str) -> Vec<(String, &'a str)> {
    let mut results = Vec::new();
    let open = format!("<{}", tag);
    let close = format!("</{}>", tag);
    let mut pos = 0usize;

    while let Some(rel) = xml[pos..].find(&open) {
        let start = pos + rel;
        let after_name = start + open.len();
        let next_ch = xml[after_name..].chars().next();
        if !matches!(next_ch, Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r') | Some('/')) {
            pos = after_name;
            continue;
        }
        if let Some(gt_rel) = xml[after_name..].find('>') {
            let gt = after_name + gt_rel;
            let header = xml[start..=gt].to_string();
            if header.trim_end().ends_with("/>") {
                results.push((header, ""));
                pos = gt + 1;
                continue;
            }
            if let Some(end_rel) = xml[gt + 1..].find(&close) {
                let inner = &xml[gt + 1..gt + 1 + end_rel];
                results.push((header, inner));
                pos = gt + 1 + end_rel + close.len();
            } else {
                break;
            }
        } else {
            break;
        }
    }

    results
}

/// Imports an authentic Proxifier `.ppx` XML profile into PulseProxy structures.
pub fn import_proxifier_ppx(xml: &str) -> Result<PpxImportResult, String> {
    if !xml.contains("<ProxifierProfile") {
        return Err("Файл не похож на профиль Proxifier (.ppx): отсутствует тег <ProxifierProfile>".to_string());
    }

    let mut warnings = Vec::new();
    let mut has_encrypted_passwords = false;

    let options_inner = extract_all_blocks(xml, "Options")
        .into_iter()
        .next()
        .map(|(_, body)| body)
        .unwrap_or("");

    let mut dns_mode = "auto".to_string();
    let mut dns_exclusion_list = "%ComputerName%; localhost; *.local".to_string();
    if let Some((_, resolve_body)) = extract_all_blocks(options_inner, "Resolve").into_iter().next() {
        if let Some((hdr, _)) = extract_all_blocks(resolve_body, "ViaProxy").into_iter().next() {
            if extract_attr(&hdr, "enabled").as_deref() == Some("true") {
                dns_mode = "remote_fakeip".to_string();
            }
        }
        if let Some(excl) = extract_tag_content(resolve_body, "ExclusionList") {
            if !excl.is_empty() {
                dns_exclusion_list = excl;
            }
        }
    }

    let bool_opt = |tag: &str, default_val: bool| -> bool {
        extract_all_blocks(options_inner, tag)
            .into_iter()
            .next()
            .and_then(|(hdr, _)| extract_attr(&hdr, "enabled"))
            .map(|v| v == "true")
            .unwrap_or(default_val)
    };

    let udp_bypass = extract_all_blocks(options_inner, "Udp")
        .into_iter()
        .next()
        .and_then(|(hdr, _)| extract_attr(&hdr, "mode"))
        .map(|m| m == "mode_bypass")
        .unwrap_or(true);

    let enc_mode = extract_all_blocks(options_inner, "Encryption")
        .into_iter()
        .next()
        .and_then(|(hdr, _)| extract_attr(&hdr, "mode"))
        .unwrap_or_else(|| "none".to_string());

    let options = EngineAdvancedOptions {
        dns_mode,
        dns_exclusion_list,
        fake_ip_subnet: "198.18.0.0/15".to_string(),
        proxify_services_and_users: bool_opt("ProcessServices", false)
            || bool_opt("ProcessOtherUsers", false),
        handle_direct_connections: bool_opt("HandleDirectConnections", false),
        loop_detection: bool_opt("ConnectionLoopDetection", true),
        http_proxy_all_ports: bool_opt("HttpProxiesSupport", false),
        kill_switch_on_failure: bool_opt("LeakPreventionMode", false),
    };

    // Parse proxies
    let mut proxies = Vec::new();
    let mut proxy_id_map: HashMap<String, String> = HashMap::new();
    let proxy_list_body = extract_all_blocks(xml, "ProxyList")
        .into_iter()
        .next()
        .map(|(_, b)| b)
        .unwrap_or("");

    for (hdr, body) in extract_all_blocks(proxy_list_body, "Proxy") {
        let orig_id = extract_attr(&hdr, "id").unwrap_or_else(|| (100 + proxies.len()).to_string());
        let proto_raw = extract_attr(&hdr, "type").unwrap_or_else(|| "SOCKS5".to_string());
        let protocol = match proto_raw.to_uppercase().as_str() {
            "SOCKS4" => "SOCKS4".to_string(),
            "SOCKS4A" => "SOCKS4A".to_string(),
            "HTTP" => "HTTP".to_string(),
            "HTTPS" => "HTTPS".to_string(),
            _ => "SOCKS5".to_string(),
        };
        let host = extract_tag_content(body, "Address").unwrap_or_default();
        let port = extract_tag_content(body, "Port")
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(1080);

        let mut username = None;
        let mut password = None;
        if let Some((auth_hdr, auth_body)) = extract_all_blocks(body, "Authentication").into_iter().next() {
            if extract_attr(&auth_hdr, "enabled").as_deref() != Some("false") {
                username = extract_tag_content(auth_body, "Username").filter(|s| !s.is_empty());
                if let Some(raw_pass) = extract_tag_content(auth_body, "Password").filter(|s| !s.is_empty()) {
                    if enc_mode != "none" && !enc_mode.is_empty() {
                        has_encrypted_passwords = true;
                        warnings.push(format!(
                            "Пароль для прокси {}:{} зашифрован в .ppx (mode=\"{}\") — введите его вручную после импорта.",
                            host, port, enc_mode
                        ));
                    } else {
                        password = Some(raw_pass);
                    }
                }
            }
        }

        let label = extract_tag_content(body, "Label")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Proxifier #{} ({}:{})", orig_id, host, port));

        let new_id = format!("proxy-{}", orig_id);
        proxy_id_map.insert(orig_id, new_id.clone());

        if !host.is_empty() {
            proxies.push(ProxyNode {
                id: new_id,
                name: label,
                protocol: protocol.clone(),
                host,
                port,
                username,
                password,
                custom_user_agent: None,
                udp_relay: protocol == "SOCKS5" && !udp_bypass,
                latency_ms: None,
                status: "untested".to_string(),
                country: String::new(),
            });
        }
    }

    // Parse chains
    let mut chains = Vec::new();
    let mut chain_id_map: HashMap<String, String> = HashMap::new();
    let chain_list_body = extract_all_blocks(xml, "ChainList")
        .into_iter()
        .next()
        .map(|(_, b)| b)
        .unwrap_or("");

    for (hdr, body) in extract_all_blocks(chain_list_body, "Chain") {
        let orig_id = extract_attr(&hdr, "id").unwrap_or_else(|| (200 + chains.len()).to_string());
        let chain_type_raw = extract_attr(&hdr, "type").unwrap_or_else(|| "simple".to_string());
        let chain_type = match chain_type_raw.to_lowercase().as_str() {
            "redundancy" => "redundancy".to_string(),
            "load_balancing" => "load_balancing".to_string(),
            _ => "simple".to_string(),
        };
        let name = extract_tag_content(body, "Name").unwrap_or_else(|| format!("Chain #{}", orig_id));
        let mut proxy_ids = Vec::new();
        for (p_hdr, _) in extract_all_blocks(body, "Proxy") {
            if let Some(pid) = extract_attr(&p_hdr, "id") {
                if let Some(mapped) = proxy_id_map.get(&pid) {
                    proxy_ids.push(mapped.clone());
                }
            }
        }
        let new_id = format!("chain-{}", orig_id);
        chain_id_map.insert(orig_id, new_id.clone());
        chains.push(ProxyChain {
            id: new_id,
            name,
            chain_type,
            proxy_ids,
            enabled: true,
            timeout_sec: 15,
        });
    }

    // Parse rules
    let mut rules = Vec::new();
    let mut default_rule_action = "direct".to_string();
    let rule_list_body = extract_all_blocks(xml, "RuleList")
        .into_iter()
        .next()
        .map(|(_, b)| b)
        .unwrap_or("");

    for (idx, (hdr, body)) in extract_all_blocks(rule_list_body, "Rule").into_iter().enumerate() {
        let enabled = extract_attr(&hdr, "enabled").as_deref() != Some("false");
        let name = extract_tag_content(body, "Name").unwrap_or_else(|| format!("Rule #{}", idx + 1));
        let process_pattern = extract_tag_content(body, "Applications")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "*".to_string());
        let target_hosts = extract_tag_content(body, "Targets")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "*".to_string());
        let ports = extract_tag_content(body, "Ports")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "*".to_string());

        let mut action = "direct".to_string();
        if let Some((act_hdr, act_body)) = extract_all_blocks(body, "Action").into_iter().next() {
            let act_type = extract_attr(&act_hdr, "type").unwrap_or_default();
            match act_type.as_str() {
                "Direct" => action = "direct".to_string(),
                "Block" => action = "block".to_string(),
                "Proxy" => {
                    let target = act_body.trim();
                    action = proxy_id_map
                        .get(target)
                        .cloned()
                        .unwrap_or_else(|| format!("proxy-{}", target));
                }
                "Chain" => {
                    let target = act_body.trim();
                    action = chain_id_map
                        .get(target)
                        .cloned()
                        .unwrap_or_else(|| format!("chain-{}", target));
                }
                _ => {
                    let target = act_body.trim();
                    if !target.is_empty() {
                        action = target.to_string();
                    }
                }
            }
        }

        let name_lower = name.to_lowercase();
        let is_builtin = name_lower == "localhost" || name_lower == "default";
        if name_lower == "default" {
            default_rule_action = action.clone();
        }
        let rule_id = if name_lower == "localhost" {
            "rule-localhost".to_string()
        } else if name_lower == "default" {
            "rule-default".to_string()
        } else {
            format!("rule-import-{}", idx + 1)
        };

        rules.push(RoutingRule {
            id: rule_id,
            name,
            enabled,
            process_pattern,
            target_hosts,
            ports,
            protocol: "ANY".to_string(),
            action,
            is_builtin,
        });
    }

    Ok(PpxImportResult {
        proxies,
        chains,
        rules,
        options,
        default_rule_action,
        has_encrypted_passwords,
        warnings,
    })
}

/// Exports current configuration into authentic Proxifier `.ppx` XML format.
pub fn export_proxifier_ppx(
    proxies: &[ProxyNode],
    chains: &[ProxyChain],
    rules: &[RoutingRule],
) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    xml.push_str("<ProxifierProfile version=\"102\" platform=\"Windows\" product_id=\"0\" product_minver=\"400\">\n");
    xml.push_str("  <Options>\n");
    xml.push_str("    <Resolve>\n");
    xml.push_str("      <AutoModeDetection enabled=\"true\" />\n");
    xml.push_str("      <ViaProxy enabled=\"true\" />\n");
    xml.push_str("      <ExclusionList OnlyFromListMode=\"false\">%ComputerName%; localhost; *.local</ExclusionList>\n");
    xml.push_str("    </Resolve>\n");
    xml.push_str("    <Encryption mode=\"basic\" />\n");
    xml.push_str("    <HttpProxiesSupport enabled=\"true\" />\n");
    xml.push_str("    <HandleDirectConnections enabled=\"true\" />\n");
    xml.push_str("    <ConnectionLoopDetection enabled=\"true\" resolve=\"true\" />\n");
    xml.push_str("    <ProcessServices enabled=\"false\" />\n");
    xml.push_str("    <ProcessOtherUsers enabled=\"false\" />\n");
    xml.push_str("  </Options>\n");

    let mut proxy_num_ids: HashMap<&str, usize> = HashMap::new();
    xml.push_str("  <ProxyList>\n");
    for (i, p) in proxies.iter().enumerate() {
        let num_id = 100 + i;
        proxy_num_ids.insert(p.id.as_str(), num_id);
        xml.push_str(&format!(
            "    <Proxy id=\"{}\" type=\"{}\">\n",
            num_id,
            xml_escape(&p.protocol)
        ));
        if let Some(u) = &p.username {
            if !u.is_empty() {
                xml.push_str("      <Authentication enabled=\"true\">\n");
                xml.push_str(&format!("        <Username>{}</Username>\n", xml_escape(u)));
                if let Some(pw) = &p.password {
                    xml.push_str(&format!("        <Password>{}</Password>\n", xml_escape(pw)));
                }
                xml.push_str("      </Authentication>\n");
            }
        }
        xml.push_str(&format!(
            "      <Address>{}</Address>\n      <Port>{}</Port>\n      <Options>48</Options>\n    </Proxy>\n",
            xml_escape(&p.host),
            p.port
        ));
    }
    xml.push_str("  </ProxyList>\n");

    let mut chain_num_ids: HashMap<&str, usize> = HashMap::new();
    xml.push_str("  <ChainList>\n");
    for (i, c) in chains.iter().enumerate() {
        let num_id = 200 + i;
        chain_num_ids.insert(c.id.as_str(), num_id);
        xml.push_str(&format!(
            "    <Chain id=\"{}\" type=\"{}\">\n      <Name>{}</Name>\n",
            num_id,
            xml_escape(&c.chain_type),
            xml_escape(&c.name)
        ));
        for pid in &c.proxy_ids {
            if let Some(num) = proxy_num_ids.get(pid.as_str()) {
                xml.push_str(&format!("      <Proxy id=\"{}\" />\n", num));
            }
        }
        xml.push_str("    </Chain>\n");
    }
    xml.push_str("  </ChainList>\n");

    xml.push_str("  <RuleList>\n");
    for r in rules {
        let action_xml = if r.action == "direct" {
            "<Action type=\"Direct\" />".to_string()
        } else if r.action == "block" {
            "<Action type=\"Block\" />".to_string()
        } else if let Some(num) = proxy_num_ids.get(r.action.as_str()) {
            format!("<Action type=\"Proxy\">{}</Action>", num)
        } else if let Some(num) = chain_num_ids.get(r.action.as_str()) {
            format!("<Action type=\"Chain\">{}</Action>", num)
        } else {
            format!("<Action type=\"Proxy\">{}</Action>", xml_escape(&r.action))
        };

        xml.push_str(&format!("    <Rule enabled=\"{}\">\n", r.enabled));
        xml.push_str(&format!("      <Name>{}</Name>\n", xml_escape(&r.name)));
        if !r.process_pattern.is_empty() && r.process_pattern != "*" {
            xml.push_str(&format!(
                "      <Applications>{}</Applications>\n",
                xml_escape(&r.process_pattern)
            ));
        }
        if !r.target_hosts.is_empty() && r.target_hosts != "*" {
            xml.push_str(&format!(
                "      <Targets>{}</Targets>\n",
                xml_escape(&r.target_hosts)
            ));
        }
        if !r.ports.is_empty() && r.ports != "*" {
            xml.push_str(&format!("      <Ports>{}</Ports>\n", xml_escape(&r.ports)));
        }
        xml.push_str(&format!("      {}\n    </Rule>\n", action_xml));
    }
    xml.push_str("  </RuleList>\n");
    xml.push_str("</ProxifierProfile>\n");
    xml
}
