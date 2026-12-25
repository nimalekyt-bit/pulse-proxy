use crate::config_store::{PulseProxyConfig, load_config_from_disk, save_config_to_disk};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub name: String,
    pub proxy_count: usize,
    pub rule_count: usize,
    pub active: bool,
}

fn app_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        let dir = PathBuf::from(appdata).join("PulseProxy");
        let _ = fs::create_dir_all(&dir);
        dir
    } else {
        PathBuf::from(".")
    }
}

fn profiles_dir() -> PathBuf {
    let dir = app_dir().join("profiles");
    let _ = fs::create_dir_all(&dir);
    dir
}

fn active_profile_file() -> PathBuf {
    app_dir().join("active_profile.txt")
}

fn sanitize_profile_name(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_' || *c == ' ')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Default".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

pub fn get_active_profile_name() -> String {
    fs::read_to_string(active_profile_file())
        .ok()
        .map(|s| sanitize_profile_name(&s))
        .unwrap_or_else(|| "Default".to_string())
}

pub fn set_active_profile_name(name: &str) {
    let _ = fs::write(active_profile_file(), sanitize_profile_name(name));
}

pub fn ensure_default_profile() {
    let def_path = profiles_dir().join("Default.json");
    if !def_path.exists() {
        let cfg = load_config_from_disk();
        if let Ok(json) = serde_json::to_string_pretty(&cfg) {
            let _ = fs::write(def_path, json);
        }
    }
}

pub fn list_profiles() -> Vec<ProfileInfo> {
    ensure_default_profile();
    let active = get_active_profile_name();
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(profiles_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let (proxy_count, rule_count) = fs::read_to_string(&path)
                        .ok()
                        .and_then(|raw| serde_json::from_str::<PulseProxyConfig>(&raw).ok())
                        .map(|c| (c.proxies.len(), c.rules.len()))
                        .unwrap_or((0, 0));
                    out.push(ProfileInfo {
                        name: stem.to_string(),
                        proxy_count,
                        rule_count,
                        active: stem.eq_ignore_ascii_case(&active),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

pub fn save_named_profile(name: &str, cfg: &PulseProxyConfig) -> Result<(), String> {
    let safe = sanitize_profile_name(name);
    let mut clean = cfg.clone();
    for p in &mut clean.proxies {
        p.status = "untested".to_string();
        p.latency_ms = None;
    }
    let json = serde_json::to_string_pretty(&clean).map_err(|e| e.to_string())?;
    let path = profiles_dir().join(format!("{}.json", safe));
    fs::write(path, json).map_err(|e| e.to_string())?;
    set_active_profile_name(&safe);
    save_config_to_disk(&clean)?;
    Ok(())
}

pub fn load_named_profile(name: &str) -> Result<PulseProxyConfig, String> {
    ensure_default_profile();
    let safe = sanitize_profile_name(name);
    let path = profiles_dir().join(format!("{}.json", safe));
    let raw = fs::read_to_string(&path).map_err(|e| format!("Profile '{}' not found: {}", safe, e))?;
    let mut cfg: PulseProxyConfig = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    for p in &mut cfg.proxies {
        p.status = "untested".to_string();
        p.latency_ms = None;
    }
    set_active_profile_name(&safe);
    save_config_to_disk(&cfg)?;
    Ok(cfg)
}

pub fn delete_named_profile(name: &str) -> Result<(), String> {
    let safe = sanitize_profile_name(name);
    if safe.eq_ignore_ascii_case("Default") {
        return Err("Cannot delete the Default profile".to_string());
    }
    let path = profiles_dir().join(format!("{}.json", safe));
    if path.exists() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    if get_active_profile_name().eq_ignore_ascii_case(&safe) {
        let _ = load_named_profile("Default");
    }
    Ok(())
}
