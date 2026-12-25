pub mod autostart;
pub mod config_store;
pub mod dns_intercept;
pub mod fake_dns;
pub mod net_telemetry;
pub mod ppx_profile;
pub mod process_radar;
pub mod profiles;
pub mod proxy_engine;
pub mod relay_engine;
pub mod tray_graph;
pub mod udp_relay;
pub mod windivert_engine;

use config_store::{
    PulseProxyConfig, discover_real_local_proxies, load_config_from_disk, save_config_to_disk,
};
use fake_dns::{FakeDnsResolver, FakeIpEntry};
use net_telemetry::{NetTelemetryTracker, SystemNetworkSnapshot};
use ppx_profile::{
    PpxImportResult, RuleMatchTestResult, RoutingRule, evaluate_connection, export_proxifier_ppx,
    import_proxifier_ppx,
};
use process_radar::{DetectedApp, build_pid_to_exe_map, scan_running_apps};
use profiles::{
    ProfileInfo, delete_named_profile, ensure_default_profile, get_active_profile_name,
    list_profiles as read_profiles_list, load_named_profile, save_named_profile,
};
use proxy_engine::{
    ProxyChain, ProxyDiagnosticReport, ProxyNode, ProxyProbeResult, parse_clipboard_proxies,
    probe_proxy_node, run_full_proxy_diagnostics,
};
use relay_engine::{EngineStatus, RelayEngineManager, RelayLogEntry};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{
    AppHandle, Emitter, Manager, State,
    image::Image,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tray_graph::{TRAY_ICON_SIZE, TrafficDisplayMode, TrayTrafficState};

pub struct AppEngineState {
    pub fake_dns: Arc<Mutex<FakeDnsResolver>>,
    pub telemetry: Mutex<NetTelemetryTracker>,
    pub relay: RelayEngineManager,
    pub tray_state: Mutex<TrayTrafficState>,
    pub tray_lang: Mutex<String>,
}

fn build_tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let state = app.state::<AppEngineState>();
    let is_ru = state
        .tray_lang
        .lock()
        .map(|l| l.as_str() == "ru")
        .unwrap_or(true);
    let (show_traffic, traffic_mode) = state
        .tray_state
        .lock()
        .map(|ts| (ts.show_traffic, ts.traffic_mode))
        .unwrap_or((true, TrafficDisplayMode::Both));

    let lbl_open = if is_ru { "Открыть PulseProxy" } else { "Open PulseProxy" };
    let lbl_profiles = if is_ru { "Профили" } else { "Profiles" };
    let lbl_show_traffic = if is_ru { "Показывать трафик" } else { "Show Traffic" };
    let lbl_traffic_type = if is_ru { "Тип трафика" } else { "Traffic Type" };
    let lbl_both = if is_ru { "Входящий и исходящий" } else { "Incoming & Outgoing" };
    let lbl_rx = if is_ru { "Входящий (RX)" } else { "Incoming (RX)" };
    let lbl_tx = if is_ru { "Исходящий (TX)" } else { "Outgoing (TX)" };
    let lbl_toggle = if is_ru { "Запустить / Остановить движок" } else { "Start / Stop Engine" };
    let lbl_exit = if is_ru { "Выход" } else { "Exit" };

    let open_item = MenuItem::with_id(app, "open", lbl_open, true, None::<&str>)?;

    let profiles_list = read_profiles_list();
    let profiles_menu = Submenu::new(app, lbl_profiles, true)?;
    for p in profiles_list {
        let item_id = format!("profile::{}", p.name);
        let item = CheckMenuItem::with_id(app, item_id, &p.name, true, p.active, None::<&str>)?;
        profiles_menu.append(&item)?;
    }

    let show_traffic_item =
        CheckMenuItem::with_id(app, "show_traffic", lbl_show_traffic, true, show_traffic, None::<&str>)?;

    let mode_both = CheckMenuItem::with_id(
        app,
        "mode_both",
        lbl_both,
        true,
        traffic_mode == TrafficDisplayMode::Both,
        None::<&str>,
    )?;
    let mode_rx = CheckMenuItem::with_id(
        app,
        "mode_rx",
        lbl_rx,
        true,
        traffic_mode == TrafficDisplayMode::Incoming,
        None::<&str>,
    )?;
    let mode_tx = CheckMenuItem::with_id(
        app,
        "mode_tx",
        lbl_tx,
        true,
        traffic_mode == TrafficDisplayMode::Outgoing,
        None::<&str>,
    )?;
    let traffic_type_menu =
        Submenu::with_items(app, lbl_traffic_type, true, &[&mode_both, &mode_rx, &mode_tx])?;

    let toggle_item = MenuItem::with_id(app, "toggle_engine", lbl_toggle, true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", lbl_exit, true, None::<&str>)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;
    let sep4 = PredefinedMenuItem::separator(app)?;

    Menu::with_items(
        app,
        &[
            &open_item,
            &sep1,
            &profiles_menu,
            &sep2,
            &show_traffic_item,
            &traffic_type_menu,
            &sep3,
            &toggle_item,
            &sep4,
            &quit_item,
        ],
    )
}

fn rebuild_tray_menu(app: &AppHandle) {
    if let (Some(tray), Ok(menu)) = (app.tray_by_id("pulseproxy-tray"), build_tray_menu(app)) {
        let _ = tray.set_menu(Some(menu));
    }
}

#[tauri::command]
fn get_running_processes() -> Vec<DetectedApp> {
    scan_running_apps()
}

#[tauri::command]
fn get_network_snapshot(state: State<'_, AppEngineState>) -> SystemNetworkSnapshot {
    let pid_map = build_pid_to_exe_map();
    if let Ok(mut tracker) = state.telemetry.lock() {
        tracker.sample_snapshot(&pid_map)
    } else {
        NetTelemetryTracker::new().sample_snapshot(&pid_map)
    }
}

#[tauri::command]
fn load_user_config() -> PulseProxyConfig {
    load_config_from_disk()
}

#[tauri::command]
fn save_user_config(config: PulseProxyConfig, state: State<'_, AppEngineState>) -> Result<(), String> {
    state.relay.update_config(config.clone());
    save_config_to_disk(&config)
}

#[tauri::command]
fn list_profiles() -> Vec<ProfileInfo> {
    read_profiles_list()
}

#[tauri::command]
fn get_active_profile() -> String {
    get_active_profile_name()
}

#[tauri::command]
fn save_profile(
    name: String,
    config: PulseProxyConfig,
    app: AppHandle,
    state: State<'_, AppEngineState>,
) -> Result<Vec<ProfileInfo>, String> {
    save_named_profile(&name, &config)?;
    state.relay.update_config(config);
    rebuild_tray_menu(&app);
    Ok(read_profiles_list())
}

#[tauri::command]
fn load_profile(
    name: String,
    app: AppHandle,
    state: State<'_, AppEngineState>,
) -> Result<PulseProxyConfig, String> {
    let cfg = load_named_profile(&name)?;
    state.relay.update_config(cfg.clone());
    rebuild_tray_menu(&app);
    let _ = app.emit("profile-switched", name);
    Ok(cfg)
}

#[tauri::command]
fn delete_profile(
    name: String,
    app: AppHandle,
    state: State<'_, AppEngineState>,
) -> Result<Vec<ProfileInfo>, String> {
    delete_named_profile(&name)?;
    let cfg = load_config_from_disk();
    state.relay.update_config(cfg);
    rebuild_tray_menu(&app);
    Ok(read_profiles_list())
}

#[tauri::command]
fn get_autostart_enabled() -> bool {
    autostart::is_autostart_enabled()
}

#[tauri::command]
fn set_autostart_enabled(enabled: bool) -> Result<bool, String> {
    autostart::set_autostart_enabled(enabled)
}

#[tauri::command]
fn set_tray_language(lang: String, app: AppHandle, state: State<'_, AppEngineState>) {
    if let Ok(mut l) = state.tray_lang.lock() {
        *l = if lang == "en" { "en".to_string() } else { "ru".to_string() };
    }
    rebuild_tray_menu(&app);
}

#[tauri::command]
fn discover_local_proxies() -> Vec<ProxyNode> {
    discover_real_local_proxies()
}

#[tauri::command]
fn probe_proxy(node: ProxyNode) -> ProxyProbeResult {
    probe_proxy_node(&node)
}

#[tauri::command]
fn run_proxy_checker(
    node: ProxyNode,
    target_host: String,
    target_port: u16,
) -> ProxyDiagnosticReport {
    run_full_proxy_diagnostics(&node, &target_host, target_port)
}

#[tauri::command]
fn parse_proxies_bulk(raw_text: String) -> Vec<ProxyNode> {
    parse_clipboard_proxies(&raw_text)
}

#[tauri::command]
fn resolve_fake_ip(domain: String, state: State<'_, AppEngineState>) -> String {
    if let Ok(mut dns) = state.fake_dns.lock() {
        dns.allocate_or_get(&domain)
    } else {
        "198.18.0.10".to_string()
    }
}

#[tauri::command]
fn flush_fake_dns(state: State<'_, AppEngineState>) -> Vec<FakeIpEntry> {
    if let Ok(mut dns) = state.fake_dns.lock() {
        dns.flush();
        dns.entries()
    } else {
        Vec::new()
    }
}

#[tauri::command]
fn get_fake_dns_table(state: State<'_, AppEngineState>) -> Vec<FakeIpEntry> {
    if let Ok(dns) = state.fake_dns.lock() {
        dns.entries()
    } else {
        Vec::new()
    }
}

#[tauri::command]
fn test_rule_evaluation(
    process_name: String,
    target_host: String,
    target_port: u16,
    protocol: String,
    rules: Vec<RoutingRule>,
    dns_mode: String,
) -> RuleMatchTestResult {
    evaluate_connection(
        &process_name,
        &target_host,
        target_port,
        &protocol,
        &rules,
        &dns_mode,
    )
}

#[tauri::command]
fn export_ppx_profile(
    proxies: Vec<ProxyNode>,
    chains: Vec<ProxyChain>,
    rules: Vec<RoutingRule>,
) -> String {
    export_proxifier_ppx(&proxies, &chains, &rules)
}

#[tauri::command]
fn import_ppx_profile(xml: String) -> Result<PpxImportResult, String> {
    import_proxifier_ppx(&xml)
}

#[tauri::command]
fn start_proxy_engine(config: PulseProxyConfig, state: State<'_, AppEngineState>) -> EngineStatus {
    let _ = save_config_to_disk(&config);
    state.relay.start(config)
}

#[tauri::command]
fn stop_proxy_engine(state: State<'_, AppEngineState>) -> EngineStatus {
    state.relay.stop()
}

#[tauri::command]
fn get_engine_status(state: State<'_, AppEngineState>) -> EngineStatus {
    state.relay.status()
}

#[tauri::command]
fn get_relay_logs(state: State<'_, AppEngineState>) -> Vec<RelayLogEntry> {
    state.relay.logs()
}

#[tauri::command]
fn clear_relay_logs(state: State<'_, AppEngineState>) {
    state.relay.clear_logs();
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    std::panic::set_hook(Box::new(|info| {
        windivert_engine::log_engine(&format!("PANIC: {}", info));
    }));
    windivert_engine::log_engine("PulseProxy v1.1.0 starting...");
    ensure_default_profile();
    let initial_cfg = load_config_from_disk();
    let shared_dns = Arc::new(Mutex::new(FakeDnsResolver::new()));

    tauri::Builder::default()
        .manage(AppEngineState {
            fake_dns: shared_dns.clone(),
            telemetry: Mutex::new(NetTelemetryTracker::new()),
            relay: RelayEngineManager::new(initial_cfg, shared_dns),
            tray_state: Mutex::new(TrayTrafficState::new()),
            tray_lang: Mutex::new("ru".to_string()),
        })
        .setup(|app| {
            let menu = build_tray_menu(app.handle())?;

            let initial_rgba = {
                let st = app.state::<AppEngineState>();
                st.tray_state
                    .lock()
                    .map(|g| g.render_rgba())
                    .unwrap_or_else(|_| vec![0u8; (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize])
            };
            let initial_img = Image::new_owned(initial_rgba, TRAY_ICON_SIZE, TRAY_ICON_SIZE);

            let tray = TrayIconBuilder::with_id("pulseproxy-tray")
                .menu(&menu)
                .icon(initial_img)
                .tooltip("PulseProxy — Live Traffic Monitor")
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, event| {
                    let id = event.id.as_ref();
                    if let Some(prof_name) = id.strip_prefix("profile::") {
                        if let Ok(cfg) = load_named_profile(prof_name) {
                            let state = app.state::<AppEngineState>();
                            state.relay.update_config(cfg);
                            rebuild_tray_menu(app);
                            let _ = app.emit("profile-switched", prof_name.to_string());
                        }
                        return;
                    }

                    match id {
                        "open" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                        }
                        "show_traffic" => {
                            let state = app.state::<AppEngineState>();
                            let enabled = if let Ok(mut ts) = state.tray_state.lock() {
                                ts.show_traffic = !ts.show_traffic;
                                ts.show_traffic
                            } else {
                                true
                            };
                            rebuild_tray_menu(app);
                            if !enabled {
                                if let (Some(tray_handle), Some(icon)) =
                                    (app.tray_by_id("pulseproxy-tray"), app.default_window_icon())
                                {
                                    let _ = tray_handle.set_icon(Some(icon.clone()));
                                }
                            }
                        }
                        "mode_both" => {
                            let state = app.state::<AppEngineState>();
                            if let Ok(mut ts) = state.tray_state.lock() {
                                ts.traffic_mode = TrafficDisplayMode::Both;
                            }
                            rebuild_tray_menu(app);
                        }
                        "mode_rx" => {
                            let state = app.state::<AppEngineState>();
                            if let Ok(mut ts) = state.tray_state.lock() {
                                ts.traffic_mode = TrafficDisplayMode::Incoming;
                            }
                            rebuild_tray_menu(app);
                        }
                        "mode_tx" => {
                            let state = app.state::<AppEngineState>();
                            if let Ok(mut ts) = state.tray_state.lock() {
                                ts.traffic_mode = TrafficDisplayMode::Outgoing;
                            }
                            rebuild_tray_menu(app);
                        }
                        "toggle_engine" => {
                            let state = app.state::<AppEngineState>();
                            if state.relay.status().running {
                                let _ = state.relay.stop();
                            } else {
                                let cfg = load_config_from_disk();
                                let _ = state.relay.start(cfg);
                            }
                        }
                        "quit" => {
                            let state = app.state::<AppEngineState>();
                            let _ = state.relay.stop();
                            app.exit(0);
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                })
                .build(app)?;

            // Live 1s background updater for the real NIC RX/TX tray sparkline & tooltip
            let app_handle = app.handle().clone();
            let tray_handle = tray.clone();
            std::thread::Builder::new()
                .name("pulseproxy-tray-graph".to_string())
                .spawn(move || {
                    let mut tracker = NetTelemetryTracker::new();
                    let empty_map = std::collections::HashMap::new();
                    loop {
                        std::thread::sleep(Duration::from_secs(1));
                        let snap = tracker.sample_snapshot(&empty_map);
                        let state = app_handle.state::<AppEngineState>();
                        let (show, rgba) = match state.tray_state.lock() {
                            Ok(mut ts) => {
                                ts.push_sample(snap.download_bytes_per_sec, snap.upload_bytes_per_sec);
                                (ts.show_traffic, ts.render_rgba())
                            }
                            Err(_) => continue,
                        };
                        if show {
                            let img = Image::new_owned(rgba, TRAY_ICON_SIZE, TRAY_ICON_SIZE);
                            let _ = tray_handle.set_icon(Some(img));
                        }
                        let rx_kb = snap.download_bytes_per_sec as f64 / 1024.0;
                        let tx_kb = snap.upload_bytes_per_sec as f64 / 1024.0;
                        let status_word = if state.relay.status().running { "ON" } else { "OFF" };
                        let _ = tray_handle.set_tooltip(Some(format!(
                            "PulseProxy [{}] | ↓ {:.1} KB/s  ↑ {:.1} KB/s",
                            status_word, rx_kb, tx_kb
                        )));
                    }
                })?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_running_processes,
            get_network_snapshot,
            load_user_config,
            save_user_config,
            list_profiles,
            get_active_profile,
            save_profile,
            load_profile,
            delete_profile,
            get_autostart_enabled,
            set_autostart_enabled,
            set_tray_language,
            discover_local_proxies,
            probe_proxy,
            run_proxy_checker,
            parse_proxies_bulk,
            resolve_fake_ip,
            flush_fake_dns,
            get_fake_dns_table,
            test_rule_evaluation,
            export_ppx_profile,
            import_ppx_profile,
            start_proxy_engine,
            stop_proxy_engine,
            get_engine_status,
            get_relay_logs,
            clear_relay_logs,
        ])
        .run(tauri::generate_context!())
        .expect("error while running PulseProxy application");
}
