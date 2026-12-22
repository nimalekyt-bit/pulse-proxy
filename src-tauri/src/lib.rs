pub mod config_store;
pub mod fake_dns;
pub mod net_telemetry;
pub mod ppx_profile;
pub mod process_radar;
pub mod proxy_engine;
pub mod relay_engine;
pub mod tray_graph;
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
use proxy_engine::{
    ProxyChain, ProxyDiagnosticReport, ProxyNode, ProxyProbeResult, parse_clipboard_proxies,
    probe_proxy_node, run_full_proxy_diagnostics,
};
use relay_engine::{EngineStatus, RelayEngineManager, RelayLogEntry};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{
    Manager, State,
    image::Image,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tray_graph::{TRAY_ICON_SIZE, TrafficDisplayMode, TrayTrafficState};

pub struct AppEngineState {
    pub fake_dns: Mutex<FakeDnsResolver>,
    pub telemetry: Mutex<NetTelemetryTracker>,
    pub relay: RelayEngineManager,
    pub tray_state: Mutex<TrayTrafficState>,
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
    windivert_engine::log_engine("PulseProxy starting...");
    let initial_cfg = load_config_from_disk();
    tauri::Builder::default()
        .manage(AppEngineState {
            fake_dns: Mutex::new(FakeDnsResolver::new()),
            telemetry: Mutex::new(NetTelemetryTracker::new()),
            relay: RelayEngineManager::new(initial_cfg),
            tray_state: Mutex::new(TrayTrafficState::new()),
        })
        .setup(|app| {
            let open_item =
                MenuItem::with_id(app, "open", "Open PulseProxy", true, None::<&str>)?;

            let profile_default =
                CheckMenuItem::with_id(app, "profile_default", "Default", true, true, None::<&str>)?;
            let profiles_menu =
                Submenu::with_items(app, "Profiles", true, &[&profile_default])?;

            let show_traffic_item =
                CheckMenuItem::with_id(app, "show_traffic", "Show Traffic", true, true, None::<&str>)?;

            let mode_both =
                CheckMenuItem::with_id(app, "mode_both", "Incoming & Outgoing", true, true, None::<&str>)?;
            let mode_rx =
                CheckMenuItem::with_id(app, "mode_rx", "Incoming (RX)", true, false, None::<&str>)?;
            let mode_tx =
                CheckMenuItem::with_id(app, "mode_tx", "Outgoing (TX)", true, false, None::<&str>)?;
            let traffic_type_menu =
                Submenu::with_items(app, "Traffic Type", true, &[&mode_both, &mode_rx, &mode_tx])?;

            let toggle_item =
                MenuItem::with_id(app, "toggle_engine", "Start / Stop Engine", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Exit", true, None::<&str>)?;

            let sep1 = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let sep3 = PredefinedMenuItem::separator(app)?;
            let sep4 = PredefinedMenuItem::separator(app)?;

            let menu = Menu::with_items(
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
            )?;

            let show_traffic_clone = show_traffic_item.clone();
            let mode_both_clone = mode_both.clone();
            let mode_rx_clone = mode_rx.clone();
            let mode_tx_clone = mode_tx.clone();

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
                .on_menu_event(move |app, event| match event.id.as_ref() {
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
                        let _ = show_traffic_clone.set_checked(enabled);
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
                        let _ = mode_both_clone.set_checked(true);
                        let _ = mode_rx_clone.set_checked(false);
                        let _ = mode_tx_clone.set_checked(false);
                    }
                    "mode_rx" => {
                        let state = app.state::<AppEngineState>();
                        if let Ok(mut ts) = state.tray_state.lock() {
                            ts.traffic_mode = TrafficDisplayMode::Incoming;
                        }
                        let _ = mode_both_clone.set_checked(false);
                        let _ = mode_rx_clone.set_checked(true);
                        let _ = mode_tx_clone.set_checked(false);
                    }
                    "mode_tx" => {
                        let state = app.state::<AppEngineState>();
                        if let Ok(mut ts) = state.tray_state.lock() {
                            ts.traffic_mode = TrafficDisplayMode::Outgoing;
                        }
                        let _ = mode_both_clone.set_checked(false);
                        let _ = mode_rx_clone.set_checked(false);
                        let _ = mode_tx_clone.set_checked(true);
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
