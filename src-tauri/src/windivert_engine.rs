use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatEntry {
    pub orig_src_ip: Ipv4Addr,
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
    pub pid: u32,
    pub exe_name: String,
    pub full_path: String,
    pub action: String,
    pub rule_name: String,
    pub last_seen: u64,
}

/// Keyed by client ephemeral TCP port (`u16`).
pub type NatTable = Arc<Mutex<HashMap<u16, NatEntry>>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinDivertProbe {
    pub is_admin: bool,
    pub dll_available: bool,
    pub dll_path: Option<String>,
}

/// Appends a timestamped line to `%APPDATA%\PulseProxy\engine.log`.
pub fn log_engine(msg: &str) {
    let dir = std::env::var("APPDATA")
        .map(|a| PathBuf::from(a).join("PulseProxy"))
        .unwrap_or_else(|_| PathBuf::from("."));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("engine.log");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "[{}] {}", ts, msg);
    }
}

/// Checks if the current Windows process is running with Administrator privileges.
pub fn is_process_elevated() -> bool {
    #[cfg(target_os = "windows")]
    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn CloseHandle(h: *mut core::ffi::c_void) -> i32;
        }
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn OpenProcessToken(
                proc_handle: *mut core::ffi::c_void,
                desired_access: u32,
                token_handle: *mut *mut core::ffi::c_void,
            ) -> i32;
            fn GetTokenInformation(
                token_handle: *mut core::ffi::c_void,
                info_class: u32,
                info: *mut core::ffi::c_void,
                info_len: u32,
                return_len: *mut u32,
            ) -> i32;
        }

        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION: u32 = 20;

        let mut token: *mut core::ffi::c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut elevation as *mut u32 as *mut core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation != 0
    }

    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Searches standard locations for `WinDivert.dll` (next to exe, `resources/`, cwd).
pub fn find_windivert_dll() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("WinDivert.dll"));
            candidates.push(dir.join("resources").join("WinDivert.dll"));
            candidates.push(dir.join("windivert").join("WinDivert.dll"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("WinDivert.dll"));
        candidates.push(cwd.join("resources").join("WinDivert.dll"));
        candidates.push(cwd.join("src-tauri").join("resources").join("WinDivert.dll"));
    }

    candidates.into_iter().find(|p| p.exists())
}

pub fn probe_windivert() -> WinDivertProbe {
    let is_admin = is_process_elevated();
    let dll = find_windivert_dll();
    WinDivertProbe {
        is_admin,
        dll_available: dll.is_some(),
        dll_path: dll.map(|p| p.to_string_lossy().to_string()),
    }
}

#[cfg(target_os = "windows")]
mod ffi {
    use super::log_engine;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::OnceLock;

    pub const WINDIVERT_LAYER_NETWORK: i32 = 0;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct WinDivertAddress {
        pub timestamp: i64,
        pub flags: u64,
        pub union_data: [u8; 64],
    }

    impl WinDivertAddress {
        pub fn zeroed() -> Self {
            Self {
                timestamp: 0,
                flags: 0,
                union_data: [0u8; 64],
            }
        }
        pub fn is_outbound(&self) -> bool {
            (self.flags & (1u64 << 17)) != 0
        }
        pub fn set_outbound(&mut self, outbound: bool) {
            if outbound {
                self.flags |= 1u64 << 17;
            } else {
                self.flags &= !(1u64 << 17);
            }
        }
        pub fn clear_checksum_flags(&mut self) {
            self.flags &= !((1u64 << 21) | (1u64 << 22) | (1u64 << 23));
        }
    }

    pub type FnWinDivertOpen =
        unsafe extern "C" fn(filter: *const i8, layer: i32, priority: i16, flags: u64) -> *mut c_void;
    pub type FnWinDivertRecv = unsafe extern "C" fn(
        handle: *mut c_void,
        packet: *mut c_void,
        packet_len: u32,
        read_len: *mut u32,
        addr: *mut WinDivertAddress,
    ) -> i32;
    pub type FnWinDivertSend = unsafe extern "C" fn(
        handle: *mut c_void,
        packet: *const c_void,
        packet_len: u32,
        write_len: *mut u32,
        addr: *const WinDivertAddress,
    ) -> i32;
    pub type FnWinDivertClose = unsafe extern "C" fn(handle: *mut c_void) -> i32;
    pub type FnWinDivertCalcChecksums = unsafe extern "C" fn(
        packet: *mut c_void,
        packet_len: u32,
        addr: *mut WinDivertAddress,
        flags: u64,
    ) -> u32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(path: *const u16) -> *mut c_void;
        fn GetModuleHandleExW(flags: u32, name: *const u16, out_module: *mut *mut c_void) -> i32;
        fn GetProcAddress(module: *mut c_void, name: *const i8) -> *mut c_void;
        pub fn GetLastError() -> u32;
    }

    #[derive(Clone, Copy)]
    pub struct WinDivertLib {
        pub module: usize,
        pub open: FnWinDivertOpen,
        pub recv: FnWinDivertRecv,
        pub send: FnWinDivertSend,
        pub close: FnWinDivertClose,
        pub calc_checksums: FnWinDivertCalcChecksums,
    }

    unsafe impl Send for WinDivertLib {}
    unsafe impl Sync for WinDivertLib {}

    static CACHED_LIB: OnceLock<Result<WinDivertLib, String>> = OnceLock::new();

    pub fn load_pinned(path: &Path) -> Result<WinDivertLib, String> {
        CACHED_LIB
            .get_or_init(|| unsafe {
                let wide: Vec<u16> = path
                    .as_os_str()
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();

                let module = LoadLibraryW(wide.as_ptr());
                if module.is_null() {
                    let err = GetLastError();
                    let msg = format!("LoadLibraryW({}) failed: err={}", path.display(), err);
                    log_engine(&msg);
                    return Err(msg);
                }

                // Pin module forever to prevent 0xc0000005 unloaded-module faults.
                let mut pinned: *mut c_void = std::ptr::null_mut();
                let _ = GetModuleHandleExW(0x1, wide.as_ptr(), &mut pinned);

                macro_rules! sym {
                    ($name:literal, $ty:ty) => {{
                        let ptr = GetProcAddress(module, concat!($name, "\0").as_ptr() as *const i8);
                        if ptr.is_null() {
                            let msg = format!("Missing export {} in WinDivert.dll", $name);
                            log_engine(&msg);
                            return Err(msg);
                        }
                        std::mem::transmute::<*mut c_void, $ty>(ptr)
                    }};
                }

                let lib = WinDivertLib {
                    module: module as usize,
                    open: sym!("WinDivertOpen", FnWinDivertOpen),
                    recv: sym!("WinDivertRecv", FnWinDivertRecv),
                    send: sym!("WinDivertSend", FnWinDivertSend),
                    close: sym!("WinDivertClose", FnWinDivertClose),
                    calc_checksums: sym!("WinDivertHelperCalcChecksums", FnWinDivertCalcChecksums),
                };

                log_engine(&format!(
                    "WinDivert.dll pinned at {:#x} (open={:#x}, recv={:#x}, send={:#x}, close={:#x}, csum={:#x})",
                    lib.module,
                    lib.open as usize,
                    lib.recv as usize,
                    lib.send as usize,
                    lib.close as usize,
                    lib.calc_checksums as usize
                ));

                Ok(lib)
            })
            .clone()
    }
}

/// Starts the WinDivert 2.2 transparent TCP + optional DNS FakeIP / UDP relay loop.
pub fn start_windivert_interceptor<F, D, U>(
    transparent_port: u16,
    nat_table: NatTable,
    running: Arc<AtomicBool>,
    decide_route: F,
    handle_dns_query: D,
    handle_udp_packet: U,
) -> Result<(), String>
where
    F: Fn(Ipv4Addr, u16, Ipv4Addr, u16) -> Option<(u32, String, String, String, String)>
        + Send
        + 'static,
    D: Fn(&str, u16) -> Option<Ipv4Addr> + Send + 'static,
    U: Fn(
            Ipv4Addr,
            u16,
            Ipv4Addr,
            u16,
            &[u8],
            Arc<dyn Fn(Ipv4Addr, u16, Vec<u8>) + Send + Sync>,
        ) -> bool
        + Send
        + 'static,
{
    #[cfg(target_os = "windows")]
    {
        let probe = probe_windivert();
        log_engine(&format!(
            "start_windivert_interceptor: is_admin={}, dll_available={}, dll_path={:?}",
            probe.is_admin, probe.dll_available, probe.dll_path
        ));

        if !probe.is_admin {
            return Err("Нет прав администратора (запусти PulseProxy через launch.bat)".to_string());
        }
        let dll_path = match probe.dll_path {
            Some(p) => PathBuf::from(p),
            None => {
                return Err(
                    "Не найден WinDivert.dll (положи WinDivert.dll + WinDivert64.sys рядом с PulseProxy.exe)"
                        .to_string(),
                );
            }
        };

        let lib = ffi::load_pinned(&dll_path)?;
        // Single clean non-loopback outbound filter covering TCP + UDP (DNS port 53 & UDP relay)
        let filter_str = "ip and (tcp or udp) and outbound and !loopback";
        log_engine(&format!("WinDivertOpen filter: {}", filter_str));
        let filter_c = std::ffi::CString::new(filter_str).map_err(|e| e.to_string())?;

        // Priority 500 coexists cleanly with zapret (priority 0).
        let handle = unsafe { (lib.open)(filter_c.as_ptr(), ffi::WINDIVERT_LAYER_NETWORK, 500, 0) };
        if handle.is_null() || handle as isize == -1 {
            let code = unsafe { ffi::GetLastError() };
            let detail = match code {
                2 => "WinDivert64.sys не найден рядом с WinDivert.dll",
                5 => "Отказано в доступе — запусти от имени администратора",
                87 => "Некорректный параметр фильтра WinDivert",
                577 => "Не удалось проверить цифровую подпись WinDivert64.sys",
                1275 => "Драйвер WinDivert64.sys заблокирован политикой Windows/антивирусом",
                _ => "Не удалось открыть WinDivert драйвер",
            };
            let msg = format!("WinDivertOpen ошибка {} ({})", code, detail);
            log_engine(&msg);
            return Err(msg);
        }

        let handle_usize = handle as usize;
        log_engine(&format!("WinDivertOpen SUCCESS handle={:#x}", handle_usize));

        std::thread::Builder::new()
            .name("pulseproxy-windivert".to_string())
            .spawn(move || {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let handle_ptr = handle_usize as *mut core::ffi::c_void;
                    let mut packet = vec![0u8; 65535];
                    let mut addr = ffi::WinDivertAddress::zeroed();
                    let mut read_len: u32 = 0;
                    let mut logged_decisions: u32 = 0;

                    while running.load(Ordering::Relaxed) {
                        let ok = unsafe {
                            (lib.recv)(
                                handle_ptr,
                                packet.as_mut_ptr() as *mut core::ffi::c_void,
                                packet.len() as u32,
                                &mut read_len,
                                &mut addr,
                            )
                        };
                        if ok == 0 || read_len < 40 {
                            continue;
                        }

                        let pkt = &mut packet[..read_len as usize];
                        let version = pkt[0] >> 4;
                        if version != 4 {
                            unsafe {
                                let mut w = 0u32;
                                (lib.send)(handle_ptr, pkt.as_ptr() as *const _, read_len, &mut w, &addr);
                            }
                            continue;
                        }

                        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                        let ip_proto = pkt[9];

                        // --- UDP path: active DNS FakeIP (port 53) & SOCKS5 UDP ASSOCIATE ---
                        if ip_proto == 17 && ihl >= 20 && pkt.len() >= ihl + 8 {
                            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                            let udp_payload = &pkt[ihl + 8..];

                            if dst_port == 53 {
                                if let Some((qname, qtype)) =
                                    crate::dns_intercept::parse_dns_query(udp_payload)
                                {
                                    if qtype == 1 {
                                        if let Some(fake_ip) = handle_dns_query(&qname, qtype) {
                                            if let Some(dns_resp) =
                                                crate::dns_intercept::build_fakeip_dns_response(
                                                    udp_payload,
                                                    fake_ip,
                                                )
                                            {
                                                let mut reply_pkt =
                                                    crate::dns_intercept::build_ipv4_udp_packet(
                                                        dst_ip, dst_port, src_ip, src_port,
                                                        &dns_resp,
                                                    );
                                                let mut reply_addr = addr;
                                                reply_addr.set_outbound(false);
                                                reply_addr.clear_checksum_flags();
                                                unsafe {
                                                    (lib.calc_checksums)(
                                                        reply_pkt.as_mut_ptr() as *mut _,
                                                        reply_pkt.len() as u32,
                                                        &mut reply_addr,
                                                        0,
                                                    );
                                                    let mut w = 0u32;
                                                    (lib.send)(
                                                        handle_ptr,
                                                        reply_pkt.as_ptr() as *const _,
                                                        reply_pkt.len() as u32,
                                                        &mut w,
                                                        &reply_addr,
                                                    );
                                                }
                                                continue;
                                            }
                                        }
                                    }
                                }
                            } else if !dst_ip.is_loopback() && !dst_ip.is_multicast() && !dst_ip.is_broadcast() {
                                let reply_addr_base = addr;
                                let lib_copy = lib;
                                let inject: Arc<dyn Fn(Ipv4Addr, u16, Vec<u8>) + Send + Sync> =
                                    Arc::new(move |rip, rport, data| {
                                        let mut reply_pkt =
                                            crate::dns_intercept::build_ipv4_udp_packet(
                                                rip, rport, src_ip, src_port, &data,
                                            );
                                        let mut r_addr = reply_addr_base;
                                        r_addr.set_outbound(false);
                                        r_addr.clear_checksum_flags();
                                        let hp = handle_usize as *mut core::ffi::c_void;
                                        unsafe {
                                            (lib_copy.calc_checksums)(
                                                reply_pkt.as_mut_ptr() as *mut _,
                                                reply_pkt.len() as u32,
                                                &mut r_addr,
                                                0,
                                            );
                                            let mut w = 0u32;
                                            (lib_copy.send)(
                                                hp,
                                                reply_pkt.as_ptr() as *const _,
                                                reply_pkt.len() as u32,
                                                &mut w,
                                                &r_addr,
                                            );
                                        }
                                    });
                                if handle_udp_packet(
                                    src_ip,
                                    src_port,
                                    dst_ip,
                                    dst_port,
                                    udp_payload,
                                    inject,
                                ) {
                                    continue; // Handled via SOCKS5 UDP ASSOCIATE
                                }
                            }

                            // Pass through unmodified UDP
                            unsafe {
                                let mut w = 0u32;
                                (lib.send)(
                                    handle_ptr,
                                    pkt.as_ptr() as *const _,
                                    read_len,
                                    &mut w,
                                    &addr,
                                );
                            }
                            continue;
                        }

                        if ihl < 20 || pkt.len() < ihl + 20 || ip_proto != 6 {
                            unsafe {
                                let mut w = 0u32;
                                (lib.send)(handle_ptr, pkt.as_ptr() as *const _, read_len, &mut w, &addr);
                            }
                            continue;
                        }

                        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        let tcp_flags = pkt[ihl + 13];
                        let is_syn_only = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;
                        let is_rst = (tcp_flags & 0x04) != 0;

                        let mut drop_packet = false;

                        if src_port == transparent_port && addr.is_outbound() {
                            // Reply from local transparent listener: C_IP:10881 -> S_IP:C_PORT
                            // Rewrite to: S_IP:S_PORT -> C_IP:C_PORT (inject inbound)
                            let entry = nat_table
                                .lock()
                                .ok()
                                .and_then(|m| m.get(&dst_port).cloned())
                                .filter(|e| e.orig_src_ip == src_ip && e.orig_dst_ip == dst_ip);
                            if let Some(e) = entry {
                                let orig_s = e.orig_dst_ip.octets();
                                let orig_c = e.orig_src_ip.octets();
                                pkt[12..16].copy_from_slice(&orig_s);
                                pkt[16..20].copy_from_slice(&orig_c);
                                let spb = e.orig_dst_port.to_be_bytes();
                                pkt[ihl] = spb[0];
                                pkt[ihl + 1] = spb[1];
                                addr.set_outbound(false);
                                addr.clear_checksum_flags();
                                unsafe {
                                    (lib.calc_checksums)(pkt.as_mut_ptr() as *mut _, read_len, &mut addr, 0);
                                }
                                if is_rst {
                                    if let Ok(mut map) = nat_table.lock() {
                                        map.remove(&dst_port);
                                    }
                                }
                            }
                        } else if addr.is_outbound() {
                            let existing = nat_table
                                .lock()
                                .ok()
                                .and_then(|mut m| {
                                    let entry = m.get_mut(&src_port)?;
                                    if entry.orig_src_ip == src_ip
                                        && entry.orig_dst_ip == dst_ip
                                        && entry.orig_dst_port == dst_port
                                    {
                                        entry.last_seen = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .map(|d| d.as_secs())
                                            .unwrap_or(entry.last_seen);
                                        Some(entry.clone())
                                    } else {
                                        None
                                    }
                                });

                            if let Some(e) = existing {
                                if e.action == "block" {
                                    drop_packet = true;
                                } else if e.action != "direct" {
                                    // Client -> Server: C_IP:C_PORT -> S_IP:S_PORT
                                    // Rewrite to: S_IP:C_PORT -> C_IP:transparent_port (inject inbound)
                                    let s_oct = dst_ip.octets();
                                    let c_oct = src_ip.octets();
                                    pkt[12..16].copy_from_slice(&s_oct);
                                    pkt[16..20].copy_from_slice(&c_oct);
                                    let pb = transparent_port.to_be_bytes();
                                    pkt[ihl + 2] = pb[0];
                                    pkt[ihl + 3] = pb[1];
                                    addr.set_outbound(false);
                                    addr.clear_checksum_flags();
                                    unsafe {
                                        (lib.calc_checksums)(
                                            pkt.as_mut_ptr() as *mut _,
                                            read_len,
                                            &mut addr,
                                            0,
                                        );
                                    }
                                }
                                if is_rst {
                                    if let Ok(mut map) = nat_table.lock() {
                                        map.remove(&src_port);
                                    }
                                }
                            } else if is_syn_only {
                                if let Some((pid, exe_name, full_path, action, rule_name)) =
                                    decide_route(src_ip, src_port, dst_ip, dst_port)
                                {
                                    if logged_decisions < 200 {
                                        logged_decisions += 1;
                                        log_engine(&format!(
                                            "SYN pid={} exe={} {}:{} -> {}:{} rule='{}' action={}",
                                            pid, exe_name, src_ip, src_port, dst_ip, dst_port, rule_name, action
                                        ));
                                    }
                                    if action == "block" {
                                        drop_packet = true;
                                    } else if action != "direct" {
                                        if let Ok(mut map) = nat_table.lock() {
                                            let now = SystemTime::now()
                                                .duration_since(UNIX_EPOCH)
                                                .map(|d| d.as_secs())
                                                .unwrap_or(0);
                                            if map.len() > 16_000 {
                                                // Prune only stale entries older than 10 minutes instead of dropping live flows
                                                map.retain(|_, v| now.saturating_sub(v.last_seen) < 600);
                                            }
                                            map.insert(
                                                src_port,
                                                NatEntry {
                                                    orig_src_ip: src_ip,
                                                    orig_dst_ip: dst_ip,
                                                    orig_dst_port: dst_port,
                                                    pid,
                                                    exe_name,
                                                    full_path,
                                                    action,
                                                    rule_name,
                                                    last_seen: now,
                                                },
                                            );
                                        }
                                        let s_oct = dst_ip.octets();
                                        let c_oct = src_ip.octets();
                                        pkt[12..16].copy_from_slice(&s_oct);
                                        pkt[16..20].copy_from_slice(&c_oct);
                                        let pb = transparent_port.to_be_bytes();
                                        pkt[ihl + 2] = pb[0];
                                        pkt[ihl + 3] = pb[1];
                                        addr.set_outbound(false);
                                        addr.clear_checksum_flags();
                                        unsafe {
                                            (lib.calc_checksums)(
                                                pkt.as_mut_ptr() as *mut _,
                                                read_len,
                                                &mut addr,
                                                0,
                                            );
                                        }
                                    }
                                }
                            }
                        }

                        if !drop_packet {
                            unsafe {
                                let mut w = 0u32;
                                let sok = (lib.send)(
                                    handle_ptr,
                                    pkt.as_ptr() as *const _,
                                    read_len,
                                    &mut w,
                                    &addr,
                                );
                                if sok == 0 && logged_decisions < 220 {
                                    logged_decisions += 1;
                                    let err = ffi::GetLastError();
                                    log_engine(&format!(
                                        "WinDivertSend FAILED err={} outbound={} {}:{} -> {}:{}",
                                        err,
                                        addr.is_outbound(),
                                        src_ip,
                                        src_port,
                                        dst_ip,
                                        dst_port
                                    ));
                                }
                            }
                        }
                    }

                    unsafe {
                        (lib.close)(handle_ptr);
                    }
                    log_engine("WinDivert thread exited cleanly");
                }));

                if let Err(e) = res {
                    log_engine(&format!("WinDivert thread PANICKED: {:?}", e));
                }
            })
            .map_err(|e| format!("Failed to spawn WinDivert thread: {}", e))?;

        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (
            transparent_port,
            nat_table,
            running,
            decide_route,
            handle_dns_query,
            handle_udp_packet,
        );
        Err("WinDivert доступен только на Windows".to_string())
    }
}
