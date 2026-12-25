import React, { useEffect, useMemo, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import {
  ArrowDown,
  ArrowUp,
  ChevronDown,
  ChevronUp,
  ClipboardPaste,
  Copy,
  Download,
  FileCode2,
  GitBranch,
  Globe,
  Lock,
  PanelLeftClose,
  PanelLeftOpen,
  Pause,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Save,
  Search,
  Server,
  Settings2,
  Shield,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Wifi,
  X,
} from 'lucide-react';
import { I18N, Lang } from './i18n';
import { TrafficChart } from './components/TrafficChart';
import {
  AppRuleBinding,
  DetectedApp,
  EngineAdvancedOptions,
  EngineStatus,
  FakeIpEntry,
  PpxImportResult,
  ProfileInfo,
  ProxyChain,
  ProxyDiagnosticReport,
  ProxyNode,
  ProxyProbeResult,
  PulseProxyConfig,
  RealSocketConnection,
  RelayLogEntry,
  RoutingRule,
  RuleMatchTestResult,
  SavedAppBinding,
  SystemNetworkSnapshot,
} from './types';

function formatRate(bytesPerSec: number): string {
  if (bytesPerSec >= 1024 * 1024) {
    return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
  }
  if (bytesPerSec >= 1024) {
    return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  }
  return `${bytesPerSec} B/s`;
}

function formatTotalBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${(bytes / 1024).toFixed(0)} KB`;
}

function isUserApplication(app: AppRuleBinding): boolean {
  if (app.enabled || app.active_conns > 0) return true;
  if (app.category !== 'Приложение') return true;
  const exe = app.exe_name.toLowerCase();
  const lowerPath = app.full_path.toLowerCase();
  if (
    exe.includes('service') ||
    exe.includes('helper') ||
    exe.includes('hal') ||
    exe.includes('host') ||
    exe.includes('handler') ||
    exe.includes('notification') ||
    exe.includes('broker') ||
    exe.includes('crash') ||
    lowerPath.includes('\\windows\\')
  ) {
    return false;
  }
  return true;
}

export default function App() {
  const [activeSection, setActiveSection] = useState<'apps' | 'rules' | 'proxies' | 'chains' | 'dns'>('apps');
  const [engineRunning, setEngineRunning] = useState(true);
  const [bottomDockOpen, setBottomDockOpen] = useState(true);
  const [configLoaded, setConfigLoaded] = useState(false);

  // 100% Real State — Zero Mocks
  const [proxies, setProxies] = useState<ProxyNode[]>([]);
  const [chains, setChains] = useState<ProxyChain[]>([]);
  const [rules, setRules] = useState<RoutingRule[]>([]);
  const [defaultRuleAction, setDefaultRuleAction] = useState<string>('direct');
  const [savedBindings, setSavedBindings] = useState<Record<string, SavedAppBinding>>({});
  const [detectedApps, setDetectedApps] = useState<DetectedApp[]>([]);

  const [advOptions, setAdvOptions] = useState<EngineAdvancedOptions>({
    dns_mode: 'remote_fakeip',
    dns_exclusion_list: '%ComputerName%; localhost; *.local; *.lan; 192.168.*',
    fake_ip_subnet: '198.18.0.0/15',
    proxify_services_and_users: false,
    handle_direct_connections: true,
    loop_detection: true,
    http_proxy_all_ports: true,
    kill_switch_on_failure: true,
  });

  // Real Windows Network Snapshot from iphlpapi.dll
  const [netSnapshot, setNetSnapshot] = useState<SystemNetworkSnapshot>({
    download_bytes_per_sec: 0,
    upload_bytes_per_sec: 0,
    total_rx_bytes: 0,
    total_tx_bytes: 0,
    active_tcp_count: 0,
    active_udp_count: 0,
    connections: [],
    per_exe_connections: {},
  });
  const [bandwidthHistory, setBandwidthHistory] = useState<number[]>(Array(28).fill(0));
  const [fakeDnsEntries, setFakeDnsEntries] = useState<FakeIpEntry[]>([]);

  // Filters
  const [appScopeFilter, setAppScopeFilter] = useState<'active_net' | 'user_apps' | 'proxied_only' | 'all_system'>('active_net');
  const [searchQuery, setSearchQuery] = useState('');
  const [isScanningProcesses, setIsScanningProcesses] = useState(false);
  const [liveStreamPaused, setLiveStreamPaused] = useState(false);
  const [connSearchFilter, setConnSearchFilter] = useState('');

  // Modals
  const [showAddProxyModal, setShowAddProxyModal] = useState(false);
  const [newProxyName, setNewProxyName] = useState('');
  const [newProxyProto, setNewProxyProto] = useState<'SOCKS5' | 'SOCKS4' | 'SOCKS4A' | 'HTTPS' | 'HTTP'>('SOCKS5');
  const [newProxyHost, setNewProxyHost] = useState('127.0.0.1');
  const [newProxyPort, setNewProxyPort] = useState(1080);
  const [newProxyUser, setNewProxyUser] = useState('');
  const [newProxyPass, setNewProxyPass] = useState('');

  const [showImportModal, setShowImportModal] = useState(false);
  const [importText, setImportText] = useState('');

  const [showChainModal, setShowChainModal] = useState(false);
  const [newChainName, setNewChainName] = useState('');
  const [newChainType, setNewChainType] = useState<'simple' | 'redundancy' | 'load_balancing'>('simple');
  const [newChainProxies, setNewChainProxies] = useState<string[]>([]);

  const [diagnosticReport, setDiagnosticReport] = useState<ProxyDiagnosticReport | null>(null);
  const [diagnosticProxyName, setDiagnosticProxyName] = useState<string>('');
  const [isCheckingProxy, setIsCheckingProxy] = useState(false);

  const [showAddRuleModal, setShowAddRuleModal] = useState(false);
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleProcess, setNewRuleProcess] = useState('*');
  const [newRuleHosts, setNewRuleHosts] = useState('*');
  const [newRulePorts, setNewRulePorts] = useState('*');
  const [newRuleProto, setNewRuleProto] = useState<'ANY' | 'TCP' | 'UDP'>('ANY');
  const [newRuleAction, setNewRuleAction] = useState('direct');

  const [testProc, setTestProc] = useState('chrome.exe');
  const [testHost, setTestHost] = useState('1.1.1.1');
  const [testPort, setTestPort] = useState(443);
  const [ruleTestResult, setRuleTestResult] = useState<RuleMatchTestResult | null>(null);

  const [ppxXmlModal, setPpxXmlModal] = useState<string | null>(null);
  const [ppxImportModal, setPpxImportModal] = useState(false);
  const [ppxImportXml, setPpxImportXml] = useState('');
  const [ppxImportWarnings, setPpxImportWarnings] = useState<string[]>([]);
  const [engineStatus, setEngineStatus] = useState<EngineStatus | null>(null);
  const [relayLogs, setRelayLogs] = useState<RelayLogEntry[]>([]);
  const [showRelayLogsModal, setShowRelayLogsModal] = useState(false);
  const [bottomDockTab, setBottomDockTab] = useState<'connections' | 'traffic' | 'statistics' | 'log'>('connections');
  const [lang, setLang] = useState<Lang>(() =>
    localStorage.getItem('pp_lang') === 'en' ? 'en' : 'ru'
  );
  const t = I18N[lang];
  const [profiles, setProfiles] = useState<ProfileInfo[]>([]);
  const [activeProfile, setActiveProfile] = useState<string>('Default');
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [dockHeight, setDockHeight] = useState(235);
  const [rxHistory, setRxHistory] = useState<number[]>(() => Array(32).fill(0));
  const [txHistory, setTxHistory] = useState<number[]>(() => Array(32).fill(0));
  const [logFilter, setLogFilter] = useState<'all' | 'proxied' | 'direct' | 'blocked' | 'error'>('all');
  const [logSearch, setLogSearch] = useState('');
  const [testDnsDomain, setTestDnsDomain] = useState('');
  const [toastMsg, setToastMsg] = useState<string | null>(null);

  const switchLanguage = (next: Lang) => {
    setLang(next);
    localStorage.setItem('pp_lang', next);
    invoke('set_tray_language', { lang: next }).catch(() => {});
  };

  const refreshProfiles = async () => {
    try {
      const [list, active] = await Promise.all([
        invoke<ProfileInfo[]>('list_profiles'),
        invoke<string>('get_active_profile'),
      ]);
      setProfiles(list);
      setActiveProfile(active || 'Default');
    } catch {
      // Outside Tauri
    }
  };

  const applyLoadedConfig = (cfg: PulseProxyConfig) => {
    const cleanProxies: ProxyNode[] = (cfg.proxies || []).map((p) => ({
      ...p,
      status: 'untested',
      latency_ms: null,
    }));
    setProxies(cleanProxies);
    setChains(cfg.chains || []);
    setRules(cfg.rules || []);
    setDefaultRuleAction(cfg.default_rule_action || 'direct');
    setSavedBindings(cfg.app_bindings || {});
    if (cfg.options) setAdvOptions(cfg.options);
    cleanProxies.forEach((p) => {
      invoke<ProxyProbeResult>('probe_proxy', { node: p })
        .then((res) => {
          setProxies((prev) =>
            prev.map((item) =>
              item.id === p.id
                ? {
                    ...item,
                    status: res.reachable ? 'online' : 'offline',
                    latency_ms: res.reachable ? res.latency_ms ?? null : null,
                  }
                : item
            )
          );
        })
        .catch(() => {
          setProxies((prev) =>
            prev.map((item) =>
              item.id === p.id ? { ...item, status: 'offline', latency_ms: null } : item
            )
          );
        });
    });
  };

  const handleLoadProfile = async (name: string) => {
    try {
      const cfg = await invoke<PulseProxyConfig>('load_profile', { name });
      applyLoadedConfig(cfg);
      setActiveProfile(name);
      await refreshProfiles();
      notify(`${t.profileLoaded}: ${name}`);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleSaveNewProfile = async () => {
    const name = window.prompt(t.profileNamePrompt, activeProfile);
    if (!name || !name.trim()) return;
    try {
      const payload: PulseProxyConfig = {
        proxies,
        chains,
        rules,
        default_rule_action: defaultRuleAction,
        app_bindings: savedBindings,
        options: advOptions,
      };
      const list = await invoke<ProfileInfo[]>('save_profile', { name: name.trim(), config: payload });
      setProfiles(list);
      setActiveProfile(name.trim());
      notify(`${t.profileSaved}: ${name.trim()}`);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleDeleteProfile = async (name: string) => {
    if (name.toLowerCase() === 'default') return;
    try {
      const list = await invoke<ProfileInfo[]>('delete_profile', { name });
      setProfiles(list);
      const cfg = await invoke<PulseProxyConfig>('load_user_config');
      applyLoadedConfig(cfg);
      await refreshProfiles();
      notify(`${t.profileDeleted}: ${name}`);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleToggleAutostart = async () => {
    try {
      const next = await invoke<boolean>('set_autostart_enabled', { enabled: !autostartEnabled });
      setAutostartEnabled(next);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleExportLog = () => {
    const lines = filteredRelayLogs.map((log) => {
      const d = new Date(log.timestamp * 1000);
      const pad = (n: number) => String(n).padStart(2, '0');
      const ts = `${pad(d.getMonth() + 1)}.${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
      return `[${ts}] ${log.process_name} - ${log.target} | ${log.status} | ${log.route} | tx=${log.tx_bytes} rx=${log.rx_bytes}${log.error ? ` | ${log.error}` : ''}`;
    });
    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `pulseproxy-log-${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Auto-collapse sidebar on narrow windows (<920px)
  useEffect(() => {
    const onResize = () => {
      if (window.innerWidth < 920) setSidebarCollapsed(true);
    };
    onResize();
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  // Load profiles, autostart state, sync tray language, and listen to tray profile switches
  useEffect(() => {
    refreshProfiles();
    invoke<boolean>('get_autostart_enabled').then(setAutostartEnabled).catch(() => {});
    invoke('set_tray_language', { lang }).catch(() => {});
    let unlisten: (() => void) | null = null;
    listen<string>('profile-switched', (ev) => {
      const name = ev.payload;
      invoke<PulseProxyConfig>('load_user_config')
        .then((cfg) => {
          applyLoadedConfig(cfg);
          setActiveProfile(name);
          refreshProfiles();
          notify(`${t.profileLoaded}: ${name}`);
        })
        .catch(() => {});
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const filteredRelayLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return relayLogs.filter((log) => {
      if (logFilter === 'blocked' && log.status !== 'blocked') return false;
      if (logFilter === 'error' && log.status !== 'error') return false;
      if (logFilter === 'direct' && !(log.status === 'ok' && log.route.toLowerCase().includes('direct'))) return false;
      if (logFilter === 'proxied' && !(log.status === 'ok' && !log.route.toLowerCase().includes('direct'))) return false;
      if (!q) return true;
      return (
        log.process_name.toLowerCase().includes(q) ||
        log.target.toLowerCase().includes(q) ||
        log.route.toLowerCase().includes(q) ||
        log.rule_name.toLowerCase().includes(q)
      );
    });
  }, [relayLogs, logFilter, logSearch]);

  const startDockResize = (e: React.MouseEvent) => {
    e.preventDefault();
    const startY = e.clientY;
    const startH = dockHeight;
    const onMove = (ev: MouseEvent) => {
      const next = Math.max(130, Math.min(480, startH + (startY - ev.clientY)));
      setDockHeight(next);
    };
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  const notify = (msg: string) => {
    setToastMsg(msg);
    setTimeout(() => setToastMsg(null), 2800);
  };

  const resolveRouteName = (actionId: string) => {
    if (actionId === 'direct') return 'Direct';
    if (actionId === 'block') return 'Block';
    const c = chains.find((ch) => ch.id === actionId);
    if (c) return `Chain: ${c.name}`;
    const p = proxies.find((pr) => pr.id === actionId);
    return p ? `${p.name} (${p.host}:${p.port})` : actionId;
  };

  // Load persisted config + real running Windows processes on startup
  useEffect(() => {
    async function init() {
      try {
        const cfg = await invoke<PulseProxyConfig>('load_user_config');
        if (cfg) {
          const cleanProxies: ProxyNode[] = (cfg.proxies || []).map((p) => ({
            ...p,
            status: 'untested',
            latency_ms: null,
          }));
          setProxies(cleanProxies);
          setChains(cfg.chains || []);
          setRules(cfg.rules || []);
          setDefaultRuleAction(cfg.default_rule_action || 'direct');
          setSavedBindings(cfg.app_bindings || {});
          if (cfg.options) setAdvOptions(cfg.options);
          // Immediately probe every loaded proxy against the real network on startup
          cleanProxies.forEach((p) => {
            invoke<ProxyProbeResult>('probe_proxy', { node: p })
              .then((res) => {
                setProxies((prev) =>
                  prev.map((item) =>
                    item.id === p.id
                      ? {
                          ...item,
                          status: res.reachable ? 'online' : 'offline',
                          latency_ms: res.reachable ? res.latency_ms ?? null : null,
                        }
                      : item
                  )
                );
              })
              .catch(() => {
                setProxies((prev) =>
                  prev.map((item) =>
                    item.id === p.id ? { ...item, status: 'offline', latency_ms: null } : item
                  )
                );
              });
          });
        }
      } catch {
        // First run or standalone
      } finally {
        setConfigLoaded(true);
      }

      await refreshSystemProcesses();
    }
    init();
  }, []);

  // Persist config to %APPDATA%\PulseProxy\config.json whenever user modifies proxies/chains/rules/bindings
  const saveTimerRef = useRef<any>(null);
  useEffect(() => {
    if (!configLoaded) return;
    if (saveTimerRef.current) clearTimeout(saveTimerRef.current);
    saveTimerRef.current = setTimeout(() => {
      const payload: PulseProxyConfig = {
        proxies,
        chains,
        rules,
        default_rule_action: defaultRuleAction,
        app_bindings: savedBindings,
        options: advOptions,
      };
      invoke('save_user_config', { config: payload }).catch(() => {});
    }, 350);
  }, [proxies, chains, rules, defaultRuleAction, savedBindings, advOptions, configLoaded]);

  const refreshSystemProcesses = async () => {
    setIsScanningProcesses(true);
    try {
      const detected = await invoke<DetectedApp[]>('get_running_processes');
      if (Array.isArray(detected)) {
        setDetectedApps(detected);
      }
      const dnsTable = await invoke<FakeIpEntry[]>('get_fake_dns_table');
      if (Array.isArray(dnsTable)) {
        setFakeDnsEntries(dnsTable);
      }
    } catch {
      // Outside Tauri
    } finally {
      setTimeout(() => setIsScanningProcesses(false), 180);
    }
  };

  // Poll REAL Windows TCP/UDP socket table and REAL NIC throughput every 1.5s
  useEffect(() => {
    let active = true;
    const pollTelemetry = async () => {
      if (liveStreamPaused) return;
      try {
        const snap = await invoke<SystemNetworkSnapshot>('get_network_snapshot');
        if (!active || !snap) return;
        setNetSnapshot(snap);
        setBandwidthHistory((prev) => [
          ...prev.slice(1),
          snap.download_bytes_per_sec + snap.upload_bytes_per_sec,
        ]);
        setRxHistory((prev) => [...prev.slice(1), snap.download_bytes_per_sec]);
        setTxHistory((prev) => [...prev.slice(1), snap.upload_bytes_per_sec]);
      } catch {
        // Outside Tauri
      }
    };

    pollTelemetry();
    const interval = setInterval(pollTelemetry, 1500);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [liveStreamPaused]);

  // Combine real detected Windows processes with persisted user proxy bindings and real active socket counts
  const apps: AppRuleBinding[] = useMemo(() => {
    return detectedApps.map((d) => {
      const key = d.exe_name.toLowerCase();
      const saved = savedBindings[key];
      const isGenericRoot =
        d.folder_path.endsWith('Program Files') ||
        d.folder_path.endsWith('Program Files (x86)') ||
        d.folder_path.endsWith('System32');
      const conns = netSnapshot.per_exe_connections[key] ?? 0;

      return {
        pid: d.pid,
        exe_name: d.exe_name,
        name: d.name,
        full_path: d.full_path,
        folder_path: d.folder_path,
        category: d.category,
        instance_count: d.instance_count,
        enabled: saved ? saved.enabled : false,
        folder_scope: saved ? saved.folder_scope : !isGenericRoot,
        proxy_id: saved ? saved.proxy_id : 'direct',
        active_conns: conns,
      };
    });
  }, [detectedApps, savedBindings, netSnapshot.per_exe_connections]);

  const activeNetAppsCount = useMemo(
    () => apps.filter((a) => a.active_conns > 0 || a.enabled).length,
    [apps]
  );
  const userAppsCount = useMemo(() => apps.filter(isUserApplication).length, [apps]);
  const proxiedAppsCount = useMemo(() => apps.filter((a) => a.enabled).length, [apps]);

  const filteredApps = useMemo(() => {
    const list = apps.filter((a) => {
      if (appScopeFilter === 'active_net' && a.active_conns === 0 && !a.enabled) return false;
      if (appScopeFilter === 'proxied_only' && !a.enabled) return false;
      if (appScopeFilter === 'user_apps' && !isUserApplication(a)) return false;

      const q = searchQuery.toLowerCase().trim();
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.exe_name.toLowerCase().includes(q) ||
        a.full_path.toLowerCase().includes(q)
      );
    });

    // Sort: proxied apps first, then by active connections descending, then alphabetically
    return list.sort((a, b) => {
      if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
      if (b.active_conns !== a.active_conns) return b.active_conns - a.active_conns;
      return a.name.localeCompare(b.name);
    });
  }, [apps, appScopeFilter, searchQuery]);

  // Evaluate route for each real active socket connection
  const getSocketRouteLabel = (conn: RealSocketConnection): { label: string; isProxied: boolean; isBlocked: boolean } => {
    if (!engineRunning) return { label: 'Direct (Paused)', isProxied: false, isBlocked: false };
    if (conn.remote_addr === '127.0.0.1' || conn.remote_addr === '0.0.0.0') {
      return { label: 'Direct (Localhost)', isProxied: false, isBlocked: false };
    }
    const key = conn.process_name.toLowerCase();
    const binding = savedBindings[key];
    if (binding && binding.enabled) {
      if (binding.proxy_id === 'block') return { label: 'Block', isProxied: false, isBlocked: true };
      if (binding.proxy_id !== 'direct') {
        return { label: resolveRouteName(binding.proxy_id), isProxied: true, isBlocked: false };
      }
    }
    return {
      label: resolveRouteName(defaultRuleAction),
      isProxied: defaultRuleAction !== 'direct' && defaultRuleAction !== 'block',
      isBlocked: defaultRuleAction === 'block',
    };
  };

  const updateAppBinding = (exeName: string, patch: Partial<SavedAppBinding>) => {
    const key = exeName.toLowerCase();
    setSavedBindings((prev) => {
      const current = prev[key] || {
        exe_name: exeName,
        enabled: false,
        folder_scope: true,
        proxy_id: proxies[0]?.id || 'direct',
      };
      const updated = { ...current, ...patch };
      return { ...prev, [key]: updated };
    });
  };

  const handleToggleApp = (app: AppRuleBinding) => {
    if (!app.enabled && proxies.length === 0 && chains.length === 0) {
      notify('Сначала добавьте хотя бы один прокси-сервер во вкладке «Прокси-серверы»');
      setActiveSection('proxies');
      return;
    }
    const nextEnabled = !app.enabled;
    const defaultTarget =
      app.proxy_id !== 'direct'
        ? app.proxy_id
        : proxies[0]?.id || chains[0]?.id || 'direct';
    updateAppBinding(app.exe_name, {
      enabled: nextEnabled,
      proxy_id: nextEnabled ? defaultTarget : 'direct',
    });
  };

  const handleDiscoverLocalProxies = async () => {
    notify('Сканирование локальных портов 127.0.0.1 (1080, 2080, 7890, 10808, 10809, 9050)...');
    try {
      const found = await invoke<ProxyNode[]>('discover_local_proxies');
      if (Array.isArray(found) && found.length > 0) {
        setProxies((prev) => {
          const existingIds = new Set(prev.map((p) => `${p.host}:${p.port}`));
          const unique = found.filter((f) => !existingIds.has(`${f.host}:${f.port}`));
          return [...prev, ...unique];
        });
        notify(`Найдено активных локальных прокси: ${found.length}`);
      } else {
        notify('Активных локальных прокси на стандартных портах 127.0.0.1 не обнаружено');
      }
    } catch {
      notify('Не удалось выполнить сканирование портов');
    }
  };

  const handleAddSingleProxy = async () => {
    const host = newProxyHost.trim();
    if (!host || !newProxyPort) return;
    const node: ProxyNode = {
      id: `proxy-${Date.now()}`,
      name: newProxyName.trim() || `${newProxyProto} ${host}:${newProxyPort}`,
      protocol: newProxyProto,
      host,
      port: Number(newProxyPort),
      username: newProxyUser.trim() || null,
      password: newProxyPass.trim() || null,
      udp_relay: newProxyProto === 'SOCKS5',
      latency_ms: null,
      status: 'testing',
      country: host === '127.0.0.1' || host === 'localhost' ? 'LOCAL' : 'EXT',
    };
    setProxies((prev) => [...prev, node]);
    setShowAddProxyModal(false);
    setNewProxyName('');
    await probeSingleProxy(node);
  };

  const probeSingleProxy = async (proxy: ProxyNode) => {
    setProxies((prev) =>
      prev.map((p) => (p.id === proxy.id ? { ...p, status: 'testing' } : p))
    );
    try {
      const res = await invoke<ProxyProbeResult>('probe_proxy', { node: proxy });
      setProxies((prev) =>
        prev.map((p) =>
          p.id === proxy.id
            ? {
                ...p,
                status: res.reachable ? 'online' : 'offline',
                latency_ms: res.latency_ms ?? null,
              }
            : p
        )
      );
      if (!res.reachable) {
        notify(`${proxy.host}:${proxy.port} недоступен (${res.status_message})`);
      }
    } catch (e) {
      setProxies((prev) =>
        prev.map((p) => (p.id === proxy.id ? { ...p, status: 'offline', latency_ms: null } : p))
      );
    }
  };

  const probeAllProxies = async () => {
    if (proxies.length === 0) return;
    for (const p of proxies) {
      probeSingleProxy(p);
    }
  };

  const openFullProxyDiagnostic = async (proxy: ProxyNode) => {
    setDiagnosticProxyName(`${proxy.name} (${proxy.host}:${proxy.port})`);
    setIsCheckingProxy(true);
    setDiagnosticReport(null);
    try {
      const report = await invoke<ProxyDiagnosticReport>('run_proxy_checker', {
        node: proxy,
        targetHost: '1.1.1.1',
        targetPort: 443,
      });
      setDiagnosticReport(report);
      setProxies((prev) =>
        prev.map((p) =>
          p.id === proxy.id
            ? {
                ...p,
                status: report.overall_passed ? 'online' : 'offline',
                latency_ms: report.overall_passed ? report.total_latency_ms : null,
              }
            : p
        )
      );
    } catch (e) {
      notify('Ошибка вызова системного чекера');
    } finally {
      setIsCheckingProxy(false);
    }
  };

  const handleBulkImport = async () => {
    if (!importText.trim()) return;
    try {
      const parsed = await invoke<ProxyNode[]>('parse_proxies_bulk', { rawText: importText });
      if (Array.isArray(parsed) && parsed.length > 0) {
        setProxies((prev) => [...prev, ...parsed]);
        setShowImportModal(false);
        setImportText('');
        notify(`Импортировано прокси: ${parsed.length}`);
        for (const p of parsed) {
          probeSingleProxy(p);
        }
      } else {
        notify('Не удалось распознать ни одного прокси. Проверьте формат ip:port');
      }
    } catch {
      notify('Ошибка парсинга');
    }
  };

  const handleCreateChain = () => {
    if (!newChainName.trim() || newChainProxies.length === 0) return;
    const ch: ProxyChain = {
      id: 'chain-' + Date.now(),
      name: newChainName.trim(),
      chain_type: newChainType,
      proxy_ids: newChainProxies,
      enabled: true,
      timeout_sec: 8,
    };
    setChains((prev) => [...prev, ch]);
    setNewChainName('');
    setNewChainProxies([]);
    setShowChainModal(false);
    notify(`Цепочка ${ch.name} создана`);
  };

  const moveRule = (index: number, direction: -1 | 1) => {
    const targetIdx = index + direction;
    if (targetIdx < 0 || targetIdx >= rules.length) return;
    setRules((prev) => {
      const copy = [...prev];
      const [item] = copy.splice(index, 1);
      copy.splice(targetIdx, 0, item);
      return copy;
    });
  };

  const cloneRule = (rule: RoutingRule) => {
    const copy: RoutingRule = {
      ...rule,
      id: 'rule-' + Date.now(),
      name: `${rule.name} (Copy)`,
    };
    setRules((prev) => [...prev, copy]);
  };

  const handleCreateRule = () => {
    if (!newRuleName.trim()) return;
    const rule: RoutingRule = {
      id: 'rule-' + Date.now(),
      name: newRuleName.trim(),
      enabled: true,
      process_pattern: newRuleProcess.trim() || '*',
      target_hosts: newRuleHosts.trim() || '*',
      ports: newRulePorts.trim() || '*',
      protocol: newRuleProto,
      action: newRuleAction,
    };
    setRules((prev) => [rule, ...prev]);
    setNewRuleName('');
    setShowAddRuleModal(false);
  };

  const createRuleFromRealSocket = (conn: RealSocketConnection) => {
    const newRule: RoutingRule = {
      id: 'rule-sock-' + Date.now(),
      name: `${conn.process_name} -> ${conn.remote_addr}:${conn.remote_port}`,
      enabled: true,
      process_pattern: conn.process_name,
      target_hosts: conn.remote_addr,
      ports: String(conn.remote_port),
      protocol: conn.protocol,
      action: proxies[0]?.id || chains[0]?.id || 'direct',
    };
    setRules((prev) => [newRule, ...prev]);
    notify(`Создано правило: ${conn.process_name} -> ${conn.remote_addr}:${conn.remote_port}`);
  };

  const runRuleSimulator = async () => {
    try {
      const res = await invoke<RuleMatchTestResult>('test_rule_evaluation', {
        processName: testProc,
        targetHost: testHost,
        targetPort: Number(testPort) || 443,
        protocol: 'TCP',
        rules,
        dnsMode: advOptions.dns_mode,
      });
      setRuleTestResult(res);
    } catch {
      // Ignore
    }
  };

  const handleExportPpx = async () => {
    try {
      const xml = await invoke<string>('export_ppx_profile', {
        proxies,
        chains,
        rules,
      });
      setPpxXmlModal(xml);
    } catch {
      // Ignore
    }
  };

  const handleImportPpx = async () => {
    if (!ppxImportXml.trim()) return;
    try {
      const res = await invoke<PpxImportResult>('import_ppx_profile', { xml: ppxImportXml });
      setProxies(res.proxies);
      setChains(res.chains);
      setRules(res.rules);
      setAdvOptions(res.options);
      setDefaultRuleAction(res.default_rule_action || 'direct');
      setPpxImportWarnings(res.warnings || []);
      if (res.warnings.length === 0) {
        setPpxImportModal(false);
        setPpxImportXml('');
      }
      notify(
        `Импортировано: ${res.proxies.length} прокси, ${res.chains.length} цепочек, ${res.rules.length} правил`
      );
    } catch (e) {
      notify(`Ошибка импорта .PPX: ${String(e)}`);
    }
  };

  const handleToggleEngine = async () => {
    try {
      if (engineStatus?.running) {
        const st = await invoke<EngineStatus>('stop_proxy_engine');
        setEngineStatus(st);
        notify('Движок PulseProxy остановлен');
      } else {
        const payload: PulseProxyConfig = {
          proxies,
          chains,
          rules,
          default_rule_action: defaultRuleAction,
          app_bindings: savedBindings,
          options: advOptions,
        };
        const st = await invoke<EngineStatus>('start_proxy_engine', { config: payload });
        setEngineStatus(st);
        if (st.mode === 'transparent_windivert') {
          notify('Движок запущен: WinDivert Transparent');
        } else {
          notify(`Движок запущен: локальный прокси ${st.local_proxy_addr}`);
        }
      }
    } catch (e) {
      notify(`Ошибка движка: ${String(e)}`);
    }
  };

  const proxiesRef = useRef<ProxyNode[]>(proxies);
  useEffect(() => {
    proxiesRef.current = proxies;
  }, [proxies]);

  // Automatic real health-check every 30s so expired/dead proxies turn offline automatically
  useEffect(() => {
    if (!configLoaded) return;
    const interval = setInterval(() => {
      const list = proxiesRef.current;
      list.forEach((p) => {
        if (p.status === 'testing') return;
        invoke<ProxyProbeResult>('probe_proxy', { node: p })
          .then((res) => {
            setProxies((prev) =>
              prev.map((item) =>
                item.id === p.id
                  ? {
                      ...item,
                      status: res.reachable ? 'online' : 'offline',
                      latency_ms: res.reachable ? res.latency_ms ?? null : null,
                    }
                  : item
              )
            );
          })
          .catch(() => {
            setProxies((prev) =>
              prev.map((item) =>
                item.id === p.id ? { ...item, status: 'offline', latency_ms: null } : item
              )
            );
          });
      });
    }, 30000);
    return () => clearInterval(interval);
  }, [configLoaded]);

  useEffect(() => {
    let active = true;
    const pollEngine = async () => {
      try {
        const st = await invoke<EngineStatus>('get_engine_status');
        if (!active) return;
        setEngineStatus(st);
        if (st.proxy_health && st.proxy_health.length > 0) {
          setProxies((prev) => {
            let changed = false;
            const next = prev.map((p) => {
              const h = st.proxy_health!.find((x) => x.proxy_id === p.id);
              if (!h || p.status === 'testing') return p;
              const nextStatus: ProxyNode['status'] = h.status === 'online' ? 'online' : 'offline';
              const nextLatency = h.status === 'online' ? h.latency_ms ?? null : null;
              if (p.status !== nextStatus || p.latency_ms !== nextLatency) {
                changed = true;
                return { ...p, status: nextStatus, latency_ms: nextLatency };
              }
              return p;
            });
            return changed ? next : prev;
          });
        }
        if (st.running || showRelayLogsModal) {
          const logs = await invoke<RelayLogEntry[]>('get_relay_logs');
          if (active) setRelayLogs(logs);
        }
      } catch {
        // Outside Tauri
      }
    };
    pollEngine();
    const timer = setInterval(pollEngine, 1500);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [showRelayLogsModal]);

  const handleFlushDns = async () => {
    try {
      const table = await invoke<FakeIpEntry[]>('flush_fake_dns');
      setFakeDnsEntries(table);
      notify('Кэш FakeIP очищен');
    } catch {
      // Ignore
    }
  };

  const handleAllocateFakeDns = async () => {
    const domain = testDnsDomain.trim().toLowerCase();
    if (!domain) return;
    try {
      await invoke<string>('resolve_fake_ip', { domain });
      const table = await invoke<FakeIpEntry[]>('get_fake_dns_table');
      setFakeDnsEntries(table);
    } catch {
      // Ignore
    }
    setTestDnsDomain('');
  };

  const maxBw = useMemo(() => Math.max(1024 * 64, ...bandwidthHistory), [bandwidthHistory]);

  const filteredConnections = useMemo(() => {
    const q = connSearchFilter.toLowerCase().trim();
    if (!q) return netSnapshot.connections;
    return netSnapshot.connections.filter(
      (c) =>
        c.process_name.toLowerCase().includes(q) ||
        c.remote_addr.includes(q) ||
        String(c.remote_port).includes(q)
    );
  }, [netSnapshot.connections, connSearchFilter]);

  return (
    <div className="h-screen w-screen flex flex-col bg-[#080a0e] text-[#e4e7ec] select-none overflow-hidden text-xs">
      <div className="pp-brand-line shrink-0" />
      {/* Toast Notification */}
      {toastMsg && (
        <div className="fixed bottom-8 right-4 z-50 px-3.5 py-2 rounded-md bg-[#12161f]/95 text-[#e4e7ec] text-xs font-medium shadow-2xl border border-[#2a3344] backdrop-blur flex items-center gap-2">
          <span className="w-1.5 h-1.5 rounded-full bg-[#38bdf8]" />
          <span>{toastMsg}</span>
        </div>
      )}

      {/* Main Split Workspace */}
      <div className="flex-1 flex min-h-0 overflow-hidden">
        {/* LEFT SIDEBAR (collapsible) */}
        <aside
          className={`${
            sidebarCollapsed ? 'w-[60px]' : 'w-[228px]'
          } bg-[#0d1016] border-r border-[#1b202b] flex flex-col justify-between shrink-0 transition-all duration-150`}
        >
          <div>
            {/* Brand & Engine Status */}
            <div
              className={`${
                sidebarCollapsed ? 'px-2 justify-center' : 'px-3 justify-between'
              } py-2.5 border-b border-[#1b202b] flex items-center gap-2`}
            >
              <div className="flex items-center gap-2 min-w-0">
                <img
                  src="/logo.png"
                  alt="PulseProxy"
                  className="w-6 h-6 rounded-md shadow-sm shrink-0"
                />
                {!sidebarCollapsed && (
                  <span className="font-semibold text-[13px] tracking-tight text-white truncate">
                    PulseProxy
                  </span>
                )}
              </div>

              {!sidebarCollapsed && (
                <div className="flex items-center gap-1">
                  <button
                    onClick={handleToggleEngine}
                    title={engineStatus?.running ? t.stopEngine : t.startEngine}
                    className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase tracking-wider border transition ${
                      engineStatus?.mode === 'transparent_windivert'
                        ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-400 hover:bg-emerald-500/25'
                        : engineStatus?.running
                        ? 'bg-[#38bdf8]/15 border-[#38bdf8]/40 text-[#7dd3fc] hover:bg-[#38bdf8]/25'
                        : 'bg-[#171b24] border-[#262c3a] text-[#8e95a2] hover:text-white'
                    }`}
                  >
                    {engineStatus?.mode === 'transparent_windivert'
                      ? 'LIVE'
                      : engineStatus?.running
                      ? 'LOCAL'
                      : 'OFF'}
                  </button>
                  <button
                    onClick={() => setSidebarCollapsed(true)}
                    title={t.collapseSidebar}
                    className="p-1 text-[#6c727f] hover:text-white rounded"
                  >
                    <PanelLeftClose className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>

            {sidebarCollapsed && (
              <div className="p-2 flex justify-center border-b border-[#1b202b]">
                <button
                  onClick={() => setSidebarCollapsed(false)}
                  title={t.expandSidebar}
                  className="p-1.5 text-[#7c828d] hover:text-white hover:bg-[#171b24] rounded"
                >
                  <PanelLeftOpen className="w-4 h-4" />
                </button>
              </div>
            )}

            {/* Profile Switcher (expanded) */}
            {!sidebarCollapsed && (
              <div className="px-2.5 pt-2.5 pb-1.5 border-b border-[#1b202b] space-y-1.5">
                <div className="flex items-center justify-between text-[10px] font-mono uppercase text-[#6c727f] px-0.5">
                  <span>{t.profile}</span>
                  <div className="flex items-center gap-1">
                    <button
                      onClick={handleSaveNewProfile}
                      title={t.saveProfile}
                      className="text-[#38bdf8] hover:text-[#7dd3fc]"
                    >
                      <Save className="w-3 h-3" />
                    </button>
                    {activeProfile.toLowerCase() !== 'default' && (
                      <button
                        onClick={() => handleDeleteProfile(activeProfile)}
                        className="text-[#6c727f] hover:text-rose-400"
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                </div>
                <select
                  value={activeProfile}
                  onChange={(e) => handleLoadProfile(e.target.value)}
                  className="w-full px-2 py-1 rounded bg-[#131720] border border-[#232938] text-[11px] text-[#e4e7ec] focus:outline-none focus:border-[#38bdf8]"
                >
                  {(profiles.length ? profiles : [{ name: 'Default', proxy_count: proxies.length, rule_count: rules.length, active: true }]).map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name} ({p.proxy_count} / {p.rule_count})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {/* Navigation */}
            <nav className="p-2 space-y-0.5">
              {!sidebarCollapsed && (
                <div className="px-2 py-1 text-[10px] font-mono uppercase text-[#6c727f] tracking-wider">
                  {t.control}
                </div>
              )}

              {[
                {
                  id: 'apps' as const,
                  label: t.navApps,
                  badge: `${proxiedAppsCount}/${apps.length}`,
                  icon: SlidersHorizontal,
                },
                {
                  id: 'proxies' as const,
                  label: t.navProxies,
                  badge: String(proxies.length),
                  icon: Server,
                },
                {
                  id: 'chains' as const,
                  label: t.navChains,
                  badge: String(chains.length),
                  icon: GitBranch,
                },
                {
                  id: 'rules' as const,
                  label: t.navRules,
                  badge: String(rules.length + 2),
                  icon: Shield,
                },
                {
                  id: 'dns' as const,
                  label: t.navDns,
                  badge: advOptions.dns_mode === 'remote_fakeip' ? 'FakeIP' : 'Auto',
                  icon: Settings2,
                },
              ].map((item) => {
                const Icon = item.icon;
                const active = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => setActiveSection(item.id)}
                    title={sidebarCollapsed ? `${item.label} (${item.badge})` : undefined}
                    className={`w-full flex items-center ${
                      sidebarCollapsed ? 'justify-center px-1.5' : 'justify-between px-2.5'
                    } py-1.5 rounded text-xs transition ${
                      active
                        ? 'bg-[#1a202c] text-white font-medium border-l-2 border-[#38bdf8]'
                        : 'text-[#8e95a2] hover:bg-[#141923] hover:text-[#d0d4dc]'
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <Icon className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-[#38bdf8]' : 'text-[#6c727f]'}`} />
                      {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                    </div>
                    {!sidebarCollapsed && (
                      <span
                        className={`font-mono text-[10px] px-1.5 py-0.2 rounded shrink-0 ${
                          active ? 'bg-[#262b36] text-[#e4e6eb]' : 'text-[#6c727f]'
                        }`}
                      >
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          {/* Bottom Real System NIC Telemetry */}
          <div className={`${sidebarCollapsed ? 'p-2' : 'p-3'} border-t border-[#1b202b] bg-[#0a0d12] space-y-2.5`}>
            {!sidebarCollapsed && (
              <>
                <div className="text-[10px] font-mono uppercase text-[#6c727f] tracking-wider">
                  {t.nicTitle}
                </div>
                <div className="space-y-1 font-mono text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="text-[#7c828d]">{t.rxLabel}</span>
                    <span className="text-emerald-400 font-medium">
                      {formatRate(netSnapshot.download_bytes_per_sec)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-[#7c828d]">{t.txLabel}</span>
                    <span className="text-[#38bdf8] font-medium">
                      {formatRate(netSnapshot.upload_bytes_per_sec)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-[10px] text-[#6c727f] pt-1 border-t border-[#171a21]">
                    <span>{t.socketsLabel}</span>
                    <span>
                      {netSnapshot.active_tcp_count} / {netSnapshot.active_udp_count}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-[10px] text-[#6c727f]">
                    <span>{t.totalPcTraffic}</span>
                    <span>{formatTotalBytes(netSnapshot.total_rx_bytes)}</span>
                  </div>
                </div>
              </>
            )}

            <div className="pt-1 border-t border-[#1b202b] flex flex-col gap-1.5">
              <button
                onClick={handleToggleEngine}
                title={engineStatus?.running ? t.stopEngine : t.startEngine}
                className={`w-full flex items-center ${
                  sidebarCollapsed ? 'justify-center px-1' : 'justify-between px-2.5'
                } py-1.5 rounded border text-[11px] font-medium transition ${
                  engineStatus?.running
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                    : 'bg-[#38bdf8]/15 border-[#38bdf8]/40 text-[#7dd3fc] hover:bg-[#38bdf8]/25'
                }`}
              >
                <span className="flex items-center gap-1.5">
                  {engineStatus?.running ? (
                    <Pause className="w-3 h-3 shrink-0" />
                  ) : (
                    <Play className="w-3 h-3 shrink-0" />
                  )}
                  {!sidebarCollapsed && (
                    <span className="truncate">
                      {engineStatus?.running ? t.stopEngine : t.startEngine}
                    </span>
                  )}
                </span>
                {!sidebarCollapsed && (
                  <span className="font-mono text-[9px] uppercase">
                    {engineStatus?.mode === 'transparent_windivert'
                      ? 'WD'
                      : engineStatus?.running
                      ? 'LOCAL'
                      : 'OFF'}
                  </span>
                )}
              </button>

              {!sidebarCollapsed && engineStatus?.running && (
                <div className="px-2 py-1.5 rounded bg-[#080a0e] border border-[#1b202b] text-[10px] font-mono space-y-0.5 text-[#8e95a2]">
                  <div className="flex justify-between">
                    <span>{t.modeLabel}</span>
                    <span className="text-[#c8cdd6]">
                      {engineStatus.mode === 'transparent_windivert' ? 'WinDivert' : 'Local Proxy'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span>{t.proxyLabel}</span>
                    <span className="text-[#38bdf8]">{engineStatus.local_proxy_addr}</span>
                  </div>
                  <div className="flex justify-between">
                    <span>P/D/B:</span>
                    <span>
                      {engineStatus.proxied_connections}/{engineStatus.direct_connections}/
                      {engineStatus.blocked_connections}
                    </span>
                  </div>
                  <button
                    onClick={() => setShowRelayLogsModal(true)}
                    className="w-full mt-1 py-1 rounded bg-[#141821] hover:bg-[#1c2230] text-[#c8cdd6] border border-[#232938]"
                  >
                    {t.relayLogBtn} ({relayLogs.length})
                  </button>
                </div>
              )}

              {!sidebarCollapsed && engineStatus?.windivert_notice && engineStatus.running && (
                <div className="px-2 py-1 rounded bg-amber-500/10 border border-amber-500/30 text-[10px] text-amber-300 leading-tight">
                  {engineStatus.windivert_notice}
                </div>
              )}

              <button
                onClick={() =>
                  setAdvOptions((prev) => ({
                    ...prev,
                    kill_switch_on_failure: !prev.kill_switch_on_failure,
                  }))
                }
                title={`Kill Switch: ${advOptions.kill_switch_on_failure ? 'ON' : 'OFF'}`}
                className={`w-full flex items-center ${
                  sidebarCollapsed ? 'justify-center px-1' : 'justify-between px-2.5'
                } py-1 rounded border text-[11px] transition ${
                  advOptions.kill_switch_on_failure
                    ? 'bg-[#151921] border-[#2c3342] text-[#e4e6eb]'
                    : 'bg-transparent border-[#1e2128] text-[#6c727f]'
                }`}
              >
                <span className="flex items-center gap-1.5">
                  <Lock className="w-3 h-3 text-[#38bdf8] shrink-0" />
                  {!sidebarCollapsed && <span>Kill Switch</span>}
                </span>
                {!sidebarCollapsed && (
                  <span className="font-mono text-[10px]">
                    {advOptions.kill_switch_on_failure ? 'ON' : 'OFF'}
                  </span>
                )}
              </button>

              {!sidebarCollapsed && (
                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    onClick={() => {
                      setPpxImportWarnings([]);
                      setPpxImportModal(true);
                    }}
                    className="flex items-center justify-center gap-1 px-2 py-1.5 rounded bg-[#141821] hover:bg-[#1c2230] border border-[#232938] text-[#c8cdd6] text-[10px] transition"
                  >
                    <ClipboardPaste className="w-3 h-3 text-[#38bdf8]" />
                    <span>{t.importPpx}</span>
                  </button>
                  <button
                    onClick={handleExportPpx}
                    className="flex items-center justify-center gap-1 px-2 py-1.5 rounded bg-[#141821] hover:bg-[#1c2230] border border-[#232938] text-[#c8cdd6] text-[10px] transition"
                  >
                    <FileCode2 className="w-3 h-3 text-[#8e95a2]" />
                    <span>{t.exportPpx}</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </aside>

        {/* CENTER & BOTTOM WORKBENCH */}
        <div className="flex-1 flex flex-col min-w-0 bg-[#0b0c0e]">
          {/* Section Toolbar Header */}
          <header className="h-10 px-4 bg-[#0f1115] border-b border-[#1e2128] flex items-center justify-between gap-4 shrink-0">
            {activeSection === 'apps' && (
              <>
                <div className="flex items-center gap-1">
                  {[
                    {
                      id: 'active_net' as const,
                      label: `С активной сетью (${activeNetAppsCount})`,
                    },
                    {
                      id: 'user_apps' as const,
                      label: `Программы (${userAppsCount})`,
                    },
                    {
                      id: 'proxied_only' as const,
                      label: `Проксируемые (${proxiedAppsCount})`,
                    },
                    {
                      id: 'all_system' as const,
                      label: `Все процессы (${apps.length})`,
                    },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      onClick={() => setAppScopeFilter(tab.id)}
                      className={`px-2.5 py-1 rounded text-xs transition ${
                        appScopeFilter === tab.id
                          ? 'bg-[#1c2029] text-white font-medium border border-[#2c313d]'
                          : 'text-[#7c828d] hover:text-[#c8cdd6]'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-2">
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-[#6c727f] absolute left-2.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Фильтр по .exe или пути..."
                      className="pl-7 pr-2.5 py-1 rounded bg-[#14171d] border border-[#242830] text-[#e4e6eb] placeholder-[#6c727f] focus:outline-none focus:border-[#38bdf8] w-52 text-xs"
                    />
                  </div>
                  <button
                    onClick={refreshSystemProcesses}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#14171d] hover:bg-[#1c2029] border border-[#242830] text-[#c8cdd6] transition"
                  >
                    <RefreshCw
                      className={`w-3 h-3 ${isScanningProcesses ? 'animate-spin text-[#38bdf8]' : ''}`}
                    />
                    <span>Обновить</span>
                  </button>
                </div>
              </>
            )}

            {activeSection === 'proxies' && (
              <>
                <div className="font-medium text-white">
                  Прокси-серверы ({proxies.length})
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={handleDiscoverLocalProxies}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#14171d] hover:bg-[#1c2029] border border-[#242830] text-[#c8cdd6]"
                  >
                    <Radar className="w-3.5 h-3.5 text-[#38bdf8]" />
                    <span>Найти локальные (127.0.0.1)</span>
                  </button>
                  {proxies.length > 0 && (
                    <button
                      onClick={probeAllProxies}
                      className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#14171d] hover:bg-[#1c2029] border border-[#242830] text-[#c8cdd6]"
                    >
                      <Wifi className="w-3 h-3 text-emerald-400" />
                      <span>Пинг всех</span>
                    </button>
                  )}
                  <button
                    onClick={() => setShowImportModal(true)}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#14171d] hover:bg-[#1c2029] border border-[#242830] text-[#c8cdd6]"
                  >
                    <ClipboardPaste className="w-3.5 h-3.5" />
                    <span>Импорт списком</span>
                  </button>
                  <button
                    onClick={() => setShowAddProxyModal(true)}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#38bdf8] hover:bg-[#0ea5e9] text-[#090d16] font-semibold"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Добавить прокси</span>
                  </button>
                </div>
              </>
            )}

            {activeSection === 'chains' && (
              <>
                <div className="font-medium text-white">
                  Цепочки прокси ({chains.length})
                </div>
                <button
                  onClick={() => {
                    if (proxies.length === 0) {
                      notify('Сначала добавьте прокси-серверы');
                      setActiveSection('proxies');
                      return;
                    }
                    setShowChainModal(true);
                  }}
                  className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#38bdf8] hover:bg-[#0ea5e9] text-[#090d16] font-semibold"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Создать цепочку</span>
                </button>
              </>
            )}

            {activeSection === 'rules' && (
              <>
                <div className="font-medium text-white">
                  Таблица правил маршрутизации (Proxification Rules)
                </div>
                <button
                  onClick={() => setShowAddRuleModal(true)}
                  className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#38bdf8] hover:bg-[#0ea5e9] text-[#090d16] font-semibold"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Новое правило</span>
                </button>
              </>
            )}

            {activeSection === 'dns' && (
              <div className="font-medium text-white">
                Разрешение имён (Name Resolution) и системные параметры
              </div>
            )}
          </header>

          {/* Primary Data Grid Viewport */}
          <div className="flex-1 overflow-y-auto min-h-0">
            {/* VIEW 1: REAL RUNNING WINDOWS PROCESSES */}
            {activeSection === 'apps' && (
              <table className="w-full border-collapse text-left">
                <thead className="sticky top-0 z-10 bg-[#12141a] border-b border-[#1e2128] text-[11px] font-mono uppercase text-[#6c727f] select-none">
                  <tr>
                    <th className="py-2 pl-4 pr-2 w-10">Вкл</th>
                    <th className="py-2 px-3 w-56">Процесс Windows</th>
                    <th className="py-2 px-3">Реальный путь исполняемого файла</th>
                    <th className="py-2 px-3 w-36">Охват</th>
                    <th className="py-2 px-3 w-64">Назначенный маршрут</th>
                    <th className="py-2 pl-3 pr-4 w-28 text-right">Сокеты (ОС)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#171a20] text-xs">
                  {filteredApps.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-10 text-center text-[#6c727f]">
                        Нет процессов, подходящих под выбранный фильтр.
                      </td>
                    </tr>
                  ) : (
                    filteredApps.map((app) => (
                      <tr
                        key={app.exe_name}
                        className={`transition-colors ${
                          app.enabled
                            ? 'bg-[#121722]/90 hover:bg-[#161c2a]'
                            : 'hover:bg-[#111318] text-[#9ca3af]'
                        }`}
                      >
                        <td className="py-2 pl-4 pr-2">
                          <input
                            type="checkbox"
                            checked={app.enabled}
                            onChange={() => handleToggleApp(app)}
                            className="accent-[#38bdf8] w-3.5 h-3.5 cursor-pointer rounded-sm"
                          />
                        </td>

                        <td className="py-2 px-3">
                          <div className="font-medium text-[#e4e6eb] truncate">{app.name}</div>
                          <div className="font-mono text-[11px] text-[#6c727f] flex items-center gap-1.5">
                            <span>{app.exe_name}</span>
                            <span>[PID {app.pid}]</span>
                            {app.instance_count > 1 && <span>({app.instance_count})</span>}
                          </div>
                        </td>

                        <td
                          className="py-2 px-3 font-mono text-[11px] text-[#7c828d] max-w-md truncate"
                          title={app.full_path}
                        >
                          {app.folder_scope && app.folder_path
                            ? `${app.folder_path}\\*`
                            : app.full_path}
                        </td>

                        <td className="py-2 px-3">
                          <button
                            onClick={() =>
                              updateAppBinding(app.exe_name, {
                                folder_scope: !app.folder_scope,
                              })
                            }
                            className={`px-2 py-1 rounded border text-[11px] font-mono transition ${
                              app.folder_scope
                                ? 'bg-[#18202c] border-[#2b3a4e] text-[#38bdf8]'
                                : 'bg-[#12141a] border-[#22262f] text-[#7c828d] hover:text-[#c8cdd6]'
                            }`}
                          >
                            {app.folder_scope ? 'Вся папка (*)' : 'Только .exe'}
                          </button>
                        </td>

                        <td className="py-2 px-3">
                          <select
                            value={app.enabled ? app.proxy_id : 'direct'}
                            onChange={(e) => {
                              const val = e.target.value;
                              updateAppBinding(app.exe_name, {
                                proxy_id: val,
                                enabled: val !== 'direct',
                              });
                            }}
                            className={`w-full px-2.5 py-1 rounded border text-xs focus:outline-none cursor-pointer ${
                              app.enabled
                                ? 'bg-[#161a23] border-[#2c3545] text-white font-medium'
                                : 'bg-[#12141a] border-[#1e2128] text-[#7c828d]'
                            }`}
                          >
                            <option value="direct">Direct (Напрямую)</option>
                            <option value="block">Block (Блокировать доступ)</option>
                            {proxies.length > 0 && (
                              <optgroup label="Прокси-серверы" className="bg-[#12141a]">
                                {proxies.map((p) => (
                                  <option key={p.id} value={p.id}>
                                    {p.name} ({p.host}:{p.port})
                                  </option>
                                ))}
                              </optgroup>
                            )}
                            {chains.length > 0 && (
                              <optgroup label="Цепочки (Chains)" className="bg-[#12141a]">
                                {chains.map((c) => (
                                  <option key={c.id} value={c.id}>
                                    Chain: {c.name}
                                  </option>
                                ))}
                              </optgroup>
                            )}
                          </select>
                        </td>

                        <td className="py-2 pl-3 pr-4 text-right font-mono">
                          <span
                            className={
                              app.active_conns > 0 ? 'text-emerald-400 font-medium' : 'text-[#6c727f]'
                            }
                          >
                            {app.active_conns} сокет.
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            )}

            {/* VIEW 2: REAL CONFIGURED PROXY SERVERS */}
            {activeSection === 'proxies' && (
              <div>
                {proxies.length === 0 ? (
                  <div className="p-10 text-center space-y-3">
                    <div className="text-[#8e95a2] text-sm font-medium">
                      Список прокси-серверов пуст (никаких мок-серверов)
                    </div>
                    <p className="text-[#6c727f] max-w-md mx-auto">
                      Добавьте свой реальный SOCKS5 / SOCKS4 / HTTPS прокси, вставьте список из буфера обмена или просканируйте локальные порты 127.0.0.1 (если запущен v2rayN, Clash, Sing-box или NekoRay).
                    </p>
                    <div className="flex items-center justify-center gap-2 pt-2">
                      <button
                        onClick={handleDiscoverLocalProxies}
                        className="px-3 py-1.5 rounded bg-[#161a22] hover:bg-[#1f2530] border border-[#2a303c] text-[#e4e6eb] font-medium"
                      >
                        Найти локальные прокси (127.0.0.1)
                      </button>
                      <button
                        onClick={() => setShowAddProxyModal(true)}
                        className="px-3 py-1.5 rounded bg-[#38bdf8] hover:bg-[#0ea5e9] text-[#090d16] font-semibold"
                      >
                        + Добавить прокси вручную
                      </button>
                    </div>
                  </div>
                ) : (
                  <table className="w-full border-collapse text-left">
                    <thead className="sticky top-0 bg-[#12141a] border-b border-[#1e2128] text-[11px] font-mono uppercase text-[#6c727f]">
                      <tr>
                        <th className="py-2 pl-4 pr-2 w-20">Статус</th>
                        <th className="py-2 px-3">Название</th>
                        <th className="py-2 px-3">Хост : Порт</th>
                        <th className="py-2 px-3">Протокол</th>
                        <th className="py-2 px-3">Реальный пинг</th>
                        <th className="py-2 pl-3 pr-4 text-right">Проверка / Управление</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#171a20] text-xs">
                      {proxies.map((proxy) => (
                        <tr key={proxy.id} className="hover:bg-[#12151c]">
                          <td className="py-2.5 pl-4 pr-2 font-mono">
                            {proxy.status === 'online' ? (
                              <span className="text-emerald-400">ONLINE</span>
                            ) : proxy.status === 'offline' ? (
                              <span
                                className="text-rose-400 cursor-help"
                                title={
                                  engineStatus?.proxy_health?.find((h) => h.proxy_id === proxy.id)
                                    ?.last_error || 'Прокси недоступен'
                                }
                              >
                                OFFLINE
                              </span>
                            ) : (
                              <span className="text-amber-400">...</span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 font-medium text-white">{proxy.name}</td>
                          <td className="py-2.5 px-3 font-mono text-[#c8cdd6]">
                            {proxy.host}:{proxy.port}
                          </td>
                          <td className="py-2.5 px-3 font-mono">
                            <span className="px-2 py-0.5 rounded bg-[#161a22] border border-[#262b36] text-[#38bdf8]">
                              {proxy.protocol} {proxy.udp_relay ? '+ UDP' : ''}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 font-mono">
                            {proxy.latency_ms != null ? (
                              <span className="text-emerald-400">{proxy.latency_ms} ms</span>
                            ) : (
                              <span className="text-[#6c727f]">—</span>
                            )}
                          </td>
                          <td className="py-2.5 pl-3 pr-4 text-right space-x-1.5">
                            <button
                              onClick={() => openFullProxyDiagnostic(proxy)}
                              className="px-2.5 py-1 rounded bg-[#161a22] hover:bg-[#1f2530] border border-[#2a303c] text-[#e4e6eb] font-medium"
                            >
                              Check (3-Stage)...
                            </button>
                            <button
                              onClick={() => probeSingleProxy(proxy)}
                              className="px-2 py-1 rounded bg-[#14171e] hover:bg-[#1c2029] border border-[#222630] text-[#9ca3af]"
                            >
                              Ping
                            </button>
                            <button
                              onClick={() =>
                                setProxies((prev) => prev.filter((p) => p.id !== proxy.id))
                              }
                              className="p-1 rounded hover:bg-rose-500/20 text-[#7c828d] hover:text-rose-400 align-middle"
                            >
                              <Trash2 className="w-3.5 h-3.5 inline" />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {/* VIEW 3: PROXY CHAINS */}
            {activeSection === 'chains' && (
              <div className="p-4">
                {chains.length === 0 ? (
                  <div className="p-8 text-center border border-[#1e2128] rounded bg-[#101217] space-y-2">
                    <div className="text-[#8e95a2] font-medium">Нет созданных цепочек прокси</div>
                    <p className="text-[#6c727f]">
                      Создайте последовательную цепочку (Simple Multi-Hop), резервирование (Redundancy) или балансировку (Load Balancing) из ваших прокси-серверов.
                    </p>
                  </div>
                ) : (
                  <div className="border border-[#1e2128] rounded overflow-hidden">
                    <table className="w-full border-collapse text-left">
                      <thead className="bg-[#12141a] border-b border-[#1e2128] text-[11px] font-mono uppercase text-[#6c727f]">
                        <tr>
                          <th className="py-2 pl-4 pr-2">Название цепочки</th>
                          <th className="py-2 px-3">Режим</th>
                          <th className="py-2 px-3">Узлы</th>
                          <th className="py-2 pl-3 pr-4 text-right">Удалить</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#171a20] text-xs">
                        {chains.map((chain) => (
                          <tr key={chain.id} className="hover:bg-[#12151c]">
                            <td className="py-2.5 pl-4 pr-2 font-medium text-white">{chain.name}</td>
                            <td className="py-2.5 px-3 font-mono text-[#38bdf8]">
                              {chain.chain_type}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#c8cdd6]">
                              {chain.proxy_ids
                                .map((pid) => proxies.find((p) => p.id === pid)?.name || pid)
                                .join(' -> ')}
                            </td>
                            <td className="py-2.5 pl-3 pr-4 text-right">
                              <button
                                onClick={() =>
                                  setChains((prev) => prev.filter((c) => c.id !== chain.id))
                                }
                                className="p-1 rounded hover:bg-rose-500/20 text-[#7c828d] hover:text-rose-400"
                              >
                                <Trash2 className="w-3.5 h-3.5 inline" />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {/* VIEW 4: PROXIFICATION RULES */}
            {activeSection === 'rules' && (
              <div className="p-4 space-y-4">
                <div className="border border-[#1e2128] rounded overflow-hidden">
                  <table className="w-full border-collapse text-left">
                    <thead className="bg-[#12141a] border-b border-[#1e2128] text-[11px] font-mono uppercase text-[#6c727f]">
                      <tr>
                        <th className="py-2 pl-3 pr-2 w-12">#</th>
                        <th className="py-2 px-3 w-52">Правило</th>
                        <th className="py-2 px-3 w-56">Приложения</th>
                        <th className="py-2 px-3">Целевые хосты / IP</th>
                        <th className="py-2 px-3 w-28">Порты</th>
                        <th className="py-2 px-3 w-52">Действие</th>
                        <th className="py-2 pl-2 pr-3 w-28 text-right">Порядок</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#171a20] text-xs">
                      <tr className="bg-[#0e1014] text-[#7c828d]">
                        <td className="py-2 pl-3 pr-2 font-mono">SYS</td>
                        <td className="py-2 px-3 font-medium text-[#c8cdd6]">Localhost</td>
                        <td className="py-2 px-3 font-mono">Any (*)</td>
                        <td className="py-2 px-3 font-mono">localhost; 127.0.0.1; ::1</td>
                        <td className="py-2 px-3 font-mono">*</td>
                        <td className="py-2 px-3 font-mono text-emerald-400">Direct</td>
                        <td className="py-2 pl-2 pr-3 text-right font-mono text-[10px]">SYSTEM</td>
                      </tr>

                      {rules.map((rule, index) => (
                        <tr
                          key={rule.id}
                          className={`hover:bg-[#13161d] ${!rule.enabled ? 'opacity-50' : ''}`}
                        >
                          <td className="py-2 pl-3 pr-2">
                            <input
                              type="checkbox"
                              checked={rule.enabled}
                              onChange={() =>
                                setRules((prev) =>
                                  prev.map((r) =>
                                    r.id === rule.id ? { ...r, enabled: !r.enabled } : r
                                  )
                                )
                              }
                              className="accent-[#38bdf8]"
                            />
                          </td>
                          <td className="py-2 px-3 font-medium text-white">{rule.name}</td>
                          <td className="py-2 px-3 font-mono text-[11px] text-[#38bdf8] truncate max-w-[200px]">
                            {rule.process_pattern}
                          </td>
                          <td className="py-2 px-3 font-mono text-[11px] text-[#9ca3af] truncate max-w-xs">
                            {rule.target_hosts}
                          </td>
                          <td className="py-2 px-3 font-mono text-[11px] text-[#7c828d]">
                            {rule.ports}
                          </td>
                          <td className="py-2 px-3">
                            <select
                              value={rule.action}
                              onChange={(e) =>
                                setRules((prev) =>
                                  prev.map((r) =>
                                    r.id === rule.id ? { ...r, action: e.target.value } : r
                                  )
                                )
                              }
                              className="w-full px-2 py-1 rounded bg-[#151820] border border-[#262b36] text-white text-xs"
                            >
                              <option value="direct">Direct</option>
                              <option value="block">Block</option>
                              {proxies.map((p) => (
                                <option key={p.id} value={p.id}>
                                  {p.name}
                                </option>
                              ))}
                              {chains.map((c) => (
                                <option key={c.id} value={c.id}>
                                  Chain: {c.name}
                                </option>
                              ))}
                            </select>
                          </td>
                          <td className="py-2 pl-2 pr-3 text-right">
                            <div className="inline-flex items-center gap-1">
                              <button
                                onClick={() => moveRule(index, -1)}
                                disabled={index === 0}
                                className="p-1 rounded hover:bg-[#1e222b] disabled:opacity-30"
                              >
                                <ArrowUp className="w-3.5 h-3.5" />
                              </button>
                              <button
                                onClick={() => moveRule(index, 1)}
                                disabled={index === rules.length - 1}
                                className="p-1 rounded hover:bg-[#1e222b] disabled:opacity-30"
                              >
                                <ArrowDown className="w-3.5 h-3.5" />
                              </button>
                              <button
                                onClick={() => cloneRule(rule)}
                                className="p-1 rounded hover:bg-[#1e222b]"
                              >
                                <Copy className="w-3.5 h-3.5" />
                              </button>
                              <button
                                onClick={() =>
                                  setRules((prev) => prev.filter((r) => r.id !== rule.id))
                                }
                                className="p-1 rounded hover:bg-rose-500/20 text-[#7c828d] hover:text-rose-400"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}

                      <tr className="bg-[#11141b]">
                        <td className="py-2 pl-3 pr-2 font-mono text-[#38bdf8]">DEF</td>
                        <td className="py-2 px-3 font-medium text-white">Default Rule</td>
                        <td className="py-2 px-3 font-mono text-[#7c828d]">Any (*)</td>
                        <td className="py-2 px-3 font-mono text-[#7c828d]">Any host (*)</td>
                        <td className="py-2 px-3 font-mono text-[#7c828d]">*</td>
                        <td className="py-2 px-3">
                          <select
                            value={defaultRuleAction}
                            onChange={(e) => setDefaultRuleAction(e.target.value)}
                            className="w-full px-2 py-1 rounded bg-[#151820] border border-[#2c3444] text-white text-xs"
                          >
                            <option value="direct">Direct (Напрямую)</option>
                            <option value="block">Block (Блокировать всё)</option>
                            {proxies.map((p) => (
                              <option key={p.id} value={p.id}>
                                {p.name}
                              </option>
                            ))}
                            {chains.map((c) => (
                              <option key={c.id} value={c.id}>
                                Chain: {c.name}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="py-2 pl-2 pr-3 text-right font-mono text-[10px] text-[#7c828d]">
                          DEFAULT
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                {/* Rule Evaluation Tester */}
                <div className="p-3 rounded bg-[#101217] border border-[#1e2128] flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <span className="font-mono uppercase text-[10px] text-[#6c727f]">
                      Проверка правила:
                    </span>
                    <input
                      type="text"
                      value={testProc}
                      onChange={(e) => setTestProc(e.target.value)}
                      placeholder="Процесс (.exe)"
                      className="px-2.5 py-1 rounded bg-[#161920] border border-[#262a34] font-mono text-xs w-36"
                    />
                    <input
                      type="text"
                      value={testHost}
                      onChange={(e) => setTestHost(e.target.value)}
                      placeholder="Хост или IP"
                      className="px-2.5 py-1 rounded bg-[#161920] border border-[#262a34] font-mono text-xs w-44"
                    />
                    <input
                      type="number"
                      value={testPort}
                      onChange={(e) => setTestPort(Number(e.target.value))}
                      className="px-2 py-1 rounded bg-[#161920] border border-[#262a34] font-mono text-xs w-20"
                    />
                    <button
                      onClick={runRuleSimulator}
                      className="px-3 py-1 rounded bg-[#1e2430] hover:bg-[#283040] border border-[#323b4e] text-white font-medium"
                    >
                      Проверить
                    </button>
                  </div>

                  {ruleTestResult && (
                    <div className="flex items-center gap-4 font-mono text-xs">
                      <span>
                        Сработало: <strong className="text-white">{ruleTestResult.matched_rule_name}</strong>
                      </span>
                      <span>
                        Маршрут:{' '}
                        <strong className="text-emerald-400">
                          {resolveRouteName(ruleTestResult.action)}
                        </strong>
                      </span>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* VIEW 5: DNS & ADVANCED OPTIONS */}
            {activeSection === 'dns' && (
              <div className="p-4 grid grid-cols-1 lg:grid-cols-3 gap-4">
                <div className="p-3.5 rounded bg-[#101217] border border-[#1e2128] space-y-3">
                  <div className="font-semibold text-white border-b border-[#1e2128] pb-2">
                    Разрешение доменных имён (Name Resolution)
                  </div>
                  {[
                    {
                      id: 'remote_fakeip',
                      title: 'Resolve hostnames through proxy (FakeIP)',
                      desc: 'Перехват DNS через пул 198.18.0.0/15, резолв на стороне прокси.',
                    },
                    {
                      id: 'auto',
                      title: 'Detect DNS settings automatically',
                      desc: 'Автоматический выбор режима DNS по доступности сети.',
                    },
                    {
                      id: 'local_first',
                      title: 'Try to resolve via local DNS service first',
                      desc: 'Локальный системный DNS Windows с фолбэком на прокси.',
                    },
                  ].map((m) => (
                    <label
                      key={m.id}
                      onClick={() =>
                        setAdvOptions((prev) => ({ ...prev, dns_mode: m.id as any }))
                      }
                      className={`block p-2.5 rounded border cursor-pointer ${
                        advOptions.dns_mode === m.id
                          ? 'bg-[#161c26] border-[#38bdf8] text-white'
                          : 'bg-[#0c0e12] border-[#1e2128] text-[#8e95a2]'
                      }`}
                    >
                      <div className="font-medium">{m.title}</div>
                      <div className="text-[11px] text-[#6c727f] mt-0.5">{m.desc}</div>
                    </label>
                  ))}

                  <div>
                    <label className="text-[11px] text-[#7c828d] block mb-1">
                      Список исключений DNS (Exclusion List):
                    </label>
                    <input
                      type="text"
                      value={advOptions.dns_exclusion_list}
                      onChange={(e) =>
                        setAdvOptions((prev) => ({
                          ...prev,
                          dns_exclusion_list: e.target.value,
                        }))
                      }
                      className="w-full px-2.5 py-1.5 rounded bg-[#14171e] border border-[#242830] font-mono text-xs text-white"
                    />
                  </div>
                </div>

                <div className="p-3.5 rounded bg-[#101217] border border-[#1e2128] space-y-2.5">
                  <div className="font-semibold text-white border-b border-[#1e2128] pb-2">
                    Параметры перехвата (Profile -&gt; Advanced)
                  </div>
                  {[
                    {
                      key: 'proxify_services_and_users' as const,
                      title: 'Services and Other Users (SYSTEM / LocalService)',
                    },
                    {
                      key: 'loop_detection' as const,
                      title: 'Infinite Connection Loop Detection',
                    },
                    {
                      key: 'handle_direct_connections' as const,
                      title: 'Handle Direct Connections in Monitor',
                    },
                    {
                      key: 'http_proxy_all_ports' as const,
                      title: 'Allow HTTP CONNECT on all TCP ports',
                    },
                    {
                      key: 'kill_switch_on_failure' as const,
                      title: 'Strict Kill Switch on proxy failure',
                    },
                  ].map((opt) => (
                    <label
                      key={opt.key}
                      className="flex items-center gap-2.5 p-2 rounded bg-[#0c0e12] border border-[#1e2128] cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={advOptions[opt.key]}
                        onChange={() =>
                          setAdvOptions((prev) => ({ ...prev, [opt.key]: !prev[opt.key] }))
                        }
                        className="accent-[#38bdf8]"
                      />
                      <span className="text-[#d0d4dc]">{opt.title}</span>
                    </label>
                  ))}
                  <label className="flex items-center gap-2.5 p-2 rounded bg-[#0c0e12] border border-[#1e2128] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={autostartEnabled}
                      onChange={handleToggleAutostart}
                      className="accent-[#38bdf8]"
                    />
                    <div>
                      <div className="text-[#e4e7ec]">{t.autostartTitle}</div>
                      <div className="text-[10px] text-[#6c727f]">{t.autostartDesc}</div>
                    </div>
                  </label>

                  <div className="flex items-center justify-between p-2 rounded bg-[#0c0e12] border border-[#1e2128]">
                    <span className="flex items-center gap-2 text-[#d0d4dc]">
                      <Globe className="w-3.5 h-3.5 text-[#38bdf8]" />
                      {t.languageLabel}
                    </span>
                    <div className="flex rounded overflow-hidden border border-[#242830]">
                      {(['ru', 'en'] as const).map((code) => (
                        <button
                          key={code}
                          onClick={() => switchLanguage(code)}
                          className={`px-2 py-0.5 font-mono text-[10px] uppercase ${
                            lang === code
                              ? 'bg-[#38bdf8] text-[#080a0e] font-bold'
                              : 'bg-[#14171e] text-[#8e95a2] hover:text-white'
                          }`}
                        >
                          {code}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="p-3.5 rounded bg-[#101217] border border-[#1e2128] space-y-2.5">
                  <div className="flex items-center justify-between border-b border-[#1e2128] pb-2">
                    <span className="font-semibold text-white">Таблица FakeIP (198.18.0.0/15)</span>
                    <button
                      onClick={handleFlushDns}
                      className="px-2 py-0.5 rounded bg-[#1c2029] hover:bg-rose-500/20 text-[#9ca3af] hover:text-rose-300 text-[11px]"
                    >
                      Flush DNS
                    </button>
                  </div>
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={testDnsDomain}
                      onChange={(e) => setTestDnsDomain(e.target.value)}
                      placeholder="Выделить FakeIP для домена..."
                      className="flex-1 px-2 py-1 rounded bg-[#14171e] border border-[#242830] font-mono"
                    />
                    <button
                      onClick={handleAllocateFakeDns}
                      className="px-2.5 py-1 rounded bg-[#1e2430] border border-[#30394b] text-white"
                    >
                      Выделить
                    </button>
                  </div>
                  <div className="space-y-1 max-h-56 overflow-y-auto font-mono text-[11px]">
                    {fakeDnsEntries.length === 0 ? (
                      <div className="py-6 text-center text-[#6c727f]">
                        Кэш FakeIP пуст
                      </div>
                    ) : (
                      fakeDnsEntries.map((e) => (
                        <div
                          key={e.fake_ip}
                          className="flex items-center justify-between px-2 py-1 rounded bg-[#0c0e12] border border-[#1a1d24]"
                        >
                          <span className="text-[#38bdf8]">{e.fake_ip}</span>
                          <span className="text-[#c8cdd6] truncate max-w-[150px]">{e.domain}</span>
                          <span className="text-[#6c727f]">{e.hits}x</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* PERSISTENT RESIZABLE BOTTOM DOCK */}
          {bottomDockOpen && (
            <div
              onMouseDown={startDockResize}
              className="h-1 bg-[#12161e] hover:bg-[#38bdf8]/50 cursor-row-resize transition shrink-0"
              title="Drag to resize"
            />
          )}
          <section
            style={bottomDockOpen ? { height: `${dockHeight}px` } : undefined}
            className={`border-t border-[#1b202b] bg-[#0b0d12] flex flex-col shrink-0 ${
              bottomDockOpen ? '' : 'h-8'
            }`}
          >
            <div className="h-8 px-3 bg-[#0f1219] border-b border-[#1b202b] flex items-center justify-between gap-2 shrink-0 overflow-x-auto">
              <div className="flex items-center gap-1 shrink-0">
                <button
                  onClick={() => setBottomDockOpen(!bottomDockOpen)}
                  className="p-1 text-[#7c828d] hover:text-white"
                  title={bottomDockOpen ? t.collapseSidebar : t.expandSidebar}
                >
                  {bottomDockOpen ? (
                    <ChevronDown className="w-3.5 h-3.5" />
                  ) : (
                    <ChevronUp className="w-3.5 h-3.5" />
                  )}
                </button>
                {[
                  { id: 'connections' as const, label: `${t.connectionsTab} (${netSnapshot.active_tcp_count})` },
                  { id: 'traffic' as const, label: t.trafficTab },
                  { id: 'statistics' as const, label: t.statisticsTab },
                  { id: 'log' as const, label: `${t.logTab} (${filteredRelayLogs.length})` },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    onClick={() => {
                      setBottomDockTab(tab.id);
                      if (!bottomDockOpen) setBottomDockOpen(true);
                    }}
                    className={`px-2.5 py-1 rounded-t text-[11px] font-medium transition border-b-2 whitespace-nowrap ${
                      bottomDockTab === tab.id
                        ? 'text-white border-[#38bdf8] bg-[#151a24]'
                        : 'text-[#7c828d] border-transparent hover:text-[#c8cdd6]'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {bottomDockOpen && (
                <div className="flex items-center gap-1.5 text-[11px] shrink-0">
                  {bottomDockTab === 'connections' && (
                    <input
                      type="text"
                      value={connSearchFilter}
                      onChange={(e) => setConnSearchFilter(e.target.value)}
                      placeholder={t.filterConnPlaceholder}
                      className="px-2 py-0.5 rounded bg-[#141821] border border-[#232938] text-[#e4e7ec] font-mono w-40"
                    />
                  )}
                  {bottomDockTab === 'log' && (
                    <>
                      <div className="hidden md:flex items-center rounded overflow-hidden border border-[#232938]">
                        {(
                          [
                            ['all', t.all],
                            ['proxied', t.proxied],
                            ['direct', t.direct],
                            ['blocked', t.blocked],
                            ['error', t.errors],
                          ] as const
                        ).map(([id, label]) => (
                          <button
                            key={id}
                            onClick={() => setLogFilter(id)}
                            className={`px-1.5 py-0.5 text-[10px] ${
                              logFilter === id
                                ? 'bg-[#38bdf8] text-[#080a0e] font-semibold'
                                : 'bg-[#141821] text-[#8e95a2] hover:text-white'
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                      <input
                        type="text"
                        value={logSearch}
                        onChange={(e) => setLogSearch(e.target.value)}
                        placeholder={t.filterLogPlaceholder}
                        className="px-2 py-0.5 rounded bg-[#141821] border border-[#232938] text-[#e4e7ec] font-mono w-32"
                      />
                      <button
                        onClick={handleExportLog}
                        title={t.exportLog}
                        className="p-1 rounded bg-[#141821] border border-[#232938] text-[#c8cdd6] hover:text-white"
                      >
                        <Download className="w-3 h-3" />
                      </button>
                      <button
                        onClick={async () => {
                          await invoke('clear_relay_logs');
                          setRelayLogs([]);
                        }}
                        className="px-2 py-0.5 rounded bg-[#141821] border border-[#232938] text-[#c8cdd6] hover:text-white"
                      >
                        {t.clear}
                      </button>
                    </>
                  )}
                  <button
                    onClick={() => setLiveStreamPaused(!liveStreamPaused)}
                    className="flex items-center gap-1 px-2 py-0.5 rounded bg-[#141821] border border-[#232938] text-[#c8cdd6]"
                  >
                    {liveStreamPaused ? (
                      <Play className="w-3 h-3 text-emerald-400" />
                    ) : (
                      <Pause className="w-3 h-3 text-amber-400" />
                    )}
                    <span>{liveStreamPaused ? t.resume : t.pause}</span>
                  </button>
                </div>
              )}
            </div>

            {bottomDockOpen && bottomDockTab === 'connections' && (
              <div className="flex-1 overflow-auto font-mono text-[11px]">
                <table className="w-full min-w-[600px] border-collapse text-left">
                  <thead className="sticky top-0 bg-[#0e1118] border-b border-[#1b202b] text-[10px] text-[#6c727f]">
                    <tr>
                      <th className="py-1 pl-3 pr-2 w-40">Application</th>
                      <th className="py-1 px-2">Target</th>
                      <th className="py-1 px-2 w-24">Status</th>
                      <th className="py-1 px-2 w-48">Rule : Proxy</th>
                      <th className="py-1 px-2 w-20 hidden lg:table-cell">PID</th>
                      <th className="py-1 pl-2 pr-3 text-right w-24">+</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#141821]">
                    {filteredConnections.map((conn) => {
                      const routeInfo = getSocketRouteLabel(conn);
                      return (
                        <tr key={conn.id} className="hover:bg-[#131722]">
                          <td className="py-1 pl-3 pr-2 text-white font-medium truncate max-w-[160px]">
                            {conn.process_name}
                          </td>
                          <td className="py-1 px-2 text-[#c8cdd6] truncate max-w-[220px]">
                            {conn.remote_addr}:{conn.remote_port}
                          </td>
                          <td className="py-1 px-2 text-[#7c828d]">{conn.state}</td>
                          <td className="py-1 px-2 truncate max-w-[200px]">
                            <span
                              className={
                                routeInfo.isBlocked
                                  ? 'text-rose-400'
                                  : routeInfo.isProxied
                                  ? 'text-emerald-400'
                                  : 'text-[#8e95a2]'
                              }
                            >
                              {routeInfo.label}
                            </span>
                          </td>
                          <td className="py-1 px-2 text-[#6c727f] hidden lg:table-cell">{conn.pid}</td>
                          <td className="py-1 pl-2 pr-3 text-right font-sans">
                            <button
                              onClick={() => createRuleFromRealSocket(conn)}
                              className="px-1.5 py-0.5 rounded bg-[#161b26] hover:bg-[#222a3a] border border-[#283142] text-[#c8cdd6] text-[10px]"
                            >
                              + Rule
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {bottomDockOpen && bottomDockTab === 'traffic' && (
              <div className="flex-1 p-3 flex flex-col justify-between bg-[#090c11]">
                <div className="flex items-center justify-between text-[11px] font-mono mb-1">
                  <span className="text-[#7c8698]">{t.emptyTraffic}</span>
                  <div className="flex items-center gap-4">
                    <span className="text-emerald-400">
                      RX: {formatRate(netSnapshot.download_bytes_per_sec)}
                    </span>
                    <span className="text-[#38bdf8]">
                      TX: {formatRate(netSnapshot.upload_bytes_per_sec)}
                    </span>
                  </div>
                </div>
                <TrafficChart rxSeries={rxHistory} txSeries={txHistory} formatRate={formatRate} />
                <div className="flex items-center justify-between text-[10px] font-mono text-[#64748b] pt-1 border-t border-[#161b24]">
                  <span>NIC RX: {formatTotalBytes(netSnapshot.total_rx_bytes)}</span>
                  <span>NIC TX: {formatTotalBytes(netSnapshot.total_tx_bytes)}</span>
                </div>
              </div>
            )}

            {bottomDockOpen && bottomDockTab === 'statistics' && (
              <div className="flex-1 p-3 grid grid-cols-2 md:grid-cols-4 gap-3 bg-[#090c11] font-mono overflow-auto">
                <div className="p-2.5 rounded-md bg-[#0f131b] border border-[#1d2330]">
                  <div className="text-[10px] text-[#6c727f]">{t.relayTotal}</div>
                  <div className="text-lg font-semibold text-white mt-0.5">
                    {engineStatus?.total_connections ?? 0}
                  </div>
                  <div className="text-[10px] text-[#7c828d]">
                    {t.relayActive}: {engineStatus?.active_connections ?? 0}
                  </div>
                </div>
                <div className="p-2.5 rounded-md bg-[#0f131b] border border-[#1d2330]">
                  <div className="text-[10px] text-[#6c727f]">{t.relayProxiedDirect}</div>
                  <div className="text-lg font-semibold text-emerald-400 mt-0.5">
                    {engineStatus?.proxied_connections ?? 0}{' '}
                    <span className="text-[#6c727f] text-sm">/</span>{' '}
                    <span className="text-[#c8cdd6]">{engineStatus?.direct_connections ?? 0}</span>
                  </div>
                  <div className="text-[10px] text-[#7c828d]">
                    Blocked: {engineStatus?.blocked_connections ?? 0} · Err:{' '}
                    {engineStatus?.failed_connections ?? 0}
                  </div>
                </div>
                <div className="p-2.5 rounded-md bg-[#0f131b] border border-[#1d2330]">
                  <div className="text-[10px] text-[#6c727f]">{t.relayTraffic}</div>
                  <div className="text-sm font-semibold text-[#38bdf8] mt-1">
                    ↓ {formatTotalBytes(engineStatus?.total_rx_bytes ?? 0)}
                  </div>
                  <div className="text-sm font-semibold text-emerald-400">
                    ↑ {formatTotalBytes(engineStatus?.total_tx_bytes ?? 0)}
                  </div>
                </div>
                <div className="p-2.5 rounded-md bg-[#0f131b] border border-[#1d2330]">
                  <div className="text-[10px] text-[#6c727f]">{t.osSockets}</div>
                  <div className="text-lg font-semibold text-white mt-0.5">
                    {netSnapshot.active_tcp_count}{' '}
                    <span className="text-[11px] font-normal text-[#6c727f]">TCP</span>
                  </div>
                  <div className="text-[10px] text-[#7c828d]">
                    {netSnapshot.active_udp_count} UDP endpoints
                  </div>
                </div>
              </div>
            )}

            {bottomDockOpen && bottomDockTab === 'log' && (
              <div className="flex-1 overflow-auto p-2 bg-[#07090d] font-mono text-[11px] leading-relaxed select-text">
                {filteredRelayLogs.length === 0 ? (
                  <div className="py-8 text-center text-[#6c727f]">{t.emptyLog}</div>
                ) : (
                  filteredRelayLogs.map((log) => {
                    const d = new Date(log.timestamp * 1000);
                    const pad = (n: number) => String(n).padStart(2, '0');
                    const ts = `${pad(d.getMonth() + 1)}.${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
                    const color =
                      log.status === 'ok'
                        ? 'text-[#c8cdd6]'
                        : log.status === 'blocked'
                        ? 'text-amber-300'
                        : 'text-rose-300';
                    return (
                      <div key={log.id} className={`${color} whitespace-nowrap`}>
                        <span className="text-[#6c727f]">[{ts}]</span>{' '}
                        <span className="text-white">{log.process_name}</span> - {log.target}{' '}
                        {log.status === 'ok'
                          ? `close via ${log.route}, ${log.tx_bytes} bytes (${formatTotalBytes(log.tx_bytes)}) sent, ${log.rx_bytes} bytes (${formatTotalBytes(log.rx_bytes)}) received`
                          : log.status === 'blocked'
                          ? `BLOCKED by rule "${log.rule_name}"${log.error ? ` (${log.error})` : ''}`
                          : `ERROR via ${log.route}: ${log.error || 'failed'}`}
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </section>
        </div>
      </div>

      {/* STATUS BAR */}
      <footer className="h-6 px-3 bg-[#0d1016] border-t border-[#1b202b] flex items-center justify-between text-[11px] font-mono text-[#8e95a2] shrink-0 overflow-hidden">
        <div className="flex items-center gap-2 truncate">
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              engineStatus?.mode === 'transparent_windivert'
                ? 'bg-emerald-400'
                : engineStatus?.running
                ? 'bg-[#38bdf8]'
                : 'bg-[#6c727f]'
            }`}
          />
          <span>
            {engineStatus?.mode === 'transparent_windivert'
              ? t.statusWinDivert
              : engineStatus?.running
              ? `${t.statusLocal} ${engineStatus.local_proxy_addr}`
              : t.statusStopped}
          </span>
        </div>
        <div className="flex items-center gap-4 shrink-0">
          <span className="hidden sm:inline">{netSnapshot.active_tcp_count} {t.activeConns}</span>
          <span className="text-emerald-400">Down {formatRate(netSnapshot.download_bytes_per_sec)}</span>
          <span className="text-[#38bdf8]">Up {formatRate(netSnapshot.upload_bytes_per_sec)}</span>
          <span>
            {advOptions.dns_mode === 'remote_fakeip' ? 'FakeIP DNS' : 'System DNS'}
          </span>
        </div>
      </footer>

      {/* MODAL: ADD SINGLE PROXY */}
      {showAddProxyModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-md rounded bg-[#12141a] border border-[#2a2f3a] p-4 space-y-3 shadow-2xl text-xs">
            <div className="flex items-center justify-between border-b border-[#1e2128] pb-2">
              <span className="font-semibold text-white">Добавить прокси-сервер</span>
              <button onClick={() => setShowAddProxyModal(false)} className="text-[#7c828d] hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-2">
              <div>
                <label className="text-[#7c828d] block mb-1">Название (необязательно)</label>
                <input
                  type="text"
                  value={newProxyName}
                  onChange={(e) => setNewProxyName(e.target.value)}
                  placeholder="Напр. Мой VPS Амстердам"
                  className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white"
                />
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="text-[#7c828d] block mb-1">Протокол</label>
                  <select
                    value={newProxyProto}
                    onChange={(e) => setNewProxyProto(e.target.value as any)}
                    className="w-full px-2 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white"
                  >
                    <option value="SOCKS5">SOCKS5</option>
                    <option value="SOCKS4">SOCKS4</option>
                    <option value="SOCKS4A">SOCKS4A</option>
                    <option value="HTTPS">HTTPS</option>
                    <option value="HTTP">HTTP</option>
                  </select>
                </div>
                <div>
                  <label className="text-[#7c828d] block mb-1">IP / Хост</label>
                  <input
                    type="text"
                    value={newProxyHost}
                    onChange={(e) => setNewProxyHost(e.target.value)}
                    placeholder="127.0.0.1"
                    className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white font-mono"
                  />
                </div>
                <div>
                  <label className="text-[#7c828d] block mb-1">Порт</label>
                  <input
                    type="number"
                    value={newProxyPort}
                    onChange={(e) => setNewProxyPort(Number(e.target.value))}
                    className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-[#7c828d] block mb-1">Логин (если есть)</label>
                  <input
                    type="text"
                    value={newProxyUser}
                    onChange={(e) => setNewProxyUser(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white font-mono"
                  />
                </div>
                <div>
                  <label className="text-[#7c828d] block mb-1">Пароль (если есть)</label>
                  <input
                    type="password"
                    value={newProxyPass}
                    onChange={(e) => setNewProxyPass(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white font-mono"
                  />
                </div>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowAddProxyModal(false)}
                className="px-3 py-1.5 rounded bg-[#1c2029] text-[#c8cdd6]"
              >
                Отмена
              </button>
              <button
                onClick={handleAddSingleProxy}
                className="px-3 py-1.5 rounded bg-[#38bdf8] text-[#090d16] font-semibold"
              >
                Добавить и проверить
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: 3-STAGE PROXY CHECKER */}
      {(isCheckingProxy || diagnosticReport) && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-lg rounded bg-[#12141a] border border-[#2a2f3a] p-4 space-y-3 shadow-2xl text-xs">
            <div className="flex items-center justify-between border-b border-[#1e2128] pb-2.5">
              <div className="font-semibold text-white">
                Proxy Checker: {diagnosticProxyName}
              </div>
              <button
                onClick={() => {
                  setDiagnosticReport(null);
                  setIsCheckingProxy(false);
                }}
                className="text-[#7c828d] hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {isCheckingProxy && (
              <div className="py-6 text-center text-[#9ca3af]">
                Выполняется реальное подключение к сокету и проверка рукопожатия...
              </div>
            )}

            {diagnosticReport && (
              <div className="space-y-2">
                {diagnosticReport.stages.map((st, i) => (
                  <div
                    key={i}
                    className="p-2.5 rounded bg-[#0c0e12] border border-[#1e2128] flex items-center justify-between"
                  >
                    <div>
                      <div className={st.passed ? 'text-emerald-400 font-medium' : 'text-rose-400 font-medium'}>
                        {st.passed ? '[PASS] ' : '[FAIL] '}
                        {st.stage_name}
                      </div>
                      <div className="font-mono text-[11px] text-[#7c828d] mt-0.5">{st.detail}</div>
                    </div>
                    <span className="font-mono text-[#c8cdd6]">{st.duration_ms} ms</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* MODAL: CREATE CHAIN */}
      {showChainModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-md rounded bg-[#12141a] border border-[#2a2f3a] p-4 space-y-3 shadow-2xl text-xs">
            <div className="flex items-center justify-between border-b border-[#1e2128] pb-2">
              <span className="font-semibold text-white">Создать цепочку прокси (Proxy Chain)</span>
              <button onClick={() => setShowChainModal(false)} className="text-[#7c828d] hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <input
              type="text"
              value={newChainName}
              onChange={(e) => setNewChainName(e.target.value)}
              placeholder="Название цепочки"
              className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white"
            />
            <select
              value={newChainType}
              onChange={(e) => setNewChainType(e.target.value as any)}
              className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white"
            >
              <option value="simple">Simple Chain (Последовательно Multi-Hop)</option>
              <option value="redundancy">Redundancy (Резервирование / Failover)</option>
              <option value="load_balancing">Load Balancing (Балансировка)</option>
            </select>
            <div className="space-y-1 max-h-40 overflow-y-auto">
              {proxies.map((p) => {
                const sel = newChainProxies.includes(p.id);
                return (
                  <label
                    key={p.id}
                    className="flex items-center justify-between p-2 rounded bg-[#0c0e12] border border-[#1e2128] cursor-pointer"
                  >
                    <span className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={sel}
                        onChange={() =>
                          setNewChainProxies((prev) =>
                            sel ? prev.filter((x) => x !== p.id) : [...prev, p.id]
                          )
                        }
                        className="accent-[#38bdf8]"
                      />
                      <span>{p.name}</span>
                    </span>
                    <span className="font-mono text-[#7c828d]">{p.protocol}</span>
                  </label>
                );
              })}
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowChainModal(false)}
                className="px-3 py-1.5 rounded bg-[#1c2029] text-[#c8cdd6]"
              >
                Отмена
              </button>
              <button
                onClick={handleCreateChain}
                className="px-3 py-1.5 rounded bg-[#38bdf8] text-[#090d16] font-semibold"
              >
                Создать
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: PPX PROFILE EXPORT */}
      {ppxXmlModal !== null && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-2xl rounded bg-[#12141a] border border-[#2a2f3a] p-4 space-y-3 shadow-2xl text-xs">
            <div className="flex items-center justify-between border-b border-[#1e2128] pb-2">
              <span className="font-semibold text-white">Экспорт профиля (.ppx XML)</span>
              <button onClick={() => setPpxXmlModal(null)} className="text-[#7c828d] hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <textarea
              rows={12}
              value={ppxXmlModal}
              onChange={(e) => setPpxXmlModal(e.target.value)}
              className="w-full p-2.5 rounded bg-[#090a0d] border border-[#1e2128] font-mono text-[11px] text-[#c8cdd6]"
            />
            <div className="flex justify-end gap-2">
              <button
                onClick={() => {
                  navigator.clipboard?.writeText(ppxXmlModal);
                  notify('Скопировано в буфер обмена');
                }}
                className="px-3 py-1.5 rounded bg-[#38bdf8] text-[#090d16] font-semibold"
              >
                Копировать XML
              </button>
              <button
                onClick={() => setPpxXmlModal(null)}
                className="px-3 py-1.5 rounded bg-[#1c2029] text-[#c8cdd6]"
              >
                Закрыть
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: PPX PROFILE IMPORT */}
      {ppxImportModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-2xl rounded bg-[#12141a] border border-[#2a2f3a] p-4 space-y-3 shadow-2xl text-xs">
            <div className="flex items-center justify-between border-b border-[#1e2128] pb-2">
              <span className="font-semibold text-white">Импорт профиля (.ppx XML)</span>
              <button onClick={() => setPpxImportModal(false)} className="text-[#7c828d] hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex items-center gap-2">
              <label className="px-3 py-1.5 rounded bg-[#1c2029] hover:bg-[#252a36] border border-[#2a2f3a] text-[#c8cdd6] cursor-pointer">
                Выбрать файл .ppx
                <input
                  type="file"
                  accept=".ppx,.xml"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (!f) return;
                    const reader = new FileReader();
                    reader.onload = () => setPpxImportXml(String(reader.result || ''));
                    reader.readAsText(f);
                  }}
                />
              </label>
              <span className="text-[#6c727f] text-[11px]">
                или вставьте XML-содержимое профиля .ppx ниже
              </span>
            </div>
            <textarea
              rows={10}
              value={ppxImportXml}
              onChange={(e) => setPpxImportXml(e.target.value)}
              placeholder='<?xml version="1.0" encoding="UTF-8"?> <ProxifierProfile ...>'
              className="w-full p-2.5 rounded bg-[#090a0d] border border-[#1e2128] font-mono text-[11px] text-[#c8cdd6]"
            />
            {ppxImportWarnings.length > 0 && (
              <div className="p-2.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300 space-y-1 text-[11px]">
                {ppxImportWarnings.map((w, i) => (
                  <div key={i}>• {w}</div>
                ))}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <button
                onClick={handleImportPpx}
                className="px-3 py-1.5 rounded bg-[#38bdf8] text-[#090d16] font-semibold"
              >
                Импортировать
              </button>
              <button
                onClick={() => setPpxImportModal(false)}
                className="px-3 py-1.5 rounded bg-[#1c2029] text-[#c8cdd6]"
              >
                Закрыть
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: LIVE RELAY LOGS */}
      {showRelayLogsModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-4xl max-h-[82vh] flex flex-col rounded bg-[#12141a] border border-[#2a2f3a] p-4 space-y-3 shadow-2xl text-xs">
            <div className="flex items-center justify-between border-b border-[#1e2128] pb-2">
              <span className="font-semibold text-white">
                Живой лог релея PulseProxy ({relayLogs.length})
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={async () => {
                    await invoke('clear_relay_logs');
                    setRelayLogs([]);
                  }}
                  className="px-2 py-1 rounded bg-[#1c2029] hover:bg-[#252a36] text-[#c8cdd6]"
                >
                  Очистить
                </button>
                <button onClick={() => setShowRelayLogsModal(false)} className="text-[#7c828d] hover:text-white">
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="flex-1 overflow-auto border border-[#1e2128] rounded bg-[#090a0d]">
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="sticky top-0 bg-[#111318] text-[#7c828d] border-b border-[#1e2128]">
                  <tr>
                    <th className="px-2 py-1.5">Процесс</th>
                    <th className="px-2 py-1.5">Цель</th>
                    <th className="px-2 py-1.5">Правило</th>
                    <th className="px-2 py-1.5">Маршрут</th>
                    <th className="px-2 py-1.5">RX/TX</th>
                    <th className="px-2 py-1.5">Статус</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#171a21]">
                  {relayLogs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-6 text-center text-[#6c727f]">
                        Соединений через релей пока нет. Подключи приложение к{' '}
                        {engineStatus?.local_proxy_addr || '127.0.0.1:10880'} или включи WinDivert.
                      </td>
                    </tr>
                  ) : (
                    relayLogs.map((log) => (
                      <tr key={log.id} className="hover:bg-[#14171f]">
                        <td className="px-2 py-1 text-[#e4e6eb]">{log.process_name}</td>
                        <td className="px-2 py-1 text-[#c8cdd6]">{log.target}</td>
                        <td className="px-2 py-1 text-[#8e95a2]">{log.rule_name}</td>
                        <td className="px-2 py-1 text-[#38bdf8]">{log.route}</td>
                        <td className="px-2 py-1 text-[#8e95a2]">
                          {formatTotalBytes(log.rx_bytes)} / {formatTotalBytes(log.tx_bytes)}
                        </td>
                        <td
                          className={`px-2 py-1 ${
                            log.status === 'ok'
                              ? 'text-emerald-400'
                              : log.status === 'blocked'
                              ? 'text-amber-400'
                              : 'text-rose-400'
                          }`}
                          title={log.error || ''}
                        >
                          {log.status}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: IMPORT PROXIES */}
      {showImportModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-lg rounded bg-[#12141a] border border-[#2a2f3a] p-4 space-y-3 shadow-2xl text-xs">
            <div className="flex items-center justify-between border-b border-[#1e2128] pb-2">
              <span className="font-semibold text-white">Пакетный импорт прокси</span>
              <button onClick={() => setShowImportModal(false)} className="text-[#7c828d] hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-[#7c828d]">
              Вставьте реальные прокси (по одному на строку): <code>socks5://user:pass@ip:port#Name</code> или <code>ip:port:user:pass</code>
            </p>
            <textarea
              rows={5}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder="socks5://127.0.0.1:1080#Local"
              className="w-full p-2.5 rounded bg-[#090a0d] border border-[#1e2128] font-mono text-xs text-white"
            />
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setShowImportModal(false)}
                className="px-3 py-1.5 rounded bg-[#1c2029] text-[#c8cdd6]"
              >
                Отмена
              </button>
              <button
                onClick={handleBulkImport}
                className="px-3 py-1.5 rounded bg-[#38bdf8] text-[#090d16] font-semibold"
              >
                Импортировать и проверить
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: ADD RULE */}
      {showAddRuleModal && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="w-full max-w-md rounded bg-[#12141a] border border-[#2a2f3a] p-4 space-y-2.5 shadow-2xl text-xs">
            <div className="flex items-center justify-between border-b border-[#1e2128] pb-2">
              <span className="font-semibold text-white">Новое правило маршрутизации</span>
              <button onClick={() => setShowAddRuleModal(false)} className="text-[#7c828d] hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>
            <input
              type="text"
              value={newRuleName}
              onChange={(e) => setNewRuleName(e.target.value)}
              placeholder="Имя правила"
              className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white"
            />
            <input
              type="text"
              value={newRuleProcess}
              onChange={(e) => setNewRuleProcess(e.target.value)}
              placeholder="Процессы (chrome.exe; *updater*.exe)"
              className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white font-mono"
            />
            <input
              type="text"
              value={newRuleHosts}
              onChange={(e) => setNewRuleHosts(e.target.value)}
              placeholder="Хосты (*.openai.com; 192.168.0.0/16)"
              className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white font-mono"
            />
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={newRulePorts}
                onChange={(e) => setNewRulePorts(e.target.value)}
                placeholder="Порты (80; 443)"
                className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white font-mono"
              />
              <select
                value={newRuleAction}
                onChange={(e) => setNewRuleAction(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-[#0c0e12] border border-[#242830] text-white"
              >
                <option value="direct">Direct</option>
                <option value="block">Block</option>
                {proxies.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
                {chains.map((c) => (
                  <option key={c.id} value={c.id}>
                    Chain: {c.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowAddRuleModal(false)}
                className="px-3 py-1.5 rounded bg-[#1c2029] text-[#c8cdd6]"
              >
                Отмена
              </button>
              <button
                onClick={handleCreateRule}
                className="px-3 py-1.5 rounded bg-[#38bdf8] text-[#090d16] font-semibold"
              >
                Сохранить
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
