<p align="center">
  <img src="docs/banner.png" alt="PulseProxy — Transparent Per-Application Proxy Router for Windows" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-3b82f6.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6.svg" alt="Platform: Windows 10/11" />
  <img src="https://img.shields.io/badge/Core-Rust%20%2B%20Tauri%20v2-1e293b.svg" alt="Core: Rust + Tauri v2" />
  <img src="https://img.shields.io/badge/Driver-WinDivert%202.2%20Signed-22c55e.svg" alt="Driver: WinDivert 2.2" />
</p>

**PulseProxy** — бесплатный, открытый и быстрый маршрутизатор сетевого трафика приложений для **Windows 10/11**. Построен на **Rust + Tauri v2** и подписанном драйвере **WinDivert 2.2**: позволяет направлять трафик нужных программ и целых папок через `SOCKS5`, `SOCKS4`, `SOCKS4a`, `HTTP/HTTPS CONNECT` или цепочки прокси — без настройки прокси внутри самих приложений.

---

## Ключевые возможности

| Возможность | Описание |
| :--- | :--- |
| **Прозрачный перехват (WinDivert 2.2)** | IP-swap NAT на уровне сети Windows без loopback-проблем; перехватывает только нужные процессы по правилам |
| **TLS SNI Remote DNS** | Извлекает доменное имя из TLS ClientHello и передаёт его в SOCKS5 (`ATYP=0x03`) для удалённого резолва без утечек и отравления DNS |
| **Протоколы прокси** | `SOCKS5` (RFC 1928/1929 с авторизацией), `SOCKS4`, `SOCKS4a`, `HTTP` / `HTTPS CONNECT` |
| **App Radar и Folder Scope** | Сканер запущенных процессов Windows (`ToolHelp32`) с привязкой в 1 клик и правилами на целую директорию программы |
| **Цепочки прокси (Proxy Chains)** | `Simple Chain` (multi-hop), `Redundancy` (авто-failover) и `Load Balancing` (round-robin) |
| **Гибкий движок правил** | Приоритетный список правил с поддержкой wildcard-масок, полных путей, портов, IPv4 CIDR и диапазонов IP |
| **Диагностика (Proxy Checker)** | 3-этапная реальная проверка: TCP Connect → Protocol Handshake & Auth → Target Tunnel |
| **Трей с живым графиком** | Обновляемая каждую секунду иконка RX/TX (32×32) в системном трее с меню управления режимами и трафиком |
| **Лог и статистика в реальном времени** | Вкладки `Connections`, `Traffic`, `Statistics` и `Log` с реальными байтами RX/TX, PID, SNI-доменами и Kill Switch |
| **Совместимость с профилями `.ppx`** | Нативный импорт и экспорт XML-профилей формата `.ppx` |
| **Массовый импорт прокси** | Быстрый парсинг списков из буфера обмена (`protocol://user:pass@ip:port#Tag`, `ip:port:user:pass`) |

---

## Архитектура

```mermaid
flowchart LR
    subgraph Apps["Приложения Windows"]
        A1["Browser.exe (HTTPS)"]
        A2["IDE / CLI (API)"]
        A3["Custom App (TCP)"]
    end

    subgraph Kernel["Перехват (WinDivert 2.2)"]
        WD["WinDivert 2.2 Signed Driver\n(IP-swap NAT, priority 500)"]
    end

    subgraph Engine["Ядро PulseProxy (Rust)"]
        Radar["Win32 Process & PID Lookup"]
        SNI["TLS SNI Extractor"]
        Rules["Rule Engine & Kill Switch"]
        Relay["SOCKS4/4a/5 & HTTP CONNECT Relay"]
    end

    subgraph Outbound["Маршруты"]
        P1["Single Proxy (SOCKS / HTTP)"]
        P2["Proxy Chain (Multi-Hop / Failover / LB)"]
        D["Direct / Block"]
    end

    A1 & A2 & A3 --> WD
    WD --> Radar --> SNI --> Rules --> Relay
    Rules --> D
    Relay --> P1 & P2
```

---

## Установка и запуск

1. Скачайте последний релиз со страницы [Releases](https://github.com/nimalekyt-bit/pulse-proxy/releases/latest):
   - **`PulseProxy_1.0.0_x64.msi`** — установщик для Windows (включает подписанные `WinDivert.dll` и `WinDivert64.sys`).
   - **`PulseProxy-1.0.0-win-x64-portable.zip`** — portable-сборка (запускайте `launch.bat` от имени администратора).
2. Для прозрачного перехвата трафика запускайте **PulseProxy от имени администратора**.
3. Конфигурация пользователя хранится локально в `%APPDATA%\PulseProxy\config.json`.
4. Логи движка пишутся в `%APPDATA%\PulseProxy\engine.log`.

---

## Структура репозитория

```text
pulse-proxy/
├── docs/banner.png             # Фирменный баннер README
├── public/logo.png             # Логотип для интерфейса и favicon
├── src-tauri/                  # Сетевое ядро и системный бэкенд (Rust + Tauri v2)
│   ├── resources/              # Подписанные WinDivert.dll и WinDivert64.sys
│   ├── icons/                  # Иконки приложения (.ico / .png)
│   └── src/
│       ├── lib.rs              # Tauri IPC команды и системный трей
│       ├── windivert_engine.rs # WinDivert 2.2 IP-swap NAT перехватчик
│       ├── relay_engine.rs     # Локальный SOCKS5/HTTP и прозрачный TCP-релей + TLS SNI
│       ├── proxy_engine.rs     # Протоколы SOCKS4/4a/5/HTTP, цепочки и 3-этапный чекер
│       ├── ppx_profile.rs      # Движок правил и импорт/экспорт профилей .ppx
│       ├── process_radar.rs    # Win32 ToolHelp32 сканер процессов
│       ├── net_telemetry.rs    # Реальная статистика сокетов и NIC (iphlpapi.dll)
│       ├── tray_graph.rs       # Рендер живого RX/TX графика для системного трея
│       ├── fake_dns.rs         # FakeIP таблица (198.18.0.0/15)
│       └── config_store.rs     # Сохранение и загрузка %APPDATA%\PulseProxy\config.json
└── src/                        # Интерфейс (React + TypeScript + Tailwind)
```

---

## Сборка из исходного кода

### Требования
* **Node.js** `>= 20.x`
* **Rust** `>= 1.85` (`x86_64-pc-windows-msvc`)
* **WebView2 Runtime** (предустановлен в Windows 10/11)

```bash
git clone https://github.com/nimalekyt-bit/pulse-proxy.git
cd pulse-proxy
npm install

# Разработка
npm run tauri dev

# Релизная сборка
npm run tauri build
```

---

## Лицензия

Распространяется под лицензией [MIT](LICENSE).
