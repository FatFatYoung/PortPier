# PortPier - Cross-Platform TCP Port Mapping & Relay Tool

A lightweight, self-hosted TCP port mapping and NAT traversal suite built in Python, consisting of a standalone **Relay Server** and **Mapping Client**, each with an independent built-in Web management console, system tray support on Windows, and cross-platform adaptation across **Windows, Linux, and macOS**.

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)]()

## 💡 Why PortPier 2.0.0.0 (Core Advantages)

1. **Zero-YAML Dual Web Consoles** — Manage both the Relay Server and Mapping Client entirely in the browser (`http://127.0.0.1:28763/` and `http://127.0.0.1:28764/`). Add clients, issue/reset tokens, configure port mappings, enable auto self-signed TLS, and monitor active connections without hand-editing config files. Full English / Chinese switching with forced password change on first login.
2. **Spoof-Proof Real Visitor IP Injection** — Most TCP relay tools hide real client IPs behind `127.0.0.1` or the relay host. PortPier supports **per-rule Visitor IP Injection**: inject real visitor IPs via spoof-proof HTTP headers (`X-Real-Ip`, `X-Forwarded-For`, `CF-Connecting-IP`, `True-Client-IP`) or native **PROXY Protocol v2** for raw TCP / HTTPS / Nginx / HAProxy / database services, automatically trusting loopback proxies while rejecting forged headers from direct external connections.
3. **Built-In Visitor Analytics & Safe Log Archives** — Daily runtime logs and JSONL visitor logs are cleanly separated on both Server (allowed / blocked) and Client (tagged by injection mode). Clearing the UI view never deletes archived log files on disk, and built-in **Online Visitors** (injection-enabled rules only) and **Traffic** (all rules) hourly/daily charts are ready out of the box.
4. **Auto-Adapted System Firewall Log Viewer** — When troubleshooting connectivity, the Server console automatically detects and parses host firewall logs across **Windows Defender Firewall** (`ALLOW` / `DROP`), **Linux** (`ufw` / `firewalld` / `nftables` / `iptables` / `journalctl`), and **macOS** (`pf`) in a clean structured view.
5. **True Cross-Platform Standalone Delivery & Clean Windows Ops** — Prebuilt **Windows x64** installers (`portpier_server_setup.exe` / `portpier_client_setup.exe`) and standalone EXEs require **no Python runtime**, include system tray icons, logon auto-start, single canonical Desktop & Start Menu shortcuts, user-habit language auto-loading, and clean one-click uninstall (removing all shortcuts and the install folder automatically). **Linux** (`systemd`) and **macOS** (`launchd`) ship as ready-to-run standalone packages.
6. **Lightweight, Zero External DB, Security-Hardened** — Runs on `flask` + `waitress` (+ `cryptography` on Server) using local JSON and built-in SQLite WAL (no MySQL or Redis required), with PBKDF2 password/token hashing, CIDR/range/wildcard allowlists & blocklists, optional TLS, per-packet size bounds, and automatic cleanup of half-open zombie sessions.

## 📌 Version & Default Endpoints at a Glance (`v2.0.0.0`)

| Component | Default Web Console | Relay / Control Port | Windows Install Dir | Config Files | Default Login |
|---|---|---|---|---|---|
| **Relay Server** | `http://127.0.0.1:28763/` | `8024` (configurable) | `%SystemDrive%\PortPierServer` | `config.json`, `server.db`, `logs/` | `admin` / `admin` (forced change) |
| **Mapping Client** | `http://127.0.0.1:28764/` | Connects to Server `:8024` | `%SystemDrive%\PortPierClient` | `client_config.json`, `client_rules.json`, `client_admin.db`, `logs/` | `admin` / `admin` (forced change) |

- **Supported OS**: Windows 10 / 11 / Server (x64), Linux x64 (`systemd`), macOS (`launchd`).
- **Built-in Languages**: English & Simplified Chinese (one-click toggle in Web consoles, and auto-loaded from saved config / OS UI language in Windows installers & uninstallers).

## ✨ Features

### Relay Server (`server/`)
- 🌐 **Standalone Web Management Console** — Built-in Flask + Waitress server with independent HTML pages under `server/pages/` (`login.html`, `admin.html`, `denied.html`), default Web console `http://127.0.0.1:28763/`, default relay control port `8024`, and forced password change on first login (`admin` / `admin`)
- 👥 **Multi-Client Relay Management** — Manage online and configured clients, per-client tokens (PBKDF2 hashed), allowed port ranges, and live active mapped ports
- 🛡️ **Access Control & TLS** — Client and visitor IP allowlist/blocklist (CIDR, IP ranges, wildcards), automatic self-signed or manual TLS for control channel and tunnel data, and per-packet size cap
- 🔥 **Cross-Platform System Firewall Log Viewer** — Automatically adapts to Windows Defender Firewall (`ALLOW` / `DROP`), Linux (`ufw` / `firewalld` / `nftables` / `iptables` / `journalctl`), and macOS (`pf`) with a structured two-card layout (allowed / blocked counts, view-only clear, zero overflow across zoom levels)
- 📊 **Separated Daily Logs & Traffic Curves** — Isolated daily runtime logs and JSONL visitor logs (allowed / blocked), history-safe UI clear cursors that never delete archived log files on disk, plus built-in **Online Visitors** and **Traffic** hourly/daily charts
- 💾 **Safe Settings Editing** — Periodic background polling updates live status and logs without overwriting unsaved form edits

### Mapping Client (`client/`)
- 🌐 **Standalone Web Management Console** — Built-in Flask + Waitress server with independent HTML pages under `client/pages/` (`login.html`, `client.html`, `denied.html`), default Web console `http://127.0.0.1:28764/`, and forced password change on first login (`admin` / `admin`)
- 🔌 **Auto-Reconnecting TCP Mapping** — Configurable relay server host/port/client ID/token/TLS, automatic reconnection with `conn_id` task isolation, and persistent configuration & mapping rules
- 🏷️ **Visitor IP Injection per Rule** — Supports `none` (passthrough), `http` (spoof-proof `X-Real-Ip` / `X-Forwarded-For` / `CF-Connecting-IP` / `True-Client-IP` injection for HTTP), and `proxy_v2` (PROXY Protocol v2)
- 📊 **Separated Daily Logs & Curves** — Isolated runtime logs and visitor logs, history-safe view clear, **Online Visitors** curve (counting only rules with visitor IP injection enabled), and **Traffic** curve (all mapped rules)
- 💾 **Safe Connection Config Editing** — Background polling never overwrites unsaved edits in the connection settings form

### Cross-Platform Packaging & Installer (`installer/` & `build/`)
- 🪟 **Windows x64 Formal Installers** (`portpier_server_setup.exe` / `portpier_client_setup.exe`) — Installs to `%SystemDrive%\PortPierServer` / `%SystemDrive%\PortPierClient`, registers logon auto-start, adds system tray icon, creates **1 canonical Desktop shortcut + 1 Start Menu shortcut**, and emits `uninstall.exe`
- 🧹 **Clean Uninstall with User-Habit Language** — Both installer and uninstaller automatically load the user's preferred language (`config.json` / `client_config.json` `ui_lang` → `installer_lang.txt` → Windows `GetUserDefaultUILanguage()`) with a live `English / Chinese` toggle button in the uninstaller; uninstall displays an explicit topmost completion dialog, removes all Desktop & Start Menu shortcuts (including renamed or read-only copies) with zero leftover, and cleans up the install directory automatically
- 🐧 **Linux & macOS Standalone Packages** — Ready-to-run `.tar.gz` bundles with `systemd` (`portpier-server.service` / `portpier-client.service`) and `launchd` support

## 📁 Project Structure

```text
PortPier/
├── README.md                            # Project overview, architecture & changelog
├── LICENSE                              # MIT License
├── THIRD_PARTY_NOTICES.md               # Third-party open-source component notices
├── .gitignore
├── build/                               # Cross-platform release packaging & sanitization gates
│   ├── build_win.py                     # Windows x64 EXE + formal installer + uninstaller build
│   ├── build_linux.sh                   # Linux standalone .tar.gz build
│   ├── build_macos.sh                   # macOS standalone .tar.gz build
│   └── build_release_packages.py        # Unified Windows / Linux / macOS release builder
├── installer/                           # Windows installer, uninstaller & shortcut manager
│   ├── shortcuts.py                     # Native Win32 shortcut creation, registry/MS-SHLLINK removal & lang detection
│   ├── install_server.py                # PortPier Server Windows installer & uninstaller
│   └── install_client.py                # PortPier Client Windows installer & uninstaller
├── server/                              # Relay Server (Cross-platform Web Edition + legacy GUI)
│   ├── main.py                          # Cross-platform entry point (tray / headless / CLI)
│   ├── server_web.py                    # Built-in Flask + Waitress web console & APIs
│   ├── server_engine.py                 # Async TCP relay engine, ACL, visitor logs & traffic aggregation
│   ├── server_i18n.py                   # Server English / Chinese UI dictionary
│   ├── common.py                        # Shared protocol, TLS, ACL, firewall & log helpers
│   ├── certgen.py                       # Auto self-signed TLS certificate generator
│   ├── tray.py                          # Windows system tray integration
│   ├── pages/                           # Standalone HTML pages (login.html / admin.html / denied.html)
│   ├── config.example.json              # Sample server config (default web_port 28763, control_port 8024)
│   ├── requirements.txt                 # Server Python dependencies
│   ├── portpier-server.service          # Linux systemd unit template
│   ├── gui_server.py                    # Legacy tkinter desktop GUI (retained for reference)
│   └── legacy/                          # Legacy server implementation (reference only)
├── client/                              # Mapping Client (Cross-platform Web Edition + legacy GUI)
│   ├── main.py                          # Cross-platform entry point (tray / headless / CLI)
│   ├── client_web.py                    # Built-in Flask + Waitress web console & APIs
│   ├── client_engine.py                 # Async TCP mapping engine, auto-reconnect, visitor logs & curves
│   ├── client_i18n.py                   # Client English / Chinese UI dictionary
│   ├── common.py                        # Shared protocol, injection codec & firewall helpers (identical to server)
│   ├── tray.py                          # Windows system tray integration
│   ├── pages/                           # Standalone HTML pages (login.html / client.html / denied.html)
│   ├── client_config.example.json       # Sample client config (default web_port 28764, server_port 8024)
│   ├── client_rules.example.json        # Sample mapping rules
│   ├── requirements.txt                 # Client Python dependencies
│   ├── portpier-client.service          # Linux systemd unit template
│   ├── gui_client.py                    # Legacy tkinter desktop GUI (retained for reference)
│   └── legacy/                          # Legacy CLI client (reference only)
└── tests/
    └── test_web_edition_e2e.py          # End-to-end integration test suite (protocol, web console, TLS, logs, curves)
```

## 🚀 Quick Start

### Option 1: Prebuilt Release Packages (Recommended)

1. Download the package for your platform from [Releases](https://github.com/FatFatYoung/PortPier/releases):
   - **Windows x64**: `portpier_server_setup.exe` / `portpier_client_setup.exe` (formal installers) or standalone `portpier_server.exe` / `portpier_client.exe`
   - **Linux x64**: `portpier-server-linux-x64.tar.gz` / `portpier-client-linux-x64.tar.gz`
   - **macOS**: `portpier-server-macos.tar.gz` / `portpier-client-macos.tar.gz`
2. **No Python installation required** for prebuilt packages.
3. Default local Web consoles and credentials (password change required on first login):
   - **Relay Server**: `http://127.0.0.1:28763/` (default relay control port `8024`), username `admin` / password `admin`
   - **Mapping Client**: `http://127.0.0.1:28764/`, username `admin` / password `admin`

### Option 2: Run from Source (Windows / Linux / macOS)

Requirements: Python 3.10+

#### Run the Relay Server
```bash
cd server
pip install -r requirements.txt
python3 main.py --no-open
```
Open `http://127.0.0.1:28763/`.

#### Run the Mapping Client
```bash
cd client
pip install -r requirements.txt
python3 main.py --no-open
```
Open `http://127.0.0.1:28764/`.

See [server/README.md](server/README.md) and [client/README.md](client/README.md) for CLI flags, Windows install/uninstall details, and Linux `systemd` deployment.

## 🖥️ Deployment & Usage

### 1. Deploy & Configure the Relay Server

1. Install `portpier_server_setup.exe` (Windows) or run `python3 main.py --no-open` (Linux / macOS).
2. Open `http://127.0.0.1:28763/`, sign in with `admin` / `admin`, and set a new administrator password.
3. Open **Server Settings** to configure:
   - **Control Port** (default `8024`) and reach mode (`intranet` / `lan` / `internet`)
   - **Global Port Range** (default `1000-65535`)
   - Optional **Control Channel TLS** (auto self-signed or manual PEM certificate/key)
   - Client / visitor IP allowlists & blocklists, denied visitor redirect URL, and trusted proxy IPs
4. Open **Client Management** to add a client ID (with an auto-generated or custom token and allowed port range).
5. Ensure required inbound TCP ports are allowed in your OS/cloud firewall (on Windows, the built-in **System Firewall Log** tab also provides one-click firewall log enabling).

Example Windows PowerShell firewall rule:
```powershell
New-NetFirewallRule -DisplayName "PortPier" -Direction Inbound -Protocol TCP -LocalPort 8024,10000-20000 -Action Allow
```

### 2. Deploy & Configure the Mapping Client

1. Install `portpier_client_setup.exe` (Windows) or run `python3 main.py --no-open` (Linux / macOS).
2. Open `http://127.0.0.1:28764/`, sign in with `admin` / `admin`, and set a new password.
3. In **Connection Settings**, enter the Relay Server host, control port (`8024`), client ID, and token, then click **Save Config** and **Connect**.
4. In **Mapping Rules**, add each relay public port mapped to a local/LAN target host and port, choosing **Visitor IP Injection** (`none`, `http`, or `proxy_v2`).

### 3. Receiving Real Visitor IP in Your Local Service

When enabling **Visitor IP Injection** on a client mapping rule, your local backend receives the real external visitor IP directly:

- **`http` mode (HTTP / Web Apps)**: PortPier injects `X-Real-Ip`, `X-Forwarded-For`, `CF-Connecting-IP`, and `True-Client-IP` headers (stripping/ignoring spoofed headers from direct external callers). Standard web frameworks (Flask, Express, Nginx `real_ip_header X-Real-Ip`) read it directly.
- **`proxy_v2` mode (HTTPS / Raw TCP / Nginx / HAProxy / Databases)**: PortPier prepends a standard HAProxy PROXY Protocol v2 header carrying the real visitor IP and port. For example, in Nginx:

```nginx
server {
    listen 80 proxy_protocol;
    server_name _;
    real_ip_header proxy_protocol;
    # Use $proxy_protocol_addr for the real visitor IP
}
```

- **`none` mode**: Pure transparent TCP passthrough without modifying stream bytes.

### 4. Key Configuration Fields & CLI Options

**Server (`config.json`)**: `web_port` (`28763`), `admin_mode` (`local` / `lan` / `internet`), `control_port` (`8024`), `control_reach_mode` (`intranet` / `lan` / `internet`), `global_port_range` (`1000-65535`), `tls_enabled` & `tls_cert_mode` (`auto` / `manual`), `firewall.mode` (`off` / `blacklist` / `whitelist`), `trusted_proxies`, `max_packet_size`.

**Client (`client_config.json` & `client_rules.json`)**: `web_port` (`28764`), `admin_mode` (`local` / `lan` / `internet`), `server_host`, `server_port` (`8024`), `client_id`, `token`, `tls_enabled`, `tls_ca_file`, `tls_insecure_skip_verify`, `auto_connect`, and per-rule `{public_port, target_host, target_port, inject_ip}`.

**Common CLI Flags (both Server and Client)**: `--host <addr>`, `--port <port>`, `--no-open`, `--data-dir <path>`, `--autostart`, `--stop` (plus `--no-auto-start` on Server, `--auto-connect` on Client).

**Linux `systemd` Quick Start**:
```bash
sudo cp server/portpier-server.service /etc/systemd/system/   # or client/portpier-client.service
sudo systemctl daemon-reload && sudo systemctl enable --now portpier-server
```

### 5. Language & Windows Install / Uninstall Behavior

- **Web Console**: Click the language toggle button in the top-right corner to switch between English and Chinese; the preference is saved automatically to `config.json` / `client_config.json`.
- **Windows Installer & Uninstaller**: Both `portpier_server_setup.exe` and `portpier_client_setup.exe` detect and load your preferred language automatically (explicit `--lang` → saved `ui_lang` in config → `installer_lang.txt` → Windows `GetUserDefaultUILanguage()`). Double-clicking `uninstall.exe` loads the same language with a live `English / Chinese` toggle, stops the background service, deletes all Desktop and Start Menu shortcuts, displays an explicit topmost completion dialog, and cleans up the install folder automatically.

## 🛡️ Security

- **Password & Token Hashing** — Administrator passwords and client tokens are stored with PBKDF2 hashing; plaintext tokens are never echoed in `/api/state` and legacy plaintext entries are purged on load.
- **Forced First-Login Password Change** — Default `admin` / `admin` requires setting a new password before accessing management APIs.
- **IP Access Control** — Supports CIDR, IP ranges, and wildcard allowlists/blocklists for both relay clients and external visitors, plus optional redirect URL for denied visitors.
- **TLS Encryption** — Optional TLS (`tls_enabled`) for control channel and tunnel data. Server refuses to start if a configured certificate is missing; client supports system CA or custom PEM (`tls_ca_file`) and explicit `tls_insecure_skip_verify`.
- **Spoof-Proof Visitor IP Resolution** — Loopback proxies (`127.0.0.1` / `::1`) are trusted by default, automatically parsing PROXY Protocol v1/v2 and HTTP headers (`X-Real-Ip`, `CF-Connecting-IP`, `True-Client-IP`, `X-Forwarded-For`); direct external connections ignore spoofed headers. Additional cross-machine proxies can be configured in `trusted_proxies`.
- **Memory & Queue Protection** — Declared per-packet length is bounded by `max_packet_size` (default 1 MiB) with a bounded stream queue to prevent memory exhaustion.

**TLS & Reverse-Proxy configuration (`config.json` / `client_config.json`):**
- Server: `tls_enabled: true` with `tls_certfile` / `tls_keyfile` (PEM)
- Client: `tls_enabled: true` with optional `tls_ca_file` (defaults to system CA); `tls_insecure_skip_verify: true` skips certificate verification
- Reverse-proxy (`frp` / Nginx / HAProxy): loopback is trusted automatically; add cross-machine proxy IPs/CIDRs to `trusted_proxies`

## 🏗️ Architecture

### System Architecture

```text
┌─────────────────────────────────────────────────────────────┐
│                          Internet                           │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                     Relay Server (:8024)                    │
│  Web Console (127.0.0.1:28763) │ ACL / TLS │ Visitor Logs   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐          │
│  │ Control     │  │ Mapped 1    │  │ Mapped 2    │   ...    │
│  │ (8024)      │  │ (20001)     │  │ (20002)     │          │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘          │
│         └────────────────┼────────────────┘                 │
└──────────────────────────┼──────────────────────────────────┘
                           │ Persistent TCP / TLS Tunnel
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                        Mapping Client                       │
│  Web Console (127.0.0.1:28764) │ Auto-Reconnect │ UV/Hits   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐          │
│  │ Local Svc 1 │  │ Local Svc 2 │  │ Local Svc 3 │   ...    │
│  │ (HTTP+IP)   │  │ (PROXY v2)  │  │ (TCP raw)   │          │
│  └─────────────┘  └─────────────┘  └─────────────┘          │
└─────────────────────────────────────────────────────────────┘
```

### Protocol & Data Flow

- **Framing**: `4-byte big-endian Length | 4-byte stream_id | Payload`
- **`stream_id == 0`**: Control channel messages — empty payload is heartbeat ping (client sends every 15s; server clears idle/half-open sessions after 45s); JSON payload carries `auth`, `hello`, `sync`, `add`, `remove`, `pong`, `rule_added`, `rule_removed`.
- **`stream_id > 0`**: Multiplexed TCP data stream forwarded bidirectionally between external visitors and local target services, optionally prefixed with spoof-proof HTTP headers or PROXY Protocol v2.
- **Session Safety**: Active online clients are protected from duplicate connections (`BUSY` with 35s client backoff), and `conn_id` tracking isolates reconnect tasks cleanly.

## 🧪 Running Tests

Run the automated end-to-end test suite (verifies standalone HTML, cross-platform OS/firewall helpers, spoof-proof HTTP & PROXY v2 injection, authentication, TLS control channel, separated runtime/visitor logs, history-safe clear cursors, and traffic curves):

```bash
python3 tests/test_web_edition_e2e.py
```

## 📝 Changelog

### 2.0.0.0
#### Added
- 🌐 **Cross-Platform Standalone Web Edition (Server & Client)** — Independent headless background services (Windows / Linux / macOS) powered by Flask + Waitress, each embedding standalone HTML pages under `pages/` (`login.html`, `admin.html` / `client.html`, `denied.html`) with zero HTML inside Python source
- 🖥️ **Windows System Tray & Service Launch Modes** — Native Win32 system tray icons (Open Console / Exit) on Windows, single-instance mutex guard, ready-then-open browser launch, and unified CLI options (`--autostart`, `--no-open`, `--stop`, `--install`, `--uninstall`, `--host`, `--port`, `--data-dir`)
- 🛡️ **Complete Server & Client Web Management Consoles** —
  - **Server**: Online clients list & kick, client CRUD (token reset, enable/disable, per-client allowed port range), live active mapped ports, control port & per-port reach mode (`intranet` / `lan` / `internet`), global port range (expanded default `1000-65535`), client & visitor IP allowlist/blocklist (CIDR / range / wildcard) with denied visitor redirect URL, application-layer global firewall mode (`off` / `blacklist` / `whitelist`), trusted proxies, and auto self-signed (`certgen.py`) or manual PEM TLS certificates
  - **Client**: Connection settings (server host/port, client ID, token, TLS enable/CA/skip verify, max packet size, auto-connect), mapping rules CRUD with per-rule `inject_ip` Visitor IP Injection (`none`, spoof-proof `http` headers, or `proxy_v2` PROXY Protocol v2), and Connect / Disconnect / Reconnect controls
- 🔐 **Standalone Auth & Reach Control** — Added `admin_mode` (`local` / `lan` / `internet`) and `session_hours` access controls on both Web consoles; removed plaintext `username` / `password` from `config.json` in favor of PBKDF2 hashes in SQLite WAL with forced password change on first login (`admin` / `admin`) and login rate-limiting
- 🔥 **Cross-Platform System Firewall Log Viewer** — Auto-detects OS, elevation privilege, and firewall backend across Windows Defender Firewall (`ALLOW` / `DROP`), Linux (`ufw` / `firewalld` / `nftables` / `iptables` / `journalctl`), and macOS (`pf`), supporting one-click firewall log enablement, structured Allowed / Blocked cards with count badges, and view-only clear
- 📊 **Separated Daily Runtime & Visitor Logs + Interactive Curves** — Isolated daily runtime logs and JSONL visitor logs on both Server (allowed / blocked) and Client (`[none]` / `[http]` / `[proxy_v2]` tags), history-safe UI clear cursors preserving archived log files on disk, and built-in hourly/daily **Online Visitors** curve (injection-enabled rules only) & **Traffic** curve (all mapped rules) with a dual-month calendar range picker
- 📦 **Cross-Platform Packaging & Windows Formal Installer/Uninstaller** —
  - **Windows x64**: Formal installers (`portpier_server_setup.exe` / `portpier_client_setup.exe`) installing into `%SystemDrive%\PortPierServer` / `%SystemDrive%\PortPierClient` with logon auto-start, system tray, single canonical Desktop + Start Menu shortcuts, and standalone EXEs with embedded `pages/*.html` and full-chain sanitization gates
  - **User-Habit Language Support**: Installer and uninstaller automatically load the user's preferred language (`--lang` → saved `ui_lang` in `config.json` / `client_config.json` → `installer_lang.txt` → Windows `GetUserDefaultUILanguage()`) with a live `English / Chinese` toggle in the uninstaller, explicit completion notifications, thorough shortcut removal, and automatic install-directory cleanup on uninstall
  - **Linux & macOS**: Standalone `.tar.gz` packages with `systemd` (`portpier-server.service` / `portpier-client.service`) and `launchd` support
- 🧪 **Automated End-to-End Test Suite** — Added `tests/test_web_edition_e2e.py` covering standalone HTML verification, protocol/codec parity, spoof-proof HTTP & PROXY v2 injection, auth & forced password change, auto self-signed TLS, separated runtime/visitor logs, history-safe clear cursors, traffic curves, and config persistence

#### Changed
- 🔄 **Architecture Evolution to Cross-Platform Web Consoles** — Migrated Server and Client from Windows-only tkinter GUIs to cross-platform Web management consoles running as independent background services across Windows, Linux, and macOS (legacy tkinter GUIs retained in source for reference)
- 🔢 **Separated Default Console Ports with Collision Fallback** — Assigned default Web console ports `28763` to Relay Server (control port remains `8024`) and `28764` to Mapping Client for clean same-host coexistence, with automatic port fallback if the preferred port is occupied
- 💾 **Enhanced Settings Persistence & Safe Background Polling** — Persisted language preference across Web console, installer, and uninstaller; background status polling refreshes live metrics and logs without overwriting unsaved edits in Connection Settings or Server Settings forms

### 1.4.1.1
#### Fixed
- 🐛 Fixed reversed Server Port / Local Target labels in Client mapping rules UI, rule list, and add/remove/sync log messages (`Server Port -> Local Host:Local Port`)
- 🐛 Added backward-compatible loading for legacy rule field names (`local_port` / `remote_host` / `remote_port`) and added validation for empty fields, port range (`1-65535`), and duplicate server ports when adding rules

#### Changed
- ↔️ Improved mapping rules dialog layout with explicit traffic flow hint (`External -> Server Port -> Local Host:Local Port`) and updated `client_rules.example.json`

### 1.4.1.0
#### Fixed
- 🐛 Fixed `NameError` on local `reader`/`writer` in client `_try_reconnect()`, which dropped connections immediately after authentication and caused a 15s reconnect loop
- 🐛 Guarded server control-channel stream writes with `write_lock` to prevent packet interleaving with control messages
- 🏷️ Added Windows PE version and copyright metadata (`1.4.1.0`) to both executables

### 1.4.0
#### Added
- 🌐 **Zero-config real visitor IP resolution** — loopback proxies (`127.0.0.1` / `::1`) trusted by default with automatic PROXY Protocol v1/v2 parsing and extended HTTP headers (`X-Real-Ip`, `CF-Connecting-IP`, `True-Client-IP`, `X-Forwarded-For`)
- ↔️ **Resizable server panels** — draggable horizontal `PanedWindow` preserving adjusted width across language switches
- 🔍 **Non-spam connection diagnostics** — `conn_id` generation tracking, directional `rx:/tx:` summaries on disconnect, and structured server timeout logs

#### Changed
- 🛡️ **Exclusive session safety & heartbeat liveness** — 45s server-side application-layer heartbeat timeout clearing half-open/zombie sessions; `BUSY` response with client backoff on duplicate connections
- 🖥️ **Responsive settings layout** — full-width field hints and clipped-free settings layout

#### Fixed
- 🐛 Isolated client `read_loop`, `heartbeat`, and stream tasks by `conn_id` with explicit cancellation on reconnect
- 🐛 Fixed client socket leaks on rejected reconnect attempts and stopped infinite auto-reconnect loops on `DENIED`
- 🐛 Refined server timeout counters and directional `rx:/tx:` client ring-buffer logs

### 1.3.0
#### Security
- 🔒 **Memory exhaustion protection** — 1 MiB per-packet cap and bounded stream queue
- 🔒 **Plaintext token removal** — PBKDF2 hashed `allowed_clients.json` with automatic legacy plaintext purge
- 🔒 **TLS encryption** — optional TLS for control channel and tunnel data

#### Fixed
- 🐛 Fixed `gui_client.py` startup import error and authentication-failure logging `NameError`

### 1.2.0
#### Changed
- ✨ **Smoother language switching** — preserves runtime and firewall logs across language changes

### 1.1.0
#### Added
- 🌐 **English/Chinese bilingual support** — full UI internationalization and localized logs

### 1.0.0
#### Added
- ✨ Initial Server and Client release with visual GUI, authentication, IP ACL, automatic reconnection, and single-file EXE packaging

## 🆚 Comparison with Similar Tools

| Feature | PortPier 2.0 | frp | ngrok | natpass |
|---------|--------------|-----|-------|---------|
| **Implementation** | Python (zero external DB) | Go | Go | Go |
| **Built-in Dual Web Console** | ✅ Server + Client | ⚠️ Dashboard read-only | ✅ Cloud-hosted | ✅ |
| **Spoof-Proof Visitor IP Injection** | ✅ HTTP headers + PROXY v2 per rule | ⚠️ Requires custom config | ⚠️ Paid plan | ❌ |
| **Built-in Visitor Logs & UV/Hits Curves** | ✅ Runtime & Visitor separated | ❌ | ⚠️ Paid plan | ❌ |
| **OS System Firewall Log Viewer** | ✅ Windows / Linux / macOS | ❌ | ❌ | ❌ |
| **Windows Installer, Tray & Clean Uninstall** | ✅ With user-habit i18n | ❌ Manual service/config | ⚠️ Agent CLI | ⚠️ Basic |
| **Self-Hosted & Zero External DB** | ✅ Local JSON + SQLite WAL | ✅ | ❌ | ✅ |

## 🤝 Contributing

1. Report bugs or suggest features in [Issues](https://github.com/FatFatYoung/PortPier/issues)
2. Fork the repository, create a feature branch, follow PEP 8 with Python 3.10+, and submit a Pull Request

## 📄 License

This project is licensed under the MIT License - see [LICENSE](LICENSE) for details.

For third-party open-source component notices, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## 📧 Contact

- GitHub: [@FatFatYoung](https://github.com/FatFatYoung)
- Email: fafafat@qq.com

---

⭐ If you find this project helpful, please give it a Star!
