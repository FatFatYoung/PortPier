# PortPier Relay Server (Cross-platform Web Edition)

Standalone, headless TCP relay server with a built-in Flask + Waitress web management console and independent HTML pages under `pages/`.

## Quick Start

### Requirements
- Python 3.10+
- Dependencies: `pip install -r requirements.txt` (`flask`, `waitress`, `cryptography`)

### Run

- **Windows (Formal Installer)**: Run `portpier_server_setup.exe` to install into `%SystemDrive%\PortPierServer`.
  - Registers logon auto-start task (`PortPierServer`), adds a system tray icon, and creates **1 Desktop shortcut + 1 Start Menu shortcut** (`PortPier Server.lnk`).
  - Automatically loads your preferred UI language (`config.json` `ui_lang` → `installer_lang.txt` → Windows `GetUserDefaultUILanguage()`).
  - Emits `uninstall.exe` in the install folder: double-clicking it loads the same preferred language (with a live `English / Chinese` toggle button), stops the server, removes auto-start and all Desktop/Start Menu shortcuts, displays a topmost completion dialog, and cleans up the install folder automatically.
  - Standalone EXE: double-click `portpier_server.exe` directly without installing.
- **Linux / macOS (Standalone Package or Source)**:
  ```bash
  python3 main.py --no-open
  ```
  Open `http://127.0.0.1:28763/` (default credentials `admin` / `admin`, forced password change on first login).

### Built-in Web Console Features
- **Online Clients / Client Management / Mapped Ports / Server Settings** — Live client status & kick, client CRUD with token reset and allowed port ranges, control port reach mode (`intranet` / `lan` / `internet`), global port range, auto self-signed (`certgen.py`) or manual PEM TLS certificates, client/visitor IP allowlists & blocklists with denied visitor redirect URL, application-layer global firewall (`off` / `blacklist` / `whitelist`), trusted proxy IPs, and dirty-state form protection against background polling
- **System Firewall Log** — Auto-adapts to Windows Defender Firewall (`ALLOW` / `DROP`), Linux (`ufw` / `firewalld` / `nftables` / `iptables` / `journalctl`), and macOS (`pf`) with structured Allowed / Blocked cards and counts
- **Runtime Log & Visitor Log** — Separated daily archives under `logs/` with history-safe view-only clear cursors (clearing the UI view never deletes archived files on disk)
- **Online Visitors & Traffic Curves** — Hourly/daily charts aggregated from local visitor logs

### CLI Options
- `--host <addr>` — Web console bind address (default: `127.0.0.1` in `local` mode, `0.0.0.0` otherwise)
- `--port <port>` — Web console port (default: `28763`)
- `--no-open` — Do not auto-open browser
- `--data-dir <path>` — Directory for `config.json`, `server.db`, and `logs/`
- `--no-auto-start` — Start web console without auto-starting the relay listener
- `--autostart` — Silent background auto-start mode (no browser popup, tray active on Windows)
- `--stop` — Stop running server instance cleanly
- `--install` / `--uninstall` — Register or remove Windows auto-start task and shortcuts

### Linux systemd & macOS launchd
- Linux: see `portpier-server.service` for a ready-to-use `systemd` unit template.
- macOS: standalone `portpier-server-macos.tar.gz` package includes `launchd` template support.
