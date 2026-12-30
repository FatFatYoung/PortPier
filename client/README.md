# PortPier Mapping Client (Cross-platform Web Edition)

Standalone, headless TCP port mapping client with a built-in web management console and independent HTML pages under `pages/`.

## Quick Start

### Requirements
- Python 3.10+
- Dependencies: `pip install -r requirements.txt` (`flask`, `waitress`)

### Run
- **Windows**: Run `portpier_client_setup.exe` to install into `%SystemDrive%\PortPierClient` (registers auto-start, Desktop & Start Menu shortcuts, and system tray icon; web console at `http://127.0.0.1:28764/`).
- **Linux / macOS**:
```bash
python3 main.py --no-open
```
Open `http://127.0.0.1:28764/` (default admin credentials `admin` / `admin`, forced password change on first login).

### CLI Options
- `--host <addr>` — Web console bind address (default: `127.0.0.1` in `local` mode, `0.0.0.0` otherwise)
- `--port <port>` — Web console port (default: `28764`)
- `--no-open` — Do not auto-open browser
- `--data-dir <path>` — Directory for `client_config.json`, `client_rules.json`, `client_admin.db`, and `logs/`
- `--auto-connect` — Connect to the relay server immediately on startup
- `--autostart` — Silent background auto-start mode (no browser popup, tray active on Windows)
- `--stop` — Stop running client instance cleanly

### Linux systemd
See `portpier-client.service` for a ready-to-use systemd unit template.
