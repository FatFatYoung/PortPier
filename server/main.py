"""
PortPier Relay Server — cross-platform headless web console entry point.
Supports Windows / Linux / macOS with automatic OS detection and zero tkinter dependency.
"""
import argparse
import os
import sys
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import common as cmn
from server_web import ServerWebApp, VERSION


def main():
    parser = argparse.ArgumentParser(description='PortPier Relay Server (Cross-platform Web Edition)')
    parser.add_argument('--host', default='', help='Bind web console host (default: 127.0.0.1 in local mode, 0.0.0.0 otherwise)')
    parser.add_argument('--port', type=int, default=0, help='Bind web console port (default: from config.json, 9000)')
    parser.add_argument('--no-open', action='store_true', help='Do not auto-open browser on desktop')
    parser.add_argument('--data-dir', default='', help='Directory for config, DB, and logs (default: server directory)')
    parser.add_argument('--no-auto-start', action='store_true', help='Start web console without auto-starting relay server')
    args = parser.parse_args()

    data_dir = os.path.abspath(args.data_dir) if args.data_dir else BASE_DIR
    app_mgr = ServerWebApp(data_dir=data_dir)

    cfg = app_mgr.load_config()
    bind_host = args.host or ('127.0.0.1' if cfg.get('admin_mode', 'local') == 'local' else '0.0.0.0')
    bind_port = args.port or int(cfg.get('web_port', 9000))

    if not args.no_open and cmn.detect_os_family() == 'windows':
        try:
            webbrowser.open('http://127.0.0.1:%d/' % bind_port)
        except Exception:
            pass

    try:
        app_mgr.run(host=bind_host, port=bind_port, auto_start=not args.no_auto_start)
    except KeyboardInterrupt:
        app_mgr.engine.stop()
        print('\n[PortPier Server] Stopped.')


if __name__ == '__main__':
    main()
