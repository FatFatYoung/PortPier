# -*- coding: utf-8 -*-
"""End-to-end automated test suite for cross-platform Web Edition of PortPier (Server + Client)."""
import datetime
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRV_DIR = os.path.join(BASE, 'server')
CLI_DIR = os.path.join(BASE, 'client')
for d in (SRV_DIR, CLI_DIR):
    if d not in sys.path:
        sys.path.insert(0, d)

import common as cmn
import server_i18n as srv_i18n
import client_i18n as cli_i18n
sys.path.insert(0, SRV_DIR)
from server_web import ServerWebApp
sys.path.insert(0, CLI_DIR)
from client_web import ClientWebApp


def free_port() -> int:
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http_get(host: str, port: int, raw_req: bytes) -> bytes:
    s = socket.socket()
    s.settimeout(5.0)
    s.connect((host, port))
    try:
        s.sendall(raw_req)
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
        return b''.join(chunks)
    finally:
        s.close()


def test_static_and_platform():
    # 1) Standalone HTML files exist & zero embedded HTML in Python web modules
    for rel in ('server/pages/login.html', 'server/pages/admin.html', 'server/pages/denied.html',
                'client/pages/login.html', 'client/pages/client.html', 'client/pages/denied.html'):
        p = os.path.join(BASE, rel)
        assert os.path.isfile(p) and os.path.getsize(p) > 200, f'missing {p}'
    for rel in ('server/server_web.py', 'client/client_web.py'):
        txt = open(os.path.join(BASE, rel), 'r', encoding='utf-8').read()
        assert '<!doctype html' not in txt.lower() and '<html' not in txt.lower(), f'HTML embedded in {rel}'
    assert "'web_port': 28763" in open(os.path.join(BASE, 'server/server_web.py'), encoding='utf-8').read()
    assert "'web_port': 28764" in open(os.path.join(BASE, 'client/client_web.py'), encoding='utf-8').read()
    print('PASS Standalone HTML files, default ports server=28763 / client=28764, & zero HTML embedded in Python')

    # 2) common.py byte-identical between server & client
    assert open(os.path.join(SRV_DIR, 'common.py'), 'rb').read() == open(os.path.join(CLI_DIR, 'common.py'), 'rb').read()
    print('PASS server/common.py == client/common.py byte-identical')

    # 3) i18n en/zh parity for both server & client
    for name, ui in (('server', srv_i18n.get_ui_i18n()), ('client', cli_i18n.get_ui_i18n())):
        assert set(ui['zh'].keys()) == set(ui['en'].keys()), f'{name} ui i18n key mismatch'
    assert set(srv_i18n.TRANSLATIONS['zh'].keys()) == set(srv_i18n.TRANSLATIONS['en'].keys())
    assert set(cli_i18n.TRANSLATIONS['zh'].keys()) == set(cli_i18n.TRANSLATIONS['en'].keys())
    print('PASS Server & Client i18n en/zh key sets equal')

    # 4) Cross-platform auto-adaptation (Windows / Linux / macOS)
    for plat in ('win32', 'linux', 'darwin'):
        info = cmn.detect_firewall_backend(plat)
        assert info['os'] in ('windows', 'linux', 'macos') and info.get('backend'), info
        res = cmn.read_system_firewall_logs(plat)
        assert res['ok'] is True and 'allowed' in res and 'blocked' in res, res
    assert cmn.detect_os_family('win32') == 'windows'
    assert cmn.detect_os_family('linux') == 'linux'
    assert cmn.detect_os_family('darwin') == 'macos'
    print('PASS Cross-platform OS & firewall auto-adaptation (win32/linux/darwin)')

    # 5) TCP keepalive helper never raises AttributeError
    s = socket.socket()
    cmn.set_tcp_keepalive(s)
    s.close()
    print('PASS Cross-platform TCP keepalive helper')

    # 6) Spoof-proof HTTP injection + Keep-Alive parser + PROXY v2 codec
    raw_http = b'GET /a HTTP/1.1\r\nHost: x.local\r\nX-Real-Ip: 6.6.6.6\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n'
    inj = cmn.inject_http_visitor_ip(raw_http, '198.51.100.42')
    assert b'X-Real-Ip: 198.51.100.42' in inj and b'6.6.6.6' not in inj, inj
    p = cmn.HttpRequestStreamParser('198.51.100.42', trusted_proxies='', trusted=False)
    ents = p.feed(inj + b'GET /b HTTP/1.1\r\nHost: x.local\r\n\r\n')
    assert len(ents) == 2 and ents[0]['path'] == '/a' and ents[1]['path'] == '/b', ents
    v2 = cmn.build_proxy_v2_header('198.51.100.42', 5555, '127.0.0.1', 80)
    st, vip, rem = cmn.parse_proxy_protocol(v2 + b'PING', '127.0.0.1', trusted=True)
    assert st == 'parsed' and vip == '198.51.100.42' and rem == b'PING', (st, vip, rem)
    print('PASS HTTP spoof-proof injection, Keep-Alive parser, and PROXY v2 codec')


def test_e2e_relay_and_web_consoles():
    tmp = tempfile.mkdtemp(prefix='pp_web_e2e_')
    try:
        srv_data = os.path.join(tmp, 'srv')
        cli_data = os.path.join(tmp, 'cli')
        os.makedirs(srv_data, exist_ok=True)
        os.makedirs(cli_data, exist_ok=True)

        srv_app = ServerWebApp(data_dir=srv_data)
        cli_app = ClientWebApp(data_dir=cli_data)
        sc = srv_app.app.test_client()
        cc = cli_app.app.test_client()

        # Auth guards & direct login rendering (zero 404 on / or /pages/login.html!)
        assert sc.get('/api/state').status_code == 401
        assert cc.get('/api/state').status_code == 401
        r_sh = sc.get('/')
        assert r_sh.status_code == 200 and b'login-form' in r_sh.data and b'The requested URL was not found' not in r_sh.data
        r_ch = cc.get('/')
        assert r_ch.status_code == 200 and b'login-form' in r_ch.data and b'The requested URL was not found' not in r_ch.data
        assert sc.get('/pages/login.html').status_code == 200 and b'login-form' in sc.get('/pages/login.html').data
        assert cc.get('/pages/login.html').status_code == 200 and b'login-form' in cc.get('/pages/login.html').data
        assert sc.get('/favicon.ico').status_code == 204
        assert cc.get('/favicon.ico').status_code == 204
        print('PASS Unauth guards, direct login.html rendering on /, /pages/login.html 200 OK, & /favicon.ico 204')

        # First login + forced password change on both server & client
        r1 = sc.post('/api/login', json={'username': 'admin', 'password': 'admin'}).get_json()
        assert r1['ok'] is True and r1['must_change'] is True, r1
        r1p = sc.post('/api/password', json={'old_password': 'admin', 'new_password': 'StrongSrv99!', 'new_password2': 'StrongSrv99!'}).get_json()
        assert r1p['ok'] is True, r1p
        assert sc.post('/api/login', json={'username': 'admin', 'password': 'StrongSrv99!'}).get_json()['ok'] is True

        r2 = cc.post('/api/login', json={'username': 'admin', 'password': 'admin'}).get_json()
        assert r2['ok'] is True and r2['must_change'] is True, r2
        r2p = cc.post('/api/password', json={'old_password': 'admin', 'new_password': 'StrongCli99!', 'new_password2': 'StrongCli99!'}).get_json()
        assert r2p['ok'] is True, r2p
        assert cc.post('/api/login', json={'username': 'admin', 'password': 'StrongCli99!'}).get_json()['ok'] is True
        print('PASS Server & Client Web login + forced password change')

        # Start local HTTP echo target service
        received = []
        def _start_echo():
            ls = socket.socket()
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(('127.0.0.1', 0))
            ls.listen(16)
            port = ls.getsockname()[1]
            def _loop():
                while True:
                    try:
                        conn, _ = ls.accept()
                    except OSError:
                        break
                    try:
                        data = conn.recv(8192)
                        received.append(data)
                        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK')
                    except Exception:
                        pass
                    finally:
                        try: conn.close()
                        except Exception: pass
            th = threading.Thread(target=_loop, daemon=True)
            th.start()
            return ls, port
        echo_srv, echo_port = _start_echo()

        # Configure server control port + add client 'pc1' + start relay server
        ctrl_port = free_port()
        assert sc.post('/api/settings', json={'control_port': ctrl_port, 'control_reach_mode': 'internet'}).get_json()['ok'] is True
        rc_add = sc.post('/api/clients', json={'action': 'add', 'client_id': 'pc1', 'allowed_ports': '20000-20099'}).get_json()
        assert rc_add['ok'] is True and rc_add['token'], rc_add
        tok = rc_add['token']
        r_start = sc.post('/api/server', json={'action': 'start', 'control_port': ctrl_port}).get_json()
        assert r_start['ok'] is True and r_start['relay_server_status']['running'] is True, r_start
        print('PASS Server started on control port', ctrl_port)

        # Configure client & verify config persistence + invalid port returns 400 (not 500)
        assert cc.post('/api/config', json={'server_host': '127.0.0.1', 'server_port': None}).status_code == 400
        r_save_cfg = cc.post('/api/config', json={
            'server_host': '127.0.0.1',
            'server_port': ctrl_port,
            'client_id': 'pc1',
            'token': tok,
            'tls_enabled': True,
            'tls_insecure_skip_verify': True,
        }).get_json()
        assert r_save_cfg['ok'] is True and r_save_cfg['config']['server_host'] == '127.0.0.1' and r_save_cfg['config']['client_id'] == 'pc1', r_save_cfg
        # Reload ClientWebApp fresh from disk and verify config persisted cleanly
        cli_check = ClientWebApp(data_dir=cli_data)
        saved_cfg = cli_check.load_config()
        assert saved_cfg['server_host'] == '127.0.0.1' and saved_cfg['server_port'] == ctrl_port and saved_cfg['client_id'] == 'pc1' and saved_cfg['token'] == tok and saved_cfg['tls_enabled'] is True, saved_cfg
        # Reset tls back off for plain local test below
        assert cc.post('/api/config', json={'tls_enabled': False, 'tls_insecure_skip_verify': False}).get_json()['ok'] is True
        p_http, p_none, p_v2 = 20001, 20002, 20003
        for pub, inj in ((p_http, 'http'), (p_none, 'none'), (p_v2, 'proxy_v2')):
            rr = cc.post('/api/rules', json={'action': 'add', 'public_port': pub, 'target_host': '127.0.0.1', 'target_port': echo_port, 'inject_ip': inj}).get_json()
            assert rr['ok'] is True, rr

        # Connect client to server
        r_conn = cc.post('/api/connection', json={'action': 'connect'}).get_json()
        assert r_conn['ok'] is True and r_conn['status']['connected'] is True, r_conn
        # Wait briefly for server to finish binding all 3 public port listeners
        for _ in range(30):
            if len(sc.get('/api/state').get_json()['relay_server_status']['active_ports']) == 3:
                break
            time.sleep(0.1)
        st_srv = sc.get('/api/state').get_json()
        assert st_srv['relay_server_status']['online_count'] == 1 and len(st_srv['relay_server_status']['active_ports']) == 3, st_srv['relay_server_status']
        print('PASS Client authenticated, connected, and synced 3 rules to server')

        # Send real external traffic through all 3 mapped ports:
        # 1) HTTP rule: simulate real public visitor 198.51.100.77 (via trusted loopback PROXY v2) sending spoofed X-Real-Ip: 6.6.6.6
        #    -> server resolves real visitor_ip=198.51.100.77; client strips spoofed 6.6.6.6 and injects X-Real-Ip: 198.51.100.77!
        http_raw = b'GET /hello?x=1 HTTP/1.1\r\nHost: demo.local\r\nConnection: close\r\nX-Real-Ip: 6.6.6.6\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n'
        http_with_proxy = cmn.build_proxy_v2_header('198.51.100.77', 54321, '127.0.0.1', p_http) + http_raw
        res_http = http_get('127.0.0.1', p_http, http_with_proxy)
        # 2) None rule: plain passthrough (spoofed header untouched)
        res_none = http_get('127.0.0.1', p_none, http_raw)
        # 3) PROXY v2 injection rule: client prepends PROXY v2 header before payload PING
        res_v2 = http_get('127.0.0.1', p_v2, b'PING')
        assert b'200 OK' in res_http and b'200 OK' in res_none and b'200 OK' in res_v2, (res_http, res_none, res_v2)
        time.sleep(0.4)

        assert len(received) == 3, len(received)
        assert b'X-Real-Ip: 198.51.100.77' in received[0] and b'6.6.6.6' not in received[0], received[0]
        assert b'6.6.6.6' in received[1], received[1]
        assert received[2].startswith(cmn.PROXY_V2_SIG) and received[2].endswith(b'PING'), received[2]
        print('PASS End-to-end forwarding verified (HTTP spoof-proof injection, none passthrough, PROXY v2)')

        # Verify separated runtime & visitor logs on BOTH server & client
        today = time.strftime('%Y-%m-%d')
        srv_rt = sc.get('/api/logs/runtime?date=' + today).get_json()['lines']
        srv_vis = sc.get('/api/logs/visitors?date=' + today).get_json()
        cli_rt = cc.get('/api/logs/runtime?date=' + today).get_json()['lines']
        cli_vis = cc.get('/api/logs/visitors?date=' + today).get_json()
        assert len(srv_vis['allowed']) == 3 and len(srv_vis['blocked']) == 0, srv_vis
        assert not any('/hello?x=1' in ln for ln in srv_rt), srv_rt
        assert len(cli_vis['records']) == 3, cli_vis
        assert [r['inject_mode'] for r in cli_vis['records']] == ['http', 'none', 'proxy_v2'], cli_vis['records']
        assert not any('/hello?x=1' in ln for ln in cli_rt), cli_rt
        print('PASS Runtime logs & Visitor logs cleanly separated on both Server and Client')

        # Verify clear buttons preserve local archived log files on disk!
        srv_vis_path = srv_app.engine.visitor_logger.path_for(today)
        cli_vis_path = cli_app.engine.visitor_logger.path_for(today)
        cli_rt_path = cli_app.engine.runtime_logger.path_for(today)
        b_srv_vis = os.path.getsize(srv_vis_path)
        b_cli_vis = os.path.getsize(cli_vis_path)
        b_cli_rt = os.path.getsize(cli_rt_path)
        assert sc.post('/api/logs/visitors/clear', json={'date': today}).get_json()['ok'] is True
        assert cc.post('/api/logs/visitors/clear', json={'date': today}).get_json()['ok'] is True
        assert cc.post('/api/logs/runtime/clear', json={'date': today}).get_json()['ok'] is True
        assert os.path.getsize(srv_vis_path) == b_srv_vis and b_srv_vis > 0
        assert os.path.getsize(cli_vis_path) == b_cli_vis and b_cli_vis > 0
        assert os.path.getsize(cli_rt_path) == b_cli_rt and b_cli_rt > 0
        print('PASS Clear buttons preserve 100% of local archived log files on disk')

        # Verify client traffic chart aggregation (Hits=3 all rules, UV=2 injected-only)
        tr = cc.get('/api/traffic?start=%s&end=%s' % (today, today)).get_json()
        assert tr['ok'] is True and sum(tr['hits']) == 3 and sum(tr['uv']) == 2, tr
        tr_srv = sc.get('/api/traffic?start=%s&end=%s' % (today, today)).get_json()
        assert tr_srv['ok'] is True and sum(tr_srv['hits']) == 3 and sum(tr_srv['uv']) == 3, (tr_srv, srv_vis['allowed'])
        print('PASS Server & Client traffic curves aggregated accurately (client Hits=3, UV=2)')

        # Verify TLS auto self-signed control channel end-to-end
        cc.post('/api/connection', json={'action': 'disconnect'})
        ctrl_tls_port = free_port()
        rtls = sc.post('/api/settings', json={
            'control_port': ctrl_tls_port,
            'tls_enabled': True,
            'tls_cert_mode': 'auto',
        }).get_json()
        assert rtls['ok'] is True and rtls['restarted'] is True, rtls
        assert cc.post('/api/config', json={
            'server_host': '127.0.0.1',
            'server_port': ctrl_tls_port,
            'client_id': 'pc1',
            'token': tok,
            'tls_enabled': True,
            'tls_insecure_skip_verify': True,
        }).get_json()['ok'] is True
        r_conn_tls = cc.post('/api/connection', json={'action': 'connect'}).get_json()
        assert r_conn_tls['ok'] is True and r_conn_tls['status']['connected'] is True, r_conn_tls
        print('PASS TLS control channel auto self-signed end-to-end connection verified')

        # Clean shutdown of all test sockets & engines
        echo_srv.close()
        cli_app.engine.disconnect()
        srv_app.engine.stop()
        print('ALL E2E TESTS PASSED!')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    test_static_and_platform()
    test_e2e_relay_and_web_consoles()
