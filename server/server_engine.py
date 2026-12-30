"""
PortPier Server headless asyncio relay engine.
Completely decoupled from any GUI / OS-specific API (Windows / Linux / macOS).
100% protocol compatible with PortPier v1 clients and supports v2 real visitor IP propagation.
"""
import asyncio
import collections
import itertools
import json
import os
import socket
import threading
import time

import common as cmn
import server_i18n as i18n

CLIENT_HEARTBEAT_TIMEOUT = 45.0


def is_port_allowed(port: int, range_str: str) -> bool:
    if not range_str or not str(range_str).strip():
        return True
    for part in str(range_str).replace(' ', '').split(','):
        if not part:
            continue
        try:
            if '-' in part:
                a, b = part.split('-', 1)
                if int(a) <= int(port) <= int(b):
                    return True
            else:
                if int(port) == int(part):
                    return True
        except ValueError:
            continue
    return False


class ClientHandler:
    """Manages one authenticated relay client connection and its public port listeners."""

    def __init__(self, engine, reader, writer, client_id, conn_id, client_ip, client_port):
        self.engine = engine
        self.reader = reader
        self.writer = writer
        self.client_id = client_id
        self.conn_id = conn_id
        self.client_ip = client_ip
        self.client_port = client_port
        self.next_stream_id = 1
        self.stream_queues = {}
        self.rules = []
        self.servers = []
        self.connected = True
        self.heartbeat_timeout = CLIENT_HEARTBEAT_TIMEOUT
        now_str = time.strftime('%H:%M:%S')
        self.connected_at_str = now_str
        self.last_seen = time.monotonic()
        self.last_seen_str = now_str
        self.last_rx_type = 'REGISTER'
        self.pkt_count = 0
        self.hb_count = 0
        self.total_streams = 0
        self.active_streams = 0
        self.proto_ver = 1
        self.write_lock = asyncio.Lock()
        self.read_task = None
        self.config = self.engine.get_config()

    async def send_control(self, payload_bytes: bytes):
        async with self.write_lock:
            if self.writer and not self.writer.is_closing():
                self.writer.write(cmn.encode_packet(0, payload_bytes))
                await self.writer.drain()

    async def start(self, initial_buffer=b''):
        self.last_seen = time.monotonic()
        self.last_seen_str = time.strftime('%H:%M:%S')
        self.read_task = asyncio.create_task(self._read_loop(initial_buffer=initial_buffer))
        self.engine.log_runtime(
            i18n.t(self.engine.lang, 'msg_client_connected',
                   client_id=self.client_id, ip=self.client_ip, port=self.client_port),
            'info',
        )

    async def stop(self):
        self.connected = False
        if self.read_task and not self.read_task.done():
            self.read_task.cancel()
        for srv in list(self.servers):
            try:
                srv.close()
                for sock in (srv.sockets or []):
                    try:
                        sock.close()
                    except Exception:
                        pass
            except Exception:
                pass
        self.servers.clear()
        try:
            if self.writer and not self.writer.is_closing():
                self.writer.close()
        except Exception:
            pass

    async def add_rule(self, rule: dict):
        pub_port = int(rule['public_port'])
        # Replace existing rule on same public_port if present
        existing = next((r for r in self.rules if int(r['public_port']) == pub_port), None)
        if existing:
            await self.remove_rule(pub_port)
        clean_rule = {
            'public_port': pub_port,
            'target_host': str(rule.get('target_host') or '127.0.0.1').strip(),
            'target_port': int(rule.get('target_port') or 80),
            'bind': str(rule.get('bind') or '0.0.0.0').strip(),
            'proto': str(rule.get('proto') or 'tcp').strip().lower(),
            '_server': None,
        }
        self.rules.append(clean_rule)
        await self._start_rule_listener(clean_rule)

    async def remove_rule(self, pub_port: int):
        pub_port = int(pub_port)
        match = next((r for r in self.rules if int(r['public_port']) == pub_port), None)
        if not match:
            return
        self.rules.remove(match)
        srv = match.get('_server')
        if srv:
            try:
                srv.close()
                if srv in self.servers:
                    self.servers.remove(srv)
            except Exception:
                pass
        self.engine.log_runtime(
            i18n.t(self.engine.lang, 'msg_rule_removed', port=pub_port),
            'info',
        )

    async def _start_rule_listener(self, rule: dict):
        pub_port = int(rule['public_port'])
        bind = rule.get('bind', '0.0.0.0')
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind, pub_port))
            sock.listen(128)

            async def handle_new_conn(reader, writer):
                await self._handle_visitor_conn(reader, writer, rule)

            srv = await asyncio.start_server(handle_new_conn, sock=sock)
            self.servers.append(srv)
            rule['_server'] = srv
            self.engine.log_runtime(
                i18n.t(self.engine.lang, 'msg_rule_added',
                       port=pub_port, host=rule['target_host'], target_port=rule['target_port']),
                'info',
            )
        except Exception as e:
            self.engine.log_runtime(
                i18n.t(self.engine.lang, 'msg_listener_error', port=pub_port, error=str(e)),
                'error',
            )

    async def _handle_visitor_conn(self, reader, writer, rule: dict):
        cfg = self.engine.get_config()
        peer = writer.get_extra_info('peername')
        local_sock = writer.get_extra_info('sockname')
        local_ip = cmn.normalize_ip(local_sock[0]) if local_sock else ''
        peer_ip = cmn.normalize_ip(peer[0]) if peer else 'unknown'
        peer_port = int(peer[1]) if peer else 0
        pub_port = int(rule['public_port'])

        try:
            first_data = await asyncio.wait_for(reader.read(8192), timeout=15.0)
        except Exception:
            first_data = b''
        if not first_data:
            try:
                writer.close()
            except Exception:
                pass
            return

        trusted_proxies = cfg.get('trusted_proxies', '')
        proxy_status, visitor_ip, first_data = cmn.parse_proxy_protocol(
            first_data, peer_ip, cmn.is_trusted_proxy(peer_ip, trusted_proxies)
        )
        while proxy_status == 'need_more' and len(first_data) < 4096:
            try:
                chunk = await asyncio.wait_for(reader.read(8192), timeout=3.0)
            except Exception:
                break
            if not chunk:
                break
            first_data += chunk
            proxy_status, visitor_ip, first_data = cmn.parse_proxy_protocol(
                first_data, peer_ip, cmn.is_trusted_proxy(peer_ip, trusted_proxies)
            )
        if proxy_status == 'parsed' and not first_data:
            try:
                writer.close()
            except Exception:
                pass
            return
        if proxy_status != 'parsed':
            visitor_ip = cmn.resolve_visitor_ip(peer_ip, first_data, trusted_proxies)

        http_method, http_host, http_path = cmn.parse_http_request_info(first_data)
        target_str = '%s:%d' % (rule['target_host'], rule['target_port'])

        def _deny(reason_code: str, reason_detail: str, send_404: bool = False):
            self.engine.log_visitor({
                'action': 'deny',
                'ip': visitor_ip,
                'port': peer_port,
                'public_port': pub_port,
                'client_id': self.client_id,
                'target': target_str,
                'method': http_method,
                'host': http_host,
                'path': http_path,
                'reason': reason_code,
            })
            self.engine.log_runtime(
                i18n.t(self.engine.lang, 'msg_visitor_denied', ip=visitor_ip, port=pub_port, reason=reason_detail),
                'warning',
            )
            try:
                redir = str(cfg.get('visitor_redirect_url') or '').strip()
                if redir:
                    resp = (
                        'HTTP/1.1 302 Found\r\nLocation: %s\r\nConnection: close\r\n\r\n' % redir
                    ).encode('utf-8')
                elif send_404:
                    resp = b'HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nNot Found'
                else:
                    resp = (
                        b'HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n'
                        b'Connection: close\r\n\r\n<html><body><h1>403 Forbidden</h1></body></html>'
                    )
                writer.write(resp)
            except Exception:
                pass

        # 1) Global firewall check
        fw = cfg.get('firewall') if isinstance(cfg.get('firewall'), dict) else {}
        fw_mode = fw.get('mode', 'off')
        if not cmn.firewall_decision(visitor_ip, fw_mode, fw.get('blacklist', []), fw.get('whitelist', [])):
            _deny('firewall', 'firewall')
            try:
                await writer.drain()
                writer.close()
            except Exception:
                pass
            return

        # 2) Per-port reach mode check (intranet / lan / internet)
        reach_mode = self.engine.get_port_reach_mode(self.client_id, pub_port)
        if not cmn.source_allowed(visitor_ip, reach_mode, local_ip):
            _deny('reach_' + reach_mode, 'reach=' + reach_mode)
            try:
                await writer.drain()
                writer.close()
            except Exception:
                pass
            return

        # 3) Visitor IP whitelist / blacklist
        v_wl = cfg.get('visitor_ip_whitelist', '')
        v_bl = cfg.get('visitor_ip_blacklist', '')
        if not cmn.is_ip_allowed(visitor_ip, v_wl, v_bl):
            _deny('visitor_ip_policy', 'visitor_ip_policy')
            try:
                await writer.drain()
                writer.close()
            except Exception:
                pass
            return

        # Allocate dedicated stream_id and open tunnel
        self.next_stream_id += 1
        stream_id = self.next_stream_id
        conn_queue = asyncio.Queue(maxsize=cmn.STREAM_QUEUE_MAXSIZE)
        self.stream_queues[stream_id] = conn_queue
        self.total_streams += 1
        self.active_streams += 1

        try:
            async with self.write_lock:
                if not self.writer or self.writer.is_closing():
                    writer.close()
                    self.stream_queues.pop(stream_id, None)
                    self.active_streams = max(0, self.active_streams - 1)
                    return
                # v1 clients (proto_ver=1) receive pure target_host:target_port;
                # v2 clients (proto_ver>=2) receive atomic target_host:target_port\tvisitor_ip\tpeer_port\tpub_port
                if self.proto_ver >= 2 and visitor_ip:
                    addr_data = ('%s:%d\t%s\t%d\t%d' % (
                        rule['target_host'], rule['target_port'], visitor_ip, peer_port, pub_port
                    )).encode('utf-8')
                else:
                    addr_data = ('%s:%d' % (rule['target_host'], rule['target_port'])).encode('utf-8')
                self.writer.write(cmn.encode_packet(stream_id, addr_data))
                await self.writer.drain()

            # Record allowed visitor entry (and parse subsequent Keep-Alive HTTP requests cleanly)
            self.engine.log_visitor({
                'action': 'allow',
                'ip': visitor_ip,
                'port': peer_port,
                'public_port': pub_port,
                'client_id': self.client_id,
                'target': target_str,
                'method': http_method,
                'host': http_host,
                'path': http_path,
                'reason': '',
            })

            trusted = cmn.is_trusted_proxy(peer_ip, trusted_proxies)
            http_parser = cmn.HttpRequestStreamParser(visitor_ip, trusted_proxies, trusted=trusted)
            extra_reqs = http_parser.feed(first_data) if http_method else []

            async def forward_user_to_client():
                try:
                    async with self.write_lock:
                        if not self.writer or self.writer.is_closing():
                            return
                        self.writer.write(cmn.encode_packet(stream_id, first_data))
                        await self.writer.drain()
                    while True:
                        data = await reader.read(65536)
                        if not data:
                            break
                        if http_parser.enabled:
                            for ent in http_parser.feed(data):
                                self.engine.log_visitor({
                                    'action': 'allow',
                                    'ip': ent.get('client_ip') or visitor_ip,
                                    'port': peer_port,
                                    'public_port': pub_port,
                                    'client_id': self.client_id,
                                    'target': target_str,
                                    'method': ent.get('method', ''),
                                    'host': ent.get('host', ''),
                                    'path': ent.get('path', ''),
                                    'reason': '',
                                })
                        async with self.write_lock:
                            if not self.writer or self.writer.is_closing():
                                break
                            self.writer.write(cmn.encode_packet(stream_id, data))
                            await self.writer.drain()
                except Exception:
                    pass
                finally:
                    try:
                        async with self.write_lock:
                            if self.writer and not self.writer.is_closing():
                                self.writer.write(cmn.encode_packet(stream_id, b''))
                                await self.writer.drain()
                    except Exception:
                        pass
                    await conn_queue.put(None)
                    try:
                        writer.close()
                    except Exception:
                        pass

            async def forward_client_to_user():
                try:
                    while True:
                        data = await conn_queue.get()
                        if data is None:
                            break
                        writer.write(data)
                        await writer.drain()
                except Exception:
                    pass
                finally:
                    try:
                        if not writer.is_closing():
                            writer.close()
                    except Exception:
                        pass

            await asyncio.gather(forward_user_to_client(), forward_client_to_user())
        finally:
            self.stream_queues.pop(stream_id, None)
            self.active_streams = max(0, self.active_streams - 1)

    async def _read_loop(self, initial_buffer=b''):
        buffer = initial_buffer or b''
        try:
            while self.connected:
                try:
                    data = await asyncio.wait_for(self.reader.read(65536), timeout=self.heartbeat_timeout)
                except asyncio.TimeoutError:
                    self.engine.log_runtime(
                        i18n.t(self.engine.lang, 'msg_client_timeout',
                               client_id=self.client_id, conn_id=self.conn_id),
                        'warning',
                    )
                    break
                if not data:
                    self.engine.log_runtime(
                        i18n.t(self.engine.lang, 'msg_client_disconnected', client_id=self.client_id),
                        'info',
                    )
                    break
                self.last_seen = time.monotonic()
                self.last_seen_str = time.strftime('%H:%M:%S')
                self.pkt_count += 1
                buffer += data
                while True:
                    stream_id, packet_data, remaining = cmn.decode_packet(
                        buffer, cmn.get_max_packet_size(self.engine.get_config())
                    )
                    if stream_id is None:
                        break
                    buffer = remaining
                    if stream_id == 0:
                        if not packet_data:
                            self.hb_count += 1
                            self.last_rx_type = 'HEARTBEAT'
                            try:
                                await self.send_control(json.dumps({'action': 'pong'}).encode('utf-8'))
                            except Exception:
                                pass
                        else:
                            self.last_rx_type = 'CONTROL'
                            try:
                                msg = json.loads(packet_data.decode('utf-8'))
                                action = msg.get('action')
                                if action == 'add' and isinstance(msg.get('rule'), dict):
                                    rule = msg['rule']
                                    allowed_ports = self.engine.get_client_allowed_ports(self.client_id)
                                    if is_port_allowed(int(rule['public_port']), allowed_ports):
                                        await self.add_rule(rule)
                                        await self.send_control(json.dumps({
                                            'action': 'rule_added',
                                            'public_port': int(rule['public_port']),
                                        }).encode('utf-8'))
                                    else:
                                        self.engine.log_runtime(
                                            i18n.t(self.engine.lang, 'msg_rule_denied', port=rule['public_port']),
                                            'warning',
                                        )
                                elif action == 'remove' and msg.get('public_port') is not None:
                                    pub_port = int(msg['public_port'])
                                    await self.remove_rule(pub_port)
                                    await self.send_control(json.dumps({
                                        'action': 'rule_removed',
                                        'public_port': pub_port,
                                    }).encode('utf-8'))
                            except Exception:
                                pass
                        continue
                    self.last_rx_type = 'STREAM'
                    q = self.stream_queues.get(stream_id)
                    if q:
                        await q.put(packet_data if packet_data else None)
        except asyncio.CancelledError:
            pass
        except Exception as e:
            self.engine.log_runtime('Read loop error (%s): %s' % (self.client_id, e), 'error')
        finally:
            self.connected = False
            for q in list(self.stream_queues.values()):
                try:
                    await q.put(None)
                except Exception:
                    pass
            try:
                if self.writer and not self.writer.is_closing():
                    self.writer.close()
            except Exception:
                pass
            self.engine.unregister_client(self.client_id, self.conn_id)


class RelayServerEngine:
    """Thread-safe headless PortPier relay server controller (start/stop/kick/snapshot)."""

    def __init__(self, data_dir: str, get_config_fn, load_clients_fn, verify_secret_fn,
                 get_client_allowed_ports_fn, lang_fn):
        self.data_dir = data_dir
        self.log_dir = os.path.join(data_dir, 'logs')
        self.runtime_logger = cmn.DailyRuntimeLogger(self.log_dir, 'server')
        self.visitor_logger = cmn.VisitorLogStore(self.log_dir, 'visitors')
        self._get_config = get_config_fn
        self._load_clients = load_clients_fn
        self._verify_secret = verify_secret_fn
        self.get_client_allowed_ports = get_client_allowed_ports_fn
        self._lang_fn = lang_fn

        self._lock = threading.RLock()
        self._running = False
        self._control_port = 0
        self._bind_host = '0.0.0.0'
        self._error = ''
        self._loop = None
        self._thread = None
        self._stop_event = None
        self._control_server = None
        self._online_clients = {}  # client_id -> ClientHandler
        self._conn_id_seq = itertools.count(1)
        self._fail_log = {}  # ip -> [ts, ...]

    @property
    def lang(self) -> str:
        return self._lang_fn() or 'en'

    def get_config(self) -> dict:
        return self._get_config()

    def get_port_reach_mode(self, client_id: str, public_port: int) -> str:
        cfg = self.get_config()
        policies = cfg.get('port_policies') if isinstance(cfg.get('port_policies'), dict) else {}
        key = '%s:%d' % (client_id, int(public_port))
        pol = policies.get(key) if isinstance(policies.get(key), dict) else {}
        mode = str(pol.get('reach_mode') or cfg.get('default_port_reach_mode') or 'internet').strip().lower()
        return mode if mode in ('intranet', 'lan', 'internet') else 'internet'

    def log_runtime(self, message: str, level: str = 'info'):
        self.runtime_logger.write(message, level)

    def log_visitor(self, record: dict):
        self.visitor_logger.append(record)

    def unregister_client(self, client_id: str, conn_id: int):
        with self._lock:
            cur = self._online_clients.get(client_id)
            if cur is not None and cur.conn_id == conn_id:
                del self._online_clients[client_id]

    def is_running(self) -> bool:
        with self._lock:
            return bool(self._running and self._thread and self._thread.is_alive())

    def get_control_port(self) -> int:
        with self._lock:
            return int(self._control_port or self.get_config().get('control_port', 8024))

    def start(self, control_port: int = None, bind_host: str = '0.0.0.0') -> tuple:
        with self._lock:
            if self.is_running():
                return True, i18n.t(self.lang, 'msg_server_started', port=self._control_port)
            cfg = self.get_config()
            port = int(control_port if control_port is not None else cfg.get('control_port', 8024))
            if not (1 <= port <= 65535):
                return False, 'Invalid control port'
            ssl_ctx = None
            if cfg.get('tls_enabled'):
                certfile = str(cfg.get('tls_certfile') or '').strip()
                keyfile = str(cfg.get('tls_keyfile') or '').strip()
                if not certfile or not keyfile or not os.path.isfile(certfile) or not os.path.isfile(keyfile):
                    msg = i18n.t(self.lang, 'err_tls_cert_missing')
                    self._error = msg
                    return False, msg
                ssl_ctx = cmn.build_server_ssl_context(certfile, keyfile)

            ready_ev = threading.Event()
            start_err = []

            def _runner():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                with self._lock:
                    self._loop = loop
                try:
                    loop.run_until_complete(self._serve(loop, bind_host, port, ssl_ctx, ready_ev, start_err))
                except Exception as e:
                    start_err.append(str(e))
                    ready_ev.set()
                finally:
                    # Cancel any remaining tasks cleanly
                    pending = asyncio.all_tasks(loop)
                    for t in pending:
                        t.cancel()
                    if pending:
                        try:
                            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                        except Exception:
                            pass
                    loop.close()
                    with self._lock:
                        self._running = False
                        self._loop = None
                        self._stop_event = None
                        self._control_server = None
                        self._online_clients.clear()

            self._bind_host = bind_host
            self._control_port = port
            self._error = ''
            self._thread = threading.Thread(target=_runner, name='portpier-relay-server', daemon=True)
            self._thread.start()

        ready_ev.wait(timeout=10.0)
        if start_err:
            with self._lock:
                self._error = start_err[0]
                self._running = False
            return False, start_err[0]
        return True, i18n.t(self.lang, 'msg_server_started', port=port)

    def stop(self) -> tuple:
        with self._lock:
            if not self._running and not self._thread:
                return True, i18n.t(self.lang, 'msg_server_stopped')
            loop = self._loop
            ev = self._stop_event
            th = self._thread
        if loop and ev:
            try:
                loop.call_soon_threadsafe(ev.set)
            except Exception:
                pass
        if th and th.is_alive():
            th.join(timeout=5.0)
        with self._lock:
            self._running = False
            self._thread = None
            self._online_clients.clear()
        self.log_runtime(i18n.t(self.lang, 'msg_server_stopped'), 'info')
        return True, i18n.t(self.lang, 'msg_server_stopped')

    def kick_client(self, client_id: str) -> bool:
        with self._lock:
            h = self._online_clients.get(client_id)
            loop = self._loop
        if not h or not loop:
            return False
        async def _do_kick():
            h.engine.log_runtime(i18n.t(self.lang, 'msg_client_kicked', client_id=client_id), 'warning')
            await h.stop()
            self.unregister_client(client_id, h.conn_id)
        try:
            asyncio.run_coroutine_threadsafe(_do_kick(), loop).result(timeout=5.0)
            return True
        except Exception:
            return False

    def _client_fail_limited(self, ip: str) -> bool:
        now = time.time()
        arr = [t for t in self._fail_log.get(ip, []) if now - t < 300]
        self._fail_log[ip] = arr
        return len(arr) >= 5

    def _record_client_fail(self, ip: str):
        now = time.time()
        arr = [t for t in self._fail_log.get(ip, []) if now - t < 300]
        arr.append(now)
        self._fail_log[ip] = arr

    async def _serve(self, loop, bind_host, port, ssl_ctx, ready_ev, start_err):
        stop_ev = asyncio.Event()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind_host, port))
            sock.listen(128)
            kwargs = {'ssl': ssl_ctx} if ssl_ctx else {}
            ctrl_srv = await asyncio.start_server(self._handle_control_conn, sock=sock, **kwargs)
        except Exception as e:
            start_err.append(str(e))
            ready_ev.set()
            return

        with self._lock:
            self._control_server = ctrl_srv
            self._stop_event = stop_ev
            self._running = True
        self.log_runtime(i18n.t(self.lang, 'msg_server_started', port=port), 'info')
        ready_ev.set()

        try:
            await stop_ev.wait()
        finally:
            # Stop all active clients & listeners
            with self._lock:
                handlers = list(self._online_clients.values())
                self._online_clients.clear()
            for h in handlers:
                await h.stop()
            ctrl_srv.close()
            try:
                for s in (ctrl_srv.sockets or []):
                    s.close()
            except Exception:
                pass
            try:
                await asyncio.wait_for(ctrl_srv.wait_closed(), timeout=2.0)
            except Exception:
                pass

    async def _handle_control_conn(self, reader, writer):
        client_id = None
        handler = None
        try:
            peer = writer.get_extra_info('peername')
            local_sock = writer.get_extra_info('sockname')
            local_ip = cmn.normalize_ip(local_sock[0]) if local_sock else ''
            client_ip = cmn.normalize_ip(peer[0]) if peer else 'unknown'
            client_port = int(peer[1]) if peer else 0

            raw1 = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not raw1:
                writer.close()
                return
            client_id = raw1.decode('utf-8', errors='replace').strip()
            if not client_id:
                writer.close()
                return
            raw2 = await asyncio.wait_for(reader.readline(), timeout=15.0)
            token = raw2.decode('utf-8', errors='replace').strip() if raw2 else ''

            cfg = self.get_config()
            # 1) Global firewall
            fw = cfg.get('firewall') if isinstance(cfg.get('firewall'), dict) else {}
            if not cmn.firewall_decision(client_ip, fw.get('mode', 'off'), fw.get('blacklist', []), fw.get('whitelist', [])):
                writer.write(b'DENIED\n')
                await writer.drain()
                writer.close()
                self.log_runtime(i18n.t(self.lang, 'msg_client_ip_denied', client_id=client_id, ip=client_ip), 'warning')
                return

            # 2) Control port reach mode (intranet / lan / internet)
            ctrl_reach = str(cfg.get('control_reach_mode') or 'internet').strip().lower()
            if not cmn.source_allowed(client_ip, ctrl_reach, local_ip):
                writer.write(b'DENIED\n')
                await writer.drain()
                writer.close()
                self.log_runtime(
                    i18n.t(self.lang, 'msg_client_reach_denied', mode=ctrl_reach, client_id=client_id, ip=client_ip),
                    'warning',
                )
                return

            # 3) Client IP whitelist / blacklist
            if not cmn.is_ip_allowed(client_ip, cfg.get('client_ip_whitelist', ''), cfg.get('client_ip_blacklist', '')):
                writer.write(b'DENIED\n')
                await writer.drain()
                writer.close()
                self.log_runtime(i18n.t(self.lang, 'msg_client_ip_denied', client_id=client_id, ip=client_ip), 'warning')
                return

            # 4) Control port brute-force guard
            if self._client_fail_limited(client_ip):
                writer.write(b'DENIED\n')
                await writer.drain()
                writer.close()
                self.log_runtime(i18n.t(self.lang, 'msg_client_brute_force', ip=client_ip), 'warning')
                return

            # 5) Verify client credentials (supports v1 allowed_clients.json format + enabled flag)
            clients = self._load_clients()
            cinfo = clients.get(client_id)
            if not isinstance(cinfo, dict) or cinfo.get('enabled') is False:
                self._record_client_fail(client_ip)
                writer.write(b'DENIED\n')
                await writer.drain()
                writer.close()
                self.log_runtime(i18n.t(self.lang, 'msg_unknown_client', client_id=client_id, ip=client_ip), 'warning')
                return
            if not self._verify_secret(token, cinfo.get('salt', ''), cinfo.get('token_hash', '')):
                self._record_client_fail(client_ip)
                writer.write(b'DENIED\n')
                await writer.drain()
                writer.close()
                self.log_runtime(i18n.t(self.lang, 'msg_token_error', client_id=client_id, ip=client_ip), 'warning')
                return

            # 6) Exclusive active session check -> BUSY (v1 compatible!)
            with self._lock:
                old_h = self._online_clients.get(client_id)
            if old_h is not None and old_h.connected:
                writer.write(b'BUSY\n')
                await writer.drain()
                writer.close()
                self.log_runtime(
                    i18n.t(self.lang, 'msg_client_busy', client_id=client_id, conn_id=old_h.conn_id),
                    'warning',
                )
                return

            writer.write(b'OK\n')
            await writer.drain()
            cmn.set_tcp_keepalive(writer.get_extra_info('socket'))

            conn_id = next(self._conn_id_seq)
            handler = ClientHandler(self, reader, writer, client_id, conn_id, client_ip, client_port)
            with self._lock:
                self._online_clients[client_id] = handler

            initial_buffer = b''
            try:
                data = await asyncio.wait_for(reader.read(65536), timeout=handler.heartbeat_timeout)
            except asyncio.TimeoutError:
                self.log_runtime(i18n.t(self.lang, 'msg_client_timeout', client_id=client_id, conn_id=conn_id), 'warning')
                return
            if data:
                handler.pkt_count += 1
                handler.last_seen = time.monotonic()
                handler.last_seen_str = time.strftime('%H:%M:%S')
                initial_buffer = data
                while initial_buffer:
                    stream_id, packet_data, remaining = cmn.decode_packet(
                        initial_buffer, cmn.get_max_packet_size(cfg)
                    )
                    if stream_id is None:
                        break
                    initial_buffer = remaining
                    if stream_id == 0 and packet_data:
                        try:
                            msg = json.loads(packet_data.decode('utf-8'))
                            if msg.get('action') == 'sync':
                                handler.last_rx_type = 'SYNC'
                                try:
                                    handler.proto_ver = max(1, int(msg.get('proto_ver') or 1))
                                except (TypeError, ValueError):
                                    handler.proto_ver = 1
                                rules = msg.get('rules') or []
                                allowed_ports = self.get_client_allowed_ports(client_id)
                                for rule in rules:
                                    try:
                                        pport = int(rule.get('public_port'))
                                    except (TypeError, ValueError):
                                        continue
                                    if is_port_allowed(pport, allowed_ports):
                                        await handler.add_rule(rule)
                                    else:
                                        self.log_runtime(i18n.t(self.lang, 'msg_rule_denied', port=pport), 'warning')
                        except Exception as e:
                            self.log_runtime('Parse sync error: %s' % e, 'error')

            await handler.start(initial_buffer=initial_buffer)
            try:
                await handler.send_control(json.dumps({'action': 'hello', 'conn_id': conn_id}).encode('utf-8'))
            except Exception:
                pass
            if handler.read_task:
                await handler.read_task
        except asyncio.TimeoutError:
            pass
        except Exception as e:
            self.log_runtime('Control connection error: %s' % e, 'error')
        finally:
            if client_id and handler is not None:
                with self._lock:
                    cur = self._online_clients.get(client_id)
                    if cur is handler and cur.conn_id == handler.conn_id:
                        del self._online_clients[client_id]
            if handler is not None:
                await handler.stop()

    def snapshot(self) -> dict:
        with self._lock:
            running = bool(self._running and self._thread and self._thread.is_alive())
            ctrl_port = int(self._control_port or self.get_config().get('control_port', 8024))
            err = self._error
            clients_list = []
            active_ports = []
            total_streams = 0
            for cid, h in list(self._online_clients.items()):
                total_streams += h.total_streams
                rules_pub = [
                    {
                        'public_port': int(r['public_port']),
                        'target_host': r['target_host'],
                        'target_port': int(r['target_port']),
                        'proto': r.get('proto', 'tcp'),
                    }
                    for r in h.rules
                ]
                clients_list.append({
                    'client_id': cid,
                    'conn_id': h.conn_id,
                    'ip': h.client_ip,
                    'port': h.client_port,
                    'connected_at': h.connected_at_str,
                    'last_seen': h.last_seen_str,
                    'active_streams': h.active_streams,
                    'total_streams': h.total_streams,
                    'rules': rules_pub,
                })
                for r in rules_pub:
                    active_ports.append({
                        'client_id': cid,
                        'public_port': r['public_port'],
                        'target': '%s:%d' % (r['target_host'], r['target_port']),
                        'proto': r['proto'],
                        'reach_mode': self.get_port_reach_mode(cid, r['public_port']),
                        'active_streams': h.active_streams,
                    })
        return {
            'running': running,
            'error': err,
            'control_port': ctrl_port,
            'online_count': len(clients_list),
            'online_clients': clients_list,
            'active_ports': active_ports,
            'total_streams': total_streams,
        }
