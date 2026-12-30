"""
PortPier Client headless asyncio mapping client engine.
Completely decoupled from any GUI / OS-specific API (Windows / Linux / macOS).
100% v1 protocol compatible and aligned with PortFleet mapping client capabilities:
- Independent daily runtime log (logs/client-YYYY-MM-DD.log) & visitor log (logs/client-visitors-YYYY-MM-DD.log)
- Spoof-proof HTTP X-Real-Ip/XFF injection & HAProxy PROXY Protocol v2 injection
- Single-flight reconnect state machine (30s first connect, 10s retry, 15s backoff, 35s BUSY, stop on DENIED)
"""
import asyncio
import collections
import datetime
import json
import os
import threading

import common as cmn
import client_i18n as i18n


class MappingClientEngine:
    """Thread-safe asyncio mapping client controller (start/connect/disconnect/rules/snapshot)."""

    def __init__(self, data_dir: str, get_config_fn, get_rules_fn, save_rules_fn, lang_fn):
        self.data_dir = data_dir
        self.log_dir = os.path.join(data_dir, 'logs')
        self.runtime_logger = cmn.DailyRuntimeLogger(self.log_dir, 'client')
        self.visitor_logger = cmn.VisitorLogStore(self.log_dir, 'client-visitors')
        self._get_config = get_config_fn
        self._get_rules = get_rules_fn
        self._save_rules = save_rules_fn
        self._lang_fn = lang_fn

        self._lock = threading.RLock()
        self._loop = None
        self._loop_thread = None
        self._loop_ready = threading.Event()

        self.connected = False
        self.connecting = False
        self.reconnecting = False
        self.user_disconnected = True
        self._last_error = ''
        self._last_status = 'disconnected'  # disconnected / connecting / connected / reconnecting
        self._reader = None
        self._writer = None
        self._conn_seq = 0
        self._current_conn_id = 0
        self._server_conn_id = None
        self._peer = ''
        self._connected_at = ''
        self._last_rx_at = ''
        self._last_tx_at = ''
        self._last_reconnect_status = ''
        self._hb_ring = collections.deque(maxlen=16)
        self._stream_queues = {}
        self._stream_tasks = {}
        self._stream_visitor_meta = {}
        self._write_lock = None
        self._reconnect_task = None
        self._read_task = None
        self._heartbeat_task = None

    @property
    def lang(self) -> str:
        return self._lang_fn() or 'en'

    def _t(self, key: str, **kwargs) -> str:
        return i18n.t(self.lang, key, **kwargs)

    def _log_runtime(self, msg: str, level: str = 'info'):
        self.runtime_logger.write(msg, level)

    def _record_visitor(self, ip, port=0, public_port=0, target='', inject_mode='none', method='', host='', path=''):
        self.visitor_logger.append({
            'action': 'allow',
            'ip': ip or 'unknown',
            'port': int(port or 0),
            'public_port': int(public_port or 0),
            'client_id': str(self._get_config().get('client_id') or '').strip(),
            'target': target or '',
            'inject_mode': inject_mode or 'none',
            'method': method or '',
            'host': host or '',
            'path': path or '',
        })

    def _ensure_loop(self):
        with self._lock:
            if self._loop and self._loop_thread and self._loop_thread.is_alive():
                return
            self._loop_ready.clear()

            def _runner():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                self._write_lock = asyncio.Lock()
                with self._lock:
                    self._loop = loop
                self._loop_ready.set()
                loop.run_forever()

            self._loop_thread = threading.Thread(target=_runner, name='portpier-client-loop', daemon=True)
            self._loop_thread.start()
        self._loop_ready.wait(timeout=5.0)

    def start_background(self, auto_connect: bool = False):
        self._ensure_loop()
        if auto_connect:
            cfg = self._get_config()
            if str(cfg.get('server_host') or '').strip() and str(cfg.get('client_id') or '').strip():
                self.connect()

    def connect(self):
        self._ensure_loop()
        with self._lock:
            self.user_disconnected = False
            self._last_error = ''
        fut = asyncio.run_coroutine_threadsafe(self._async_connect_now(first_delay=0), self._loop)
        try:
            return fut.result(timeout=35.0)
        except Exception as e:
            return False, str(e)

    def reconnect_now(self):
        self._ensure_loop()
        with self._lock:
            self.user_disconnected = False
            self._last_error = ''
        fut = asyncio.run_coroutine_threadsafe(self._async_reconnect_now(), self._loop)
        try:
            return fut.result(timeout=35.0)
        except Exception as e:
            return False, str(e)

    def disconnect(self):
        if not self._loop:
            return True
        fut = asyncio.run_coroutine_threadsafe(self._async_disconnect(), self._loop)
        try:
            return fut.result(timeout=5.0)
        except Exception:
            return False

    def add_rule(self, rule: dict):
        rules = list(self._get_rules())
        rules.append(rule)
        self._save_rules(rules)
        self._log_runtime(self._t('msg_rule_added', port=rule['public_port'],
                                   host=rule['target_host'], target_port=rule['target_port']), 'info')
        if self._loop and self.connected:
            asyncio.run_coroutine_threadsafe(self._send_control(json.dumps({'action': 'add', 'rule': rule}).encode('utf-8')), self._loop)

    def remove_rule(self, public_port: int):
        public_port = int(public_port)
        rules = [r for r in self._get_rules() if int(r['public_port']) != public_port]
        self._save_rules(rules)
        self._log_runtime(self._t('msg_rule_removed', port=public_port), 'info')
        if self._loop and self.connected:
            asyncio.run_coroutine_threadsafe(self._send_control(json.dumps({'action': 'remove', 'public_port': public_port}).encode('utf-8')), self._loop)

    def _record_hb(self, ev: str, detail: str = ''):
        ts = datetime.datetime.now().strftime('%H:%M:%S')
        self._hb_ring.append('%s:%s%s' % (ts, ev, ('(%s)' % detail) if detail else ''))

    def _next_conn_id(self, writer):
        self._conn_seq += 1
        cid = self._conn_seq
        self._current_conn_id = cid
        self._server_conn_id = None
        peername = writer.get_extra_info('peername') if writer else None
        self._peer = ('%s:%s' % (peername[0], peername[1])) if peername else ''
        now_s = datetime.datetime.now().strftime('%H:%M:%S')
        self._connected_at = now_s
        self._last_rx_at = now_s
        self._last_tx_at = now_s
        self._hb_ring.clear()
        return cid

    def _inject_mode_for_port(self, relay_port: int) -> str:
        for r in self._get_rules():
            if int(r.get('public_port') or 0) == int(relay_port):
                m = str(r.get('inject_ip') or 'none').strip().lower()
                return m if m in ('none', 'http', 'proxy_v2') else 'none'
        return 'none'

    async def _cancel_conn_tasks(self):
        cur = asyncio.current_task()
        tasks = []
        if self._heartbeat_task and not self._heartbeat_task.done() and self._heartbeat_task is not cur:
            tasks.append(self._heartbeat_task)
        if self._read_task and not self._read_task.done() and self._read_task is not cur:
            tasks.append(self._read_task)
        self._heartbeat_task = None
        self._read_task = None
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for t in list(self._stream_tasks.values()):
            if t and not t.done() and t is not cur:
                t.cancel()
        self._stream_tasks.clear()
        self._stream_visitor_meta.clear()
        for w in list(self._stream_queues.values()):
            try:
                await w.put(None)
            except Exception:
                pass
        self._stream_queues.clear()

    async def _send_control(self, data: bytes, conn_id=None, writer=None) -> bool:
        if conn_id is not None and conn_id != self._current_conn_id:
            return False
        async with self._write_lock:
            if conn_id is not None and conn_id != self._current_conn_id:
                return False
            w = writer if writer is not None else self._writer
            if not w or w is not self._writer or w.is_closing():
                return False
            w.write(cmn.encode_packet(0, data))
            await w.drain()
            self._last_tx_at = datetime.datetime.now().strftime('%H:%M:%S')
            if data == b'':
                self._record_hb('tx:PING')
            return True

    async def _sync_rules(self, writer, conn_id):
        rules = self._get_rules()
        msg = {'action': 'sync', 'rules': rules, 'client_conn_id': conn_id, 'proto_ver': 2}
        await self._send_control(json.dumps(msg).encode('utf-8'), conn_id=conn_id, writer=writer)
        self._record_hb('tx:SYNC')
        self._log_runtime(self._t('msg_sync_done'), 'info')

    async def _async_connect_now(self, first_delay: int = 0):
        if first_delay > 0:
            await asyncio.sleep(first_delay)
        if self._reconnect_task and not self._reconnect_task.done() and self._reconnect_task is not asyncio.current_task():
            self._reconnect_task.cancel()
            self._reconnect_task = None
        return await self._try_connect_once(timeout=30.0)

    async def _async_reconnect_now(self):
        await self._cancel_conn_tasks()
        if self._writer:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
            self._reader = None
        self.connected = False
        self.reconnecting = False
        self.user_disconnected = False
        ok, msg = await self._try_connect_once(timeout=15.0)
        return ok, msg

    async def _try_connect_once(self, timeout: float = 30.0):
        cfg = self._get_config()
        host = str(cfg.get('server_host') or '').strip()
        port = int(cfg.get('server_port') or 8024)
        client_id = str(cfg.get('client_id') or '').strip()
        token = str(cfg.get('token') or '').strip()
        if not host or not client_id:
            msg = self._t('err_bad_params')
            self._last_error = msg
            return False, msg

        self.connecting = True
        self._last_status = 'connecting'
        self._log_runtime(self._t('msg_connecting', host=host, port=port), 'info')
        writer = None
        try:
            await self._cancel_conn_tasks()
            if self._writer:
                try:
                    self._writer.close()
                    await self._writer.wait_closed()
                except Exception:
                    pass
                self._writer = None
                self._reader = None

            ssl_ctx = None
            if cfg.get('tls_enabled'):
                ssl_ctx = cmn.build_client_ssl_context(
                    str(cfg.get('tls_ca_file') or '').strip(),
                    bool(cfg.get('tls_insecure_skip_verify', False)),
                )
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ssl_ctx), timeout=timeout)
            cmn.set_tcp_keepalive(writer.get_extra_info('socket'))

            # v1 compatible two-line handshake
            writer.write((client_id + '\n').encode('utf-8'))
            await writer.drain()
            writer.write((token + '\n').encode('utf-8'))
            await writer.drain()

            resp = (await reader.readline()).decode('utf-8', errors='replace').strip()
            if resp == 'DENIED':
                writer.close()
                self._last_reconnect_status = 'denied'
                msg = self._t('msg_auth_denied')
                self._last_error = msg
                self._log_runtime(msg, 'error')
                return False, msg
            if resp == 'BUSY':
                writer.close()
                self._last_reconnect_status = 'busy'
                msg = self._t('msg_auth_busy')
                self._last_error = msg
                self._log_runtime(msg, 'warning')
                return False, msg
            if resp != 'OK':
                writer.close()
                self._last_reconnect_status = 'error'
                msg = 'Unexpected response: ' + resp
                self._last_error = msg
                self._log_runtime(msg, 'error')
                return False, msg

            conn_id = self._next_conn_id(writer)
            self._reader = reader
            self._writer = writer
            self._last_reconnect_status = 'ok'
            self._last_error = ''
            self.connected = True
            self.connecting = False
            self.reconnecting = False
            self._last_status = 'connected'
            self._log_runtime(self._t('msg_auth_ok'), 'info')
            await self._sync_rules(writer, conn_id)
            self._heartbeat_task = asyncio.create_task(self._heartbeat(conn_id, writer))
            self._read_task = asyncio.create_task(self._read_loop(conn_id, reader))
            return True, 'ok'
        except Exception as e:
            self.connecting = False
            self.connected = False
            self._last_reconnect_status = 'error'
            msg = self._t('msg_connect_error', error=str(e))
            self._last_error = msg
            self._log_runtime(msg, 'error')
            if writer:
                try:
                    writer.close()
                except Exception:
                    pass
            self._writer = None
            self._reader = None
            return False, msg

    def _start_reconnect(self):
        if not self.reconnecting and not self.user_disconnected:
            self.reconnecting = True
            self._last_status = 'reconnecting'
            self._reconnect_task = asyncio.create_task(self._reconnect_loop())

    async def _reconnect_loop(self):
        try:
            while not self.user_disconnected and not self.connected:
                delay = 35 if self._last_reconnect_status == 'busy' else 15
                self._log_runtime(self._t('msg_reconnecting', delay=delay), 'warning')
                for _ in range(delay):
                    if self.user_disconnected:
                        return
                    await asyncio.sleep(1)
                if self.user_disconnected:
                    return
                ok, _ = await self._try_connect_once(timeout=10.0)
                if ok:
                    self._log_runtime(self._t('msg_reconnected'), 'info')
                    return
                if self._last_reconnect_status == 'denied':
                    break
        except asyncio.CancelledError:
            pass
        finally:
            self.reconnecting = False
            if self.user_disconnected:
                self._last_status = 'disconnected'
            elif not self.connected:
                self._last_status = 'disconnected'

    async def _async_disconnect(self):
        self.user_disconnected = True
        self.connected = False
        self.connecting = False
        self.reconnecting = False
        self._last_status = 'disconnected'
        if self._reconnect_task and not self._reconnect_task.done():
            self._reconnect_task.cancel()
            try:
                await self._reconnect_task
            except asyncio.CancelledError:
                pass
        self._reconnect_task = None
        await self._cancel_conn_tasks()
        if self._writer:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
            self._reader = None
        self._log_runtime(self._t('msg_user_disconnected'), 'info')
        return True

    async def _heartbeat(self, conn_id, writer):
        while self.connected and conn_id == self._current_conn_id and self._writer is writer and not writer.is_closing():
            await asyncio.sleep(15)
            if not self.connected or conn_id != self._current_conn_id or self._writer is not writer:
                break
            try:
                await self._send_control(b'', conn_id=conn_id, writer=writer)
            except Exception as e:
                self._record_hb('tx:ERR', type(e).__name__)
                self._log_runtime('Heartbeat failed: %s' % e, 'warning')
                self.connected = False
                if not self.user_disconnected:
                    self._start_reconnect()
                break

    async def _read_loop(self, conn_id, reader):
        buffer = b''
        try:
            while conn_id == self._current_conn_id:
                data = await reader.read(65536)
                if conn_id != self._current_conn_id:
                    break
                if not data:
                    self._record_hb('rx:FIN')
                    if self.connected:
                        self.connected = False
                        self._log_runtime('Server closed connection (FIN)', 'warning')
                        if not self.user_disconnected:
                            self._start_reconnect()
                    break
                self._last_rx_at = datetime.datetime.now().strftime('%H:%M:%S')
                buffer += data
                while True:
                    stream_id, packet_data, remaining = cmn.decode_packet(
                        buffer, cmn.get_max_packet_size(self._get_config())
                    )
                    if stream_id is None:
                        break
                    if stream_id == 0:
                        if packet_data:
                            try:
                                msg = json.loads(packet_data.decode('utf-8'))
                                act = msg.get('action')
                                if act == 'hello':
                                    self._server_conn_id = msg.get('conn_id')
                                    self._record_hb('rx:HELLO', str(self._server_conn_id))
                                elif act == 'pong':
                                    self._record_hb('rx:PONG')
                                elif act == 'stream_visitor' and msg.get('stream_id') is not None:
                                    sid_k = int(msg['stream_id'])
                                    self._stream_visitor_meta[sid_k] = {
                                        'ip': str(msg.get('ip') or '').strip(),
                                        'port': int(msg.get('port') or 0),
                                        'public_port': int(msg.get('public_port') or 0),
                                    }
                            except Exception:
                                pass
                        buffer = remaining
                        continue
                    q = self._stream_queues.get(stream_id)
                    if q is None:
                        q = asyncio.Queue(maxsize=cmn.STREAM_QUEUE_MAXSIZE)
                        self._stream_queues[stream_id] = q
                        self._stream_tasks[stream_id] = asyncio.create_task(self._handle_stream(stream_id, q, conn_id))
                    await q.put(packet_data if packet_data else None)
                    buffer = remaining
        except asyncio.CancelledError:
            pass
        except Exception as e:
            if conn_id == self._current_conn_id:
                if self.connected:
                    self.connected = False
                    self._log_runtime('Read error: %s' % e, 'warning')
                    if not self.user_disconnected:
                        self._start_reconnect()
        finally:
            if conn_id == self._current_conn_id:
                for t in list(self._stream_tasks.values()):
                    t.cancel()
                if self._writer and not self._writer.is_closing():
                    try:
                        self._writer.close()
                        await self._writer.wait_closed()
                    except Exception:
                        pass
                    self._writer = None
                    self._reader = None

    async def _handle_stream(self, stream_id, queue, conn_id):
        try:
            addr_data = await queue.get()
            if not addr_data:
                return
            addr_line = addr_data.decode('utf-8', errors='replace').strip()
            parts = addr_line.split('\t')
            target_host, target_port_s = parts[0].rsplit(':', 1)
            target_port = int(target_port_s)
            target_str = '%s:%d' % (target_host, target_port)

            if len(parts) >= 4:
                visitor_ip = cmn.normalize_ip(parts[1].strip())
                visitor_port = int(parts[2].strip() or 0)
                pub_port_meta = int(parts[3].strip() or 0)
            else:
                vis_meta = self._stream_visitor_meta.pop(stream_id, {})
                visitor_ip = cmn.normalize_ip(vis_meta.get('ip') or '')
                visitor_port = int(vis_meta.get('port') or 0)
                pub_port_meta = int(vis_meta.get('public_port') or 0)

            # Match mapping rule to determine inject_ip mode and relay_port
            relay_port = pub_port_meta
            inject_mode = 'none'
            for r in self._get_rules():
                if (relay_port and int(r.get('public_port') or 0) == relay_port) or (
                    not relay_port and str(r.get('target_host')) == target_host and int(r.get('target_port')) == target_port
                ):
                    relay_port = int(r.get('public_port') or relay_port)
                    m = str(r.get('inject_ip') or 'none').strip().lower()
                    inject_mode = m if m in ('none', 'http', 'proxy_v2') else 'none'
                    break

            local_reader, local_writer = await asyncio.open_connection(target_host, target_port)
            try:
                http_first_pending = (inject_mode == 'http' and bool(visitor_ip))
                http_parser = (
                    cmn.HttpRequestStreamParser(visitor_ip or 'unknown', trusted_proxies='', trusted=False)
                    if inject_mode == 'http' else None
                )
                none_parser = (
                    cmn.HttpRequestStreamParser(visitor_ip or 'unknown', trusted_proxies='', trusted=False)
                    if inject_mode == 'none' else None
                )
                none_first_chunk = True
                proxy_v2_recorded = False

                async def forward_to_local():
                    nonlocal http_first_pending, none_first_chunk, proxy_v2_recorded
                    try:
                        while True:
                            chunk = await queue.get()
                            if chunk is None:
                                break
                            if http_parser is not None:
                                entries = http_parser.feed(chunk)
                                if http_first_pending:
                                    http_first_pending = False
                                    chunk = cmn.inject_http_visitor_ip(chunk, visitor_ip)
                                local_writer.write(chunk)
                                await local_writer.drain()
                                for ent in entries:
                                    self._record_visitor(
                                        ip=ent.get('client_ip') or visitor_ip or 'unknown',
                                        port=visitor_port,
                                        public_port=relay_port,
                                        target=target_str,
                                        inject_mode='http',
                                        method=ent.get('method', ''),
                                        host=ent.get('host', ''),
                                        path=ent.get('path', ''),
                                    )
                            elif none_parser is not None:
                                entries = none_parser.feed(chunk)
                                local_writer.write(chunk)
                                await local_writer.drain()
                                if entries:
                                    for ent in entries:
                                        self._record_visitor(
                                            ip=ent.get('client_ip') or visitor_ip or 'unknown',
                                            port=visitor_port,
                                            public_port=relay_port,
                                            target=target_str,
                                            inject_mode='none',
                                            method=ent.get('method', ''),
                                            host=ent.get('host', ''),
                                            path=ent.get('path', ''),
                                        )
                                elif none_first_chunk and not (none_parser.enabled and none_parser._buf):
                                    self._record_visitor(
                                        ip=visitor_ip or 'unknown',
                                        port=visitor_port,
                                        public_port=relay_port,
                                        target=target_str,
                                        inject_mode='none',
                                    )
                                none_first_chunk = False
                            else:
                                # proxy_v2
                                if none_first_chunk:
                                    none_first_chunk = False
                                    prefix = b''
                                    if visitor_ip:
                                        try:
                                            sock = local_writer.get_extra_info('sockname')
                                            dst_ip = cmn.normalize_ip(sock[0]) if sock else '127.0.0.1'
                                            dst_port = int(sock[1]) if sock else target_port
                                            prefix = cmn.build_proxy_v2_header(visitor_ip, visitor_port, dst_ip, dst_port)
                                        except Exception:
                                            prefix = b''
                                    self._record_visitor(
                                        ip=visitor_ip or 'unknown',
                                        port=visitor_port,
                                        public_port=relay_port,
                                        target=target_str,
                                        inject_mode='proxy_v2',
                                    )
                                    proxy_v2_recorded = True
                                    local_writer.write(prefix + chunk)
                                    await local_writer.drain()
                                else:
                                    local_writer.write(chunk)
                                    await local_writer.drain()
                    except asyncio.CancelledError:
                        pass
                    except Exception as e:
                        self._log_runtime('Stream #%d local error: %s' % (stream_id, e), 'warning')
                    finally:
                        try:
                            local_writer.close()
                            await local_writer.wait_closed()
                        except Exception:
                            pass

                async def forward_to_server():
                    try:
                        while True:
                            data = await local_reader.read(65536)
                            if not data:
                                break
                            if conn_id != self._current_conn_id:
                                break
                            w = self._writer
                            if not w or w.is_closing():
                                break
                            async with self._write_lock:
                                if self._writer is w and not w.is_closing():
                                    w.write(cmn.encode_packet(stream_id, data))
                                    await w.drain()
                        if conn_id == self._current_conn_id:
                            w = self._writer
                            if w and not w.is_closing():
                                async with self._write_lock:
                                    if self._writer is w and not w.is_closing():
                                        w.write(cmn.encode_packet(stream_id, b''))
                                        await w.drain()
                    except asyncio.CancelledError:
                        pass
                    except Exception:
                        pass
                    finally:
                        await queue.put(None)

                await asyncio.gather(forward_to_local(), forward_to_server())
            finally:
                try:
                    local_writer.close()
                except Exception:
                    pass
        except asyncio.CancelledError:
            pass
        except Exception as e:
            self._log_runtime('Stream #%d error: %s' % (stream_id, e), 'warning')
        finally:
            self._stream_queues.pop(stream_id, None)
            self._stream_tasks.pop(stream_id, None)

    def snapshot(self) -> dict:
        cfg = self._get_config()
        host = str(cfg.get('server_host') or '').strip()
        port = int(cfg.get('server_port') or 8024)
        if self.connected:
            state = 'connected'
        elif self.connecting:
            state = 'connecting'
        elif self.reconnecting:
            state = 'reconnecting'
        else:
            state = 'disconnected'
        return {
            'state': state,
            'connected': bool(self.connected),
            'connecting': bool(self.connecting),
            'reconnecting': bool(self.reconnecting),
            'server_host': host,
            'server_port': port,
            'client_id': str(cfg.get('client_id') or ''),
            'active_streams': len(self._stream_queues),
            'server_conn_id': self._server_conn_id,
            'peer': self._peer,
            'connected_at': self._connected_at,
            'last_error': self._last_error,
            'hb_tail': ','.join(list(self._hb_ring)[-6:]),
        }
