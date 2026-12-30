"""Direct DVRIP control and media sockets for one user-selected camera."""
from __future__ import annotations

import json
import select
import socket
import struct
import threading
import time
from contextlib import contextmanager

from ..config.loader import MonitorConfig, local_endpoint
from . import legacy_api
from .ptz import PtzCommandQueue, build_opptz_payload

_HEADER = struct.Struct('<BBHIIHHI')
_MAX_FRAME = 8 * 1024 * 1024


class LocalError(Exception):
    """Only fixed, user-facing messages. Never include a URL or a camera reply."""


class LoginError(LocalError):
    pass


def _connect(config: MonitorConfig) -> socket.socket:
    address, port, _ = local_endpoint(config.local_ip, config.local_username, config.local_video,
                                      config.local_dvrip_port, config.local_rtsp_port)
    sock = socket.create_connection((address, port), timeout=2.5)
    sock.settimeout(0.25)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def _send(sock, session: int, sequence: int, command: int, data) -> None:
    if isinstance(data, bytes):
        payload = data
    else:
        payload = json.dumps(data, separators=(',', ':'), ensure_ascii=False).encode() + b'\n\0'
    sock.sendall(_HEADER.pack(255, 1, 0, session, sequence, 0, command, len(payload)) + payload)


def _receive_packet(sock, stop, deadline: float) -> tuple[int, bytes, bool]:
    def exact(size: int) -> bytes:
        result = bytearray()
        while len(result) < size:
            if stop.is_set() or time.monotonic() >= deadline:
                raise TimeoutError
            try:
                chunk = sock.recv(min(size - len(result), 65536))
            except socket.timeout:
                continue
            if not chunk:
                raise ConnectionError
            result.extend(chunk)
        return bytes(result)

    magic, _, _, _, _, flags, command, length = _HEADER.unpack(exact(_HEADER.size))
    if magic != 255 or length > _MAX_FRAME:
        raise LocalError('Invalid DVRIP frame from camera')
    return command, exact(length), flags >> 8 == 1


def _receive(sock, stop, deadline: float) -> tuple[int, bytes]:
    command, data, _ = _receive_packet(sock, stop, deadline)
    return command, data


def _reply(data: bytes) -> dict:
    try:
        body = json.loads(data.rstrip(b'\0\r\n '))
        if isinstance(body, dict):
            return body
    except (ValueError, RecursionError):
        pass
    raise LocalError('Unexpected response from the DVRIP service')


class LocalConnection:
    """One DVRIP login with a single reader for replies and recording data."""

    def __init__(self, config: MonitorConfig, stop: threading.Event):
        self.config = config
        self.stop = stop
        self.session = 0
        self.interval = 5.0
        self.sequence = 1

    @contextmanager
    def open(self):
        if self.stop.is_set():
            raise TimeoutError
        with _connect(self.config) as sock:
            if self.stop.is_set():
                raise TimeoutError
            self._login(sock)
            self.sock = sock
            yield self

    def _login(self, sock):
        _send(sock, 0, 0, 1000, {
            'EncryptType': 'MD5', 'LoginType': 'DVRIP-Web',
            'UserName': self.config.local_username,
            'PassWord': legacy_api._xm_md5_encrypt_value(self.config.local_password),
        })
        command, data = _receive(sock, self.stop, time.monotonic() + 3)
        if command != 1001:
            raise LocalError('Unexpected DVRIP login response')
        reply = _reply(data)
        if str(reply.get('Ret')) != '100':
            raise LoginError('DVRIP sign-in rejected. Check your camera username and password.')
        try:
            self.session = int(str(reply['SessionID']), 0)
            self.interval = max(1.0, min(10.0, float(reply.get('AliveInterval') or 20) / 2))
        except (ValueError, TypeError, KeyError):
            raise LocalError('Invalid DVRIP session response') from None
        if not 0 < self.session <= 0xffffffff:
            raise LocalError('Invalid DVRIP session ID')

    def send(self, command: int, payload: dict) -> None:
        data = {**payload, 'SessionID': f'0x{self.session:08X}'}
        _send(self.sock, self.session, self.sequence, command, data)
        self.sequence += 1

    def request(self, command: int, payload: dict, timeout: float) -> dict:
        if self.stop.is_set():
            raise TimeoutError
        self.send(command, payload)
        deadline = time.monotonic() + timeout
        while True:
            cmd, data = _receive(self.sock, self.stop, deadline)
            if cmd == command + 1:
                reply = _reply(data)
                if reply.get('Name') not in ('', None, payload['Name']):
                    raise LocalError('Unexpected DVRIP response name')
                return reply

    def recording(self, name: str, start: str, end: str, channel: int, limit: float):
        """Read a clip progressively. Claim, download and media share one socket."""
        self.recording_eof = False
        parameter = {'PlayMode': 'ByName' if name else 'ByTime', 'FileName': name,
                     'StreamType': 0, 'Value': 0, 'TransMode': 'TCP'}
        if not name or channel:
            parameter['Channel'] = channel

        def playback(action):
            return {'Name': 'OPPlayBack', 'OPPlayBack': {
                'Action': action, 'StartTime': start, 'EndTime': end, 'Parameter': parameter,
            }}

        claim = self.request(1424, playback('Claim'), 8)
        if str(claim.get('Ret')) not in {'0', '100'}:
            raise LocalError('DVRIP recording claim rejected. Check playback permissions.')
        if self.stop.is_set():
            return
        self.send(1420, playback('DownloadStart'))
        deadline = time.monotonic() + limit
        keepalive = time.monotonic() + self.interval
        idle = time.monotonic() + 12
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                if now >= keepalive:
                    self.send(1006, {'Name': 'KeepAlive'})
                    keepalive = now + self.interval
                cmd, data, last = _receive_packet(self.sock, self.stop, min(idle, deadline))
                if cmd in (1422, 1426):
                    if data:
                        yield data
                    if last or not data:
                        self.recording_eof = True
                        return
                    idle = time.monotonic() + 12
                elif cmd == 1423:
                    self.recording_eof = True
                    return
                elif cmd == 1421 and str(_reply(data).get('Ret')) not in {'0', '100'}:
                    raise LocalError('The camera rejected the recording download.')
        finally:
            try:
                self.send(1420, playback('DownloadStop'))
            except OSError:
                pass


class LocalSession(LocalConnection):
    """Live session with a background PTZ reader and a separate video socket."""

    def __init__(self, config: MonitorConfig, stop: threading.Event,
                 ptz: PtzCommandQueue, ready: threading.Event):
        super().__init__(config, stop)
        self.ptz = ptz
        self.ready = ready
        self.closed = threading.Event()
        self._send_lock = threading.Lock()

    def send(self, command: int, payload: dict) -> None:
        # Monitor Start, PTZ and keepalive share one socket and sequence.
        with self._send_lock:
            super().send(command, payload)

    @contextmanager
    def control(self):
        with self.open():
            thread = threading.Thread(target=self._commands, args=(self.sock,), daemon=True,
                                      name='xmplayer-local-ptz')
            thread.start()
            try:
                yield
            finally:
                self.closed.set()
                thread.join(timeout=1)
                self.ready.clear()

    def _commands(self, sock):
        # Serialize PTZ and keepalive without waiting for video or the UI.
        direction = ''
        deadline = time.monotonic() + self.interval
        last_reply = time.monotonic()

        def move(target: str, *, end=False):
            data = json.loads(build_opptz_payload(target, self.session, preset=-1 if end else 0,
                                                  pattern='Start'))
            self.send(1400, data)

        self.ready.set()
        try:
            while not self.stop.is_set() and not self.closed.is_set():
                target = self.ptz.held_direction()
                if target != direction:
                    if direction:
                        move(direction, end=True)
                        direction = ''
                    if target:
                        move(target)
                        direction = target
                now = time.monotonic()
                if now >= deadline:
                    if now - last_reply > self.interval * 3:
                        break
                    self.send(1006, {'Name': 'KeepAlive'})
                    deadline = now + self.interval
                if select.select([sock], [], [], 0.025)[0]:
                    cmd, data = _receive(sock, self.closed, time.monotonic() + 0.6)
                    if cmd in (1007, 1401):
                        if str(_reply(data).get('Ret')) != '100':
                            break
                        last_reply = time.monotonic()
        except (LocalError, OSError):
            pass
        finally:
            self.ready.clear()
            self.ptz.release()
            if direction:
                try:
                    move(direction, end=True)
                except OSError:
                    pass

    def video(self, quality: str):
        """Return the private media blocks, leaving the command connection free."""
        with _connect(self.config) as sock:
            if self.stop.is_set():
                return
            claim = legacy_api.build_plain_opmonitor_claim_payload(
                session_int=self.session, channel=0, stream_type='Main' if quality == 'hd' else 'Extra1',
                trans_mode='TCP', combine_mode='NONE')
            _send(sock, self.session, 24, 1413, claim)
            started = False
            deadline = time.monotonic() + 4
            while not self.stop.is_set():
                cmd, data = _receive(sock, self.stop, deadline)
                if cmd == 1414:
                    if str(_reply(data).get('Ret')) != '100':
                        raise LocalError('The camera rejected DVRIP video. Try RTSP.')
                    # Claim joins the media socket to the session. Some cameras
                    # wait for a separate Start on the logged-in control socket.
                    if not started and not self.stop.is_set():
                        start = _reply(claim)
                        start['OPMonitor'].pop('Action1', None)
                        start['OPMonitor']['Action'] = 'Start'
                        self.send(1410, start)
                        started = True
                        deadline = time.monotonic() + 4
                if cmd == 1412 and data:
                    started = True
                    deadline = time.monotonic() + 4
                    yield data
