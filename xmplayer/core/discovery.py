"""Short, unauthenticated XM discovery on the local IPv4 network."""
from __future__ import annotations

import json
import socket
import struct
import sys
import time
from dataclasses import dataclass
from ipaddress import IPv4Address


_PORT = 34569
_HEADER = struct.Struct('<BBHIIHHI')
_SEARCH = _HEADER.pack(255, 0, 0, 0, 0, 0, 1530, 0)


@dataclass(frozen=True, slots=True)
class Camera:
    address: str
    name: str
    dvrip_port: int
    rtsp_port: int | None


def _port(value) -> int | None:
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        text = str(value).strip()
        if text.isascii() and text.isdecimal() and len(text) <= 5 and 1 <= int(text) <= 65535:
            return int(text)
    return None


def _parse_camera(packet: bytes, sender: str) -> Camera | None:
    if len(packet) <= _HEADER.size:
        return None
    magic, _, _, _, _, _, command, size = _HEADER.unpack_from(packet)
    if magic != 255 or command != 1531 or not 0 < size <= len(packet) - _HEADER.size:
        return None
    # Never redirect a connection to an address supplied in a beacon's JSON.
    address = IPv4Address(sender)
    if not address.is_private or address.is_loopback or address.is_unspecified or address.is_reserved:
        return None
    try:
        raw = packet[_HEADER.size:_HEADER.size + size].rstrip(b'\0\r\n ')
        reply = json.loads(raw.decode('utf-8', errors='replace'))
    except (ValueError, RecursionError):
        return None
    if not isinstance(reply, dict) or reply.get('Ret') not in (None, 0, 100, '0', '100'):
        return None
    info = reply.get('NetWork.NetCommon')
    if not isinstance(info, dict) or not info:
        return None
    name = info.get('HostName')
    name = ''.join(c for c in name[:48] if c.isprintable()).strip() if isinstance(name, str) else ''
    return Camera(str(address), name or 'XM camera', _port(info.get('TCPPort')) or 34567,
                  _port(info.get('RTSPPort')) or _port(info.get('RtspPort')))


def _lan_addresses() -> list[str]:
    # On Windows, a VPN can take the wildcard broadcast away from Wi-Fi.
    # Bind the search port on each LAN address so replies reach that socket.
    if sys.platform != 'win32':
        return []
    try:
        addresses = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        return []
    result = []
    for address in dict.fromkeys(addresses):
        ip = IPv4Address(address)
        if ip.is_private and not (ip.is_loopback or ip.is_unspecified or ip.is_reserved):
            result.append(address)
    return result


class CameraSearch:
    """Poll nonblocking sockets from the UI without a worker or a login."""

    def __init__(self):
        self.cameras: dict[str, Camera] = {}
        self.sockets: list[socket.socket] = []
        for address in _lan_addresses():
            try:
                self._search(address)
            except OSError:
                continue  # An offline adapter should not disable the others.
        if not self.sockets:
            self._search('')
        self.deadline = time.monotonic() + 2.5

    def _search(self, address: str):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind((address, _PORT))
            sock.sendto(_SEARCH, ('255.255.255.255', _PORT))
        except OSError:
            sock.close()
            raise
        self.sockets.append(sock)

    def poll(self) -> bool:
        """Return True when the search is complete. Bound work per UI tick."""
        for sock in self.sockets.copy():
            for _ in range(16):
                try:
                    data, peer = sock.recvfrom(65535)
                except BlockingIOError:
                    break
                except OSError:
                    sock.close()
                    self.sockets.remove(sock)
                    if not self.sockets:
                        raise
                    break
                camera = _parse_camera(data, peer[0])
                if camera is not None:
                    self.cameras.setdefault(camera.address, camera)
                    if len(self.cameras) >= 128:
                        return True
        return time.monotonic() >= self.deadline or len(self.cameras) >= 128

    def close(self):
        for sock in self.sockets:
            sock.close()
        self.sockets.clear()
