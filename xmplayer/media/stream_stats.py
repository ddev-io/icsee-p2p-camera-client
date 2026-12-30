"""Short rolling measurements of compressed video and decoder output."""
from __future__ import annotations

from collections import deque
import threading
import time


class StreamStats:
    def __init__(self):
        self._lock = threading.Lock()
        self._samples = deque()
        self._start = None
        self._codec = ''

    def record(self, codec, size, frames, started):
        now = time.perf_counter()
        with self._lock:
            if codec != self._codec:
                self._samples.clear()
                self._start = started
                self._codec = codec
            self._samples.append((now, size, frames, now - started))
            self._trim(now)

    def _trim(self, now):
        while self._samples and now - self._samples[0][0] > 2:
            self._samples.popleft()

    def text(self, image, paused):
        with self._lock:
            now = time.perf_counter()
            self._trim(now)
            samples = tuple(self._samples)
            seconds = min(2, now - self._start) if self._start is not None else 0
            codec = self._codec
        lines = [f'{image.width} × {image.height}   {codec.upper()}']
        if paused:
            lines.append('Paused')
        elif seconds >= 0.4:
            count = sum(row[2] for row in samples)
            kbps = sum(row[1] for row in samples) * 8 / seconds / 1000
            lines.append(f'{count / seconds:.1f} fps   {kbps:,.0f} kb/s')
            if count:
                ms = sum(row[3] for row in samples) * 1000 / count
                lines.append(f'Decode   {ms:.1f} ms/frame')
        return '\n'.join(lines)
