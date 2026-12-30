"""In-process XStream video decoding for cloud and DVRIP live sessions."""
from __future__ import annotations

import threading
import time

from .live_hevc import LiveXStreamHevcAssembler


class LiveVideoError(Exception):
    pass


def load_av():
    try:
        import av
    except (ImportError, OSError):
        raise LiveVideoError('Video requires PyAV. Install the packages in requirements.txt.') from None
    return av


class LiveVideoDecoder:
    """Keep parser state for one connection, including incomplete Annex B units."""

    def __init__(self, av, stop, on_frame, on_audio, stats=None):
        self.stats = stats
        self.av = av
        self.stop = stop
        self.on_frame = on_frame
        self.on_audio = on_audio
        self.assembler = LiveXStreamHevcAssembler(track_timestamps=True)
        self.decoder = None
        self._lock = threading.Lock()
        self.last_frame = time.monotonic()
        self.buffered = 0

    def feed(self, payload: bytes, key: str = '') -> bool:
        """Report video input even when the parser still needs the next packet."""
        # Cloud session setup can briefly have two socket readers. PyAV may
        # release the GIL inside parse/decode, so serialize the whole unit.
        with self._lock:
            return self._feed(payload, key)

    def _feed(self, payload: bytes, key: str) -> bool:
        if self.stop.is_set():
            return False
        if key:
            self.assembler.set_random_str(key)
        video, audio = self.assembler.push_media_payload(payload)
        if audio and self.on_audio is not None and (self.decoder is not None or video):
            self.on_audio(audio)
        if not video:
            return False
        self.buffered += len(video)
        if self.buffered > 16 * 1024 * 1024:
            raise LiveVideoError('No decodable video received.')
        codec = self.assembler.video_codec
        if self.decoder is None or self.decoder.name != codec:
            self.decoder = self.av.CodecContext.create(codec, 'r')
            self.decoder.thread_count = 1
        for packet in self.decoder.parse(video):
            if self.stop.is_set():
                return False
            try:
                started = time.perf_counter()
                frames = self.decoder.decode(packet)
            except self.av.error.InvalidDataError:
                continue  # The connection may start between keyframes.
            if self.stats is not None:
                self.stats.record(codec, packet.size, len(frames), started)
            for frame in frames:
                if self.stop.is_set():
                    return False
                self.on_frame(frame.to_image())
                self.last_frame = time.monotonic()
                self.buffered = 0
        return True
