"""In-process LAN playback. Camera URLs never enter a command line or UI error."""
from __future__ import annotations

from contextlib import ExitStack, closing
import time
from urllib.parse import quote

from ..config.loader import local_endpoint
from ..core.local_ip import LocalError, LocalSession, LoginError
from .live_video import LiveVideoDecoder, LiveVideoError, load_av


def _rtsp(av, config, quality, stop, on_frame, on_audio, stats):
    host, _, port = local_endpoint(config.local_ip, config.local_username, config.local_video,
                                   config.local_dvrip_port, config.local_rtsp_port)
    if ':' in host:
        host = f'[{host}]'
    user = quote(config.local_username, safe='')
    password = quote(config.local_password, safe='')
    stream = 0 if quality == 'hd' else 1
    url = f'rtsp://{host}:{port}/user={user}&password={password}&channel=1&stream={stream}.sdp'
    options = {'rtsp_transport': 'tcp', 'analyzeduration': '500000', 'probesize': '262144',
               'protocol_whitelist': 'tcp,rtsp', 'allowed_media_types': 'video+audio'}
    with av.open(url, format='rtsp', options=options, timeout=(5.0, 4.0)) as container:
        if not container.streams.video:
            raise LocalError('RTSP returned no video stream')
        video = container.streams.video[0]
        video.codec_context.thread_count = 1
        last_frame = time.monotonic()
        for packet in container.demux():
            if stop.is_set():
                return
            if time.monotonic() - last_frame > 6:
                raise LocalError('RTSP video timed out')
            if packet.stream.index == video.index:
                try:
                    started = time.perf_counter()
                    frames = packet.decode()
                except av.error.InvalidDataError:
                    continue  # Wait for the next keyframe.
                if stats is not None:
                    stats.record(video.codec_context.name, packet.size, len(frames), started)
                for frame in frames:
                    if stop.is_set():
                        return
                    on_frame(frame.to_image())
                    last_frame = time.monotonic()
            elif packet.stream.type == 'audio' and on_audio is not None:
                codec = packet.stream.codec_context
                if codec.name == 'pcm_alaw' and codec.sample_rate == 8000:
                    on_audio(bytes(packet))
        if not stop.is_set():
            raise LocalError('RTSP stream ended. Reconnect to resume.')


def _dvrip(av, session, quality, on_frame, on_audio, stats):
    decoder = LiveVideoDecoder(av, session.stop, on_frame, on_audio, stats)
    with closing(session.video(quality)) as blocks:
        for data in blocks:
            if session.stop.is_set():
                return
            if time.monotonic() - decoder.last_frame > 5:
                raise LocalError('No decodable DVRIP video received')
            decoder.feed(data)


def play_local(config, quality, stop, ptz, ready, status, on_frame, on_audio, stats=None):
    av = load_av()
    # libavformat errors can include the entire RTSP path, including the password.
    av.logging.set_level(av.logging.PANIC)
    mode = config.local_video
    session = LocalSession(config, stop, ptz, ready)
    received = False

    def display(image):
        nonlocal received
        received = True
        on_frame(image, source)

    with ExitStack() as stack:
        if stop.is_set():
            return
        status('Connecting', 'Connecting to the camera over DVRIP')
        try:
            stack.enter_context(session.control())
        except LoginError:
            if mode != 'rtsp':
                raise
            session = None
        except (OSError, LocalError):
            if mode == 'dvrip':
                raise LocalError('Cannot connect to DVRIP. Check the camera address and port.') from None
            session = None
        if stop.is_set():
            return
        if session is not None and mode != 'rtsp':
            source = 'DVRIP'
            status('Buffering', 'Waiting for DVRIP video')
            try:
                _dvrip(av, session, quality, display, on_audio, stats)
                return
            except (LocalError, LiveVideoError, OSError, ValueError, av.error.FFmpegError):
                if received:
                    raise LocalError('DVRIP video interrupted. Reconnect to resume.') from None
                if mode == 'dvrip':
                    raise LocalError('No DVRIP video. Try RTSP or a different quality.') from None
        if stop.is_set():
            return
        source = 'RTSP'
        status('Buffering', 'Opening RTSP video' if session else 'Opening RTSP without PTZ')
        try:
            _rtsp(av, config, quality, stop, display, on_audio, stats)
        except LocalError:
            raise
        except Exception:
            raise LocalError('Cannot play RTSP. Check the camera credentials, RTSP port and stream quality.') from None
