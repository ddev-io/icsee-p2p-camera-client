"""Save message originals and camera recordings without resizing video."""
from __future__ import annotations

from array import array
from contextlib import ExitStack
from dataclasses import dataclass, replace
from io import BytesIO
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Callable

from ..config.loader import MonitorConfig
from ..core import service
from .live_hevc import LiveXStreamHevcAssembler
from .recording_mp4 import MP4Writer, buffered_mp4
from .recording_time import RecordingClock


class SaveError(RuntimeError):
    pass


def file_stem(value: str, default: str = 'camera') -> str:
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '-', value).strip(' .-')
    return name[:120] or default


def save_message_image(data: bytes, destination: Path, original_format: str) -> None:
    """Keep original bytes when possible; convert only if the user changes format."""
    from PIL import Image

    formats = {'.jpg': 'JPEG', '.jpeg': 'JPEG', '.png': 'PNG', '.webp': 'WEBP',
               '.gif': 'GIF', '.bmp': 'BMP'}
    target_format = formats.get(destination.suffix.lower())
    if target_format is None:
        raise SaveError('Choose a supported image extension: JPG, PNG, WebP, GIF or BMP.')
    with tempfile.TemporaryDirectory(prefix='.xmplayer-image-', dir=destination.parent) as folder:
        temporary = Path(folder) / destination.name
        if target_format == original_format.upper():
            temporary.write_bytes(data)
        else:
            with Image.open(BytesIO(data)) as image:
                if target_format == 'JPEG':
                    image = image.convert('RGB')
                    image.save(temporary, format=target_format, quality=95)
                else:
                    image.save(temporary, format=target_format)
        temporary.replace(destination)


@dataclass(frozen=True)
class SavedRecording:
    path: Path
    video_bytes: int
    has_audio: bool
    warning: str = ''


class _ExportTimeline:
    """Map coarse camera timestamps to MP4 time without changing archive coverage."""

    def __init__(self):
        self.previous: float | None = None
        self.elapsed = self.audio_origin = 0.0
        self.epoch = 0
        self.locked = False

    def video_pts(self, clock: RecordingClock, stream: LiveXStreamHevcAssembler) -> int:
        position = clock.advance(stream)
        step = 0.0 if self.previous is None else position - self.previous
        audio = stream.alaw_samples / 8000
        period = clock.audio_period
        reset = (self.previous is None or stream.millisecond_time or stream.audio_epoch != self.epoch
                 or step > max(0.5, 3 * clock.interval))
        self.epoch = stream.audio_epoch
        self.previous = position
        # FPS calibration alone cannot undo jumps caused by rounded FC/FE
        # keyframes. Follow cumulative samples, smoothing packet-boundary jitter.
        self.locked = False
        if not reset and period is not None:
            predicted = self.elapsed + period
            error = audio - self.audio_origin - predicted
            if abs(error) <= max(0.5, 3 * period):
                limit = period * 0.25
                self.elapsed = predicted + max(-limit, min(limit, error * 0.2))
                self.locked = True
        if not self.locked:
            self.elapsed += step
            if reset or period is not None:
                self.audio_origin = audio - self.elapsed
        return round(self.elapsed * 1_000_000)

    def last_interval(self, clock: RecordingClock, stream: LiveXStreamHevcAssembler) -> float:
        tail = stream.alaw_samples / 8000 - self.elapsed
        if self.locked and self.epoch == stream.audio_epoch and 0.001 <= tail <= max(0.5, 3 * clock.interval):
            return tail
        return clock.interval


def _verified_time_warning(duration: float, first: float, end_gap: float,
                           video_duration: float | None) -> str:
    """Only for a named file with both a matching size and a final packet."""
    # Directory timestamps have whole-second precision. Require independent
    # agreement from the MP4 track before tolerating a fractional shortfall.
    if (abs(first) < 1 and end_gap < 1 and video_duration is not None
            and abs(duration - video_duration) < 1):
        return ''
    details = ['File size verified.']
    if abs(first) >= 1:
        direction = 'late' if first > 0 else 'early'
        details.append(f'First timestamp is {abs(first):.2f} s {direction}.')
    if end_gap > 0:
        details.append(f'Video timestamps end {end_gap:.2f} s early.')
    if video_duration is not None:
        details.append(f'MP4 video {video_duration:.2f} s, listed {duration:g} s.')
    return ' '.join(details)


def save_recording(config: MonitorConfig, recording: service.RecordingItem, destination: Path,
                   *, stop_event: threading.Event,
                   progress: Callable[[float | None, str], None]) -> SavedRecording:
    """Prefer a complete file download. Never append a retry to a partial MP4."""
    if destination.suffix.lower() != '.mp4':
        raise SaveError('Choose an MP4 filename.')
    service._raise_if_cancelled(stop_event)
    try:
        import av
    except (ImportError, OSError):
        raise SaveError('Saving requires PyAV. Install the packages in requirements.txt.') from None
    try:
        return _save_attempt(config, recording, destination, stop_event, progress, download=True)
    except service.DownloadUnsupported:
        service._raise_if_cancelled(stop_event)
        progress(None, 'File download unavailable. Retrying by recording time...')
        return _save_attempt(config, replace(recording, file_name=''), destination,
                             stop_event, progress, download=False)


def _save_attempt(config: MonitorConfig, recording: service.RecordingItem, destination: Path,
                  stop_event: threading.Event, progress: Callable[[float | None, str], None],
                  *, download: bool) -> SavedRecording:
    by_name = download and bool(recording.file_name)
    start = service._parse_recording_time(recording.start_time)
    end = service._parse_recording_time(service._recording_end_time(recording))
    if start is None or end is None or end <= start:
        raise SaveError('The camera did not provide a valid recording time range.')
    duration = (end - start).total_seconds()
    assembler = LiveXStreamHevcAssembler(track_timestamps=True)
    clock = RecordingClock(start, 0, duration, config.playback_fps)
    timeline = _ExportTimeline()
    times = array('q')
    transport_stop = threading.Event()
    watchdog_stop = threading.Event()
    deadline = time.monotonic() + max(180.0, duration * 3 + 120)
    last_media_at = 0.0
    first_packet_at = 0.0
    covered_at = 0.0
    video_bytes = 0
    received_bytes = 0
    # FileLength counts KiB of the original XStream, including its headers.
    # The ByTime response can be a different size even for a complete clip.
    expected_bytes = max(int(recording.file_length or 0), 0) * 1024
    last_progress_at = 0.0
    callback_error: Exception | None = None
    timeout_reason = ''
    deadline_reached = False
    eof = False
    direct = None
    video_duration = None
    has_audio = False

    def watchdog() -> None:
        nonlocal timeout_reason, deadline_reached
        while not watchdog_stop.wait(0.2):
            now = time.monotonic()
            if stop_event.is_set():
                transport_stop.set()
                return
            if first_packet_at and not video_bytes and now - first_packet_at >= 15:
                transport_stop.set()
                return
            if not download and covered_at and now - covered_at >= 1:
                transport_stop.set()
                return
            if download and last_media_at and now - last_media_at >= 4 and (
                    covered_at or (by_name and expected_bytes and received_bytes + 1023 >= expected_bytes)):
                # Compatibility with devices that omit their final flag.
                transport_stop.set()
                return
            if now >= deadline:
                deadline_reached = True
                timeout_reason = 'The recording download exceeded its time limit. Try saving again.'
                transport_stop.set()
                return
            if last_media_at and now - last_media_at >= 20:
                timeout_reason = 'The camera stopped sending the recording before the end.'
                transport_stop.set()
                return

    with tempfile.TemporaryDirectory(prefix='.xmplayer-recording-', dir=destination.parent) as folder:
        folder_path = Path(folder)
        video_path = folder_path / 'video.bin'
        audio_path = folder_path / 'audio.alaw'
        output_path = folder_path / 'recording.mp4'
        with ExitStack() as stack:
            video_file = audio_file = None
            leading_audio = bytearray()

            def save_unit(video, sound, keyframe):
                nonlocal direct, video_file, audio_file, video_bytes, has_audio
                if not video:
                    if not video_bytes:
                        if len(leading_audio) < 8000:
                            leading_audio.extend(sound)
                    elif direct is not None:
                        direct.sound(sound)
                    else:
                        audio_file.write(sound)
                    has_audio |= bool(sound)
                    return
                pts = timeline.video_pts(clock, assembler)
                if not video_bytes:
                    if download and keyframe and (assembler.frame_rate or assembler.explicit_time):
                        try:
                            direct = MP4Writer.from_keyframe(output_path, assembler.video_codec, video)
                        except (ImportError, ValueError, RuntimeError, IndexError, OSError, TypeError, AttributeError):
                            # The same first frame is still available for the buffered path.
                            direct = None
                    if direct is not None:
                        stack.callback(direct.discard)
                        if leading_audio:
                            direct.sound(bytes(leading_audio))
                    else:
                        video_file = stack.enter_context(video_path.open('wb'))
                        audio_file = stack.enter_context(audio_path.open('wb'))
                        audio_file.write(leading_audio)
                    leading_audio.clear()
                if direct is not None:
                    if direct.codec != assembler.video_codec:
                        raise SaveError('Video codec changed during download.')
                    direct.picture(video, pts, keyframe)
                else:
                    video_file.write(video)
                    times.append(pts)
                video_bytes += len(video)

            def receive(payload: bytes, key: str) -> bool:
                nonlocal first_packet_at, last_media_at, covered_at, received_bytes, last_progress_at, callback_error
                if stop_event.is_set() or transport_stop.is_set():
                    return False
                try:
                    if not first_packet_at:
                        first_packet_at = time.monotonic()
                    received_bytes += len(payload)
                    if key:
                        assembler.set_random_str(key)
                    video, audio = assembler.push_media_payload(payload, on_unit=save_unit)
                    now = time.monotonic()
                    if video or audio:
                        last_media_at = now
                    media_time = clock.last_stamp
                    if received_bytes and (last_progress_at == 0 or now - last_progress_at >= 0.4):
                        received_mb = received_bytes / 1048576
                        if by_name and expected_bytes:
                            percent = min(99.0, received_bytes / expected_bytes * 100)
                            progress(percent, f'Downloading file: {percent:.0f}% ({received_mb:.1f} MB)')
                        elif media_time is not None:
                            percent = min(99.0, max(0.0, media_time / duration * 100))
                            progress(percent, f'Downloading: {percent:.0f}% ({received_mb:.1f} MB)')
                        elif expected_bytes:
                            percent = min(99.0, received_bytes / expected_bytes * 100)
                            progress(percent, f'Downloading: ~{percent:.0f}% '
                                              f'({received_mb:.1f} / {expected_bytes / 1048576:.1f} MB)')
                        else:
                            progress(None, f'Downloading: {received_mb:.1f} MB received')
                        last_progress_at = now
                    if (not covered_at and media_time is not None
                            and media_time + clock.interval + 0.001 >= duration):
                        covered_at = now
                    return bool(video)
                except Exception as exc:
                    callback_error = exc
                    transport_stop.set()
                    return False

            progress(None, 'Connecting to the camera...')
            watcher = threading.Thread(target=watchdog, daemon=True, name='xmplayer-save-watchdog')
            watcher.start()
            try:
                try:
                    artifacts = service.run_recording_playback_stream(
                        config, recording, stop_event=transport_stop, attempts=1, fast_start=False,
                        download=download,
                        capture_seconds=max(180.0, duration * 3 + 120), data_frame_callback=receive,
                        status_callback=lambda _state, detail: progress(None, detail)
                        if not received_bytes else None,
                    )
                    eof = artifacts.result.get('recording_eof', False)
                    probe = artifacts.result.get('tcp_encrypted_probe') or {}
                    if (probe.get('claim') or {}).get('recv_error'):
                        timeout_reason = 'The connection was interrupted while receiving the recording.'
                except service.MonitorCancelled:
                    if stop_event.is_set():
                        raise
                    # An internal stop can mean the end of the selected time
                    # range or an idle camera. Evaluate received media below.
            finally:
                watchdog_stop.set()
                watcher.join(timeout=1)
            if direct is not None and not stop_event.is_set() and callback_error is None and not deadline_reached:
                progress(99, 'Finishing MP4...')
                try:
                    video_duration = direct.finish(timeline.last_interval(clock, assembler))
                except (ValueError, RuntimeError, TypeError, OverflowError) as exc:
                    raise service.DownloadUnsupported('Could not finalize the streaming MP4.') from exc
        if stop_event.is_set():
            raise service.MonitorCancelled('Saving cancelled')
        if callback_error is not None:
            if direct is not None and isinstance(callback_error, (ValueError, RuntimeError, TypeError, OverflowError)):
                raise service.DownloadUnsupported('Stream requires buffered MP4 export.') from callback_error
            raise SaveError(f'Could not save the recording: {callback_error}') from callback_error
        if not video_bytes:
            if download and not deadline_reached:
                raise service.DownloadUnsupported('No usable video in file download.')
            raise SaveError('The camera did not send video for this recording.')
        if deadline_reached:
            raise SaveError(timeout_reason)
        absolute_timing = clock.first_stamp is not None and (
            clock.last_stamp != clock.first_stamp or assembler.frame_rate is not None)
        size_matches = by_name and expected_bytes > 0 and abs(received_bytes - expected_bytes) < 1024
        if by_name and expected_bytes and received_bytes + 1023 < expected_bytes:
            raise SaveError(f'Incomplete download: received {received_bytes:,} of about {expected_bytes:,} bytes.')
        if download and not eof and not size_matches and not (absolute_timing and covered_at):
            raise service.DownloadUnsupported('The camera did not confirm the end of the download.')
        if timeout_reason and not (eof or size_matches or (absolute_timing and covered_at)):
            raise SaveError(timeout_reason)
        warning = ''
        check_range = absolute_timing and (clock.first_stamp >= 1 or not covered_at)
        if check_range and not (eof and size_matches):
            raise SaveError(timeout_reason or 'The recording ended early. No complete MP4 was saved.')
        if not absolute_timing and not (eof and size_matches):
            warning = ('The camera recording timestamps were not recognized. The received video was saved, '
                       'but the full recording time range could not be verified. Check the saved clip.')
        if by_name and expected_bytes and received_bytes >= expected_bytes + 1024:
            warning = (warning + ' The camera sent more data than its listed file size.').strip()
        if direct is None:
            progress(99, 'Creating MP4...')
            has_audio = audio_path.stat().st_size > 0
            limit = duration - clock.first_stamp if absolute_timing and not by_name else None
            # The configured playback FPS is a last resort. Prefer stream timing
            # when neither the camera nor the audio provides frame intervals.
            if not (absolute_timing or clock.used_audio or assembler.frame_rate):
                times = array('q')
            try:
                detail, video_duration = buffered_mp4(
                    video_path, audio_path, output_path, assembler.video_codec,
                    times, timeline.last_interval(clock, assembler), assembler.frame_rate, limit,
                    lambda: service._raise_if_cancelled(stop_event))
            except service.MonitorCancelled:
                raise
            except (ValueError, RuntimeError, OSError, TypeError, IndexError, OverflowError) as exc:
                raise SaveError(f'Could not create MP4: {exc}') from exc
            warning = (warning + ' ' + detail).strip()
        if check_range:
            end_gap = 0.0 if covered_at else max(0.0, duration - clock.last_stamp - clock.interval)
            timing = _verified_time_warning(duration, clock.first_stamp, end_gap, video_duration)
            warning = (timing + ' ' + warning).strip()
        if not output_path.is_file() or not output_path.stat().st_size:
            raise SaveError('No MP4 data was written.')
        service._raise_if_cancelled(stop_event)
        output_path.replace(destination)
    return SavedRecording(destination, video_bytes, has_audio, warning)
