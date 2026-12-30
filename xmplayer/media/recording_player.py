"""Paced, seekable playback of compressed XStream recordings from any transport."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import timedelta
import re
import threading
import time

from ..core import service
from ..core.timeline import RecordingRange
from .audio_player import G711AudioPlayer
from .live_hevc import LiveXStreamHevcAssembler
from .recording_time import RecordingClock


# A time-positioned stream can begin in the middle of an XStream unit.
_KEY_HEADER = re.compile(rb'\x00\x00\x01[\xfc\xec\xee\xfe]')
_CLOUD_END_MARGIN = 5.0
_CLOUD_VIDEO_IDLE = 4.0


class _RetryByTime(Exception):
    """The local camera ignored StartTime when selecting a file by name."""


@dataclass(slots=True)
class _FileRead:
    end: float
    stop: threading.Event = field(default_factory=threading.Event)
    complete: bool = False
    last_video_at: float | None = None


@dataclass(slots=True)
class _Picture:
    seconds: float
    interval: float
    keyframe: bool
    codec: str
    video: bytes
    audio: bytes
    new_file: bool
    preroll: bool

    @property
    def size(self):
        return len(self.video) + len(self.audio)


PLAYBACK_SPEEDS = (0.5, 1, 2, 4, 8)


class RecordingPlayer:
    """One reader fills the compressed buffer. Only the presenter owns the decoder and audio."""

    def __init__(self, config, recording, stop, offset=0, paused=False, *, speed=1, stats=None):
        self.speed = speed
        self.stats = stats
        self.config = config
        self.recording = recording
        self.stop = stop
        self._file = _FileRead(0)
        self._cloud = config.connection_mode in ('account', 'cloud_id')
        self.offset = offset
        self.paused = paused
        self.position = float(offset)
        self.finished = False
        self._changed = threading.Condition()
        self._pictures: list[_Picture] = []
        self._bytes = 0
        self._cursor = 0
        self._revision = 0
        self._target = offset
        self._latest = None
        self._landing = True
        self._eof = False
        self._error = None
        self._audio = None

    def take_frame(self):
        with self._changed:
            image, self._latest = self._latest, None
            return image

    def set_speed(self, speed):
        if speed not in PLAYBACK_SPEEDS:
            raise ValueError('Unsupported playback speed')
        with self._changed:
            self.speed = speed
            self._changed.notify_all()

    def buffered(self):
        with self._changed:
            if not self._pictures:
                return self.offset, self.offset
            last = self._pictures[-1]
            return self._pictures[0].seconds, last.seconds + last.interval

    def toggle_pause(self):
        with self._changed:
            self.paused = not self.paused
            if not self.paused and self._file.last_video_at is not None:
                self._file.last_video_at = time.monotonic()
            self._changed.notify_all()

    def seek(self, seconds: int) -> bool:
        """Return False if a new camera time range is needed."""
        with self._changed:
            if self.finished or not self._pictures or seconds > self._pictures[-1].seconds:
                return False
            for index in range(len(self._pictures) - 1, -1, -1):
                picture = self._pictures[index]
                if picture.keyframe and picture.seconds <= seconds:
                    self._revision += 1
                    self._cursor = index
                    self._target = seconds
                    self._landing = True
                    self.position = seconds
                    self._latest = None
                    if self._file.last_video_at is not None:
                        self._file.last_video_at = time.monotonic()
                    self._changed.notify_all()
                    return True
            return False

    def _append(self, picture):
        with self._changed:
            # Drop only complete, already played GOPs. If paused, apply
            # backpressure instead of losing the resume position.
            while self._bytes + picture.size > 64 * 1024 * 1024 or len(self._pictures) >= 30000:
                if self.stop.is_set():
                    raise service.MonitorCancelled()
                boundary = next((i for i in range(1, min(self._cursor + 1, len(self._pictures)))
                                 if self._pictures[i].keyframe), None)
                if boundary is not None:
                    self._bytes -= sum(p.size for p in self._pictures[:boundary])
                    del self._pictures[:boundary]
                    self._cursor -= boundary
                    continue
                if self._cursor >= len(self._pictures):
                    # An unusually long GOP can still be played sequentially.
                    self._pictures.clear()
                    self._cursor = self._bytes = 0
                    break
                self._changed.wait(0.1)
            if self.stop.is_set() or self._file.stop.is_set():
                raise service.MonitorCancelled()
            self._pictures.append(picture)
            self._file.last_video_at = time.monotonic()
            self._bytes += picture.size
            self._changed.notify_all()

    def _finish_idle_file(self):
        # Called with the buffer lock held, only after consuming every picture.
        # Cloud keepalives can outlast the video without an explicit end marker.
        current = self._file
        if (not self._cloud or self.paused or not self._pictures or not current.end
                or current.stop.is_set() or current.last_video_at is None):
            return
        last = self._pictures[-1]
        if (last.seconds + last.interval >= current.end - _CLOUD_END_MARGIN
                and time.monotonic() - current.last_video_at >= _CLOUD_VIDEO_IDLE):
            current.complete = True
            current.stop.set()  # A timeline can still have more files to read.

    def _read(self, status):
        recording = self.recording
        origin = service._parse_recording_time(recording.start_time)
        if isinstance(recording, RecordingRange):
            requests = (
                (part.file, int((part.start - origin).total_seconds()),
                 int((target - origin).total_seconds()), int((part.end - origin).total_seconds()))
                for part, target in recording.from_offset(self.offset)
            )
        else:
            requests = [(recording, 0, self.offset, recording.duration_seconds)]

        for index, (item, floor, offset, end) in enumerate(requests):
            if index:
                # Prepare just the next file near the boundary. Do not fetch a
                # whole day while the first file is paused or playing.
                with self._changed:
                    while not self.stop.is_set() and (self.paused or offset - self.position > 15):
                        if self._cursor >= len(self._pictures) and (not self.paused or self._landing):
                            break
                        self._changed.wait(0.25)
            with self._changed:
                self._file = _FileRead(end)
            service._raise_if_cancelled(self.stop)
            try:
                self._read_part(status, item, origin, floor, offset, end)
            except _RetryByTime:
                service._raise_if_cancelled(self.stop)
                self._read_part(status, item, origin, floor, offset, end, by_time=True)

    def _read_part(self, status, item, origin, floor, offset, end, *, by_time=False):
        assembler = LiveXStreamHevcAssembler(track_timestamps=True)
        request = item
        if origin is None and offset:
            raise service.MonitorCaptureError('Cannot seek without a valid camera timestamp.')
        if origin is not None and end:
            request = replace(item, file_name='' if by_time else item.file_name,
                              start_time=(origin + timedelta(seconds=offset)).strftime('%Y-%m-%d %H:%M:%S'),
                              end_time=(origin + timedelta(seconds=end)).strftime('%Y-%m-%d %H:%M:%S'),
                              duration_seconds=end - offset)
        repositioned = request.start_time != item.start_time
        current = self._file
        request_stop = current.stop
        first = True
        audio = bytearray()
        clock = RecordingClock(origin, offset, end, self.config.playback_fps)
        received = 0
        synchronized = not repositioned
        tail = b''

        def unit(video, sound, keyframe):
            nonlocal first
            if self.stop.is_set() or request_stop.is_set():
                raise service.MonitorCancelled()
            if not video:
                if len(audio) < 8000:
                    audio.extend(sound)
                return
            if first:
                if not keyframe:
                    return
                # The device may align StartTime to an earlier keyframe, or
                # return the file from its beginning when playing ByName.
                relative = clock.relative_time(assembler)
                if repositioned and relative is not None and abs(relative - offset) > 15:
                    if self.config.connection_mode == 'local_ip' and request.file_name:
                        raise _RetryByTime()
                    self._error = service.MonitorCaptureError('The camera ignored the requested recording time.')
                    self.stop.set()
                    raise service.MonitorCancelled()
                audio.clear()
            seconds = clock.advance(assembler)
            # Compare the received picture, not the predicted next frame.
            if end and seconds >= end:
                current.complete = True
                request_stop.set()
                raise service.MonitorCancelled()
            self._append(_Picture(max(floor, seconds), clock.interval, keyframe, assembler.video_codec,
                                  video, bytes(audio), first, seconds < floor))
            first = False
            audio.clear()
            if (not self._cloud and end and clock.last_stamp is not None
                    and clock.last_stamp + clock.interval + 0.001 >= end):
                # Direct DVRIP downloads may leave the socket open at EOF.
                current.complete = True
                request_stop.set()

        def receive(payload, key):
            nonlocal received, synchronized, tail
            if key:
                assembler.set_random_str(key)
            received += len(payload)
            if not synchronized:
                payload = tail + payload
                header = _KEY_HEADER.search(payload)
                if header is None:
                    if received > 4 * 1024 * 1024:
                        self._error = service.MonitorCaptureError('No keyframe near the requested recording time.')
                        self.stop.set()
                        raise service.MonitorCancelled()
                    tail = payload[-3:]
                    return False
                payload = payload[header.start():]
                synchronized = True
            video, _ = assembler.push_media_payload(payload, on_unit=unit)
            if video:
                received = 0
            elif received > 16 * 1024 * 1024:
                raise service.MonitorCaptureError('Invalid recording data.')
            return bool(video)

        try:
            service.run_recording_playback_stream(
                self.config, request, stop_event=request_stop, data_frame_callback=receive,
                status_callback=status,
            )
        except service.MonitorCancelled:
            if not current.complete:
                raise
        service._raise_if_cancelled(self.stop)
        if first:
            raise service.MonitorCaptureError('No video at the requested recording time.')
        margin = _CLOUD_END_MARGIN if self._cloud else 2
        if (isinstance(self.recording, RecordingRange) and clock.last_stamp is not None
                and clock.position + clock.interval < end - margin):
            raise service.MonitorCaptureError('The camera stopped sending video before the file ended.')

    def _stop_audio(self):
        if self._audio is not None:
            self._audio.stop()
            self._audio = None

    def _present(self, av, cancelled):
        revision = -1
        decoder = None
        delayed = []
        picture = None
        deadline = 0.0
        previous = None
        shown = False
        audio_enabled = True
        speed = self.speed
        while not cancelled.is_set():
            with self._changed:
                reset = revision != self._revision
                if reset:
                    revision = self._revision
                    decoder = None
                    delayed.clear()
                holding = self.paused and not self._landing
                speed_changed = speed != self.speed
                speed = self.speed
            if reset or holding or speed_changed or (speed != 1 and self._audio is not None):
                self._stop_audio()
            if reset or holding:
                deadline = 0.0
                previous = None
            elif speed_changed:
                deadline = time.monotonic()
            with self._changed:
                if revision != self._revision:
                    continue
                if self.paused and not self._landing:
                    self._changed.wait(0.1)
                    continue
                empty = self._cursor >= len(self._pictures)
                if empty and not self._eof and not delayed:
                    self._finish_idle_file()
                    self._changed.wait(0.1)
                    continue
                # Drain reordered frames before discarding a decoder at EOF
                # or a file boundary. A temporary buffer underrun is not EOF.
                drain = decoder is not None and (empty or self._pictures[self._cursor].new_file)
                if empty and not drain and not delayed:
                    if self._error:
                        raise self._error
                    if not shown or self._landing:
                        raise service.MonitorCaptureError('No decodable video at this recording position.')
                    return
                if not drain and not delayed:
                    picture = self._pictures[self._cursor]
                    self._cursor += 1
                    self._changed.notify_all()
                target = self._target

            if drain:
                try:
                    delayed = decoder.decode(None)
                except (av.error.InvalidDataError, av.error.EOFError):
                    delayed = []
                decoder = None
                continue
            if delayed:
                frame = delayed.pop(0)
                sound = b''
            else:
                if decoder is None or decoder.name != picture.codec:
                    decoder = av.CodecContext.create(picture.codec, 'r')
                    decoder.thread_count = 1
                try:
                    packet = av.Packet(picture.video)
                    # Attach the camera position to the compressed frame so
                    # decoder delay and draining cannot move the playhead.
                    packet.pts = -1 if picture.preroll else round(picture.seconds * 1_000_000)
                    started = time.perf_counter()
                    frames = decoder.decode(packet)
                    if self.stats is not None:
                        self.stats.record(picture.codec, len(picture.video), len(frames), started)
                except av.error.InvalidDataError:
                    continue
                if not frames:
                    continue
                frame = frames[0]
                delayed.extend(frames[1:])
                sound = picture.audio
            seconds = frame.pts / 1_000_000 if frame.pts is not None else (
                -1 if picture.preroll else picture.seconds)
            if seconds < 0 or seconds + 0.001 < target:
                continue  # Decode from the keyframe, but display only the chosen point.
            # At high speeds decode reference frames but avoid converting
            # superseded frames to RGB. Always deliver the landing and last frames.
            with self._changed:
                skip_rgb = (speed > 1 and not self._landing and self._latest is not None
                            and self._cursor < len(self._pictures))
            image = None if skip_rgb else frame.to_image()
            # Pace adjacent frames by camera time and skip long archive gaps.
            if previous is not None:
                delta = seconds - previous
                deadline += (delta if 0 < delta <= 1 else picture.interval) / speed
            while not cancelled.is_set():
                with self._changed:
                    if revision != self._revision:
                        break
                    if self.paused and not self._landing:
                        deadline = 0.0
                        if self._audio is None:
                            self._changed.wait(0.1)
                            continue
                    elif speed != self.speed:
                        speed = self.speed
                        deadline = 0.0
                        break
                    else:
                        delay = deadline - time.monotonic()
                        if delay <= 0:
                            break
                        self._changed.wait(min(delay, 0.1))
                        continue
                self._stop_audio()
            with self._changed:
                if revision != self._revision or cancelled.is_set():
                    continue
                now = time.monotonic()
                if now - deadline > 0.25:
                    deadline = now
                previous = seconds
                if image is not None:
                    self._latest = image
                self.position = seconds
                self._changed.notify_all()
                shown = True
                self._landing = False
                play_audio = not self.paused and self.speed == 1
            if play_audio and audio_enabled and sound:
                if self._audio is None:
                    self._audio = G711AudioPlayer(prebuffer_ms=80)
                    audio_enabled = self._audio.start()
                if audio_enabled:
                    self._audio.write_g711(sound)

    def run(self, cancelled, status):
        try:
            import av
        except ImportError:
            raise service.MonitorCaptureError('Archive playback requires PyAV. Install requirements.txt.') from None

        def reader():
            try:
                self._read(status)
            except service.MonitorCancelled:
                pass
            except service.MonitorCaptureError as exc:
                self._error = exc
            except Exception:
                self._error = service.MonitorCaptureError('Could not read the recording.')
            finally:
                with self._changed:
                    self._eof = True
                    self._changed.notify_all()

        thread = threading.Thread(target=reader, daemon=True, name='xmplayer-recording-reader')
        thread.start()
        try:
            self._present(av, cancelled)
        finally:
            self.stop.set()
            self._file.stop.set()
            self._stop_audio()
            with self._changed:
                self.finished = True
                self._pictures.clear()
                self._cursor = self._bytes = 0
                self._changed.notify_all()
            thread.join()
