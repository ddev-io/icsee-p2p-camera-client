"""MP4 output for streaming and buffered camera downloads."""
from __future__ import annotations

from array import array
from contextlib import suppress
from fractions import Fraction
from io import BytesIO
from pathlib import Path

from .xstream_decoder import decode_g711_to_pcm16


_VIDEO_TICK = Fraction(1, 1_000_000)
_AUDIO_TICK = Fraction(1, 8000)


class MP4Writer:
    """Keep only one compressed picture pending to measure its duration."""

    @classmethod
    def from_keyframe(cls, path: Path, codec: str, keyframe: bytes):
        import av

        with av.open(BytesIO(keyframe), format=codec) as probe:
            source = probe.streams.video[0]
            ctx = source.codec_context
            if not ctx.width or not ctx.height or not ctx.extradata or ctx.has_b_frames:
                raise ValueError('Stream requires buffered remuxing.')
            return cls(path, source)

    def __init__(self, path: Path, source, *, buffered=False, audio=True):
        import av

        self.av = av
        self.path = path
        self.codec = source.codec_context.name
        self.pictures = 0
        self.first_pts = None
        self.pending = None
        self.samples = 0
        self._pcm = bytearray()
        options = {'movflags': '+faststart'} if buffered else {}
        self.output = av.open(str(path), 'w', format='mp4', options=options)
        try:
            self.video = self.output.add_stream_from_template(source)
            self.video.time_base = _VIDEO_TICK
            if self.codec == 'hevc':
                self.video.codec_context.codec_tag = 'hvc1'
            if audio:
                self.audio = self.output.add_stream('aac', rate=8000)
                self.audio.codec_context.layout = 'mono'
                self.audio.codec_context.bit_rate = 24000
            self.output.start_encoding()
        except Exception:
            self.discard()
            raise

    def picture(self, data: bytes, pts: int, keyframe: bool) -> None:
        if self.first_pts is None:
            self.first_pts = pts
        relative = pts - self.first_pts
        if self.pending is not None:
            self.pending.duration = relative - self.pending.pts
            if self.pending.duration <= 0:
                raise ValueError('Recording timestamps are out of order.')
            self.output.mux(self.pending)
        packet = self.av.Packet(data)
        packet.stream = self.video
        packet.time_base = _VIDEO_TICK
        packet.pts = packet.dts = relative
        packet.is_keyframe = keyframe
        self.pending = packet
        self.pictures += 1

    def sound(self, alaw: bytes) -> None:
        self._pcm.extend(decode_g711_to_pcm16([alaw], 'alaw'))
        while len(self._pcm) >= 2048:
            self._encode_audio(1024)

    def _encode_audio(self, samples: int) -> None:
        frame = self.av.AudioFrame(format='s16', layout='mono', samples=samples)
        frame.sample_rate = 8000
        frame.time_base = _AUDIO_TICK
        frame.pts = self.samples
        plane = frame.planes[0]
        plane.update(bytes(self._pcm[:samples * 2]).ljust(plane.buffer_size, b'\x00'))
        del self._pcm[:samples * 2]
        self.samples += samples
        for packet in self.audio.encode(frame):
            self.output.mux(packet)

    def finish(self, interval: float) -> float | None:
        if self.pending is not None:
            self.pending.duration = max(1, round(interval * 1_000_000))
            self.output.mux(self.pending)
            self.pending = None
        if self._pcm:
            self._encode_audio(len(self._pcm) // 2)
        if self.samples:
            for packet in self.audio.encode(None):
                self.output.mux(packet)
        self.close()
        # Inspect the finalized index before replacing an existing destination.
        with self.av.open(str(self.path)) as saved:
            if not saved.streams.video or saved.streams.video[0].frames != self.pictures:
                raise ValueError('The MP4 index does not contain all received pictures.')
            if self.samples and not saved.streams.audio:
                raise ValueError('The MP4 audio track is missing.')
            # Use the video track alone. AAC padding can extend the container.
            video = saved.streams.video[0]
            if video.duration and video.time_base:
                return float(video.duration * video.time_base)
            return None

    def close(self) -> None:
        if self.output is not None:
            output, self.output = self.output, None
            output.close()

    def discard(self) -> None:
        # An unfinished trailer must not mask cancellation or the original error.
        with suppress(Exception):
            self.close()


def _picture_order(raw, stream, check_cancel):
    """Map packet order to display order without keeping decoded frames."""
    reordered = stream.codec_context.has_b_frames
    order = array('i')
    displayed = 0
    for packet in raw.demux(stream):
        check_cancel()
        if packet.size:
            index = len(order)
            order.append(-1 if reordered else index)
            if reordered:
                # Tag compressed packets before decoding. Decoded frames retain
                # their packet's PTS even when the decoder changes their order.
                packet.pts = index
                packet.dts = None
        if reordered:
            for frame in packet.decode():  # Includes the final flush packet.
                index = frame.pts
                if index is None or not 0 <= index < len(order) or order[index] != -1:
                    raise ValueError('Unable to recover picture order.')
                order[index] = displayed
                displayed += 1
    if not order or (reordered and displayed != len(order)):
        raise ValueError('Incomplete video frames in the recording.')
    return order


def buffered_mp4(source: Path, audio: Path, target: Path, codec: str, times: array,
                 interval: float, frame_rate, limit: float | None, check_cancel) -> tuple[str, float | None]:
    """Remux raw Annex B and interleave A-law audio without a second video encode."""
    import av

    with av.open(str(source), format=codec) as raw:
        stream = raw.streams.video[0]
        rate = frame_rate or stream.codec_context.framerate or stream.guessed_rate
        order = _picture_order(raw, stream, check_cancel)
    warning = ''
    if len(times) == len(order):
        origin = times[0]
        pts = array('q', (t - origin for t in times))
        pts.append(pts[-1] + max(1, round(interval * 1_000_000)))
    else:
        if len(times) > 1 and times[-1] > times[0]:
            rate = Fraction((len(times) - 1) * 1_000_000, times[-1] - times[0])
        if not rate or not 1 <= rate <= 240:
            rate = 1 / interval
        pts = array('q', (round(i * 1_000_000 / rate) for i in range(len(order) + 1)))
        warning = 'Individual frame times were unavailable. Check playback speed.'

    # Move the decode clock back just enough to keep DTS <= PTS, even for
    # variable frame intervals. The presentation clock still starts at zero.
    lead = max(pts[i] - pts[position] for i, position in enumerate(order))
    end = round(limit * 1_000_000) if limit is not None else None
    audio_size = audio.stat().st_size
    if end is not None and not lead:
        audio_size = min(audio_size, round(end * 8_000 / 1_000_000))
    with av.open(str(source), format=codec) as raw, audio.open('rb') as sound:
        stream = raw.streams.video[0]
        writer = MP4Writer(target, stream, buffered=True, audio=audio_size > 0)

        def audio_until(until):
            while sound.tell() < until:
                check_cancel()
                chunk = sound.read(min(8192, until - sound.tell()))
                if not chunk:
                    raise ValueError('Incomplete audio data in the recording.')
                writer.sound(chunk)

        try:
            for packet in raw.demux(stream):
                check_cancel()
                if not packet.size:
                    continue
                i = writer.pictures
                position = order[i]
                if end is not None and not lead and pts[position] >= end:
                    break
                packet.stream = writer.video
                packet.time_base = _VIDEO_TICK
                packet.pts = pts[position]
                packet.dts = pts[i] - lead
                packet.duration = pts[position + 1] - pts[position]
                writer.output.mux(packet)
                writer.pictures += 1
                # Keep the muxer's audio and video queues close in time.
                until = min(audio_size, round(pts[i + 1] * 8_000 / 1_000_000))
                audio_until(until)
            if not writer.pictures or (writer.pictures != len(order) and end is None):
                raise ValueError('The recording could not be remuxed completely.')
            audio_until(audio_size)
            check_cancel()
            video_duration = writer.finish(interval)
        finally:
            writer.discard()
    return warning, video_duration
