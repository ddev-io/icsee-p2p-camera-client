"""Map camera-local XStream timestamps onto one recording or timeline."""
from __future__ import annotations

from collections import deque
from datetime import datetime

from .live_hevc import LiveXStreamHevcAssembler


class _AudioCadence:
    """Estimate seconds per picture from interleaved 8 kHz A-law samples."""

    def __init__(self):
        self._window: deque[float] = deque(maxlen=600)
        self._reset()
        self._source = None

    def _reset(self) -> None:
        self._window.clear()
        self._anchor: tuple[float, float] | None = None
        self._silent_frames = self._until_fit = 0
        self.period: float | None = None

    def update(self, stream: LiveXStreamHevcAssembler, nominal: float, stamp: float | None) -> None:
        source = (stream.audio_epoch, nominal)
        audio = stream.alaw_samples / 8000
        if source != self._source:
            self._source = source
            self._reset()
        if not audio:
            return
        if self._window:
            delta = audio - self._window[-1]
            self._silent_frames = self._silent_frames + 1 if delta == 0 else 0
            limit = max(0.5, 2 * nominal)
            if not 0 <= delta <= limit or self._silent_frames * nominal >= limit:
                self._reset()
        if stamp is not None:
            if self._anchor is not None:
                elapsed = stamp - self._anchor[0]
                # Whole-second keyframe dates can be off by almost a second.
                if abs(elapsed - (audio - self._anchor[1])) > max(1.1, elapsed * 0.10):
                    self._reset()
            if self._anchor is None or stamp - self._anchor[0] >= 12:
                self._anchor = stamp, audio

        self._window.append(audio)
        n = len(self._window)
        if n < 12 or audio - self._window[0] < 2:
            return
        self._until_fit -= 1
        if self._until_fit > 0:
            return
        self._until_fit = max(1, round(0.5 / nominal))
        # Fit cumulative audio seconds against consecutive picture indices.
        # Packet boundaries introduce jitter even at a constant video rate.
        center = (n - 1) / 2
        mean = sum(self._window) / n
        slope = sum((i - center) * (t - mean) for i, t in enumerate(self._window))
        slope /= n * (n * n - 1) / 12
        error = sum((t - mean - (i - center) * slope) ** 2 for i, t in enumerate(self._window))
        if error / n > 0.080 ** 2 or not nominal / 1.5 <= slope <= nominal / 0.75:
            self.period = None
            return
        previous = self.period or nominal
        self.period = max(previous * 0.95, min(previous * 1.05, slope))


class RecordingClock:
    def __init__(self, origin: datetime | None, offset: float, end: float, fallback_fps: float):
        self.origin = origin
        self.offset = offset
        self.end = end
        self.fallback_fps = fallback_fps
        self.position: float | None = None
        self.interval = 1 / fallback_fps
        self.first_stamp: float | None = None
        self.last_stamp: float | None = None
        self._last_explicit: float | None = None
        self._previous_precise = False
        self._audio = _AudioCadence()
        self.used_audio = False

    @property
    def audio_period(self) -> float | None:
        return self._audio.period

    def relative_time(self, stream: LiveXStreamHevcAssembler) -> float | None:
        if self.origin is None or stream.video_time is None:
            return None
        return (stream.video_time - self.origin).total_seconds()

    def advance(self, stream: LiveXStreamHevcAssembler) -> float:
        """Use camera time on every valid frame, interpolating only missing positions."""
        stamp = self.relative_time(stream)
        previous = self.position
        nominal = 1 / (stream.frame_rate or self.fallback_fps)
        # ByTime can return a preceding keyframe. Reject unrelated dates,
        # repeated offsets and backwards jumps, but allow real gaps in a file.
        valid = (stamp is not None and stamp >= self.offset - 15
                 and (not self.end or stamp <= self.end + 1)
                 and (previous is not None or stamp <= self.offset + 15)
                 and (self._last_explicit is None or stamp > self._last_explicit))
        if valid and stream.explicit_time:
            self._last_explicit = stamp
        had_estimate = self._audio.period is not None
        self._audio.update(stream, nominal, stamp if valid and stream.explicit_time else None)
        period = self._audio.period
        # FC/FE dates constrain a whole second. FD offsets are reconstructed
        # from the nominal FPS and inherit the keyframe's rounding error.
        if previous is None:
            position = stamp if valid else self.offset
            self.first_stamp = stamp if valid else None
        elif period is not None and (not valid or not stream.explicit_time):
            position = previous + period
            self.used_audio = True
        elif valid and not stream.millisecond_time:
            # A rounded keyframe can fall behind the previous picture, even
            # after audio calibration drops out. Keep the fractional position
            # for the entire GOP instead of squeezing pictures into 1 ms slots.
            step = period or nominal
            predicted = previous + step
            bounded = max(stamp, min(predicted, stamp + 1))
            # Correct larger backward discrepancies gradually, never in a burst.
            position = max(previous + step * 0.95, bounded)
            if period is not None and predicted >= stamp:
                self.used_audio = True
        elif valid:
            # If interpolation has run ahead, let the camera catch up without
            # producing duplicate packet timestamps or moving backwards.
            position = max(stamp, previous + 0.001)
        else:
            position = previous + (nominal if had_estimate else self.interval)
        if valid:
            # Keep explicit camera anchors. FD frames only have an estimate,
            # so use the same timeline for playback, export and end checks.
            self.last_stamp = stamp if stream.explicit_time else position
        # Consecutive millisecond timestamps measure the actual frame period.
        # A gap between recordings must not become the new frame rate.
        self.interval = nominal if valid and stream.millisecond_time else (period or nominal)
        precise = valid and stream.explicit_time and stream.millisecond_time
        if (previous is not None and self._previous_precise and precise
                and 0.001 <= stamp - previous <= min(1.0, nominal * 3)):
            self.interval = stamp - previous
        self._previous_precise = precise
        self.position = position
        return position
