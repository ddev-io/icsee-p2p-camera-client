"""Camera-local day ranges. Original file descriptors stay intact for export."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from .service import RecordingItem, _parse_recording_time, _recording_key


@dataclass(frozen=True, slots=True)
class Part:
    file: RecordingItem
    start: datetime
    end: datetime


@dataclass(slots=True)
class RecordingRange:
    start: datetime
    end: datetime
    channel: int
    parts: list[Part] = field(default_factory=list)

    @property
    def start_time(self):
        return self.start.strftime('%Y-%m-%d %H:%M:%S')

    @property
    def day_start(self):
        return self.start.hour * 3600 + self.start.minute * 60 + self.start.second

    @property
    def duration_seconds(self):
        return int((self.end - self.start).total_seconds())

    @property
    def playable(self):
        # A complete standalone file needs no synthetic playback range.
        item = self.parts[0].file
        if (len(self.parts) == 1 and (not item.duration_seconds or self.duration_seconds == item.duration_seconds)
                and self.start == _parse_recording_time(item.start_time)):
            return item
        return self

    def from_offset(self, offset: int):
        """Resolve the requested second before opening any camera connection."""
        target = self.start + timedelta(seconds=offset)
        for part in self.parts:
            if part.end > target:
                # Snap a one-second seam to the start of the following file.
                yield part, max(part.start, target)


def playback_key(item):
    if isinstance(item, RecordingRange):
        return ('range', item.start, item.end, item.channel)
    return _recording_key(item) if item else None


def day_ranges(items: list[RecordingItem], day: date) -> list[RecordingRange]:
    midnight = datetime.combine(day, datetime.min.time())
    tomorrow = midnight + timedelta(days=1)
    parts = []
    for item in items:
        start = _parse_recording_time(item.start_time)
        if start is None:
            continue
        end = _parse_recording_time(item.end_time)
        if not end or end <= start:
            end = start + timedelta(seconds=max(1, item.duration_seconds))
        start, end = max(midnight, start), min(tomorrow, end)
        if start < end:
            parts.append(Part(item, start, end))

    ranges = []
    current = None
    for part in sorted(parts, key=lambda x: (x.file.channel, x.start, x.end)):
        if (current is None or current.channel != part.file.channel
                or part.start > current.end + timedelta(seconds=1)):
            current = RecordingRange(part.start, part.end, part.file.channel, [part])
            ranges.append(current)
        elif part.end > current.end:
            # Never replay an overlap. Fully contained files remain available in Files.
            current.parts.append(Part(part.file, max(part.start, current.end), part.end))
            current.end = part.end
    return sorted(ranges, key=lambda r: r.start, reverse=True)
