"""Day timeline, continuous playback ranges and original camera files."""
from __future__ import annotations

from datetime import date, datetime, timedelta
import tkinter as tk

from ..core.service import RecordingItem, _parse_recording_time, _recording_key
from ..core.timeline import RecordingRange, day_ranges, playback_key


def clock_text(second: int) -> str:
    return f'{second//3600:02d}:{second//60%60:02d}:{second%60:02d}'


def duration_text(seconds: int) -> str:
    minutes, sec = divmod(max(int(seconds or 0), 0), 60)
    hours, minutes = divmod(minutes, 60)
    return (f'{hours}:' if hours else '') + f'{minutes:02d}:{sec:02d}'


def hourly_segments(items: list[RecordingItem], day: date):
    """Split recordings at hour boundaries. Fractions are local to each hour."""
    hours = [[] for _ in range(24)]
    origin = datetime.combine(day, datetime.min.time())
    for item in items:
        start = _parse_recording_time(item.start_time)
        if start is None:
            continue
        end = _parse_recording_time(item.end_time)
        if not end or end <= start:
            end = start + timedelta(seconds=max(1, item.duration_seconds))
        first = max(0, int((start - origin).total_seconds()))
        last = min(86400, int((end - origin).total_seconds()))
        while first < last:
            hour, offset = divmod(first, 3600)
            stop = min(last, (hour + 1) * 3600)
            hours[hour].append((item, offset / 3600, (stop - hour * 3600) / 3600))
            first = stop
    return hours


class ArchivePanel(tk.Frame):
    def __init__(self, parent, strip_parent, controls, *, refresh, play, save, cancel, clear_queue):
        self.ui = controls
        self.p = p = controls.colors
        px = controls.px
        super().__init__(parent, bg=p['panel'])
        self.day = date.today()
        self._today = self.day
        self.items = []
        self.ranges = []
        self.timeline = True
        self._position = None
        self._playing_file = None
        self._dragging = False
        self.hour = None
        self.segments = hourly_segments([], self.day)
        self.visible = []
        self.active_key = None
        self._refresh = refresh
        self._play = play
        self._save = save
        self._busy = None
        self._saving = False
        self._queue = {}
        self._results = {}
        self._cursor = None
        self._target_save = False
        self._row_h = px(43)
        self._empty = ''

        nav = tk.Frame(self, bg=p['panel'])
        nav.pack(fill='x', padx=px(9), pady=(px(12), px(6)))
        self.previous = controls.button(nav, lambda: self.change_day(self.day - timedelta(days=1)),
                                        icon='previous', tip='Previous day', padx=6)
        self.previous.pack(side='left')
        self.next = controls.button(nav, lambda: self.change_day(self.day + timedelta(days=1)),
                                    icon='next', tip='Next day', padx=6)
        self.next.pack(side='right')
        self.date_button = controls.button(nav, self._pick_day, text=self.day.isoformat(),
                                           icon='calendar', tip='Recent days', padx=6, variant='Card')
        self.date_button.pack(fill='x', expand=True, padx=4)
        self.day_menu = tk.Menu(self, tearoff=False, bg=p['soft'], fg=p['text'],
                                activebackground=p['selected'], activeforeground=p['highlight'])
        modes = tk.Frame(self, bg=p['panel'])
        modes.pack(fill='x', padx=px(12), pady=(0, px(8)))
        self.timeline_button = controls.button(modes, lambda: self._set_view(True),
                                               text='Timeline', variant='Tab', pady=5)
        self.files_button = controls.button(modes, lambda: self._set_view(False),
                                            text='Files', variant='Tab', pady=5)
        for button in (self.timeline_button, self.files_button):
            button.pack(side='left', fill='x', expand=True)
        summary = tk.Frame(self, bg=p['panel'])
        summary.pack(fill='x', padx=px(14), pady=(0, px(4)))
        self.refresh = controls.button(summary, refresh, icon='refresh', tip='Refresh recordings', padx=6, pady=5, size=16)
        self.refresh.pack(side='right')
        self.count = tk.Label(summary, font=('Segoe UI Semibold', 10), bg=p['panel'], fg=p['text'])
        self.count.pack(side='left')
        self.period = tk.Label(summary, font=('Segoe UI', 9), bg=p['panel'], fg=p['muted'])
        self.period.pack(side='right', padx=px(5))
        self.warning = tk.Label(self, bg=p['panel'], fg=p['warn'], font=('Segoe UI', 9), anchor='w')

        self.progress = tk.Frame(self, bg=p['soft'], padx=px(12), pady=px(10))
        self.queue_label = tk.Label(self.progress, font=('Segoe UI Semibold', 9), fg=p['highlight'],
                                    bg=p['soft'], anchor='w')
        self.progress_label = tk.Label(self.progress, font=('Segoe UI', 9), fg=p['text'], bg=p['soft'],
                                       anchor='w', justify='left', wraplength=px(230))
        self.progress_label.pack(fill='x')
        self.progress_label.bind('<Configure>', lambda e: self.progress_label.configure(wraplength=max(100, e.width - 4)))
        self.actions = tk.Frame(self.progress, bg=p['soft'])
        self.progress_cancel = controls.button(self.actions, cancel, text='Cancel', variant='Card', pady=4,
                                               tip='Cancel the current download and start the next one')
        self.clear_queue = controls.button(self.actions, clear_queue, text='Clear queue', variant='Card',
                                          pady=4, tip='Remove waiting files and keep the current download')
        self.progress_bar = controls.progress_bar(self.progress)
        self.progress_bar.pack(fill='x', pady=(px(8), 0))

        self.list_host = tk.Frame(self, bg=p['panel'])
        self.list_host.pack(fill='both', expand=True, padx=(px(9), 0), pady=(0, px(6)))
        self.canvas = tk.Canvas(self.list_host, bg=p['panel'], width=1, height=1, highlightthickness=0,
                                takefocus=True, yscrollincrement=self._row_h)
        self.scroll = controls.scrollbar(self.list_host, self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.scroll.set)
        self.scroll.pack(side='right', fill='y')
        self.canvas.pack(fill='both', expand=True, padx=(0, px(6)))
        self.canvas.bind('<Configure>', self._paint_list)
        self.canvas.bind('<Button-1>', self._click)
        self.canvas.bind('<Motion>', self._hover)
        self.canvas.bind('<Leave>', self._leave)
        self.canvas.bind('<MouseWheel>', self._wheel)
        self.canvas.bind('<Button-4>', lambda e: self.canvas.yview_scroll(-2, 'units'))
        self.canvas.bind('<Button-5>', lambda e: self.canvas.yview_scroll(2, 'units'))
        self.canvas.bind('<Down>', lambda e: self._move(1))
        self.canvas.bind('<Up>', lambda e: self._move(-1))
        self.canvas.bind('<Return>', lambda e: self._activate(False))
        self.canvas.bind('<Control-s>', lambda e: self._activate(True))
        self.canvas.bind('<FocusIn>', lambda e: self._move(0))
        self.canvas.bind('<FocusOut>', self._leave)
        controls.hint(self.canvas, self._file_details, follow=True)

        self.strip = tk.Frame(strip_parent, bg=p['panel'], padx=px(12), pady=px(8))
        self.all_hours = controls.button(self.strip, lambda: self.select_hour(None), text='All day', variant='Tab')
        self.all_hours.pack(side='left', padx=(0, px(10)))
        self.jump = tk.Frame(self.strip, bg=p['panel'])
        self.jump_time = tk.StringVar(value='00:00:00')
        self.time_entry = tk.Entry(self.jump, textvariable=self.jump_time, width=9, justify='center',
                                   font=('Consolas', 11), bg=p['soft'], fg=p['text'], relief='flat',
                                   insertbackground=p['text'], highlightthickness=1,
                                   highlightbackground=p['border'], highlightcolor=p['highlight'])
        self.time_entry.pack(side='left', ipady=px(5))
        self.time_entry.bind('<Return>', self._go)
        self.time_entry.bind('<FocusIn>', lambda e: self.time_entry.select_range(0, 'end'))
        self.go_button = controls.button(self.jump, self._go, text='Go', tip='Play at camera time (HH:MM:SS)')
        self.go_button.pack(side='left')
        self.hours = tk.Canvas(self.strip, width=1, height=px(56), bg=p['panel'], highlightthickness=0)
        self.hours.pack(fill='x', expand=True)
        self.hours.bind('<Configure>', self._paint_hours)
        self.hours.bind('<Button-1>', self._press)
        self.hours.bind('<B1-Motion>', self._hour_hover)
        self.hours.bind('<ButtonRelease-1>', self._release)
        self.hours.bind('<Motion>', self._hour_hover)
        self.hours.bind('<Leave>', lambda e: self.hours.delete('hover'))
        self.set_items([])
        self.set_busy(False, False)

    def _pick_day(self):
        menu = self.day_menu
        menu.delete(0, 'end')
        today = date.today()
        for days in range(7):
            day = today - timedelta(days=days)
            label = ('Today', 'Yesterday')[days] if days < 2 else day.isoformat()
            menu.add_command(label=label, command=lambda d=day: self.change_day(d))
        try:
            menu.tk_popup(self.date_button.winfo_rootx(), self.date_button.winfo_rooty()+self.date_button.winfo_height())
        finally:
            menu.grab_release()

    def change_day(self, day):
        if self._busy or day == self.day or day > date.today():
            return
        self.day = day
        self.hour = None
        self._refresh()

    def set_busy(self, loading, saving):
        busy = loading or saving
        if busy == self._busy and saving == self._saving and self._today == date.today():
            return
        self._busy = busy
        self._saving = saving
        self._today = date.today()
        for button in (self.previous, self.date_button, self.refresh):
            self.ui.set_enabled(button, not busy)
        self.ui.set_enabled(self.next, not busy and self.day < self._today)
        self.canvas.configure(cursor='' if busy else 'hand2')
        self._leave()
        self._paint_list()
        self.ui.set_enabled(self.go_button, not busy and bool(self.ranges))

    def show_loading(self):
        self.set_busy(True, False)
        self.jump_time.set('00:00:00')
        self._empty = 'Loading recordings…'
        self.visible = []
        self.segments = hourly_segments([], self.day)
        self.items = []
        self.ranges = []
        self._dragging = False
        self._position = None
        self._playing_file = None
        self.date_button.configure(text=self.day.isoformat())
        self.count.configure(text='Recordings')
        self.period.configure(text='')
        self.warning.pack_forget()
        self.clear_progress()
        self._leave()
        self._paint_list()
        self._paint_hours()

    def set_items(self, items, *, empty='No recordings for this day', partial=False):
        self.items = list(items)
        self.ranges = day_ranges(self.items, self.day)
        self.ui.set_enabled(self.go_button, not self._busy and bool(self.ranges))
        self.segments = hourly_segments(self.items, self.day)
        self._empty = empty
        self.date_button.configure(text=self.day.isoformat())
        if partial:
            self.warning.configure(text='Some recordings could not be loaded.')
            self.warning.pack(fill='x', before=self.list_host, padx=12, pady=4)
        else:
            self.warning.pack_forget()
        self.clear_progress()
        self.select_hour(self.hour if self.items and self.hour is not None and self.segments[self.hour] else None)

    def _set_view(self, timeline):
        self.timeline = timeline
        self.select_hour(self.hour)

    def select_hour(self, hour):
        self.hour = hour
        self._dragging = False
        self.hours.configure(cursor='hand2' if not self._busy or (self._saving and not timeline) else '')
        self.ui.select(self.timeline_button, self.timeline)
        self.ui.select(self.files_button, not self.timeline)
        if self.timeline:
            self.jump.pack(side='right', padx=(self.ui.px(10), 0), before=self.hours)
            origin = datetime.combine(self.day, datetime.min.time())
            begin = origin + timedelta(hours=hour or 0)
            end = begin + timedelta(hours=1 if hour is not None else 24)
            self.visible = [r.playable for r in self.ranges if r.start < end and r.end > begin]
            if self.visible:
                first = self._day_second(_parse_recording_time(self.visible[-1].start_time))
                self.jump_time.set(clock_text(max(first, self._window()[0])))
            noun = 'interval'
        else:
            self.jump.pack_forget()
            self.visible = self.items if hour is None else [item for item, _, _ in self.segments[hour]]
            noun = 'file'
        self._row_h = self.ui.px(60 if self.timeline else 43)
        self.canvas.configure(yscrollincrement=self._row_h)
        count = len(self.visible)
        self.count.configure(text=f"{count} {noun}{'' if count == 1 else 's'}" if self.items else 'Recordings')
        self._period_label()
        self.ui.select(self.all_hours, hour is None)
        self._leave()
        self.canvas.yview_moveto(0)
        self._paint_list()
        self._paint_hours()

    def _period_label(self, error=''):
        label = 'All day' if self.hour is None else f'{self.hour:02d}:00 – {self.hour:02d}:59'
        self.period.configure(text=error or label, fg=self.p['warn' if error else 'muted'])

    def _go(self, _event=None):
        value = self.jump_time.get().strip()
        try:
            t = datetime.strptime(value, '%H:%M:%S' if value.count(':') == 2 else '%H:%M')
        except ValueError:
            self._period_label('Enter HH:MM:SS')
            return 'break'
        self._play_time(t.hour * 3600 + t.minute * 60 + t.second)
        return 'break'

    def _window(self):
        return (0, 86400) if self.hour is None else (self.hour * 3600, 3600)

    def _time_at(self, x):
        start, span = self._window()
        return start + min(span - 1, max(0, int(x * span / max(1, self.hours.winfo_width()))))

    def _range_at(self, second):
        moment = datetime.combine(self.day, datetime.min.time()) + timedelta(seconds=second)
        return next((r for r in self.ranges if r.start <= moment < r.end), None)

    def _play_time(self, second):
        if self._busy or not self.timeline:
            return
        self.jump_time.set(clock_text(second))
        span = self._range_at(second)
        if span is None:
            self._period_label('No recording')
            return
        if self.hour is not None and second // 3600 != self.hour:
            self.select_hour(second // 3600)
            self.jump_time.set(clock_text(second))
        self._period_label()
        self.canvas.focus_set()
        self._play(span.playable, second - self._day_second(span.start))

    def _day_second(self, moment):
        return int((moment - datetime.combine(self.day, datetime.min.time())).total_seconds())

    def _press(self, event):
        if self._busy and not (self._saving and not self.timeline):
            return
        if not self.timeline:
            self._hour_click(event)
        elif event.y >= self.ui.px(34) and self.hour is None:
            self.select_hour(self._hour_at(event.x))
        else:
            self._dragging = True
            self._hour_hover(event)

    def _release(self, event):
        if self._dragging:
            self._dragging = False
            self.hours.delete('hover')
            self._play_time(self._time_at(event.x))

    def _hour_at(self, x):
        return min(23, max(0, x * 24 // max(1, self.hours.winfo_width())))

    def _hour_click(self, event):
        hour = self._hour_at(event.x)
        if self.segments[hour]:
            self.select_hour(None if self.hour == hour else hour)

    def _hour_hover(self, event):
        self.hours.delete('hover')
        if self.timeline:
            if self._busy:
                return
            c, p, px = self.hours, self.p, self.ui.px
            second = self._time_at(event.x)
            available = self._range_at(second) is not None
            zoom = event.y >= px(34) and self.hour is None and not self._dragging
            c.configure(cursor='hand2' if zoom or available else 'arrow')
            x = max(px(46), min(event.x, c.winfo_width() - px(46)))
            c.create_line(event.x, 0, event.x, px(34), fill=p['text'], tags='hover')
            c.create_rectangle(x-px(45), px(34), x+px(45), px(56), fill=p['selected'], outline='', tags='hover')
            c.create_text(x, px(45), text=f'Zoom {second//3600:02d}:00' if zoom else clock_text(second),
                          fill=p['text' if zoom or available else 'warn'], font=('Segoe UI Semibold', 9), tags='hover')
            return
        hour = self._hour_at(event.x)
        self.hours.configure(cursor='hand2' if self.segments[hour] else '')
        if self.segments[hour]:
            cell = self.hours.winfo_width() / 24
            self.hours.create_line(hour*cell + 1, 1, (hour+1)*cell - 1, 1,
                                   fill=self.p['highlight'], width=2, tags='hover')

    def _paint_timeline(self):
        c, p, px = self.hours, self.p, self.ui.px
        width = c.winfo_width()
        if width < 4:
            return
        origin, span = self._window()
        c.create_rectangle(0, px(7), width, px(31), fill=p['soft'], outline='')
        for group in self.ranges:
            left = max(0, (self._day_second(group.start) - origin) * width / span)
            right = min(width, (self._day_second(group.end) - origin) * width / span)
            if right <= left:
                continue
            active = playback_key(group.playable) == self.active_key
            c.create_rectangle(left, px(7), max(left+1, right), px(31), outline='',
                               fill=p['highlight'] if active else '#418f82')
        divisions = 24 if self.hour is None else 12
        step = span // divisions
        skip = 2 if width / divisions < px(23 if self.hour is None else 47) else 1
        for i in range(divisions):
            x = i * width / divisions
            c.create_line(x, px(27), x, px(34), fill=p['muted'])
            if i % skip == 0:
                label = f'{i:02d}' if self.hour is None else clock_text(origin + i*step)[:5]
                c.create_text(x + px(1), px(45), text=label, anchor='w', fill=p['muted'],
                              font=('Segoe UI', 9))
        self._paint_position()

    def set_position(self, item, elapsed):
        start = _parse_recording_time(item.start_time) if item else None
        position = self._day_second(start) + int(elapsed) if start else None
        if position != self._position:
            self._position = position
            self._paint_position()
            key = None
            if isinstance(item, RecordingRange):
                target = item.start + timedelta(seconds=int(elapsed))
                part = next((p for p in item.parts if p.end > target), None)
                if part:
                    key = _recording_key(part.file)
            if self._playing_file != key:
                self._playing_file = key
                if not self.timeline:
                    self._paint_list()
                    self._paint_hours()

    def _paint_position(self):
        c, p, px = self.hours, self.p, self.ui.px
        c.delete('position')
        origin, span = self._window()
        if not self.timeline or self._position is None or not origin <= self._position < origin + span:
            return
        x = (self._position - origin) * c.winfo_width() / span
        c.create_line(x, px(3), x, px(34), width=px(2), fill=p['warn'], tags='position')
        c.create_polygon(x-px(5), 0, x+px(5), 0, x, px(7), fill=p['warn'], tags='position')

    def _paint_hours(self, _event=None):
        canvas, p, px = self.hours, self.p, self.ui.px
        canvas.delete('all')
        if self.timeline:
            self._paint_timeline()
            return
        cell = canvas.winfo_width() / 24
        if cell < 4:
            return
        for hour, pieces in enumerate(self.segments):
            x, right = round(cell * hour) + 1, round(cell * (hour+1)) - 1
            selected = hour == self.hour
            if selected:
                canvas.create_rectangle(x, 0, right, px(48), fill=p['selected'], outline='')
            canvas.create_rectangle(x, px(5), right, px(24), fill=p['soft'], outline='')
            for item, start, end in pieces:
                a = min(right - 2, x + int((right - x) * start))
                b = min(right, max(a + 2, x + round((right - x) * end)))
                color = p['highlight'] if selected or _recording_key(item) in (self.active_key, self._playing_file) else '#648493'
                canvas.create_rectangle(a, px(5), b, px(24), fill=color, outline='')
            tone = 'highlight' if selected else ('text' if pieces else 'muted')
            canvas.create_text((x+right)/2, px(36), text=f'{hour:02d}', font=('Segoe UI', 9), fill=p[tone])

    def set_active(self, item):
        key = playback_key(item)
        if item is None:
            self.set_position(None, 0)
        if self.active_key != key:
            self._position = None
            self._playing_file = None
            self.active_key = key
            self._paint_list()
            self._paint_hours()

    def _row_interval(self, item):
        if not isinstance(item, RecordingRange):
            begin = self._day_second(_parse_recording_time(item.start_time))
            return begin, begin + item.duration_seconds, 1
        parts = item.parts
        if self.hour is not None:
            # Show the bounds of files intersecting the zoomed hour. Playback
            # still owns the entire range and can continue into the next hour.
            left = datetime.combine(self.day, datetime.min.time()) + timedelta(hours=self.hour)
            right = left + timedelta(hours=1)
            parts = [part for part in parts if part.start < right and part.end > left] or parts
        return self._day_second(parts[0].start), self._day_second(parts[-1].end), len(parts)

    def _paint_list(self, _event=None):
        c, p, px = self.canvas, self.p, self.ui.px
        w, h = c.winfo_width(), self._row_h
        c.delete('all')
        c.configure(scrollregion=(0, 0, w, h * len(self.visible)))
        if w < 5:
            return
        if not self.visible:
            empty = 'No recordings in this hour' if self.items and self.hour is not None else self._empty
            c.create_text(w/2, px(28), text=empty, anchor='n', justify='center', fill=p['muted'],
                          width=max(1, w-px(15)), font=('Segoe UI', 10))
            return
        for i, item in enumerate(self.visible):
            selected = self.active_key == playback_key(item)
            if not self.timeline:
                selected = selected or self._playing_file == _recording_key(item)
            tone = 'highlight' if selected else 'text'
            y = h * i + h//2
            if selected:
                c.create_rectangle(0, h*i+1, w, h*(i+1)-1, fill=p['selected'], outline='')
            c.create_image(px(19), y, image=self.ui.icon('play', 'disabled' if self._saving else tone, 14))
            if self.timeline:
                begin, finish, files = self._row_interval(item)
                c.create_text(px(38), y-px(10), text=f'{clock_text(begin)} – {clock_text(finish)}',
                              font=('Segoe UI Semibold', 10), anchor='w', fill=p[tone])
                label = f"{duration_text(finish - begin)}  ·  {files} file{'s' if files != 1 else ''}"
                c.create_text(px(38), y+px(11), text=label, font=('Segoe UI', 9), anchor='w', fill=p['muted'])
                continue
            c.create_text(px(38), y, text=item.start_time.split(' ')[-1] or 'Unknown', anchor='w',
                          fill=p[tone], font=('Segoe UI Semibold', 10))
            duration = duration_text(item.duration_seconds) if item.duration_seconds else '–'
            c.create_text(w-px(47), y, text=duration, anchor='e', font=('Segoe UI', 9),
                          fill=p['highlight' if selected else 'muted'])
            key = _recording_key(item)
            x = w - px(18)
            if key in self._queue:
                number = self._queue[key]
                c.create_text(x, y, text=str(number) if number else '↓', fill=p['highlight'],
                              font=('Segoe UI Semibold', 10 if number else 14))
            elif key in self._results:
                color, _ = self._results[key]
                symbol = {'highlight': '✓', 'danger': '!', 'warn': '!', 'muted': '×'}[color]
                c.create_text(x, y, text=symbol, fill=p[color], font=('Segoe UI Semibold', 12))
            else:
                c.create_image(x, y, image=self.ui.icon('download', 'muted', 17))
        self._highlight()

    def _highlight(self):
        self.canvas.delete('cursor')
        if self._cursor is not None:
            y = self._cursor * self._row_h
            self.canvas.create_rectangle(1, y+1, self.canvas.winfo_width()-1, y+self._row_h-1,
                                         outline=self.p['highlight'], tags='cursor')

    def _leave(self, _event=None):
        self._cursor = None
        self._highlight()
        self.ui.hide_hint()

    def _wheel(self, event):
        self.ui.hide_hint()
        self.canvas.yview_scroll((-1 if event.delta > 0 else 1) * max(1, abs(event.delta)//120) * 2, 'units')
        self._hover(event)

    def _move(self, delta):
        if not self.visible:
            return
        c = self.canvas
        if self._cursor is None:
            self._cursor = max(0, int(c.canvasy(0) // self._row_h))
        self._cursor = min(len(self.visible)-1, max(0, self._cursor+delta))
        top = self._cursor * self._row_h
        if top < c.canvasy(0) or top + self._row_h > c.canvasy(c.winfo_height()):
            c.yview_moveto(self._cursor / len(self.visible))
        self._highlight()

    def _hover(self, event):
        row = int(self.canvas.canvasy(event.y) // self._row_h)
        self._target_save = not self.timeline and event.x >= self.canvas.winfo_width() - self.ui.px(36)
        can_queue = self._saving and self._target_save
        if self._saving:
            self.canvas.configure(cursor='hand2' if can_queue else '')
        if not 0 <= row < len(self.visible) or (self._busy and not can_queue):
            self._leave()
            return
        if self._cursor != row:
            self._cursor = row
            self._highlight()

    def _file_details(self):
        if self._cursor is None or (self._busy and not self._saving):
            return ''
        item = self.visible[self._cursor]
        if self.timeline:
            return 'Play interval. Open Files to download individual recordings.'
        size = f'  ·  {item.file_length:,} KB' if item.file_length else ''
        key = _recording_key(item)
        if key in self._queue:
            number = self._queue[key]
            return f'Queued #{number} · Click to remove' if number else 'Downloading now'
        label = ('Add to queue' if self._saving else 'Save MP4') if self._target_save else item.title
        if key in self._results:
            label = f'{self._results[key][1]}\n{label}'
        period = f'{item.start_time} – {item.end_time}' if item.end_time else item.start_time
        return f'{label}{size}\n{period}\n{item.file_name}'.strip()

    def _activate(self, save):
        if self._cursor is not None and (not self._busy or (self._saving and save and not self.timeline)):
            item = self.visible[self._cursor]
            if not self.timeline:
                (self._save if save else self._play)(item)
            elif not save:
                second = self._day_second(_parse_recording_time(item.start_time))
                offset = max(0, self._window()[0] - second)
                self.jump_time.set(clock_text(second + offset))
                self._period_label()
                self._play(item, offset)

    def _click(self, event):
        self.canvas.focus_set()
        self._hover(event)
        self._activate(self._target_save)

    def set_downloads(self, jobs, results):
        self._queue = {key: i for i, key in enumerate(jobs)}
        self._results = dict(results)
        if jobs:
            current, _ = next(iter(jobs.values()))
            when = current.start_time.split(' ')[-1]
            self.queue_label.configure(text=f'Saving {when}   ·   {len(jobs) - 1} queued')
            self.queue_label.pack(fill='x', before=self.progress_label, pady=(0, self.ui.px(4)))
        else:
            self.queue_label.pack_forget()
        if len(jobs) > 1:
            self.clear_queue.pack(side='left')
        else:
            self.clear_queue.pack_forget()
        self._paint_list()

    def clear_progress(self):
        self.progress_bar.stop()
        self.progress.pack_forget()

    def show_progress(self, value, text, color, active, cancelling):
        self.progress.pack(side='bottom', fill='x', before=self.list_host)
        self.progress_label.configure(text=text, fg=color or self.p['text'])
        if active:
            self.actions.pack(fill='x', pady=(6, 0))
            self.progress_cancel.pack(side='right')
            self.ui.set_enabled(self.progress_cancel, not cancelling)
        else:
            self.progress_cancel.pack_forget()
            self.actions.pack_forget()
        if value is None:
            if str(self.progress_bar.cget('mode')) != 'indeterminate':
                self.progress_bar.configure(mode='indeterminate')
                self.progress_bar.start(15)
        else:
            self.progress_bar.stop()
            self.progress_bar.configure(mode='determinate', value=min(100, max(0, value)))
