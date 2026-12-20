"""Recording sidebar and hour strip. Filtering uses the already loaded day."""
from __future__ import annotations

from datetime import date, datetime, timedelta
import tkinter as tk

from ..core.service import RecordingItem, _parse_recording_time, _recording_key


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
    def __init__(self, parent, strip_parent, controls, *, refresh, play, save, cancel):
        self.ui = controls
        self.p = p = controls.colors
        px = controls.px
        super().__init__(parent, bg=p['panel'])
        self.day = date.today()
        self._today = self.day
        self.items = []
        self.hour = None
        self.segments = hourly_segments([], self.day)
        self.visible = []
        self.active_key = None
        self._refresh = refresh
        self._play = play
        self._save = save
        self._busy = None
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
        self.progress_label = tk.Label(self.progress, font=('Segoe UI', 9), fg=p['text'], bg=p['soft'],
                                       anchor='w', justify='left', wraplength=px(230))
        self.progress_label.pack(fill='x')
        self.progress_label.bind('<Configure>', lambda e: self.progress_label.configure(wraplength=max(100, e.width - 4)))
        self.progress_cancel = controls.button(self.progress, cancel, text='Cancel', pady=4)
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
        self.hours = tk.Canvas(self.strip, width=1, height=px(48), bg=p['panel'], highlightthickness=0)
        self.hours.pack(fill='x', expand=True)
        self.hours.bind('<Configure>', self._paint_hours)
        self.hours.bind('<Button-1>', self._hour_click)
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
        if busy == self._busy and self._today == date.today():
            return
        self._busy = busy
        self._today = date.today()
        for button in (self.previous, self.date_button, self.refresh):
            self.ui.set_enabled(button, not busy)
        self.ui.set_enabled(self.next, not busy and self.day < self._today)
        self.canvas.configure(cursor='' if busy else 'hand2')

    def show_loading(self):
        self.set_busy(True, False)
        self._empty = 'Loading recordings…'
        self.visible = []
        self.segments = hourly_segments([], self.day)
        self.items = []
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

    def select_hour(self, hour):
        self.hour = hour
        self.visible = self.items if hour is None else [item for item, _, _ in self.segments[hour]]
        count = len(self.visible)
        self.count.configure(text=f"{count} {'clip' if count == 1 else 'clips'}" if self.items else 'Recordings')
        self.period.configure(text='All day' if hour is None else f'{hour:02d}:00 – {hour:02d}:59')
        self.ui.select(self.all_hours, hour is None)
        self._leave()
        self.canvas.yview_moveto(0)
        self._paint_list()
        self._paint_hours()

    def _hour_at(self, x):
        return min(23, max(0, x * 24 // max(1, self.hours.winfo_width())))

    def _hour_click(self, event):
        hour = self._hour_at(event.x)
        if self.segments[hour]:
            self.select_hour(None if self.hour == hour else hour)

    def _hour_hover(self, event):
        self.hours.delete('hover')
        hour = self._hour_at(event.x)
        self.hours.configure(cursor='hand2' if self.segments[hour] else '')
        if self.segments[hour]:
            cell = self.hours.winfo_width() / 24
            self.hours.create_line(hour*cell + 1, 1, (hour+1)*cell - 1, 1,
                                   fill=self.p['highlight'], width=2, tags='hover')

    def _paint_hours(self, _event=None):
        canvas, p, px = self.hours, self.p, self.ui.px
        canvas.delete('all')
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
                color = p['highlight'] if selected or _recording_key(item) == self.active_key else '#648493'
                canvas.create_rectangle(a, px(5), b, px(24), fill=color, outline='')
            tone = 'highlight' if selected else ('text' if pieces else 'muted')
            canvas.create_text((x+right)/2, px(36), text=f'{hour:02d}', font=('Segoe UI', 9), fill=p[tone])

    def set_active(self, item):
        key = _recording_key(item) if item else None
        if self.active_key != key:
            self.active_key = key
            self._paint_list()
            self._paint_hours()

    def _paint_list(self, _event=None):
        c, p, px = self.canvas, self.p, self.ui.px
        w, h = c.winfo_width(), self._row_h
        c.delete('all')
        c.configure(scrollregion=(0, 0, w, h * len(self.visible)))
        if w < 5:
            return
        if not self.visible:
            c.create_text(w/2, px(28), text=self._empty, anchor='n', justify='center', fill=p['muted'],
                          width=max(1, w-px(15)), font=('Segoe UI', 10))
            return
        for i, item in enumerate(self.visible):
            selected = self.active_key == _recording_key(item)
            tone = 'highlight' if selected else 'text'
            y = h * i + h//2
            if selected:
                c.create_rectangle(0, h*i+1, w, h*(i+1)-1, fill=p['selected'], outline='')
            c.create_image(px(19), y, image=self.ui.icon('play', tone, 14))
            c.create_text(px(38), y, text=item.start_time.split(' ')[-1] or 'Unknown', anchor='w',
                          fill=p[tone], font=('Segoe UI Semibold', 10))
            duration = duration_text(item.duration_seconds) if item.duration_seconds else '–'
            c.create_text(w-px(47), y, text=duration, anchor='e', font=('Segoe UI', 9),
                          fill=p['highlight' if selected else 'muted'])
            c.create_image(w-px(18), y, image=self.ui.icon('download', 'muted', 17))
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
        if not 0 <= row < len(self.visible) or self._busy:
            self._leave()
            return
        self._target_save = event.x >= self.canvas.winfo_width() - self.ui.px(36)
        if self._cursor != row:
            self._cursor = row
            self._highlight()

    def _file_details(self):
        if self._cursor is None or self._busy:
            return ''
        item = self.visible[self._cursor]
        size = f'  ·  {item.file_length:,} KB' if item.file_length else ''
        label = 'Save MP4' if self._target_save else item.title
        period = f'{item.start_time} – {item.end_time}' if item.end_time else item.start_time
        return f'{label}{size}\n{period}\n{item.file_name}'.strip()

    def _activate(self, save):
        if self._cursor is not None and not self._busy:
            (self._save if save else self._play)(self.visible[self._cursor])

    def _click(self, event):
        self.canvas.focus_set()
        self._hover(event)
        self._activate(event.x >= self.canvas.winfo_width() - self.ui.px(36))

    def clear_progress(self):
        self.progress_bar.stop()
        self.progress.pack_forget()

    def show_progress(self, value, text, color, active, cancelling):
        self.progress.pack(side='bottom', fill='x', before=self.list_host)
        self.progress_label.configure(text=text, fg=color or self.p['text'])
        if active:
            self.progress_cancel.pack(anchor='e', pady=(6, 0))
            self.ui.set_enabled(self.progress_cancel, not cancelling)
        else:
            self.progress_cancel.pack_forget()
        if value is None:
            if str(self.progress_bar.cget('mode')) != 'indeterminate':
                self.progress_bar.configure(mode='indeterminate')
                self.progress_bar.start(15)
        else:
            self.progress_bar.stop()
            self.progress_bar.configure(mode='determinate', value=min(100, max(0, value)))
