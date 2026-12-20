"""Event feed widgets. The viewer keeps the full images and original bytes."""
from __future__ import annotations

import re
import tkinter as tk

from PIL import Image, ImageTk

from ..core.service import MonitorMessage


def event_time(timestamp: str) -> tuple[str, str]:
    # Keep the camera's clock. Some services send only month and day.
    stamp = (timestamp or '').strip()
    match = re.fullmatch(r'((?:\d{4}[-/])?\d{2}[-/]\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)', stamp)
    if match:
        return match[1].replace('/', '-'), match[2]
    return '', stamp or 'Time unavailable'


def day_heading(parent, ui, day):
    p, px = ui.colors, ui.px
    row = tk.Frame(parent, bg=p['panel'])
    row.pack(fill='x', padx=px(3), pady=(px(4), px(8)))
    tk.Label(row, text=day, font=('Segoe UI Semibold', 9), fg=p['muted'], bg=p['panel'],
             padx=0, pady=0).pack(side='left')
    tk.Frame(row, height=1, bg=p['border']).pack(fill='x', expand=True, side='left', padx=(px(10), 0))


def _wrap(event):
    event.widget.configure(wraplength=max(1, event.width))


class EventCard(tk.Frame):
    def __init__(self, parent, ui, item: MonitorMessage, clock: str):
        self.ui = ui
        p, px = ui.colors, ui.px
        self._inset = px(10)
        super().__init__(parent, bg=p['soft'], padx=self._inset, pady=px(8))
        self._previews: list[tuple[tk.Label, Image.Image, int]] = []
        self.photos: list[ImageTk.PhotoImage] = []
        self._preview_width = None
        self._save = None
        self.header = tk.Frame(self, bg=p['soft'])
        self.header.pack(fill='x')
        self.header.columnconfigure(1, weight=1)
        self.header.rowconfigure(0, minsize=px(24))
        icon, tone = {
            'Person detected': ('person', 'highlight'),
            'Motion detected': ('motion', 'warn'),
        }.get(item.title, ('messages', 'muted'))
        tk.Label(self.header, image=ui.icon(icon, tone, 17), bg=p['soft'], bd=0).grid(
            row=0, column=0, padx=(0, px(7)))
        title = tk.Label(self.header, text=item.title, fg=p['text'], bg=p['soft'], anchor='w',
                         font=('Segoe UI Semibold', 10), justify='left', padx=0, pady=0)
        title.grid(row=0, column=1, sticky='ew')
        title.bind('<Configure>', _wrap)
        time = tk.Label(self.header, text=clock, fg=p['muted'], bg=p['soft'], anchor='w',
                        font=('Segoe UI', 9), justify='left', padx=0, pady=0)
        if re.fullmatch(r'\d{2}:\d{2}(?::\d{2})?', clock):
            time.grid(row=0, column=2, padx=(px(6), 0))
            if item.timestamp:
                ui.hint(time, item.timestamp)
        else:
            time.grid(row=1, column=1, columnspan=2, sticky='ew', pady=(px(2), 0))
            time.bind('<Configure>', _wrap)
        if item.detail and item.detail != item.title:
            detail = tk.Label(self, text=item.detail[:120], fg=p['muted'], bg=p['soft'], anchor='w',
                              font=('Segoe UI', 9), justify='left', padx=0, pady=0)
            detail.pack(fill='x', pady=(px(3), 0))
            detail.bind('<Configure>', _wrap)
            if len(item.detail) > 120:
                ui.hint(detail, item.detail)

        self.body = tk.Frame(self, bg=p['soft'])
        self.body.pack(fill='x')
        if item.image_urls or item.image_url:
            placeholder = tk.Frame(self.body, bg=p['panel'], height=px(68))
            placeholder.pack(fill='x', pady=(px(6), 0))
            tk.Label(placeholder, text='Loading image…', font=('Segoe UI', 9),
                     fg=p['muted'], bg=p['panel']).place(relx=0.5, rely=0.5, anchor='center')

    def set_images(self, images, *, show, save):
        ui, p, px = self.ui, self.ui.colors, self.ui.px
        for child in self.body.winfo_children():
            child.destroy()
        if self._save is not None:
            self._save.destroy()
            self._save = None
        self._previews.clear()
        self.photos.clear()
        self._preview_width = None
        if not images:
            tk.Label(self.body, text='Image unavailable', fg=p['muted'], bg=p['soft'],
                     font=('Segoe UI', 9)).pack(anchor='w', pady=(px(4), 0))
            return
        for index, thumb, can_save in images:
            row = tk.Frame(self.body, bg=p['soft'])
            row.pack(fill='x', pady=(px(6), 0))
            reserved = 0
            if can_save:
                # Put the single action in the heading, clear of both lenses.
                # For multiple photos, keep each action beside its own photo.
                single = len(images) == 1
                button = ui.button(self.header if single else row, lambda i=index: save(i),
                                   icon='download', tip='Save original image', variant='Card',
                                   size=16, padx=5, pady=4)
                if single:
                    self._save = button
                    button.grid(row=0, column=3, padx=(px(5), 0))
                else:
                    button.pack(side='right', padx=(px(6), 0))
                    reserved = button.winfo_reqwidth() + px(6)
            label = tk.Label(row, bd=0, padx=0, pady=0, bg=p['panel'], cursor='hand2',
                             highlightthickness=1, highlightbackground=p['soft'],
                             highlightcolor=p['highlight'], takefocus=True)
            label.pack(fill='x', expand=True)
            for action in ('<Button-1>', '<Return>', '<space>'):
                label.bind(action, lambda _event, i=index: show(i))
            label.bind('<Enter>', lambda e: e.widget.configure(highlightbackground=p['highlight']))
            label.bind('<Leave>', lambda e: e.widget.configure(highlightbackground=p['soft']))
            self._previews.append((label, thumb, reserved))
        self.fit_images(self.master.winfo_width())

    def fit_images(self, width):
        if not self._previews:
            return
        px = self.ui.px
        # Account for the card insets and the 1 px focus ring on each side.
        inner = (width if width > 1 else px(245)) - 2 * self._inset - 2
        if inner == self._preview_width:
            return
        self._preview_width = inner
        self.photos.clear()
        for label, thumb, reserved in self._previews:
            image = thumb.copy()
            image.thumbnail((max(1, inner - reserved), px(180)), Image.Resampling.LANCZOS)
            photo = ImageTk.PhotoImage(image, master=label)
            self.photos.append(photo)
            label.configure(image=photo)
