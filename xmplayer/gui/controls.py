"""Shared Tk controls for the viewer. Icons are drawn at the window's DPI."""
from __future__ import annotations

import math
import tkinter as tk
from tkinter import ttk

from PIL import Image, ImageDraw, ImageTk


def _draw_icon(name: str, color: str, size: int) -> Image.Image:
    # Draw on a 24-unit grid, supersampled so diagonal lines stay smooth at 16 px.
    scale = 6
    image = Image.new('RGBA', (24 * scale, 24 * scale))
    draw = ImageDraw.Draw(image)
    stroke = round(1.8 * scale)

    def points(*coords):
        return tuple(round(x * scale) for x in coords)

    def line(*coords):
        draw.line(points(*coords), color, stroke, joint='curve')

    def box(x, y, right, bottom, radius=2):
        draw.rounded_rectangle(points(x, y, right, bottom), radius * scale, outline=color, width=stroke)

    if name == 'video':
        box(1, 5, 16, 19, 3)
        line(16, 10, 22, 6, 22, 18, 16, 14)
    elif name == 'live':
        draw.ellipse(points(9.5, 9.5, 14.5, 14.5), fill=color)
        for r in (6.6, 11):
            for start in (-45, 135):
                draw.arc(points(12-r, 12-r, 12+r, 12+r), start, start + 90, color, stroke)
    elif name == 'recordings':
        draw.arc(points(2, 2, 22, 22), 180, 504, color, stroke)
        line(2, 5, 2, 12, 9, 12)
        line(12, 6, 12, 12, 16, 15)
    elif name == 'messages':
        draw.arc(points(5, 3, 19, 17), 180, 360, color, stroke)
        line(5, 10, 5, 13, 3, 17, 21, 17, 19, 13, 19, 10)
        draw.arc(points(9, 16, 15, 22), 15, 165, color, stroke)
    elif name == 'person':
        draw.ellipse(points(7.5, 2, 16.5, 11), outline=color, width=stroke)
        line(4, 22, 4, 20)
        draw.arc(points(3, 13, 21, 27), 180, 360, color, stroke)
        line(20, 20, 20, 22)
    elif name == 'motion':
        line(1, 13, 6, 13, 10, 4, 14, 20, 18, 11, 23, 11)
    elif name == 'settings':
        draw.ellipse(points(4, 4, 20, 20), outline=color, width=stroke)
        draw.ellipse(points(9, 9, 15, 15), outline=color, width=stroke)
        for i in range(8):
            c, s = math.cos(i * math.pi / 4), math.sin(i * math.pi / 4)
            draw.line(points(12+7*c, 12+7*s, 12+11*c, 12+11*s), color, 3 * scale)
    elif name == 'refresh':
        draw.arc(points(2, 2, 22, 22), 4, 319, color, stroke)
        line(20, 1, 20, 8, 13, 8)
    elif name in ('play-disc', 'stop-disc'):
        draw.ellipse(points(0.5, 0.5, 23.5, 23.5), fill=color)
        if name == 'play-disc':
            draw.polygon(points(9, 6.5, 17.5, 12, 9, 17.5), fill=(0, 0, 0, 0))
        else:
            draw.rounded_rectangle(points(8, 8, 16, 16), scale, fill=(0, 0, 0, 0))
    elif name == 'pause':
        for x in (5, 14):
            draw.rounded_rectangle(points(x, 3, x+5, 21), scale, fill=color)
    elif name == 'play':
        draw.polygon(points(6, 3, 21, 12, 6, 21), fill=color)
    elif name == 'calendar':
        box(2, 4, 22, 22, 3)
        line(3, 10, 21, 10)
        for x in (7, 17):
            line(x, 1, x, 7)
    elif name in ('previous', 'next'):
        x = 15 if name == 'previous' else 9
        line(x, 5, 24-x, 12, x, 19)
    elif name == 'download':
        line(12, 2, 12, 15)
        line(6.5, 9.5, 12, 15, 17.5, 9.5)
        line(3, 15, 3, 21, 21, 21, 21, 15)
    elif name == 'screenshot':
        line(2, 6, 7, 6, 9, 3, 15, 3, 17, 6, 22, 6, 22, 20, 2, 20, 2, 6)
        draw.ellipse(points(7.5, 8.5, 16.5, 17.5), outline=color, width=stroke)
    elif name in ('fullscreen', 'restore'):
        a, b = (3, 9) if name == 'fullscreen' else (9, 3)
        for x in (a, 24-a):
            for y in (a, 24-a):
                line(b if x == a else 24-b, y, x, y, x, b if y == a else 24-b)
    elif name in ('horizontal', 'vertical', 'upper', 'lower'):
        box(1, 4, 23, 20)
        if name == 'horizontal':
            line(12, 5, 12, 19)
        else:
            line(2, 12, 22, 12)
            if name in ('upper', 'lower'):
                y = 7 if name == 'upper' else 14
                draw.rectangle(points(4, y, 20, y+3), fill=color)
    elif name == 'ptz':
        draw.ellipse(points(4, 4, 20, 20), outline=color, width=stroke)
        for x in (1, 23):
            line(x, 12, 7 if x == 1 else 17, 12)
            line(12, x, 12, 7 if x == 1 else 17)
    else:
        raise ValueError(f'Unknown icon: {name}')
    return image.resize((size, size), Image.Resampling.LANCZOS)


class Controls:
    def __init__(self, root, palette):
        self.root = root
        self.colors = palette
        self.scale = root.winfo_fpixels('1i') / 96
        self._icons = {}
        self._tip_id = None
        self._tip = tk.Label(root, bg=palette['border'], fg=palette['text'], justify='left',
                             font=('Segoe UI', 9), padx=9, pady=5, wraplength=self.px(330))
        self._make_button_styles()
        self._scroll_style = self._make_scroll_style()

    def _make_button_styles(self):
        style, p = ttk.Style(self.root), self.colors
        # Use the same flat surface on every platform, without the native button border.
        style.layout('Viewer.TButton', [('Button.padding', {'sticky': 'nswe', 'children': [
            ('Button.label', {'sticky': 'nswe'})]})])
        style.configure('Viewer.TButton', font=('Segoe UI Semibold', 10), anchor='center',
                        width=0, relief='flat', shiftrelief=0, embossed=False)
        for name, surface, tone in (('Viewer.TButton', 'panel', 'text'),
                                    ('Tab.Viewer.TButton', 'panel', 'muted'),
                                    ('Card.Viewer.TButton', 'soft', 'muted')):
            style.configure(name, background=p[surface], foreground=p[tone])
            style.map(name, background=[('disabled', p[surface]), ('pressed', p['border']),
                                        ('selected', p['selected']), ('active', p['border']),
                                        ('focus', p['border']), ('!disabled', p[surface])],
                      foreground=[('disabled', p['disabled']), ('selected', p['highlight']),
                                  ('active', p['text']), ('!disabled', p[tone])])

    def _make_scroll_style(self):
        style = ttk.Style(self.root)
        if 'clam' not in style.theme_names():
            return 'Vertical.TScrollbar'
        name = 'Viewer.Vertical.TScrollbar'
        trough = 'Viewer.Vertical.Scrollbar.trough'
        thumb = 'Viewer.Vertical.Scrollbar.thumb'
        for element in (trough, thumb):
            if element not in style.element_names():
                style.element_create(element, 'from', 'clam', element.removeprefix('Viewer.'))
        style.layout(name, [(trough, {'sticky': 'nswe', 'children': [
            (thumb, {'unit': '1', 'sticky': 'nswe'})]})])
        p = self.colors
        style.configure(name, troughcolor=p['panel'], background=p['border'], gripcount=0,
                        arrowsize=self.px(9), bordercolor=p['panel'], lightcolor=p['border'], darkcolor=p['border'])
        style.map(name, background=[('active', p['muted'])])
        return name

    def scrollbar(self, parent, command):
        return ttk.Scrollbar(parent, orient='vertical', style=self._scroll_style, command=command)

    def progress_bar(self, parent):
        style = ttk.Style(self.root)
        if 'clam' not in style.theme_names():
            return ttk.Progressbar(parent, maximum=100)
        name = 'Viewer.Horizontal.TProgressbar'
        trough = 'Viewer.Horizontal.Progressbar.trough'
        bar = 'Viewer.Horizontal.Progressbar.pbar'
        for element in (trough, bar):
            if element not in style.element_names():
                style.element_create(element, 'from', 'clam', element.removeprefix('Viewer.'))
        style.layout(name, [(trough, {'sticky': 'nswe', 'children': [
            (bar, {'side': 'left', 'sticky': 'ns'})]})])
        p = self.colors
        style.configure(name, troughcolor=p['border'], background=p['highlight'], thickness=self.px(5),
                        borderwidth=0, lightcolor=p['highlight'], darkcolor=p['highlight'], bordercolor=p['border'])
        return ttk.Progressbar(parent, style=name, maximum=100)

    def px(self, n):
        return round(n * self.scale)

    def seek_bar(self, width, total, elapsed, start, end, preview):
        # Supersample only the narrow strip occupied by the thumb. All layers
        # share a centerline, including at fractional Windows display scales.
        scale = 4
        pad = self.px(7)
        span = max(1, width - 2 * pad)
        thickness = self.px(4)
        height = 2 * pad + thickness % 2
        image = Image.new('RGB', (width * scale, height * scale), self.colors['panel'])
        draw = ImageDraw.Draw(image)
        y = image.height // 2
        radius = thickness * scale // 2

        def point(seconds):
            return round(scale * (pad + span * min(1, max(0, seconds / total))))

        for a, b, color in ((0, total, 'border'), (start, end, 'muted'), (0, elapsed, 'highlight')):
            left, right = point(a), point(b)
            if right > left:
                # Pillow includes both end pixels in the bounding box.
                draw.rounded_rectangle((left - radius, y - radius, right + radius - 1, y + radius - 1),
                                       radius=radius, fill=self.colors[color])
        x, r = point(elapsed), self.px(6 if preview else 5) * scale
        draw.ellipse((x - r, y - r, x + r - 1, y + r - 1), fill=self.colors['highlight'])
        strip = image.resize((width, height), Image.Resampling.BOX)
        return ImageTk.PhotoImage(strip, master=self.root)

    def icon(self, name, tone='text', size=18):
        key = name, tone, size
        if key not in self._icons:
            image = _draw_icon(name, self.colors[tone], self.px(size))
            self._icons[key] = ImageTk.PhotoImage(image, master=self.root)
        return self._icons[key]

    def button_icon(self, name, size=18, tone='text'):
        # A classic Tk button stipples disabled images on Windows. ttk can use
        # an independently rendered icon while keeping the real disabled state.
        return (self.icon(name, tone, size), 'disabled', self.icon(name, 'disabled', size),
                'selected', self.icon(name, 'highlight', size))

    def button(self, parent, command, *, text='', icon=None, tip='', size=18, padx=9, pady=8,
               variant='', tone=None):
        style = f'{variant}.Viewer.TButton' if variant else 'Viewer.TButton'
        button = ttk.Button(parent, text=text, command=command, style=style, cursor='hand2',
                            compound='left' if text and icon else 'none', padding=(self.px(padx), self.px(pady)))
        if icon:
            button.configure(image=self.button_icon(icon, size, tone or ('muted' if variant else 'text')))
        if tip:
            self.hint(button, tip)
        return button

    @staticmethod
    def set_enabled(button, enabled):
        button.configure(state='normal' if enabled else 'disabled', cursor='hand2' if enabled else '')

    @staticmethod
    def select(button, selected):
        button.state(['selected' if selected else '!selected'])

    def hint(self, widget, text, *, follow=False):
        def display():
            self._tip_id = None
            if not widget.winfo_viewable():
                return
            message = text() if callable(text) else text
            if not message:
                return
            self._tip.configure(text=message)
            x = widget.winfo_rootx() - self.root.winfo_rootx()
            y = widget.winfo_rooty() - self.root.winfo_rooty()
            x = min(x, self.root.winfo_width() - self._tip.winfo_reqwidth() - 6)
            above = y - self._tip.winfo_reqheight() - 5
            y = above if above > 0 else y + widget.winfo_height() + 5
            if follow:
                # Keep the pointer over the list while revealing file details.
                x = widget.winfo_rootx() - self.root.winfo_rootx() - self._tip.winfo_reqwidth() - 12
                y = min(self.root.winfo_pointery() - self.root.winfo_rooty(),
                        self.root.winfo_height() - self._tip.winfo_reqheight() - 5)
            self._tip.place(x=max(5, x), y=y)
            self._tip.lift()

        def schedule(_event):
            self.hide_hint()
            self._tip_id = self.root.after(450, display)

        widget.bind('<Enter>', schedule, add='+')
        if follow:
            widget.bind('<Motion>', schedule, add='+')
        for event in ('<Leave>', '<ButtonPress>', '<Unmap>'):
            widget.bind(event, self.hide_hint, add='+')

    def hide_hint(self, _event=None):
        if self._tip_id:
            self.root.after_cancel(self._tip_id)
            self._tip_id = None
        if self._tip.winfo_exists():
            self._tip.place_forget()
