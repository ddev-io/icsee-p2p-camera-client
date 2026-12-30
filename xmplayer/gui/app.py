from __future__ import annotations

from collections import deque
from io import BytesIO
import importlib
import json
import queue
import ssl
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any
import urllib.request

from ..config.loader import MonitorConfig, load_monitor_config, validate_connection_credentials
from ..config.settings import read_settings, save_settings
from ..core.service import (
    _recording_key,
    CaptureArtifacts,
    MonitorCancelled,
    MonitorCaptureError,
    MonitorMessage,
    RecordingItem,
    describe_capture_failure,
    discover_cloud_device_ids,
    fetch_device_recordings,
    fetch_monitor_messages,
    run_monitor_live_stream,
)
from ..core.ptz import PtzCommandQueue
from ..core.timeline import RecordingRange, playback_key
from ..media.live_video import LiveVideoDecoder, LiveVideoError, load_av
from ..media.audio_player import G711AudioPlayer
from ..media.recording_player import PLAYBACK_SPEEDS, RecordingPlayer
from ..media.stream_stats import StreamStats
from ..media.saving import SaveError, file_stem, save_message_image, save_recording


class _PlaybackSession:
    """Resources that must never be shared with a subsequent Play request."""

    def __init__(self) -> None:
        self.cancelled = threading.Event()
        self.attempt_stop = threading.Event()
        self.ptz = PtzCommandQueue()
        self.local_ptz_ready = threading.Event()
        self.local_source = ""
        self.stats = StreamStats()
        self.clip: RecordingPlayer | None = None
        self.clip_ended = False
        self.live_frames: deque[Any] = deque(maxlen=1)
        self.media_seen = False
        self.audio: G711AudioPlayer | None = None
        self.media_lock = threading.Lock()

    def cancel(self) -> None:
        self.cancelled.set()
        self.attempt_stop.set()
        self.ptz.clear()
        self.live_frames.clear()
        if self.audio is not None:
            threading.Thread(target=self.release_media, daemon=True, name='xmplayer-media-stop').start()

    def release_media(self) -> None:
        with self.media_lock:
            audio, self.audio = self.audio, None
        if audio is not None:
            audio.stop()


def _load_palette(config: MonitorConfig) -> dict[str, str]:
    palette = {
        'bg': '#0d131a', 'panel': '#121a22', 'surface': '#080e14', 'border': '#293745',
        'text': '#e9f0f7', 'muted': '#a3b4c6', 'disabled': '#63778a',
        'accent': '#107760', 'highlight': '#6ce0bc',
        'selected': '#173b35', 'soft': '#1c2732', 'warn': '#ffc36a', 'danger': '#ff8985',
    }
    palette_path = config.project_root / 'xmplayer' / 'assets' / 'monitor_palette.json'
    try:
        palette.update(json.loads(palette_path.read_text(encoding='utf-8')))
    except (OSError, ValueError, TypeError):
        pass
    return palette


def _blend_hex_color(foreground: str, background: str, alpha: float) -> str:
    try:
        fg = str(foreground or '').strip().lstrip('#')
        bg = str(background or '').strip().lstrip('#')
        if len(fg) != 6 or len(bg) != 6:
            return foreground
        alpha = min(max(float(alpha), 0.0), 1.0)
        channels = []
        for index in range(0, 6, 2):
            fg_value = int(fg[index:index + 2], 16)
            bg_value = int(bg[index:index + 2], 16)
            channels.append(round(fg_value * alpha + bg_value * (1.0 - alpha)))
        return '#{:02x}{:02x}{:02x}'.format(*channels)
    except Exception:
        return foreground


def _startup_issues(config: MonitorConfig) -> list[str]:
    issues: list[str] = []
    try:
        importlib.import_module('tkinter')
    except Exception as exc:
        issues.append(f'tkinter is unavailable: {exc}')
    try:
        importlib.import_module('PIL.ImageTk')
    except Exception as exc:
        issues.append(f'Pillow ImageTk bridge is unavailable: {exc}')
    login_issue = validate_connection_credentials(config)
    if login_issue:
        issues.append(login_issue)
    return issues


def _show_startup_error(message: str) -> None:
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        messagebox.showerror('xmplayer startup error', message)
        root.destroy()
    except Exception:
        print(message)




def _save_device_id(config_path: Path, device_id: str) -> None:
    clean_device_id = str(device_id or '').strip()
    if not clean_device_id:
        raise ValueError('device ID is empty')
    raw = read_settings(config_path)
    raw['device_id'] = clean_device_id
    save_settings(config_path, raw)


def _fit_size(src_w: int, src_h: int, box_w: int, box_h: int) -> tuple[int, int]:
    if src_w <= 0 or src_h <= 0 or box_w <= 0 or box_h <= 0:
        return max(box_w, 1), max(box_h, 1)
    scale = min(box_w / src_w, box_h / src_h)
    return max(int(src_w * scale), 1), max(int(src_h * scale), 1)


def _stacked_split_view(pil_image, image_factory):
    src_w, src_h = pil_image.size
    if src_w < 4 or src_h < 4:
        return pil_image
    tile_h = max(src_h // 2, 1)
    tile_w = min(src_w, max(int(round(tile_h * 16 / 9)), 1))
    left = max((src_w - tile_w) // 2, 0)
    right = min(left + tile_w, src_w)
    upper = pil_image.crop((left, 0, right, tile_h))
    lower = pil_image.crop((left, src_h - tile_h, right, src_h))
    out = image_factory.new(pil_image.mode, (upper.width + lower.width, tile_h), 0)
    out.paste(upper, (0, 0))
    out.paste(lower, (upper.width, 0))
    return out


def _summarize_second_probe(result: dict[str, Any]) -> tuple[str, int]:
    runs = result.get('plain_handoff_runs') or []
    best_status = ''
    best_data_frames = 0
    for run in runs:
        probe = run.get('probe') or {}
        frames = probe.get('frames') or {}
        best_data_frames = max(best_data_frames, len(frames.get('data_frames') or []))
        status = str(probe.get('status') or '')
        if status == 'ok':
            best_status = 'ok'
        elif not best_status and status:
            best_status = status
    return best_status, best_data_frames

def _run_gui_session() -> int:
    try:
        config = load_monitor_config()
    except Exception as exc:
        _show_startup_error(f'Failed to load desktop_monitor.json\n\n{exc}')
        return 1

    login_issue = validate_connection_credentials(config)
    if login_issue:
        try:
            from .connection import prompt_for_connection
            saved_path = prompt_for_connection(config)
        except Exception as exc:
            _show_startup_error(f'Unable to show the connection window\n\n{exc}')
            return 1
        if not saved_path:
            return 1
        try:
            config = load_monitor_config(saved_path)
        except Exception as exc:
            _show_startup_error(f'Failed to load desktop_monitor.json\n\n{exc}')
            return 1

    if config.connection_mode == 'account' and (login_issue or not config.device_id):
        try:
            device_ids = discover_cloud_device_ids(config)
            _save_device_id(config.config_path, device_ids[0])
            config = load_monitor_config()
        except Exception as exc:
            _show_startup_error(f'Unable to load a camera from this account\n\n{exc}')
            return 1

    issues = _startup_issues(config)
    if issues:
        _show_startup_error('xmplayer cannot start yet\n\n' + '\n'.join(f'- {item}' for item in issues))
        return 1

    app = _create_monitor_app(config)
    app.mainloop()
    return 2 if app._restart_app else 0


def _create_monitor_app(config: MonitorConfig):
    import tkinter as tk
    from tkinter import filedialog, messagebox
    from PIL import Image, ImageTk
    from .archive import ArchivePanel, clock_text, duration_text
    from .controls import Controls
    from .events import EventCard, day_heading, event_time
    from .wifi import CameraWifiDialog

    palette = _load_palette(config)

    class MonitorApp(tk.Tk):
        def __init__(self) -> None:
            super().__init__()
            self.config_data = config
            self.palette = palette
            self.Image = Image
            self.ImageTk = ImageTk
            self.ui = Controls(self, palette)
            self.minsize(self.ui.px(720), self.ui.px(440))
            name = config.local_ip if config.connection_mode == 'local_ip' else config.device_name
            self.title(f"xmplayer - {name}")
            self.geometry(f"{config.window.width}x{config.window.height}")
            self.configure(bg=self.palette['bg'])
            if not config.window.start_fullscreen:
                try:
                    self.state('zoomed')
                except Exception:
                    pass

            self._ui_queue: queue.Queue[tuple[str, Any, Any]] = queue.Queue()
            self._worker: threading.Thread | None = None
            self._cancelled_workers: set[threading.Thread] = set()
            self._recordings_worker: threading.Thread | None = None
            self._messages_worker: threading.Thread | None = None
            self._download_worker: threading.Thread | None = None
            self._download_stop_event = threading.Event()
            self._downloads = {}  # Insertion order, including the active file.
            self._download_results = {}
            self._download_recording_key: tuple[str, str, str, int] | None = None
            self._save_directory = Path.home() / 'Downloads'
            if not self._save_directory.is_dir():
                self._save_directory = Path.home()
            self._playback = _PlaybackSession()
            self._last_source_image = None
            self._last_pil_image = None
            self._last_tk_image = None
            self._frame_interval_ms = max(int(1000 / max(config.playback_fps, 1.0)), 16)
            self._session_idle_reconnect_seconds = max(2.0, 24.0 / max(config.playback_fps, 1.0))
            self._poll_after_id: str | None = None
            self._playback_after_id: str | None = None
            self._restart_after_id: str | None = None
            self._restart_pending = False
            self._stop_pending = False
            self._session_generation = 0
            self._recordings_generation = 0
            self._recordings_stop = threading.Event()
            self._messages_generation = 0
            self._button_widgets: dict[str, Any] = {}
            self._section_buttons: dict[str, Any] = {}
            self._active_section = 'live'
            self._closing = False
            self._restart_app = False
            self._fullscreen = False
            self._fullscreen_after_id: str | None = None
            self._video_resize_after_id: str | None = None
            self._windowed_state = 'normal'
            self._windowed_geometry = ''
            self._current_quality = config.default_quality
            self._video_layout = 'horizontal' if config.display_mode == 'stacked_split' else 'vertical'
            self._layout_choice = tk.StringVar(self, value=self._video_layout)
            self._speed = tk.DoubleVar(self, value=1)
            self._stats_visible = tk.BooleanVar(self, value=False)
            self._next_stats = 0.0
            self._current_recording: RecordingItem | RecordingRange | None = None
            self._status = 'Idle'
            self._detail = 'Ready to start'
            self._capture_artifacts: CaptureArtifacts | None = None
            self._recordings_loaded = False
            self._messages_loaded = False
            self._startup_progress_value = 0.0
            self._startup_progress_display_value = 0.0
            self._startup_progress_pulse = 0.0
            self._startup_progress_after_id: str | None = None
            self._message_cards: dict[int, EventCard] = {}
            self._message_resize_id: str | None = None
            self._message_list_width = 0
            self._message_thumb_refs: dict[int, list[Any]] = {}
            self._message_full_images: dict[tuple[int, int], Any] = {}
            self._message_image_data: dict[tuple[int, int], tuple[bytes, str]] = {}
            self._message_timestamps: dict[int, str] = {}
            self._message_save_notice_var = tk.StringVar(value='')
            self._message_viewer_save_notice: Any | None = None
            self._message_viewer: Any | None = None
            self._message_viewer_key: tuple[int, int] | None = None
            self._message_viewer_photo: Any | None = None
            self._wifi_dialog: CameraWifiDialog | None = None
            self._message_viewer_source: Any | None = None
            self._message_viewer_label: Any | None = None
            self._message_viewer_zoom = 1.0
            self._message_viewer_zoom_var: Any | None = None
            self._ptz_panel_visible = False
            self._ptz_renew_id: str | None = None
            self._ptz_input = ''
            self._rendered_frame_count = 0
            self._restart_position = (0, False)
            self._drag_time = None
            self._seek_timer = None
            self._key_time = None
            self._last_elapsed = None
            self._notice_after_id = None
            self._control_state = None

            self._build_ui()
            self.protocol('WM_DELETE_WINDOW', self._on_close)
            self.bind('<Escape>', self._on_escape)
            self.bind('<space>', self._space_pause)
            self.bind('<F11>', lambda _event: self._toggle_fullscreen() if self._message_viewer is None else None)
            self.bind('<F3>', self._toggle_stats)
            self._poll_after_id = self.after(80, self._poll_queue)
            self._playback_after_id = self.after(self._frame_interval_ms, self._playback_tick)
            self._set_state('Idle', 'Ready to start')
            if config.window.start_fullscreen:
                self.after_idle(self._toggle_fullscreen)

        def _build_ui(self) -> None:
            p, ui, px = self.palette, self.ui, self.ui.px
            self.header = tk.Frame(self, bg=p['panel'], padx=px(16), pady=px(11))
            self.header.pack(fill='x')
            self.status_var = tk.StringVar(value='Idle')
            self.detail_var = tk.StringVar()
            self.settings_button = ui.button(self.header, self._open_settings, icon='settings', tip='Settings', size=20)
            self.settings_button.pack(side='right')
            self.status_label = tk.Label(self.header, textvariable=self.status_var, bg=p['panel'],
                                         fg=p['muted'], font=('Segoe UI', 10))
            self.status_label.pack(side='right', padx=px(12))
            ui.hint(self.status_label, self.detail_var.get)
            self.settings = tk.Menu(self, tearoff=False, bg=p['soft'], fg=p['text'],
                                    activebackground=p['selected'], activeforeground=p['highlight'])
            local = config.connection_mode == 'local_ip'
            mode = {'local_ip': 'Local IP', 'cloud_id': 'Cloud ID', 'account': 'App account'}[config.connection_mode]
            self.settings.add_command(label=f'Connection...   ({mode})', command=self._change_connection)
            self.settings.add_command(label='Camera Wi-Fi...', command=self._open_wifi_settings)
            self.settings.add_separator()
            self.settings.add_checkbutton(label='Stream statistics', accelerator='F3',
                                          variable=self._stats_visible, command=self._update_stats,
                                          selectcolor=p['highlight'])
            self.settings.add_command(label='Fullscreen     F11', command=self._toggle_fullscreen)

            brand = tk.Label(self.header, image=ui.icon('video', 'highlight', 23), bg=p['panel'])
            brand.pack(side='left', padx=(0, px(8)))
            title = config.local_ip if local else config.device_name
            self.device_label = tk.Label(self.header, text=title, font=('Segoe UI Semibold', 13),
                                         anchor='w', bg=p['panel'], fg=p['text'], padx=0)
            self.device_label.pack(side='left', padx=(0, px(28)))
            ui.hint(self.device_label, title)
            self.header.bind('<Configure>', self._fit_header)
            for key, label in (('live', 'Live'), ('recordings', 'Archive'), ('messages', 'Events')):
                button = ui.button(self.header, lambda name=key: self._show_section(name),
                                   text=label, icon=key, padx=12, variant='Tab')
                button.pack(side='left', padx=px(2))
                self._section_buttons[key] = button
                if key == 'messages' and config.connection_mode != 'account':
                    ui.set_enabled(button, False)
                    ui.hint(button, 'Events require an app account')

            self.section_host = tk.Frame(self, bg=p['border'])
            self.section_host.pack(fill='both', expand=True, pady=(1, 0))
            self.workspace = tk.Frame(self.section_host, bg=p['border'])
            self.workspace.pack(fill='both', expand=True)
            self.sidebar = tk.Frame(self.workspace, width=px(300), bg=p['panel'])
            self.sidebar.pack_propagate(False)
            self.workspace.bind('<Configure>', self._fit_sidebar)
            live_page = tk.Frame(self.workspace, bg=p['panel'])
            live_page.pack(fill='both', expand=True)
            self.player_page = live_page
            self.toolbar = tk.Frame(live_page, bg=p['panel'], padx=px(10), pady=px(8))
            self.toolbar.pack(side='bottom', fill='x')
            self._build_toolbar()

            self.video_frame = tk.Frame(live_page, bg=p['surface'])
            self.video_frame.pack(fill='both', expand=True)
            self.video_frame.pack_propagate(False)
            self.video_label = tk.Label(self.video_frame, bg=p['surface'], bd=0, highlightthickness=0)
            self.video_label.pack(fill='both', expand=True)
            self.video_frame.bind('<Configure>', self._schedule_video_redraw)
            self.video_label.bind('<Double-Button-1>', lambda _event: self._toggle_fullscreen())
            self.video_mode_var = tk.StringVar()
            self.video_mode_badge = tk.Label(self.video_frame, textvariable=self.video_mode_var,
                                             bg=p['panel'], font=('Segoe UI Semibold', 9), padx=px(10), pady=px(5))
            self.stats_label = tk.Label(self.video_frame, bg=p['panel'], fg=p['text'],
                                        font=('Segoe UI', 9), justify='left', padx=px(10), pady=px(6))
            self.stats_label.bind('<Button-1>', self._toggle_stats)
            ui.hint(self.stats_label, 'Decoded video and compressed video rate. Click to hide (F3).')
            self.overlay_var = tk.StringVar()
            self.overlay_bg = p['panel']
            self.overlay = tk.Label(self.video_frame, textvariable=self.overlay_var, fg=p['text'],
                                    bg=p['surface'], font=('Segoe UI Semibold', 12),
                                    compound='top', pady=px(14), padx=px(18), justify='center')
            self.overlay.bind('<Button-1>', self._overlay_click)
            self.notice = tk.Label(self.video_frame, bg=p['selected'], fg=p['highlight'],
                                   font=('Segoe UI', 10), padx=px(15), pady=px(9))
            self.startup_progress = tk.Frame(self.video_frame, bg=self.palette['panel'], highlightthickness=1, highlightbackground=self.palette['border'])
            self.startup_progress_var = tk.StringVar(value='')
            self.startup_progress_percent_var = tk.StringVar(value='')
            startup_progress_row = tk.Frame(self.startup_progress, bg=self.palette['panel'])
            startup_progress_row.pack(fill='x', padx=10, pady=5)
            tk.Label(
                startup_progress_row,
                textvariable=self.startup_progress_percent_var,
                fg=self.palette['text'],
                bg=self.palette['panel'],
                font=('Segoe UI Semibold', 9),
                anchor='e',
                padx=8,
                width=5,
            ).pack(side='right')
            tk.Label(
                startup_progress_row,
                textvariable=self.startup_progress_var,
                fg=self.palette['text'],
                bg=self.palette['panel'],
                font=('Segoe UI', 9),
                anchor='w',
            ).pack(side='left', fill='x', expand=True)
            self.startup_progress_track = tk.Frame(self.startup_progress, bg=self.palette['border'], height=4)
            self.startup_progress_track.pack(fill='x', padx=10, pady=(0, 8))
            self.startup_progress_track.pack_propagate(False)
            self.startup_progress_fill = tk.Frame(self.startup_progress_track, bg=self.palette['accent'], height=4)
            self.startup_progress_fill.place(relx=0, rely=0, relheight=1, relwidth=0)
            self.startup_progress_pulse = tk.Frame(self.startup_progress_fill, bg=self.palette['text'], height=4)
            self.startup_progress_pulse.place_forget()
            self.ptz_panel = tk.Frame(
                self.video_frame,
                bg=self.overlay_bg,
                highlightthickness=1,
                highlightbackground=self.palette['border'],
            )
            self._build_ptz_panel()

            self.archive = ArchivePanel(
                self.sidebar, self.section_host, ui, refresh=self._refresh_recordings,
                play=self._on_recording_play, save=self._save_recording, cancel=self._cancel_recording_save,
                clear_queue=self._clear_download_queue,
            )
            self.events = self._build_messages_page(self.sidebar)
            self._show_section('live')

        def _build_toolbar(self) -> None:
            ui, px, p = self.ui, self.ui.px, self.palette
            bar = self.toolbar
            for key, icon, command, tip in (
                ('Play', 'play-disc', self._on_play, 'Start live view'),
                ('Stop', 'stop-disc', self._on_stop, 'Stop playback'),
                ('Reconnect', 'refresh', self._on_reconnect, 'Reconnect or restart recording'),
                ('Fullscreen', 'fullscreen', self._toggle_fullscreen, 'Fullscreen (F11)'),
                ('Screenshot', 'screenshot', self._save_screenshot, 'Save screenshot'),
                ('Layout', self._video_layout, self._open_layout, 'Choose lens or video layout'),
                ('PTZ', 'ptz', self._toggle_ptz_panel, 'Pan and tilt'),
            ):
                primary = key in ('Play', 'Stop')
                button = ui.button(bar, command, icon=icon, tip=tip, size=34 if primary else 19,
                                   padx=2 if primary else 10, pady=1 if primary else 8,
                                   tone='highlight' if key == 'Play' else 'text')
                button.pack(side='left' if key in ('Play', 'Stop', 'Reconnect') else 'right', padx=px(1))
                self._button_widgets[key] = button
            tk.Frame(bar, bg=p['border'], width=1, height=px(22)).pack(side='left', padx=px(10))
            self.quality_switch = tk.Frame(bar, bg=p['panel'])
            for name, command in (('SD', self._set_sd), ('HD', self._set_hd)):
                btn = ui.button(self.quality_switch, command, text=name, tip=f'{name} live stream', variant='Tab')
                btn.pack(side='left')
                self._button_widgets[name] = btn
            menu_options = dict(tearoff=False, bg=p['soft'], fg=p['text'],
                                activebackground=p['selected'], activeforeground=p['highlight'])
            self.layout_menu = tk.Menu(self, **menu_options)
            for value, label in (('horizontal', 'Side by side'), ('vertical', 'Original frame'),
                                 ('upper', 'Top lens'), ('lower', 'Bottom lens')):
                if value == 'upper':
                    self.layout_menu.add_separator()
                self.layout_menu.add_radiobutton(label=label, value=value, variable=self._layout_choice,
                                                 command=self._choose_layout, selectcolor=p['highlight'])
            self.clip_info = tk.Frame(bar, bg=p['panel'])
            self.pause_button = ui.button(
                self.clip_info, self._toggle_pause, icon='pause', size=19, padx=7,
                tip=lambda: 'Resume (Space)' if self._is_paused() else 'Pause (Space)')
            self.pause_button.pack(side='left', padx=(0, px(6)))
            self.speed_menu = tk.Menu(self, **menu_options)
            for speed in PLAYBACK_SPEEDS:
                self.speed_menu.add_radiobutton(label=f'{speed:g}×', value=speed, variable=self._speed,
                                                command=self._choose_speed, selectcolor=p['highlight'])
            self.speed_button = ui.button(
                self.clip_info, lambda: self._popup_above(self.speed_menu, self.speed_button),
                text='1×', variant='Tab', padx=6, pady=4, tip='Playback speed · Audio at 1× only')
            self.speed_button.pack(side='left', padx=(0, px(6)))
            self.clip_time = tk.Label(self.clip_info, bg=p['panel'], fg=p['text'], font=('Segoe UI', 10))
            self.clip_time.pack(side='left', padx=(0, px(10)))
            self.clip_track = tk.Canvas(self.clip_info, bg=p['panel'], height=px(28), width=px(90),
                                        bd=0, highlightthickness=0, cursor='hand2')
            self.clip_track.pack(side='left', fill='x', expand=True, padx=(0, px(12)))
            self.clip_track.bind('<Configure>', lambda _event: self._update_clip_time(force=True))
            self.clip_track.bind('<Button-1>', self._drag_seek)
            self.ui.hint(self.clip_track, 'Click or drag to seek anywhere in the recording (Left / Right for 5 s)')
            self.clip_track.bind('<B1-Motion>', self._drag_seek)
            self.clip_track.bind('<ButtonRelease-1>', self._release_seek)

        def _fit_header(self, event) -> None:
            from tkinter import font
            face = font.Font(font=self.device_label.cget('font'))
            limit = min(self.ui.px(300), max(self.ui.px(105), event.width - self.ui.px(560)))
            config = self.config_data
            name = config.local_ip if config.connection_mode == 'local_ip' else config.device_name
            if face.measure(name) > limit:
                name = name[:80]
                while name and face.measure(name + '…') > limit:
                    name = name[:-1]
                name += '…'
            self.device_label.configure(text=name)

        def _fit_sidebar(self, event) -> None:
            px = self.ui.px
            width = max(px(269), min(px(355), int(event.width * 0.255)))
            self.sidebar.configure(width=width)

        def _open_settings(self) -> None:
            self.settings.entryconfigure(0, state='disabled' if self._connection_busy() or self._restart_pending else 'normal')
            self.settings.entryconfigure(1, state='disabled' if self._download_worker_alive() else 'normal')
            self.ui.hide_hint()
            b = self.settings_button
            try:
                self.settings.tk_popup(b.winfo_rootx() + b.winfo_width() - self.settings.winfo_reqwidth(),
                                       b.winfo_rooty() + b.winfo_height())
            finally:
                self.settings.grab_release()

        def _overlay_click(self, _event) -> None:
            if self._status in {'Idle', 'No video', 'Error'} and not self._download_worker_alive():
                if self._current_recording:
                    self._on_reconnect()
                elif self._active_section != 'recordings' or self._fullscreen:
                    self._on_play()

        def _change_connection(self) -> None:
            if self._connection_busy():
                return
            if self._wifi_dialog is not None and self._wifi_dialog.winfo_exists():
                self._wifi_dialog.lift()
                self._set_state('Idle', 'Close Camera Wi-Fi before changing connection')
                return
            from .connection import prompt_for_connection
            if prompt_for_connection(self.config_data, parent=self):
                self._restart_app = True
                self._on_close()

        def _connection_busy(self) -> bool:
            return self._download_worker_alive() or bool(self._playback_workers()) or any(
                worker is not None and worker.is_alive()
                for worker in (self._recordings_worker, self._messages_worker))

        def _open_wifi_settings(self) -> None:
            if self._download_worker_alive():
                messagebox.showinfo('Recording download', 'Wait for the recording to finish saving, or cancel it first.', parent=self)
                return
            if self._wifi_dialog is not None and self._wifi_dialog.winfo_exists():
                self._wifi_dialog.lift()
                self._wifi_dialog.focus_set()
                return
            self._wifi_dialog = CameraWifiDialog(
                self, self.config_data, self.palette, before_save=self._on_stop,
            )

        def _build_ptz_panel(self) -> None:
            button_style = {
                'relief': 'flat',
                'bd': 0,
                'width': 6,
                'padx': 8,
                'pady': 8,
                'bg': self.palette['panel'],
                'fg': self.palette['text'],
                'activebackground': self.palette['accent'],
                'activeforeground': 'white',
                'font': ('Segoe UI Semibold', 9),
                'cursor': 'hand2',
            }
            tk.Label(
                self.ptz_panel,
                text='PTZ',
                fg=self.palette['muted'],
                bg=self.overlay_bg,
                font=('Segoe UI Semibold', 9),
                padx=8,
                pady=4,
            ).grid(row=0, column=0, columnspan=3, sticky='ew')
            for name, row, col in [('Up', 1, 1), ('Left', 2, 0), ('Right', 2, 2), ('Down', 3, 1)]:
                button = tk.Button(self.ptz_panel, text=name, **button_style)
                button.grid(row=row, column=col, padx=4, pady=(4, 8 if row == 3 else 4))
                button.bind('<ButtonPress-1>', lambda e, d=name: self._start_ptz(d, 'mouse'))
                button.bind('<ButtonRelease-1>', lambda e: self._stop_ptz('mouse'))
                button.bind('<Leave>', lambda e: self._stop_ptz('mouse'))
                button.bind('<KeyPress-space>', lambda e, d=name: self._start_ptz(d, 'space') or 'break')
                button.bind('<KeyRelease-space>', lambda e: self._stop_ptz('space'))
                self.bind(f'<KeyPress-{name}>', lambda e, d=name: self._ptz_arrow(d))
                self.bind(f'<KeyRelease-{name}>', lambda e, d=name: self._stop_ptz(d))
            self.bind('<FocusOut>', lambda e: self._stop_ptz() if e.widget is self else None, add='+')
            self.bind('<Unmap>', lambda e: self._stop_ptz() if e.widget is self else None, add='+')

        def _ptz_controls_enabled(self) -> bool:
            return (self._worker_alive() and self._current_recording is None and not self._closing
                    and (self.config_data.connection_mode != 'local_ip' or self._playback.local_ptz_ready.is_set()))

        def _toggle_ptz_panel(self) -> None:
            if not self._ptz_controls_enabled():
                self._hide_ptz_panel()
                return
            if self._ptz_panel_visible:
                self._hide_ptz_panel()
                return
            self.ptz_panel.place(relx=0.985, rely=0.5, anchor='e')
            self.ptz_panel.lift()
            self._ptz_panel_visible = True

        def _hide_ptz_panel(self) -> None:
            self._stop_ptz()
            self._ptz_panel_visible = False
            if hasattr(self, 'ptz_panel'):
                self.ptz_panel.place_forget()

        def _ptz_arrow(self, direction: str) -> str | None:
            if self.focus_get() is self.archive.time_entry:
                return None
            if self._message_viewer is not None:
                if direction in ('Up', 'Down'):
                    return self._navigate_message_image(-1 if direction == 'Up' else 1)
            elif self._current_recording and direction in ('Left', 'Right'):
                self._step_seek(-5 if direction == 'Left' else 5)
                return 'break'
            elif self._active_section == 'live':
                self._start_ptz(direction, direction)
            return None

        def _start_ptz(self, direction: str, source: str) -> None:
            if (not self._ptz_controls_enabled() or not self._rendered_frame_count
                    or self._message_viewer is not None or self._playback.attempt_stop.is_set()):
                return
            if self._ptz_input != source:
                self._stop_ptz()
            self._ptz_input = source
            self._playback.ptz.hold(direction.lower())
            if source == 'mouse' and self._ptz_renew_id is None:
                self._ptz_renew_id = self.after(350, self._renew_ptz)
            self.detail_var.set(f'PTZ {direction}')
            self.overlay.place_forget()

        def _renew_ptz(self) -> None:
            self._ptz_renew_id = None
            if self._ptz_controls_enabled() and self._playback.ptz.renew():
                self._ptz_renew_id = self.after(350, self._renew_ptz)
            else:
                self._stop_ptz()

        def _stop_ptz(self, source: str = '') -> None:
            if not self._ptz_input or (source and source != self._ptz_input):
                return
            self._ptz_input = ''
            self._playback.ptz.release()
            self.detail_var.set(self._detail)
            if self._ptz_renew_id is not None:
                self.after_cancel(self._ptz_renew_id)
                self._ptz_renew_id = None

        def _show_section(self, section: str) -> None:
            if section not in self._section_buttons:
                section = 'live'
            if section == 'messages' and self.config_data.connection_mode != 'account':
                return
            self._stop_ptz()
            self._active_section = section
            for key, button in self._section_buttons.items():
                self.ui.select(button, key == section)
            self._sync_sidebar()
            if section == 'recordings' and not self._recordings_loaded:
                self._refresh_recordings()
            elif section == 'messages' and not self._messages_loaded:
                self._refresh_messages()
            elif section == 'live' and self._current_recording is not None:
                # The Live tab is an explicit switch away from recording playback.
                self._current_recording = None
                self._start_session(reconnect=True, recording=None)
            self._update_mode_chrome()

        def _sync_sidebar(self) -> None:
            self.archive.strip.pack_forget()
            self.archive.pack_forget()
            self.events.pack_forget()
            self.sidebar.pack_forget()
            if self._fullscreen or self._active_section == 'live':
                return
            self.sidebar.pack(side='right', fill='y', padx=(1, 0), before=self.player_page)
            if self._active_section == 'recordings':
                self.archive.pack(fill='both', expand=True)
                self.archive.strip.pack(side='bottom', fill='x', pady=(1, 0), before=self.workspace)
            else:
                self.events.pack(fill='both', expand=True)

        def _recordings_worker_alive(self) -> bool:
            return self._recordings_worker is not None and self._recordings_worker.is_alive()

        def _download_worker_alive(self) -> bool:
            # The UI owns the job until it consumes the worker's terminal event.
            return self._download_recording_key is not None

        def _refresh_recordings(self) -> None:
            if self._closing or self._recordings_worker_alive() or self._download_worker_alive():
                return
            self._recordings_loaded = True
            self.archive.show_loading()
            self._recordings_generation += 1
            generation = self._recordings_generation
            day = datetime.combine(self.archive.day, datetime.min.time())

            def _worker() -> None:
                try:
                    recordings, meta = fetch_device_recordings(
                        self.config_data, day=day, timeout=20, stop_event=self._recordings_stop)
                    self._ui_queue.put(('recordings', recordings, {'meta': meta, 'generation': generation}))
                except Exception as exc:  # noqa: BLE001
                    self._ui_queue.put(('recordings_error', str(exc), {'generation': generation}))

            self._recordings_worker = threading.Thread(target=_worker, daemon=True, name='xmplayer-recordings-worker')
            self._recordings_worker.start()

        def _sync_download_queue(self):
            self.archive.set_downloads(self._downloads, self._download_results)

        def _clear_download_queue(self):
            for key in list(self._downloads):
                if key != self._download_recording_key:
                    del self._downloads[key]
            self._sync_download_queue()

        def _save_recording(self, recording: RecordingItem) -> None:
            if self._closing:
                return
            key = _recording_key(recording)
            if key == self._download_recording_key:
                return
            if key in self._downloads:
                del self._downloads[key]
                self._sync_download_queue()
                return
            if self._wifi_dialog is not None and self._wifi_dialog.winfo_exists():
                self._set_recording_save_progress(0, 'Close Camera Wi-Fi before saving a recording.',
                                                   color=self.palette['warn'], active=False)
                return
            selected = filedialog.asksaveasfilename(
                parent=self, title='Add to downloads' if self._downloads else 'Save recording',
                initialdir=str(self._save_directory),
                initialfile=f'recording_{file_stem(recording.start_time)}.mp4',
                defaultextension='.mp4', filetypes=[('MP4 video', '*.mp4')])
            if not selected or self._closing:
                return
            destination = Path(selected)
            if any(path == destination for _, path in self._downloads.values()):
                messagebox.showwarning('Downloads', 'That filename is already in the queue.', parent=self)
                return
            self._save_directory = destination.parent
            if not self._downloads:
                self._download_results.clear()
            self._downloads[key] = (recording, destination)
            self._download_results.pop(key, None)
            if self._download_worker_alive():
                self._sync_download_queue()
            else:
                self._start_next_download()

        def _start_next_download(self):
            if self._closing or not self._downloads or self._download_worker_alive():
                return
            download_key = self._download_recording_key = next(iter(self._downloads))
            recording, destination = self._downloads[download_key]
            self._sync_download_queue()
            previous_workers = self._playback_workers()
            self._on_stop()
            self._download_stop_event = threading.Event()
            cancel = self._download_stop_event
            self._set_recording_save_progress(None, 'Preparing to save recording...')

            def progress(value: float | None, text: str) -> None:
                if not self._closing:
                    if text.startswith('progress|'):
                        text = self._parse_startup_progress(text)[1]
                    self._ui_queue.put(('download_progress', (value, text), download_key))

            def worker() -> None:
                try:
                    deadline = time.monotonic() + 30
                    while any(worker.is_alive() for worker in previous_workers):
                        if cancel.wait(0.1):
                            raise MonitorCancelled('Saving cancelled')
                        if time.monotonic() >= deadline:
                            raise SaveError('Playback is still stopping. Wait and try saving again.')
                    if cancel.is_set():
                        raise MonitorCancelled('Saving cancelled')
                    result = save_recording(self.config_data, recording, destination,
                                            stop_event=cancel, progress=progress)
                    self._ui_queue.put(('download_done', result, download_key))
                except MonitorCancelled:
                    self._ui_queue.put(('download_cancelled', None, download_key))
                except Exception as exc:
                    self._ui_queue.put(('download_error', str(exc), download_key))

            # Let cancellation finish and remove temporary files even if the
            # window is closed while a network request is returning.
            self._download_worker = threading.Thread(target=worker, name='xmplayer-recording-save')
            self._download_worker.start()
            self._set_state('Idle', 'Saving recording')

        def _finish_download(self, key, kind, payload):
            if key != self._download_recording_key:
                return
            self._download_worker = None
            self._download_recording_key = None
            del self._downloads[key]
            if kind == 'download_done':
                tone = 'warn' if payload.warning else 'highlight'
                text = f'Saved: {payload.path}'
                if payload.warning:
                    text += f'\n{payload.warning}'
            elif kind == 'download_cancelled':
                tone, text = 'muted', 'Saving cancelled'
            else:
                tone, text = 'danger', f'Could not save recording: {payload}'
            self._download_results[key] = (tone, text)
            if self._downloads:
                self._start_next_download()
                return
            self._sync_download_queue()
            if len(self._download_results) > 1:
                tones = [result[0] for result in self._download_results.values()]
                saved = tones.count('highlight') + tones.count('warn')
                text = f'Downloads finished · {saved} saved'
                for label, color in [('failed', 'danger'), ('cancelled', 'muted'), ('warnings', 'warn')]:
                    if color in tones:
                        text += f' · {tones.count(color)} {label}'
                tone = 'danger' if 'danger' in tones else 'warn' if 'warn' in tones else 'text'
            self._set_recording_save_progress(100 if kind == 'download_done' else 0, text,
                                               color=self.palette[tone], active=False)
            if not self._worker_alive() and self._status == 'Idle':
                self._set_state('Idle', 'Ready to start')

        def _cancel_recording_save(self) -> None:
            self._download_stop_event.set()
            self._set_recording_save_progress(None, 'Cancelling...')

        def _set_recording_save_progress(self, value: float | None, text: str, *,
                                         key: tuple[str, str, str, int] | None = None,
                                         color: str | None = None, active: bool = True) -> None:
            if key is not None and key != self._download_recording_key:
                return
            self.archive.show_progress(value, text, color, active, self._download_stop_event.is_set())

        def _handle_recordings_result(self, recordings: list[RecordingItem], meta: dict[str, Any]) -> None:
            self.archive.set_items(recordings, partial=bool(meta.get('partial_error')))
            self._update_controls()

        def _handle_recordings_error(self, message: str) -> None:
            self.archive.set_items([], empty=f'Failed to load recordings: {message}')
            self._update_controls()

        def _build_messages_page(self, parent):
            p, px = self.palette, self.ui.px
            shell = tk.Frame(parent, bg=p['panel'])
            top = tk.Frame(shell, bg=p['panel'])
            top.pack(fill='x', padx=px(12), pady=(px(9), px(4)))
            self.messages_count_var = tk.StringVar(value='…')
            self.messages_refresh_button = self.ui.button(top, self._refresh_messages, icon='refresh', tip='Refresh events')
            self.messages_refresh_button.pack(side='right')
            tk.Label(top, text='Events', fg=p['text'], bg=p['panel'],
                     font=('Segoe UI Semibold', 12)).pack(side='left')
            tk.Label(top, textvariable=self.messages_count_var, fg=p['highlight'], bg=p['selected'],
                     padx=px(7), pady=px(1), font=('Segoe UI Semibold', 9)).pack(side='left', padx=px(7))
            self.message_save_notice = tk.Label(
                shell, textvariable=self._message_save_notice_var, bg=p['panel'],
                fg=p['text'], anchor='w', justify='left', font=('Segoe UI', 9))
            self.message_save_notice.bind('<Configure>', lambda event:
                                          self.message_save_notice.configure(wraplength=max(120, event.width - 20)))
            self.messages_body_shell = tk.Frame(shell, bg=p['panel'])
            self.messages_body_shell.pack(fill='both', expand=True, padx=(px(9), 0), pady=(0, px(6)))
            self.messages_canvas = tk.Canvas(self.messages_body_shell, bg=p['panel'], highlightthickness=0,
                                             bd=0, yscrollincrement=px(24))
            scrollbar = self.ui.scrollbar(self.messages_body_shell, self.messages_canvas.yview)
            self.messages_canvas.configure(yscrollcommand=scrollbar.set)
            scrollbar.pack(side='right', fill='y')
            self.messages_canvas.pack(fill='both', expand=True, padx=(0, px(6)))
            self.messages_body = tk.Frame(self.messages_canvas, bg=p['panel'])
            window = self.messages_canvas.create_window((0, 0), window=self.messages_body, anchor='nw')
            self.messages_body.bind('<Configure>', self._resize_message_list)
            self.messages_canvas.bind(
                '<Configure>', lambda event: self.messages_canvas.itemconfigure(window, width=event.width))
            self.bind('<MouseWheel>', self._on_messages_mousewheel, add='+')
            self._render_messages([])
            return shell

        def _resize_message_list(self, event) -> None:
            self.messages_canvas.configure(scrollregion=self.messages_canvas.bbox('all'))
            if event.width == self._message_list_width:
                return
            self._message_list_width = event.width
            if self._message_resize_id is not None:
                self.after_cancel(self._message_resize_id)
            self._message_resize_id = self.after(80, self._fit_message_images)

        def _fit_message_images(self) -> None:
            self._message_resize_id = None
            for card in self._message_cards.values():
                card.fit_images(self._message_list_width)

        def _messages_worker_alive(self) -> bool:
            return self._messages_worker is not None and self._messages_worker.is_alive()

        def _on_messages_mousewheel(self, event) -> None:
            if self._active_section != 'messages' or self._message_viewer is not None or self._fullscreen:
                return
            if str(event.widget).startswith(str(self.messages_body_shell) + '.'):
                self.ui.hide_hint()
                steps = max(1, abs(event.delta) // 120)
                self.messages_canvas.yview_scroll((-3 if event.delta > 0 else 3) * steps, 'units')

        def _refresh_messages(self) -> None:
            if self.config_data.connection_mode != 'account':
                return
            if self._closing or self._messages_worker_alive():
                return
            self._messages_loaded = True
            self.messages_count_var.set('…')
            self._message_save_notice_var.set('')
            self.message_save_notice.pack_forget()
            self._render_messages([], empty_text='Loading events…')
            self._messages_generation += 1
            generation = self._messages_generation

            def _worker() -> None:
                try:
                    messages, meta = fetch_monitor_messages(self.config_data, limit=0, timeout=12)
                    self._ui_queue.put(('messages', messages, {'meta': meta, 'thumbs': {}, 'generation': generation}))
                    for index, item in enumerate(messages):
                        if self._closing or generation != self._messages_generation:
                            return
                        if not (item.image_urls or item.image_url):
                            continue
                        thumbs = self._load_message_thumbnails(item)
                        self._ui_queue.put(('messages_thumbs', None, {'thumbs': {index: thumbs}, 'generation': generation}))
                except Exception as exc:  # noqa: BLE001
                    self._ui_queue.put(('messages_error', str(exc), {'generation': generation}))

            self._messages_worker = threading.Thread(target=_worker, daemon=True, name='xmplayer-messages-worker')
            self._messages_worker.start()
            self._update_controls()

        def _load_message_thumbnails(self, item: MonitorMessage) -> list[Any]:
            urls = list(item.image_urls or ([item.image_url] if item.image_url else []))
            row_thumbs: list[Any] = []
            for url in urls[:4]:
                try:
                    req = urllib.request.Request(url, headers={'User-Agent': 'xmplayer'})
                    context = ssl._create_unverified_context() if str(url).lower().startswith('https://') else None
                    with urllib.request.urlopen(req, timeout=4, context=context) as response:
                        data = response.read(16 * 1024 * 1024 + 1)
                    if len(data) > 16 * 1024 * 1024:
                        continue
                    with self.Image.open(BytesIO(data)) as original:
                        original_format = original.format or 'PNG'
                        image = original.convert('RGB')
                    if self.config_data.display_mode == 'stacked_split' or image.height > image.width:
                        image = _stacked_split_view(image, self.Image)
                    thumb_image = image.copy()
                    thumb_image.thumbnail((self.ui.px(330), self.ui.px(180)), self.Image.Resampling.LANCZOS)
                    row_thumbs.append({'thumb': thumb_image, 'full': image,
                                       'data': data, 'format': original_format})
                except Exception:
                    continue
            return row_thumbs

        def _render_messages(
            self,
            messages: list[MonitorMessage],
            thumbs: dict[int, list[Any]] | None = None,
            *,
            empty_text: str = 'No events yet',
        ) -> None:
            thumbs = thumbs or {}
            scroll_position = 0.0
            try:
                scroll_position = float(self.messages_canvas.yview()[0])
            except Exception:
                scroll_position = 0.0
            self._message_thumb_refs.clear()
            self._message_cards.clear()
            self.ui.hide_hint()
            self._close_message_image()
            self._message_full_images.clear()
            self._message_image_data.clear()
            self._message_timestamps = {index: item.timestamp for index, item in enumerate(messages)}
            for child in self.messages_body.winfo_children():
                child.destroy()
            p, px = self.palette, self.ui.px
            if not messages:
                empty = tk.Label(self.messages_body, text=empty_text, fg=p['muted'], bg=p['panel'],
                                 font=('Segoe UI', 10), wraplength=px(217))
                empty.pack(pady=px(24))
            previous_day = ''
            for index, item in enumerate(messages):
                day, clock = event_time(item.timestamp)
                if day and day != previous_day:
                    day_heading(self.messages_body, self.ui, day)
                previous_day = day
                card = EventCard(self.messages_body, self.ui, item, clock)
                card.pack(fill='x', pady=(0, px(8)))
                self._message_cards[index] = card
            if thumbs:
                self._apply_message_thumbnails(thumbs)
            self.messages_canvas.configure(scrollregion=self.messages_canvas.bbox('all'))
            try:
                self.messages_canvas.yview_moveto(scroll_position)
            except Exception:
                pass

        def _apply_message_thumbnails(self, thumbs: dict[int, list[Any]]) -> None:
            for index, item_thumbs in thumbs.items():
                card = self._message_cards.get(index)
                if card is None:
                    continue
                for key in [key for key in self._message_full_images if key[0] == index]:
                    self._message_full_images.pop(key, None)
                    self._message_image_data.pop(key, None)
                previews = []
                for thumb_index, item in enumerate(item_thumbs or []):
                    if isinstance(item, dict):
                        thumb = item.get('thumb')
                        full_image = item.get('full') or thumb
                    else:
                        thumb = item
                        full_image = item
                    if thumb is None:
                        continue
                    self._message_full_images[(index, thumb_index)] = full_image
                    original_data = item.get('data') if isinstance(item, dict) else None
                    if original_data:
                        self._message_image_data[(index, thumb_index)] = (original_data, item.get('format') or 'PNG')
                    previews.append((thumb_index, thumb, bool(original_data)))
                card.set_images(previews, show=lambda pos, row=index: self._show_message_image(row, pos),
                                save=lambda pos, row=index: self._save_message_image((row, pos)))
                self._message_thumb_refs[index] = card.photos

        def _set_message_save_notice(self, text: str, color: str) -> None:
            self._message_save_notice_var.set(text)
            self.message_save_notice.configure(fg=color)
            self.message_save_notice.pack(fill='x', padx=18, pady=(0, 8), before=self.messages_body_shell)
            if self._message_viewer_save_notice is not None:
                self._message_viewer_save_notice.configure(fg=color)
                self._message_viewer_save_notice.place(relx=0.5, rely=0.97, relwidth=0.92, anchor='s')

        def _save_message_image(self, key: tuple[int, int] | None = None) -> None:
            key = key if key is not None else self._message_viewer_key
            source = self._message_image_data.get(key)
            if source is None:
                self._set_message_save_notice('Image unavailable. Refresh events and open the image again.', self.palette['danger'])
                return
            data, image_format = source
            extension = {'JPEG': '.jpg', 'PNG': '.png', 'WEBP': '.webp', 'GIF': '.gif', 'BMP': '.bmp'}.get(image_format.upper(), '.png')
            stamp = self._message_timestamps.get(key[0], '')
            selected = filedialog.asksaveasfilename(
                parent=self, title='Save event image', initialdir=str(self._save_directory),
                initialfile=f'message_{file_stem(stamp)}_{key[1] + 1}{extension}',
                defaultextension=extension,
                filetypes=[('Original image', '*' + extension), ('PNG image', '*.png'), ('JPEG image', '*.jpg')])
            if not selected:
                return
            destination = Path(selected)
            try:
                save_message_image(data, destination, image_format)
            except Exception as exc:
                self._set_message_save_notice(f'Could not save image: {exc}', self.palette['danger'])
                return
            self._save_directory = destination.parent
            self._set_message_save_notice(f'Saved: {destination}', self.palette['highlight'])

        def _message_image_keys(self) -> list[tuple[int, int]]:
            return sorted(self._message_full_images)

        def _navigate_message_image(self, step: int) -> str:
            keys = self._message_image_keys()
            if not keys:
                self._close_message_image()
                return 'break'
            current_key = self._message_viewer_key
            if current_key not in keys:
                target_key = keys[0]
            else:
                current_index = keys.index(current_key)
                target_key = keys[(current_index + int(step)) % len(keys)]
            self._show_message_image(*target_key, zoom=self._message_viewer_zoom)
            return 'break'

        def _message_viewer_resample_filter(self):
            resampling = getattr(self.Image, 'Resampling', None)
            if resampling is not None:
                return resampling.LANCZOS
            return getattr(self.Image, 'LANCZOS', getattr(self.Image, 'BICUBIC', 1))

        def _render_message_viewer_image(self) -> None:
            image = self._message_viewer_source
            label = self._message_viewer_label
            if image is None or label is None:
                return
            self.update_idletasks()
            max_width = max(int(self.winfo_width() * 0.86), 1)
            max_height = max(int(self.winfo_height() * 0.82), 1)
            fit_scale = min(max_width / image.width, max_height / image.height, 1.0)
            fit_width = max(int(image.width * fit_scale), 1)
            fit_height = max(int(image.height * fit_scale), 1)
            width = max(int(fit_width * self._message_viewer_zoom), 1)
            height = max(int(fit_height * self._message_viewer_zoom), 1)
            if (width, height) == (image.width, image.height):
                display_image = image
            else:
                display_image = image.resize((width, height), self._message_viewer_resample_filter())
            self._message_viewer_photo = self.ImageTk.PhotoImage(display_image)
            label.configure(image=self._message_viewer_photo)
            if self._message_viewer_zoom_var is not None:
                self._message_viewer_zoom_var.set(f'{self._message_viewer_zoom:.1f}x')

        def _set_message_viewer_zoom(self, zoom: float) -> str:
            self._message_viewer_zoom = min(max(float(zoom), 0.5), 4.0)
            self._render_message_viewer_image()
            return 'break'

        def _change_message_viewer_zoom(self, delta: float) -> str:
            return self._set_message_viewer_zoom(self._message_viewer_zoom + delta)

        def _message_viewer_mousewheel(self, event) -> str:
            delta = getattr(event, 'delta', 0)
            step = 0.2 if delta >= 0 else -0.2
            return self._change_message_viewer_zoom(step)

        def _show_message_image(self, message_index: int, image_index: int, zoom: float | None = None) -> None:
            image = self._message_full_images.get((message_index, image_index))
            if image is None:
                return
            self._stop_ptz()
            self._close_message_image()
            viewer = tk.Frame(self, bg=self.palette['surface'], bd=0, highlightthickness=0)
            self._message_viewer = viewer
            self._message_viewer_key = (message_index, image_index)
            self._message_viewer_source = image
            self._message_viewer_zoom = 1.0 if zoom is None else min(max(float(zoom), 0.5), 4.0)
            self._message_viewer_zoom_var = tk.StringVar(value=f'{self._message_viewer_zoom:.1f}x')
            viewer.place(relx=0, rely=0, relwidth=1, relheight=1)
            viewer.lift()
            viewer.bind('<Button-1>', lambda _event: self._close_message_image())

            label = tk.Label(
                viewer,
                bg=self.palette['surface'],
                bd=0,
                highlightthickness=0,
                padx=0,
                pady=0,
                cursor='hand2',
            )
            label.place(relx=0.5, rely=0.5, anchor='center')
            label.bind('<Button-1>', lambda _event: self._close_message_image())
            label.bind('<MouseWheel>', self._message_viewer_mousewheel)
            self._message_viewer_label = label
            self._render_message_viewer_image()

            keys = self._message_image_keys()
            button_style = {
                'relief': 'flat',
                'bd': 0,
                'width': 7,
                'padx': 10,
                'pady': 8,
                'bg': self.palette['panel'],
                'fg': self.palette['text'],
                'activebackground': self.palette['accent'],
                'activeforeground': 'white',
                'font': ('Segoe UI Semibold', 10),
                'cursor': 'hand2',
            }
            if len(keys) > 1:
                nav = tk.Frame(viewer, bg=self.palette['surface'], bd=0, highlightthickness=0)
                nav.place(relx=0.975, rely=0.5, anchor='e')
                tk.Button(nav, text='Up', command=lambda: self._navigate_message_image(-1), **button_style).pack(fill='x')
                tk.Label(
                    nav,
                    text=f'{keys.index((message_index, image_index)) + 1}/{len(keys)}',
                    fg=self.palette['muted'],
                    bg=self.palette['surface'],
                    font=('Segoe UI', 9),
                    pady=8,
                ).pack(fill='x')
                tk.Button(nav, text='Down', command=lambda: self._navigate_message_image(1), **button_style).pack(fill='x')

            zoom_controls = tk.Frame(viewer, bg=self.palette['surface'], bd=0, highlightthickness=0)
            zoom_controls.place(relx=0.975, rely=0.04, anchor='ne')
            tk.Button(zoom_controls, text='+', command=lambda: self._change_message_viewer_zoom(0.2), **button_style).pack(side='left')
            tk.Label(
                zoom_controls,
                textvariable=self._message_viewer_zoom_var,
                fg=self.palette['muted'],
                bg=self.palette['surface'],
                font=('Segoe UI Semibold', 10),
                width=5,
                padx=8,
            ).pack(side='left')
            tk.Button(zoom_controls, text='-', command=lambda: self._change_message_viewer_zoom(-0.2), **button_style).pack(side='left')
            tk.Button(zoom_controls, text='Fit', command=lambda: self._set_message_viewer_zoom(1.0), **button_style).pack(side='left', padx=(8, 0))
            tk.Button(zoom_controls, text='Save', command=self._save_message_image, **button_style).pack(side='left', padx=(8, 0))
            self._message_viewer_save_notice = tk.Label(
                viewer, textvariable=self._message_save_notice_var, bg=self.palette['panel'],
                fg=self.message_save_notice.cget('fg'), anchor='w', justify='left',
                padx=12, pady=8, font=('Segoe UI', 9))
            self._message_viewer_save_notice.bind('<Configure>', lambda event:
                event.widget.configure(wraplength=max(120, event.width - 24)))
            if self._message_save_notice_var.get():
                self._message_viewer_save_notice.place(relx=0.5, rely=0.97, relwidth=0.92, anchor='s')

            self.bind('<plus>', lambda _event: self._change_message_viewer_zoom(0.2))
            self.bind('<KP_Add>', lambda _event: self._change_message_viewer_zoom(0.2))
            self.bind('<equal>', lambda _event: self._change_message_viewer_zoom(0.2))
            self.bind('<minus>', lambda _event: self._change_message_viewer_zoom(-0.2))
            self.bind('<KP_Subtract>', lambda _event: self._change_message_viewer_zoom(-0.2))
            self.bind('<Key-0>', lambda _event: self._set_message_viewer_zoom(1.0))
            viewer.bind('<MouseWheel>', self._message_viewer_mousewheel)
            viewer.focus_set()

        def _close_message_image(self) -> None:
            viewer = self._message_viewer
            self._message_viewer = None
            self._message_viewer_save_notice = None
            self._message_viewer_key = None
            self._message_viewer_photo = None
            self._message_viewer_source = None
            self._message_viewer_label = None
            self._message_viewer_zoom = 1.0
            self._message_viewer_zoom_var = None
            try:
                self.unbind('<plus>')
                self.unbind('<KP_Add>')
                self.unbind('<equal>')
                self.unbind('<minus>')
                self.unbind('<KP_Subtract>')
                self.unbind('<Key-0>')
            except Exception:
                pass
            if viewer is not None:
                try:
                    viewer.destroy()
                except Exception:
                    pass

        def _handle_messages_result(self, messages: list[MonitorMessage], meta: dict[str, Any], thumbs: dict[int, Any] | None = None) -> None:
            warning = str(meta.get('warning') or '')
            total_count = meta.get('total_count')
            self.messages_count_var.set(str(total_count if total_count not in (None, '') else len(messages)))
            self._render_messages(messages, thumbs, empty_text=warning or 'No events yet')

        def _handle_messages_error(self, message: str) -> None:
            self.messages_count_var.set('0')
            self._render_messages([], empty_text=f'Failed to load events: {message}')

        def _update_mode_chrome(self) -> None:
            recording, p = self._current_recording, self.palette
            self.archive.set_active(recording)
            if recording is not None:
                self.quality_switch.pack_forget()
                self.clip_info.pack(side='left', fill='x', expand=True)
                self._update_clip_time(force=True)
            else:
                self.clip_info.pack_forget()
                self.quality_switch.pack(side='left')
            if self._fullscreen or self._status not in {'Live', 'Paused'}:
                self.video_mode_badge.place_forget()
            else:
                if isinstance(recording, RecordingRange):
                    text = f'●  ARCHIVE    {recording.start.date()}'
                else:
                    text = f'●  RECORDING    {recording.start_time}' if recording else '●  LIVE'
                self.video_mode_var.set('Ⅱ  PAUSED' if self._status == 'Paused' else text)
                self.video_mode_badge.configure(fg=p['warn' if recording else 'highlight'])
                self.video_mode_badge.place(x=self.ui.px(14), y=self.ui.px(14), anchor='nw')
                self.video_mode_badge.lift()
            self._update_overlay()

        def _is_paused(self):
            return bool(self._playback.clip and self._playback.clip.paused)

        def _space_pause(self, event):
            if (self._current_recording and self._message_viewer is None
                    and event.widget.winfo_class() not in ('Button', 'TButton', 'Entry', 'TEntry')):
                self._toggle_pause()
                return 'break'

        def _toggle_pause(self):
            clip = self._playback.clip
            if (not self._current_recording or not clip or clip.finished
                    or self._playback.cancelled.is_set() or self._closing):
                return
            clip.toggle_pause()
            if self._rendered_frame_count:
                self._set_state('Paused' if clip.paused else 'Live',
                                'Recording paused' if clip.paused else 'Playing recording')
            self._update_controls()

        def _seek_limit(self):
            return max(0, self._current_recording.duration_seconds - 1) if self._current_recording else 0

        def _cancel_seek(self):
            if self._seek_timer is not None:
                self.after_cancel(self._seek_timer)
                self._seek_timer = None
            self._key_time = self._drag_time = None

        def _step_seek(self, delta):
            clip = self._playback.clip
            if not self._seek_limit() or (not clip and not self._restart_pending):
                return
            position = self._restart_position[0] if self._restart_pending else int(clip.position)
            base = self._key_time if self._key_time is not None else position
            self._cancel_seek()
            self._key_time = min(self._seek_limit(), max(0, base + delta))
            self._update_clip_time(force=True)
            self._seek_timer = self.after(180, self._commit_key_seek)

        def _commit_key_seek(self):
            self._seek_timer = None
            self._seek_recording(self._key_time)

        def _drag_seek(self, event):
            if not self._seek_limit() or not (self._restart_pending or self._playback.clip):
                return
            self._cancel_seek()
            pad = self.ui.px(7)
            ratio = (event.x - pad) / max(1, self.clip_track.winfo_width() - 2 * pad)
            self._drag_time = min(self._seek_limit(), max(0, int(ratio * self._current_recording.duration_seconds)))
            self._update_clip_time(force=True)

        def _release_seek(self, event):
            if self._drag_time is not None:
                self._drag_seek(event)
                self._seek_recording(self._drag_time)

        def _seek_recording(self, seconds):
            self._cancel_seek()
            clip = self._playback.clip
            if (seconds is None or not self._current_recording or self._closing
                    or self._download_worker_alive()):
                return
            if self._restart_pending:
                self._restart_position = (seconds, self._restart_position[1])
                self._update_clip_time(force=True)
                return
            if not clip:
                return
            if clip.seek(seconds):
                self._update_clip_time(force=True)
                return
            self._start_session(reconnect=True, recording=self._current_recording,
                                offset=seconds, paused=clip.paused)

        def _update_clip_time(self, *, force=False) -> None:
            recording, clip = self._current_recording, self._playback.clip
            if recording is None:
                return
            elapsed = self._restart_position[0] if self._restart_pending else (clip.position if clip else 0)
            preview = self._drag_time if self._drag_time is not None else self._key_time
            if preview is not None:
                elapsed = preview
            total = recording.duration_seconds
            start, end = clip.buffered() if clip and not self._restart_pending else (0, 0)
            state = (int(elapsed * 5), int(start), int(end), total)
            if not force and state == self._last_elapsed:
                return
            self._last_elapsed = state
            self.archive.set_position(recording, elapsed)
            track = self.clip_track
            track.delete('all')
            track.configure(cursor='hand2' if total > 1 else '')
            if total <= 0:
                self.clip_time.configure(text=duration_text(elapsed))
                return
            if isinstance(recording, RecordingRange):
                self.clip_time.configure(text=clock_text(recording.day_start + int(elapsed)))
            else:
                self.clip_time.configure(text=f'{duration_text(elapsed)} / {duration_text(total)}')
            self._seek_photo = self.ui.seek_bar(track.winfo_width(), total, elapsed, start, end,
                                                preview is not None)
            top = (track.winfo_height() - self._seek_photo.height()) // 2
            track.create_image(0, top, anchor='nw', image=self._seek_photo)

        def _update_overlay(self) -> None:
            if self._status in {'Live', 'Paused', 'Connecting', 'Retrying', 'Buffering'}:
                self.overlay.place_forget()
                return
            p = self.palette
            archive_idle = self._active_section == 'recordings' and not self._fullscreen
            if self._status == 'Idle':
                text = 'Select a recording' if archive_idle else 'Start live view'
                icon = 'recordings' if archive_idle else 'play'
                tone = 'muted' if archive_idle else 'highlight'
                if self._download_worker_alive():
                    text, icon, tone = 'Saving recording…', 'download', 'muted'
                self.overlay.configure(image=self.ui.icon(icon, tone, 42), fg=p[tone],
                                       cursor='hand2' if tone == 'highlight' else '')
            else:
                text = f'{self._status}\n{self._detail}' if self._detail else self._status
                self.overlay.configure(image='', fg=p['danger' if self._status == 'Error' else 'text'],
                                       cursor='' if archive_idle and not self._current_recording else 'hand2')
            self.overlay_var.set(text)
            self.overlay.place(relx=0.5, rely=0.5, anchor='center')
            self.overlay.lift()


        def _parse_startup_progress(self, detail: str) -> tuple[float | None, str]:
            text = str(detail or '')
            if not text.startswith('progress|'):
                return None, text
            parts = text.split('|', 3)
            if len(parts) != 4:
                return None, text
            try:
                step = max(0, int(parts[1]))
                total = max(1, int(parts[2]))
            except ValueError:
                return None, parts[-1].strip() or text
            label = parts[3].strip() or 'Starting stream'
            return min(max(step / total, 0.0), 0.98), f'{step}/{total} {label}'

        def _startup_progress_target(self, state: str, detail: str) -> float:
            parsed_progress, _label = self._parse_startup_progress(detail)
            if parsed_progress is not None:
                return parsed_progress
            detail_lower = detail.lower()
            if state == 'Retrying':
                return 0.18
            if state == 'Connecting':
                if 'preparing' in detail_lower:
                    return 0.12
                if 'cached' in detail_lower:
                    return 0.20
                if 'refreshing' in detail_lower:
                    return 0.26
                if 'attempt' in detail_lower:
                    return 0.38
                return 0.30
            if state == 'Buffering':
                if 'receiving' in detail_lower:
                    return 0.68
                if 'decoding' in detail_lower:
                    return 0.84
                if 'first frame' in detail_lower:
                    return 0.92
                return 0.74
            return 0.0

        def _cancel_startup_progress_animation(self) -> None:
            after_id = self._startup_progress_after_id
            self._startup_progress_after_id = None
            if after_id:
                try:
                    self.after_cancel(after_id)
                except Exception:
                    pass

        def _ensure_startup_progress_animation(self) -> None:
            if self._closing or self._startup_progress_after_id is not None:
                return
            self._startup_progress_after_id = self.after(30, self._animate_startup_progress)

        def _animate_startup_progress(self) -> None:
            self._startup_progress_after_id = None
            if self._closing or not hasattr(self, 'startup_progress'):
                return
            if not self.startup_progress.winfo_manager():
                return
            target = min(max(self._startup_progress_value, 0.0), 0.98)
            current = min(max(self._startup_progress_display_value, 0.0), 0.98)
            delta = target - current
            if abs(delta) < 0.003:
                current = target
            else:
                current += delta * 0.32
            self._startup_progress_display_value = min(max(current, 0.0), 0.98)
            accent = self.palette['warn'] if self._current_recording is not None else self.palette['accent']
            self.startup_progress_fill.configure(bg=accent)
            self.startup_progress_fill.place(relx=0, rely=0, relheight=1, relwidth=self._startup_progress_display_value)
            self._startup_progress_pulse = (self._startup_progress_pulse + 0.035) % 1.0
            if self._startup_progress_display_value < 0.04:
                self.startup_progress_pulse.place_forget()
            else:
                pulse_color = _blend_hex_color(self.palette['text'], accent, 0.38)
                self.startup_progress_pulse.configure(bg=pulse_color)
                pulse_width = min(0.42, max(0.18, 0.025 / self._startup_progress_display_value))
                pulse_x = self._startup_progress_pulse * (1.0 - pulse_width)
                self.startup_progress_pulse.place(relx=pulse_x, rely=0, relheight=1, relwidth=pulse_width)
                self.startup_progress_pulse.lift()
            self._ensure_startup_progress_animation()

        def _hide_startup_progress(self) -> None:
            self._startup_progress_value = 0.0
            self._startup_progress_display_value = 0.0
            self._startup_progress_pulse = 0.0
            self._cancel_startup_progress_animation()
            if hasattr(self, 'startup_progress'):
                self.startup_progress.place_forget()
                self.startup_progress_percent_var.set('')
                self.startup_progress_fill.place(relx=0, rely=0, relheight=1, relwidth=0)
                self.startup_progress_pulse.place_forget()

        def _update_startup_progress(self, state: str, detail: str) -> None:
            if state not in {'Connecting', 'Retrying', 'Buffering'}:
                self._hide_startup_progress()
                return
            target = self._startup_progress_target(state, detail)
            parsed_progress, parsed_label = self._parse_startup_progress(detail)
            if parsed_progress is not None:
                self._startup_progress_value = target
            elif state == 'Retrying':
                self._startup_progress_value = target
            else:
                self._startup_progress_value = max(self._startup_progress_value, target)
            progress = min(max(self._startup_progress_value, 0.0), 0.98)
            title = 'Loading recording' if self._current_recording is not None else 'Loading live stream'
            label = parsed_label or state
            self.startup_progress_var.set(f'{title}: {label}')
            self.startup_progress_percent_var.set(f'{int(progress * 100)}%')
            self.startup_progress_fill.configure(bg=self.palette['warn'] if self._current_recording is not None else self.palette['accent'])
            self.startup_progress.place(relx=0.5, rely=0.965, anchor='s', relwidth=0.92)
            self.startup_progress.lift()
            self.video_mode_badge.lift()
            self._ensure_startup_progress_animation()

        def _set_state(self, state: str, detail: str) -> None:
            raw_detail = detail
            _parsed_progress, display_detail = self._parse_startup_progress(raw_detail)
            self._status = state
            self._detail = display_detail
            self.detail_var.set(display_detail)
            status = state
            if state == 'Live':
                status = 'Playing' if self._current_recording else 'Connected'
                if self._playback.local_source:
                    status = self._playback.local_source
            if state == 'Idle' and self._download_worker_alive():
                status = 'Saving'
            color = 'muted' if state == 'Idle' else 'highlight'
            if state in {'Retrying', 'No video'}:
                color = 'warn'
            elif state == 'Error':
                color = 'danger'
            self.status_var.set(f'●  {status}')
            self.status_label.configure(fg=self.palette[color])
            if state != 'Live' and not self._rendered_frame_count:
                self.video_label.configure(image='')
            self._update_mode_chrome()
            self._update_stats()
            self._update_startup_progress(state, raw_detail)
            self._update_controls()


        def _handle_service_status(self, state: str, detail: str) -> None:
            if self._current_recording and self._rendered_frame_count and state in {'Live', 'Connecting', 'Retrying', 'Buffering'}:
                return
            if state == 'Error' and self.config_data.connection_mode == 'local_ip':
                self._playback.live_frames.clear()
            if state == 'Buffering' and self._rendered_frame_count > 0:
                return
            if state == 'Live' and self._rendered_frame_count <= 0:
                buffering_detail = detail or 'Decoding video'
                self._set_state('Buffering', buffering_detail)
                return
            if state in {'Connecting', 'Retrying'}:
                if (
                    self._playback.media_seen
                    or self._rendered_frame_count > 0
                    or self._status in {'Buffering', 'Live'}
                ):
                    if self._rendered_frame_count > 0:
                        return
                    if str(detail or '').startswith('progress|'):
                        self._set_state('Buffering', detail)
                    else:
                        self._set_state('Buffering', 'Waiting for first frame')
                    return
            self._set_state(state, detail)

        def _worker_alive(self) -> bool:
            return self._worker is not None and self._worker.is_alive()

        def _playback_workers(self) -> list[threading.Thread]:
            # Saving, changing accounts and shutdown still need exclusive access.
            return [w for w in (self._worker, *self._cancelled_workers) if w is not None and w.is_alive()]

        def _cancel_restart_timer(self) -> None:
            if self._restart_after_id is None:
                return
            try:
                self.after_cancel(self._restart_after_id)
            except Exception:
                pass
            self._restart_after_id = None

        def _schedule_restart(self) -> None:
            self._cancel_restart_timer()
            if not self._closing:
                self._restart_after_id = self.after(150, self._restart_when_idle)

        def _queue_status(self, generation: int, state: str, detail: str) -> None:
            if self._closing or generation != self._session_generation:
                return
            self._ui_queue.put(('status', state, {'detail': detail, 'generation': generation}))

        def _update_controls(self) -> None:
            if self._cancelled_workers:
                self._cancelled_workers = {w for w in self._cancelled_workers if w.is_alive()}
            worker_alive = self._worker_alive()
            downloading = self._download_worker_alive()
            loading = self._recordings_worker_alive()
            loading_events = self._messages_worker_alive()
            self.archive.set_busy(loading, downloading)
            restart_waiting = self._restart_pending or self._restart_after_id is not None
            if self._stop_pending and not worker_alive:
                self._stop_pending = False
            stopping = self._stop_pending and worker_alive
            recording = self._current_recording is not None
            screenshot = self._last_pil_image is not None and self._rendered_frame_count > 0
            # This runs each queue tick. Only touch Tk when a control changes.
            state = (worker_alive, downloading, loading_events, restart_waiting, stopping, recording, screenshot,
                     self._playback.local_ptz_ready.is_set(), self._is_paused(),
                     self._current_quality, self._video_layout, self._fullscreen, self._closing)
            if state == self._control_state:
                return
            self._control_state = state
            self.ui.set_enabled(self.messages_refresh_button, not loading_events and not self._closing)
            available = not (stopping or restart_waiting or downloading)
            enabled = {
                'Play': not worker_alive and available,
                'Stop': (worker_alive or restart_waiting) and not stopping,
                'Reconnect': available,
                'SD': available and not recording,
                'HD': available and not recording,
                'Layout': True,
                'Fullscreen': True,
                'Screenshot': screenshot,
                'PTZ': self._ptz_controls_enabled() and screenshot and available,
            }
            self.ui.set_enabled(self.pause_button, recording and worker_alive and available and not self._closing)
            self.pause_button.configure(image=self.ui.button_icon('play' if self._is_paused() else 'pause',
                                                                  size=19, tone='highlight'))
            buttons = self._button_widgets
            for key, active in enabled.items():
                self.ui.set_enabled(buttons[key], active and not self._closing)
            for name in ('SD', 'HD'):
                self.ui.select(buttons[name], self._current_quality == name.lower())
            buttons['Layout'].configure(image=self.ui.button_icon(self._video_layout, size=19))
            buttons['Fullscreen'].configure(image=self.ui.button_icon('restore' if self._fullscreen else 'fullscreen', size=19))
            if worker_alive or restart_waiting:
                buttons['Play'].pack_forget()
                buttons['Stop'].pack(side='left', before=buttons['Reconnect'], padx=self.ui.px(1))
            else:
                buttons['Stop'].pack_forget()
                buttons['Play'].pack(side='left', before=buttons['Reconnect'], padx=self.ui.px(1))
            if not enabled['PTZ']:
                self._hide_ptz_panel()
            if recording:
                buttons['PTZ'].pack_forget()
            elif not buttons['PTZ'].winfo_manager():
                buttons['PTZ'].pack(side='right', after=buttons['Layout'], padx=self.ui.px(1))


        def _on_play(self) -> None:
            if self._worker_alive() or self._restart_pending or self._restart_after_id is not None:
                return
            self._current_recording = None
            self._start_session(reconnect=False)

        def _on_recording_play(self, recording: RecordingItem | RecordingRange, offset=None) -> None:
            if self._closing or self._download_worker_alive():
                return
            # A day-ruler click is a seek, including while paused. A Files
            # selection explicitly starts that original file from its beginning.
            if offset is not None and playback_key(self._current_recording) == playback_key(recording):
                self._seek_recording(offset)
                return
            paused = offset is not None and self._current_recording is not None and self._is_paused()
            self._current_recording = recording
            if offset or paused:
                self._start_session(reconnect=self._worker_alive(), recording=recording,
                                    offset=offset or 0, paused=paused)
            else:
                self._start_session(reconnect=self._worker_alive(), recording=recording)

        def _on_stop(self) -> None:
            self._cancel_restart_timer()
            self._restart_pending = False
            self._session_generation += 1
            self._current_recording = None
            self._stop_pending = self._worker_alive()
            self._stop_current_session()
            self._set_state('Idle', 'Playback stopped')
            self._update_controls()

        def _on_reconnect(self) -> None:
            self._start_session(reconnect=True, recording=self._current_recording)

        def _set_sd(self) -> None:
            if self._current_quality == 'sd':
                return
            self._current_quality = 'sd'
            self._update_controls()
            if self._worker_alive():
                self._start_session(reconnect=True, recording=self._current_recording)

        def _set_hd(self) -> None:
            if self._current_quality == 'hd':
                return
            self._current_quality = 'hd'
            self._update_controls()
            if self._worker_alive():
                self._start_session(reconnect=True, recording=self._current_recording)

        def _popup_above(self, menu, button):
            self.ui.hide_hint()
            try:
                menu.tk_popup(button.winfo_rootx(), button.winfo_rooty() - menu.winfo_reqheight())
            finally:
                menu.grab_release()

        def _open_layout(self):
            self._layout_choice.set(self._video_layout)
            self._popup_above(self.layout_menu, self._button_widgets['Layout'])

        def _choose_layout(self):
            self._video_layout = self._layout_choice.get()
            if self._last_source_image is not None and self._rendered_frame_count:
                self._show_display_image(self._prepare_display_image(self._last_source_image))
            self._update_controls()

        def _choose_speed(self):
            speed = self._speed.get()
            self.speed_button.configure(text=f'{speed:g}×')
            self.ui.select(self.speed_button, speed != 1)
            if self._playback.clip is not None:
                self._playback.clip.set_speed(speed)

        def _toggle_stats(self, _event=None):
            if self._message_viewer is None:
                self._stats_visible.set(not self._stats_visible.get())
                self._update_stats()

        def _update_stats(self):
            self._next_stats = time.monotonic() + 0.5
            if (not self._stats_visible.get() or self._status not in {'Live', 'Paused'}
                    or not self._rendered_frame_count or self._last_source_image is None):
                self.stats_label.place_forget()
                return
            text = self._playback.stats.text(self._last_source_image, self._is_paused())
            self.stats_label.configure(text=text)
            self.stats_label.place(relx=1, x=-self.ui.px(14), y=self.ui.px(14), anchor='ne')
            self.stats_label.lift()

        def _toggle_fullscreen(self) -> None:
            if self._closing:
                return
            if not self._fullscreen:
                self._windowed_state = self.state()
                self._windowed_geometry = self.geometry()
                self._fullscreen = True
                self._sync_sidebar()
                self.header.pack_forget()
                self.section_host.pack_configure(pady=0)
                self.toolbar.pack_forget()
                self.attributes('-fullscreen', True)
                self.focus_set()
                self._fullscreen_after_id = self.after(100, self._sync_fullscreen_controls)
            else:
                self._fullscreen = False
                if self._fullscreen_after_id is not None:
                    self.after_cancel(self._fullscreen_after_id)
                    self._fullscreen_after_id = None
                self.toolbar.place_forget()
                self.toolbar.pack(side='bottom', fill='x', before=self.video_frame)
                self.header.pack(fill='x', before=self.section_host)
                self.section_host.pack_configure(pady=(1, 0))
                self.attributes('-fullscreen', False)
                self.state(self._windowed_state)
                if self._windowed_state == 'normal' and self._windowed_geometry:
                    self.geometry(self._windowed_geometry)
                # The sidebar can briefly receive the full screen height while
                # Tk restores window geometry, moving the end of the list.
                canvas = self.archive.canvas if self._active_section == 'recordings' else self.messages_canvas
                position = canvas.yview()[0]
                self._sync_sidebar()
                self.update_idletasks()
                canvas.yview_moveto(position)
            self._update_mode_chrome()
            self._update_controls()
            self._schedule_video_redraw()


        def _on_escape(self, _event=None) -> str:
            if self._message_viewer is not None:
                self._close_message_image()
            elif self._fullscreen:
                self._toggle_fullscreen()
            return 'break'

        def _sync_fullscreen_controls(self) -> None:
            self._fullscreen_after_id = None
            if self._closing or not self._fullscreen:
                return
            pointer_x, pointer_y = self.winfo_pointerxy()
            left = self.video_frame.winfo_rootx()
            top = self.video_frame.winfo_rooty()
            width = self.video_frame.winfo_width()
            height = self.video_frame.winfo_height()
            reveal_height = max(self.toolbar.winfo_reqheight() + 16, 80)
            near_bottom = (
                left <= pointer_x < left + width
                and top + max(height - reveal_height, 0) <= pointer_y < top + height
            )
            if near_bottom or self._drag_time is not None:
                if self.toolbar.winfo_manager() != 'place':
                    # Overlay the existing controls without resizing the video.
                    self.toolbar.place(in_=self.video_frame, relx=0, rely=1, relwidth=1, anchor='sw')
                    self.toolbar.lift()
            elif self.toolbar.winfo_manager() == 'place':
                self.toolbar.place_forget()
            self._fullscreen_after_id = self.after(100, self._sync_fullscreen_controls)

        def _schedule_video_redraw(self, _event=None) -> None:
            if self._closing:
                return
            if _event:
                self.overlay.configure(wraplength=min(self.ui.px(620), max(180, _event.width - self.ui.px(70))))
            if self._video_resize_after_id is not None:
                self.after_cancel(self._video_resize_after_id)
            self._video_resize_after_id = self.after(60, self._redraw_video)

        def _redraw_video(self) -> None:
            self._video_resize_after_id = None
            if not self._closing and self._last_pil_image is not None and self._rendered_frame_count:
                self._show_display_image(self._last_pil_image, hide_overlay=False)

        def _save_screenshot(self) -> None:
            if self._last_pil_image is None:
                self._set_state('No video', 'No frame available for screenshot')
                return
            stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            path = self.config_data.paths.screenshots_dir / f'screenshot_{self._current_quality}_{stamp}.png'
            try:
                self._last_pil_image.save(path)
                text, color = f'Screenshot saved: {path.name}', self.palette['highlight']
            except OSError as exc:
                text, color = f'Screenshot failed: {exc}', self.palette['danger']
            if self._notice_after_id:
                self.after_cancel(self._notice_after_id)
            self.notice.configure(text=text, fg=color, wraplength=max(200, self.video_frame.winfo_width()-60))
            self.notice.place(relx=0.5, rely=0.95, anchor='s')
            self.notice.lift()
            self._notice_after_id = self.after(3000, self.notice.place_forget)


        def _stop_current_session(self) -> None:
            self._cancel_seek()
            self._playback.cancel()
            # A cancelled startup may still be inside a blocking HTTP request.
            # Its generation has already been invalidated by the caller.
            if self._worker is not None and (self._playback.clip is not None or not self._rendered_frame_count or
                                             self.config_data.connection_mode == 'local_ip'):
                self._cancelled_workers.add(self._worker)
                self._worker = None
            self._hide_ptz_panel()
            self._rendered_frame_count = 0

        def _start_session(self, *, reconnect: bool, recording: RecordingItem | RecordingRange | None = None,
                           offset: int = 0, paused: bool = False) -> None:
            if self._download_worker_alive():
                self._set_state('Idle', 'Wait for the recording to finish saving, or cancel it first')
                return
            if self._closing:
                return
            self._cancel_seek()
            self._restart_position = (offset, paused)
            if reconnect and self._worker_alive():
                self._cancel_restart_timer()
                self._session_generation += 1
                self._current_recording = recording
                self._restart_pending = True
                self._stop_pending = False
                self._stop_current_session()
                if recording is not None and not self._worker_alive():
                    self._restart_when_idle()
                    return
                self._set_state('Retrying', 'Restarting recording playback' if recording is not None else 'Restarting live chain')
                self._schedule_restart()
                self._update_controls()
                return
            if self._worker_alive() or self._restart_pending or self._restart_after_id is not None:
                return
            self._cancel_restart_timer()
            self._stop_pending = False
            self._session_generation += 1
            self._hide_ptz_panel()
            generation = self._session_generation
            self._playback = _PlaybackSession()
            if recording is not None:
                self._playback.clip = RecordingPlayer(self.config_data, recording, self._playback.attempt_stop,
                                                      offset, paused, speed=self._speed.get(), stats=self._playback.stats)
            self._capture_artifacts = None
            self._rendered_frame_count = 0
            self._current_recording = recording
            detail = 'Preparing recording playback' if recording is not None else 'Preparing live chain'
            if self.config_data.connection_mode == 'local_ip':
                detail = 'Connecting directly'
            if recording is not None and offset:
                detail = f'Seeking to {duration_text(offset)}'
                if isinstance(recording, RecordingRange):
                    detail = 'Seeking to ' + clock_text(recording.day_start + offset)
            self._set_state('Connecting', detail)
            quality = self._current_quality
            self._worker = threading.Thread(target=self._session_worker, args=(generation, quality, self._playback), daemon=True)
            self._worker.start()
            self._update_controls()

        def _restart_when_idle(self) -> None:
            if self._closing:
                return
            if self._worker_alive() or self._drag_time is not None or self._key_time is not None:
                self._restart_after_id = self.after(150, self._restart_when_idle)
                return
            self._restart_after_id = None
            if not self._restart_pending:
                self._update_controls()
                return
            self._restart_pending = False
            offset, paused = self._restart_position
            self._start_session(reconnect=False, recording=self._current_recording, offset=offset, paused=paused)

        def _session_worker(
            self,
            generation: int,
            quality: str,
            playback: _PlaybackSession,
        ) -> None:
            master_stop_event = playback.cancelled
            try:
                if master_stop_event.is_set():
                    return
                if playback.clip is not None:
                    try:
                        playback.clip.run(master_stop_event,
                                          lambda state, detail: self._queue_status(generation, state, detail))
                    except MonitorCaptureError:
                        raise
                    except Exception:
                        raise MonitorCaptureError('Could not decode the recording.') from None
                    if not master_stop_event.is_set():
                        self._ui_queue.put(('recording_end', None, generation))
                    return
                with playback.media_lock:
                    if master_stop_event.is_set():
                        return
                    audio_player = G711AudioPlayer()
                    if audio_player.start():
                        playback.audio = audio_player
                    else:
                        audio_player = None
                    if master_stop_event.is_set():
                        return

                def _on_frame(image) -> None:
                    if master_stop_event.is_set() or self._closing or generation != self._session_generation:
                        return
                    playback.live_frames.append(image)

                audio = audio_player.write_g711 if audio_player is not None else None
                if self.config_data.connection_mode == 'local_ip':
                    from ..core.local_ip import LocalError
                    from ..media.local_video import play_local

                    def local_frame(image, source):
                        playback.local_source = source
                        playback.media_seen = True
                        _on_frame(image)

                    try:
                        def status(state, detail):
                            self._queue_status(generation, state, detail)

                        play_local(self.config_data, quality, master_stop_event, playback.ptz,
                                   playback.local_ptz_ready, status, local_frame, audio, playback.stats)
                    except MonitorCancelled:
                        return
                    except (LocalError, LiveVideoError, MonitorCaptureError) as exc:
                        if not master_stop_event.is_set():
                            self._queue_status(generation, 'Error', str(exc))
                    except Exception:
                        # Some media-library exceptions contain the camera password.
                        if not master_stop_event.is_set():
                            self._queue_status(generation, 'Error', 'Unable to open the local stream')
                    return
                av = load_av()
                reconnect_index = 0
                while not master_stop_event.is_set():
                    reconnect_index += 1
                    video_received = False
                    decode_failed = False
                    last_media_activity_at = 0.0
                    session_stop_event = playback.attempt_stop = threading.Event()
                    if master_stop_event.is_set():
                        return

                    decoder = LiveVideoDecoder(av, session_stop_event, _on_frame, audio, playback.stats)

                    def _idle_watchdog(stop=session_stop_event) -> None:
                        while not stop.wait(0.25):
                            if last_media_activity_at > 0:
                                idle_limit = self._session_idle_reconnect_seconds
                                if self._rendered_frame_count <= 0:
                                    idle_limit = max(idle_limit * 4.0, 8.0)
                                if (time.time() - last_media_activity_at) >= idle_limit:
                                    stop.set()
                                    return

                    watchdog_thread = threading.Thread(
                        target=_idle_watchdog,
                        daemon=True,
                        name='xmplayer-live-idle-watchdog',
                    )
                    watchdog_thread.start()

                    def _on_data_frame_payload(payload: bytes, vekey1: str, stop=session_stop_event,
                                               stream=decoder) -> bool:
                        nonlocal video_received, last_media_activity_at, decode_failed
                        if master_stop_event.is_set() or stop.is_set() or generation != self._session_generation:
                            return False
                        try:
                            if not stream.feed(payload, vekey1):
                                return False
                        except (LiveVideoError, av.error.FFmpegError, ValueError, OSError):
                            decode_failed = True
                            stop.set()
                            return False
                        playback.media_seen = True
                        video_received = True
                        last_media_activity_at = time.time()
                        if self._rendered_frame_count <= 0:
                            self._queue_status(generation, 'Buffering', 'Decoding video')
                        return True

                    capture = None
                    try:
                        capture = run_monitor_live_stream(
                            self.config_data,
                            quality=quality,
                            stop_event=session_stop_event,
                            status_callback=lambda state, detail: self._queue_status(generation, state, detail),
                            data_frame_callback=_on_data_frame_payload,
                            ptz_queue=playback.ptz,
                        )
                    except MonitorCancelled:
                        if master_stop_event.is_set():
                            raise
                    finally:
                        session_stop_event.set()
                        playback.ptz.release()
                    if capture is not None:
                        if generation == self._session_generation:
                            self._ui_queue.put(('capture', capture, generation))
                    if master_stop_event.is_set():
                        return
                    if decode_failed:
                        raise MonitorCaptureError('Could not decode the live video with PyAV.')
                    if video_received:
                        continue
                    if capture is None:
                        self._queue_status(generation, 'No video', 'Live session ended before capture was produced')
                        return
                    failure_detail = describe_capture_failure(capture.result)
                    if failure_detail:
                        self._queue_status(generation, 'No video', failure_detail)
                        return
                    second_status, second_data_frames = _summarize_second_probe(capture.result)
                    if second_data_frames <= 0:
                        detail = 'No video in live session'
                        if second_status:
                            detail += f' ({second_status})'
                        if reconnect_index < self.config_data.attempts:
                            self._queue_status(generation, 'Retrying', detail)
                            continue
                        self._queue_status(generation, 'No video', detail)
                        return
            except MonitorCancelled:
                self._queue_status(generation, 'Idle', 'Playback stopped')
            except (MonitorCaptureError, LiveVideoError) as exc:
                message = str(exc)
                if 'no_plain_handoff_data_frames' in message:
                    self._queue_status(generation, 'No video', 'Second handoff did not produce media frames')
                else:
                    self._queue_status(generation, 'Error', message)
            except Exception as exc:
                detail = f'{exc}\n\n{traceback.format_exc(limit=4)}'
                self._queue_status(generation, 'Error', detail)
            finally:
                playback.release_media()

        def _prepare_display_image(self, pil_image):
            if self._video_layout == 'horizontal':
                return _stacked_split_view(pil_image, self.Image)
            if self._video_layout in ('upper', 'lower') and pil_image.height >= 2:
                half = pil_image.height // 2
                y = 0 if self._video_layout == 'upper' else pil_image.height - half
                return pil_image.crop((0, y, pil_image.width, y + half))
            return pil_image

        def _show_display_image(self, display_source, *, hide_overlay: bool = True) -> None:
            self._last_pil_image = display_source
            box_w = max(self.video_frame.winfo_width(), 1)
            box_h = max(self.video_frame.winfo_height(), 1)
            width, height = _fit_size(display_source.width, display_source.height, box_w, box_h)
            display_image = display_source.resize((width, height)) if (width, height) != (display_source.width, display_source.height) else display_source
            self._last_tk_image = self.ImageTk.PhotoImage(display_image)
            self.video_label.configure(image=self._last_tk_image)
            self.video_mode_badge.lift()
            if self._ptz_panel_visible:
                self.ptz_panel.lift()
            if hide_overlay:
                self.overlay.place_forget()

        def _render_frame(self, pil_image) -> None:
            if (self.config_data.connection_mode == 'local_ip' and not self._rendered_frame_count
                    and self._video_layout == 'horizontal' and pil_image.width >= pil_image.height):
                # A conventional landscape stream is already a single view.
                self._video_layout = 'vertical'
            self._last_source_image = pil_image
            display_source = self._prepare_display_image(pil_image)
            self._rendered_frame_count += 1
            self._show_display_image(display_source)

        def _finish_recording_playback(self) -> None:
            self._cancel_restart_timer()
            self._restart_pending = False
            self._session_generation += 1
            self._current_recording = None
            self._stop_pending = self._worker_alive()
            self._stop_current_session()
            self._set_state('Idle', 'Recording playback finished')
            self._update_controls()

        def _playback_tick(self) -> None:
            if self._closing:
                return
            try:
                playback = self._playback
                if playback.cancelled.is_set():
                    return
                clip = playback.clip
                if clip is not None:
                    frame = clip.take_frame()
                    if frame is not None and self._status not in {'Error', 'No video'}:
                        playback.media_seen = True
                        state = 'Paused' if clip.paused else 'Live'
                        if self._status != state:
                            self._set_state(state, 'Recording paused' if clip.paused else 'Playing recording')
                        self._render_frame(frame)
                    elif playback.clip_ended and self._drag_time is None and self._key_time is None:
                        self._finish_recording_playback()
                        return
                    self._update_clip_time()
                elif playback.live_frames:
                    if self._status != 'Live':
                        source = playback.local_source
                        self._set_state('Live', f'Local IP · {source}' if source else 'Streaming')
                    self._render_frame(playback.live_frames.popleft())
                if self._stats_visible.get() and time.monotonic() >= self._next_stats:
                    self._update_stats()
            finally:
                if not self._closing:
                    self._playback_after_id = self.after(self._frame_interval_ms, self._playback_tick)

        def _poll_queue(self) -> None:
            if self._closing:
                return
            processed = 0
            queue_drained = False
            try:
                while processed < 120:
                    kind, payload, extra = self._ui_queue.get_nowait()
                    processed += 1
                    if kind == 'status':
                        generation = None
                        detail = ''
                        if isinstance(extra, dict):
                            detail = str(extra.get('detail') or '')
                            generation = extra.get('generation')
                        else:
                            detail = str(extra or '')
                        if generation is not None and generation != self._session_generation:
                            continue
                        self._handle_service_status(str(payload), detail)
                    elif kind == 'recording_end':
                        if extra == self._session_generation:
                            self._playback.clip_ended = True
                    elif kind == 'capture':
                        if extra is not None and extra != self._session_generation:
                            continue
                        self._capture_artifacts = payload
                    elif kind == 'recordings':
                        generation = extra.get('generation') if isinstance(extra, dict) else None
                        if generation is not None and generation != self._recordings_generation:
                            continue
                        meta = extra.get('meta') if isinstance(extra, dict) and isinstance(extra.get('meta'), dict) else {}
                        self._handle_recordings_result(payload if isinstance(payload, list) else [], meta)
                    elif kind == 'recordings_error':
                        generation = extra.get('generation') if isinstance(extra, dict) else None
                        if generation is not None and generation != self._recordings_generation:
                            continue
                        self._handle_recordings_error(str(payload))
                    elif kind == 'messages':
                        generation = extra.get('generation') if isinstance(extra, dict) else None
                        if generation is not None and generation != self._messages_generation:
                            continue
                        meta = extra.get('meta') if isinstance(extra, dict) and isinstance(extra.get('meta'), dict) else {}
                        thumbs = extra.get('thumbs') if isinstance(extra, dict) and isinstance(extra.get('thumbs'), dict) else {}
                        self._handle_messages_result(payload if isinstance(payload, list) else [], meta, thumbs)
                    elif kind == 'messages_thumbs':
                        generation = extra.get('generation') if isinstance(extra, dict) else None
                        if generation is not None and generation != self._messages_generation:
                            continue
                        thumbs = extra.get('thumbs') if isinstance(extra, dict) and isinstance(extra.get('thumbs'), dict) else {}
                        self._apply_message_thumbnails(thumbs)
                    elif kind == 'messages_error':
                        generation = extra.get('generation') if isinstance(extra, dict) else None
                        if generation is not None and generation != self._messages_generation:
                            continue
                        self._handle_messages_error(str(payload))
                    elif kind == 'download_progress':
                        if not self._download_stop_event.is_set():
                            self._set_recording_save_progress(*payload, key=extra)
                    elif kind in {'download_done', 'download_cancelled', 'download_error'}:
                        self._finish_download(extra, kind, payload)
            except queue.Empty:
                queue_drained = True
                pass
            self._update_controls()
            if not self._closing:
                self._poll_after_id = self.after(80 if queue_drained else 1, self._poll_queue)

        def _on_close(self) -> None:
            self._closing = True
            self._recordings_stop.set()
            self._download_stop_event.set()
            if self._wifi_dialog is not None and self._wifi_dialog.winfo_exists():
                self._wifi_dialog.close()
            self._close_message_image()
            self._cancel_restart_timer()
            self._restart_pending = False
            self._session_generation += 1
            self._recordings_generation += 1
            self._messages_generation += 1
            self._stop_current_session()
            deadline = time.monotonic() + 1.0
            for worker in self._playback_workers():
                worker.join(timeout=max(0.0, deadline - time.monotonic()))
            for after_id in (
                self._poll_after_id,
                self._playback_after_id,
                self._restart_after_id,
                self._startup_progress_after_id,
                self._fullscreen_after_id,
                self._video_resize_after_id,
                self._message_resize_id,
                self._notice_after_id,
            ):
                if after_id:
                    try:
                        self.after_cancel(after_id)
                    except Exception:
                        pass
            try:
                self.withdraw()
            except Exception:
                pass
            try:
                self.quit()
            except Exception:
                pass
            try:
                self.destroy()
            except Exception:
                pass

    return MonitorApp()


def main() -> int:
    while True:
        result = _run_gui_session()
        if result != 2:
            return result
