import gc
import json
import tempfile
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from xmplayer.config.loader import load_monitor_config
from xmplayer.core.service import RecordingItem, _recording_key
from xmplayer.gui import app
from xmplayer.gui.archive import hourly_segments


def clip(day, clock, duration):
    start = datetime.fromisoformat(f'{day} {clock}')
    return RecordingItem('Motion', str(start), str(start + timedelta(seconds=duration)),
                         duration, file_name=f'clip-{clock}', channel=0)


class HourStripTests(unittest.TestCase):
    def test_split_at_hour_and_day_boundaries(self):
        day = date(2026, 12, 16)
        crossing = clip(day, '12:59:30', 90)
        ends_on_hour = clip(day, '12:55:00', 300)
        first = clip(day - timedelta(days=1), '23:59:40', 30)
        last = clip(day, '23:59:55', 15)
        hours = hourly_segments([crossing, ends_on_hour, first, last], day)
        self.assertEqual(len(hours), 24)
        self.assertEqual(hours[0], [(first, 0, 10/3600)])
        self.assertEqual(hours[12], [(crossing, 3570/3600, 1), (ends_on_hour, 3300/3600, 1)])
        self.assertEqual(hours[13], [(crossing, 0, 60/3600)])
        self.assertEqual(hours[23], [(last, 3595/3600, 1)])

    def test_incomplete_times_and_camera_date_formats(self):
        unknown = RecordingItem('Unknown', 'invalid', '')
        short = RecordingItem('Short', '2026/12/16 04:00:00', '')
        hours = hourly_segments([unknown, short], date(2026, 12, 16))
        self.assertEqual(hours[4], [(short, 0, 1/3600)])
        self.assertEqual(sum(map(len, hours)), 1)


class ViewerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / 'desktop_monitor.json'
        path.write_text(json.dumps({'device_id': 'DEMO', 'device_name': 'Test camera',
                                    'paths': {'screenshots_dir': str(path.parent / 'screens')}}))
        self.config = load_monitor_config(path)
        self.window = None
        self.items = [clip(date.today(), '14:25:00', 21), clip(date.today(), '09:15:00', 32)]

    def create_window(self):
        self.window = w = app._create_monitor_app(self.config)
        w.withdraw()
        w.update_idletasks()
        return w

    def tearDown(self):
        if self.window:
            self.window._on_close()
            self.window = None
        # Collect Tk resources on the GUI thread before later transport tests.
        gc.collect()

    def test_day_navigation_and_hour_selection(self):
        w = self.create_window()
        with patch.object(app, 'fetch_device_recordings', return_value=(self.items, {})) as fetch:
            w._section_buttons['recordings'].invoke()
            w._recordings_worker.join(timeout=2)
            self.assertEqual(fetch.call_args.kwargs['day'].date(), date.today())
            w.after_cancel(w._poll_after_id)
            w._poll_queue()
            self.assertEqual(w.archive.visible, self.items)
            w.archive.select_hour(9)
            self.assertEqual(w.archive.visible, [self.items[1]])
            w.archive.all_hours.invoke()
            self.assertEqual(w.archive.visible, self.items)
            fetch.assert_called_once()
            w.archive.previous.invoke()
            w._recordings_worker.join(timeout=2)
            self.assertEqual(fetch.call_args.kwargs['day'].date(), date.today() - timedelta(days=1))
            self.assertEqual(fetch.call_count, 2)

    def test_recording_plays_beside_list_and_live_switches_back(self):
        w = self.create_window()
        w._recordings_loaded = True
        w._show_section('recordings')
        w.archive.set_items(self.items)
        w.archive.select_hour(14)
        with patch.object(w, '_start_session') as start:
            w.archive._cursor = 0
            w.archive._activate(False)
            start.assert_called_once_with(reconnect=False, recording=self.items[0])
            w._set_state('Connecting', 'Preparing recording playback')
            self.assertEqual(w._active_section, 'recordings')
            self.assertEqual(w.archive.active_key, _recording_key(self.items[0]))
            self.assertEqual(w.archive.strip.winfo_manager(), 'pack')
            self.assertEqual(w.clip_info.winfo_manager(), 'pack')
            self.assertFalse(w.quality_switch.winfo_manager())
            w._show_section('live')
            start.assert_called_with(reconnect=True, recording=None)
            self.assertFalse(w.sidebar.winfo_manager())
            self.assertIsNone(w._current_recording)
            self.assertEqual(w.quality_switch.winfo_manager(), 'pack')

    def test_fullscreen_retains_archive_and_does_not_restart_stream(self):
        w = self.create_window()
        w._recordings_loaded = True
        w._show_section('recordings')
        w.archive.set_items(self.items)
        w.archive.select_hour(9)
        w._current_recording = self.items[1]
        with patch.object(w, 'attributes'), patch.object(w, '_start_session') as start:
            w._toggle_fullscreen()
            self.assertFalse(w.sidebar.winfo_manager())
            self.assertFalse(w.archive.strip.winfo_manager())
            w._on_escape()
            start.assert_not_called()
        self.assertEqual(w._active_section, 'recordings')
        self.assertEqual(w.archive.hour, 9)
        self.assertEqual(w.sidebar.winfo_manager(), 'pack')
        self.assertEqual(w.archive.strip.winfo_manager(), 'pack')

    def test_download_progress_and_cancel_survive_filtering(self):
        w = self.create_window()
        w.archive.set_items(self.items)
        w._download_recording_key = _recording_key(self.items[0])
        w._set_recording_save_progress(45, 'Saving')
        w.archive.select_hour(9)
        self.assertEqual(w.archive.progress.winfo_manager(), 'pack')
        self.assertEqual(float(w.archive.progress_bar['value']), 45)
        w.archive.progress_cancel.invoke()
        self.assertTrue(w._download_stop_event.is_set())
        w._set_recording_save_progress(0, 'Saving cancelled', active=False)
        self.assertFalse(w.archive.progress_cancel.winfo_manager())

    def test_event_thumbnail_keeps_original_and_full_view(self):
        w = self.create_window()
        w._messages_loaded = True
        w._show_section('messages')
        source = Image.new('RGB', (480, 270))
        w._handle_messages_result([app.MonitorMessage('Motion', '2026-12-16 12:00:00')], {},
                                  {0: [{'thumb': source, 'full': source, 'data': b'original', 'format': 'PNG'}]})
        self.assertIs(w._message_full_images[0, 0], source)
        self.assertEqual(w._message_image_data[0, 0], (b'original', 'PNG'))
        self.assertLess(w._message_thumb_refs[0][0].width(), source.width)
        self.assertEqual(w.events.winfo_manager(), 'pack')

    def test_cloud_id_cannot_start_events_request(self):
        self.config.connection_mode = 'cloud_id'
        w = self.create_window()
        self.assertEqual(w._section_buttons['messages'].cget('state'), 'disabled')
        with patch.object(w, '_refresh_messages') as refresh:
            w._show_section('messages')
            refresh.assert_not_called()
        self.assertEqual(w._active_section, 'live')


if __name__ == '__main__':
    unittest.main()
