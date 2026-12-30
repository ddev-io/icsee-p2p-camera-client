import threading
import unittest
from unittest.mock import Mock

from xmplayer.media.live_video import LiveVideoDecoder


class LiveVideoTests(unittest.TestCase):
    def setUp(self):
        self.av = Mock()
        self.stop = threading.Event()
        self.image = Mock()
        self.audio = Mock()
        self.live = LiveVideoDecoder(self.av, self.stop, self.image, self.audio)
        self.live.assembler = Mock(video_codec='hevc')
        self.live.assembler.push_media_payload.return_value = (b'video', b'audio')
        self.context = self.av.CodecContext.create.return_value
        self.context.name = 'hevc'

    def test_cloud_key_and_initial_picture_survive_partial_input(self):
        self.context.parse.side_effect = [[], [b'packet']]
        frame = Mock()
        self.context.decode.return_value = [frame]
        self.assertTrue(self.live.feed(b'first', 'session-key'))
        self.live.assembler.set_random_str.assert_called_once_with('session-key')
        self.image.assert_not_called()
        self.assertTrue(self.live.feed(b'second'))
        self.av.CodecContext.create.assert_called_once_with('hevc', 'r')
        self.image.assert_called_once_with(frame.to_image.return_value)
        self.assertEqual(self.audio.call_count, 2)

    def test_codec_change_starts_a_new_parser(self):
        self.context.parse.return_value = []
        self.live.feed(b'first')
        self.live.assembler.video_codec = 'h264'
        self.live.feed(b'second')
        self.av.CodecContext.create.assert_called_with('h264', 'r')

    def test_stopped_session_discards_late_packets(self):
        self.stop.set()
        self.assertFalse(self.live.feed(b'late'))
        self.image.assert_not_called()
        self.audio.assert_not_called()
        self.av.CodecContext.create.assert_not_called()
