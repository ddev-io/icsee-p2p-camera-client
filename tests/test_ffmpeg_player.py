import unittest
from unittest.mock import patch

from xmplayer.media.ffmpeg_player import FFmpegStreamDecoder


class FFmpegStreamDecoderTests(unittest.TestCase):
    def command(self, **options):
        decoder = FFmpegStreamDecoder()
        with patch('xmplayer.media.ffmpeg_player.subprocess.Popen') as popen, \
                patch('xmplayer.media.ffmpeg_player.threading.Thread'):
            decoder.start(on_frame=lambda image: None, **options)
            decoder.stop()
        return popen.call_args.args[0]

    def assert_fast_probe(self, cmd):
        input_options = cmd[:cmd.index('-i')]
        for flag, value in (('-probesize', '32768'), ('-analyzeduration', '100000')):
            self.assertEqual(input_options[input_options.index(flag) + 1], value)
        self.assertNotIn('nobuffer', ' '.join(cmd))

    def test_live_is_independent_of_recording_settings(self):
        self.assert_fast_probe(self.command(live=True, fast_recording_start=False))

    def test_recordings_limit_input_probing_and_keep_initial_packets(self):
        self.assert_fast_probe(self.command(live=False, output_fps=12.0))

    def test_recordings_can_restore_default_probing(self):
        cmd = self.command(live=False, output_fps=12.0, fast_recording_start=False)
        self.assertNotIn('-probesize', cmd)
        self.assertNotIn('-analyzeduration', cmd)
