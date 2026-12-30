import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from xmplayer.config.loader import load_monitor_config, validate_connection_credentials
from xmplayer.config.connection import save_connection_settings
from xmplayer.config.settings import account_credentials, ensure_settings
from xmplayer.core import service
from xmplayer.core.cloud_id import ServiceCodes, DeviceStatus


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.login = self.root / 'login.txt'
        self.path = self.root / 'desktop_monitor.json'
        self.raw = {'device_id': 'OLDACCOUNT12345678', 'account': 'test-account', 'account_password': 'account-password',
                    'paths': {'screenshots_dir': str(self.root / 'screens')}}
        self.path.write_text(json.dumps(self.raw), encoding='utf8')
        self.config = load_monitor_config(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def cloud_config(self, password='camera-password'):
        path = save_connection_settings(self.config, mode='cloud_id', cloud_id='CAMERA123456789012345',
                                        device_username='camera-user', device_password=password)
        return load_monitor_config(path)

    def test_existing_config_defaults_to_account(self):
        self.assertEqual(self.config.connection_mode, 'account')
        self.assertIsNone(validate_connection_credentials(self.config))

    def test_cloud_id_is_saved_in_place_and_preserves_the_account(self):
        config = self.cloud_config(' password with spaces ')
        self.assertEqual(config.device_id, 'CAMERA123456789012345')
        self.assertEqual(config.device_password, ' password with spaces ')
        self.assertEqual(config.config_path, self.path)
        self.assertFalse((self.root / 'desktop_monitor.local.json').exists())
        self.assertEqual((config.account, config.account_password), ('test-account', 'account-password'))
        self.assertNotIn(config.device_password, repr(config))

    def test_cloud_id_allows_empty_password_and_missing_account_file(self):
        config = self.cloud_config('')
        self.assertFalse(self.login.exists())
        self.assertIsNone(validate_connection_credentials(config))
        self.assertIsNone(service._validate_connection(config))
        self.assertEqual(service.discover_cloud_device_ids(config), [config.device_id])

    def test_switching_back_to_account_clears_cloud_id_as_selected_camera(self):
        config = self.cloud_config()
        path = save_connection_settings(config, mode='account', account='new-account', account_password='new-pass')
        account = load_monitor_config(path)
        self.assertEqual(account.connection_mode, 'account')
        self.assertEqual(account.device_id, '')
        self.assertEqual(account.cloud_id, config.device_id)
        self.assertEqual((account.account, account.account_password), ('new-account', 'new-pass'))

    def test_unchanged_account_keeps_its_camera(self):
        path = save_connection_settings(self.config, mode='account', account='test-account',
                                        account_password='account-password')
        self.assertEqual(load_monitor_config(path).device_id, self.config.device_id)

    def test_invalid_cloud_id_does_not_save(self):
        with self.assertRaises(ValueError):
            save_connection_settings(self.config, mode='cloud_id', cloud_id='bad&id', device_username='admin')
        self.assertEqual(json.loads(self.path.read_text()), self.raw)
        self.assertFalse((self.root / 'desktop_monitor.local.json').exists())

    def test_first_run_uses_example_only_once(self):
        example = self.root / 'desktop_monitor.example.json'
        self.path.rename(example)
        self.assertEqual(ensure_settings(self.root), self.path)
        self.assertEqual(json.loads(self.path.read_text()), self.raw)
        self.cloud_config()
        self.assertEqual(load_monitor_config(ensure_settings(self.root)).connection_mode, 'cloud_id')
        self.assertEqual(json.loads(example.read_text()), self.raw)

    def test_migration_preserves_native_settings_for_same_camera(self):
        self.path.write_text(json.dumps(dict(self.raw, device_name='Garden', ams_preferred_base='eu')))
        legacy = self.root / 'desktop_monitor.local.json'
        legacy.write_text(json.dumps(dict(self.raw, connection_mode='cloud_id', device_name='Camera',
                                          cloud_id=self.raw['device_id'], device_password='test')))
        data = json.loads(ensure_settings(self.root).read_text())
        self.assertEqual(data['connection_mode'], 'cloud_id')
        self.assertEqual(data['device_name'], 'Garden')
        self.assertEqual(data['ams_preferred_base'], 'eu')
        self.assertEqual(data['device_password'], 'test')
        self.assertFalse(legacy.exists())

    def test_invalid_legacy_json_keeps_both_files(self):
        legacy = self.root / 'desktop_monitor.local.json'
        legacy.write_text('{')
        with self.assertRaises(json.JSONDecodeError):
            ensure_settings(self.root)
        self.assertEqual(json.loads(self.path.read_text()), self.raw)
        self.assertEqual(legacy.read_text(), '{')

    def test_account_placeholders_are_not_prefilled(self):
        data = {'account': 'your_login', 'account_password': 'your_password'}
        self.assertEqual(account_credentials(data), ('', ''))

    def test_login_migration_preserves_password_and_camera(self):
        self.login.write_text('test-account\n pass with spaces \n', encoding='utf-8-sig')
        self.path.write_text(json.dumps({'cloud_login_file': 'login.txt', 'device_password': 'camera'}))
        config = load_monitor_config(self.path)
        self.assertEqual(config.account_password, ' pass with spaces ')
        self.assertNotIn(config.account_password, repr(config))
        self.assertEqual(config.device_password, 'camera')
        self.assertFalse(self.login.exists())
        self.assertNotIn('cloud_login_file', json.loads(self.path.read_text()))

    def test_existing_account_wins_over_stale_login(self):
        self.login.write_text('other\npass\n')
        self.assertEqual(load_monitor_config(self.path).account, 'test-account')
        self.assertTrue(self.login.exists())

    def test_cloud_refresh_uses_no_account_tokens_and_carries_the_verified_route(self):
        config = self.cloud_config()
        codes = ServiceCodes(config.device_id, {'rps': 'fresh-rps'})
        status = DeviceStatus('Online', 'rps', 'MSG_STATUS_MULTIQUERY_RSP',
                              {'ServerIP': '198.51.100.1', 'ServerPort': '6510'})
        with patch('xmplayer.core.cloud_id.CloudIdClient') as factory, patch.object(
                service, '_load_token_cache', side_effect=AssertionError('must not use account cache')), patch.object(
                service.legacy_cli, '_refresh_authcode_for_rps', side_effect=AssertionError('must not use account')):
            factory.return_value.auth_codes.return_value = codes
            factory.return_value.discover_status.return_value = status
            auth, info, token, admin_info = service._load_or_refresh_rps_tokens(
                config, serial_number=config.device_id, refresh_timeout=10,
                runtime_mode=config.runtime_mode, status_callback=None)
        self.assertEqual(auth, 'fresh-rps')
        self.assertEqual(token, '')
        self.assertEqual(admin_info['mode'], 'password')
        chain = service._make_rps_chain(config, info)
        self.assertEqual(chain.preferred_status_server, ('198.51.100.1', '6510'))
        login = service._build_login_followup(config.device_id, token, config.controller_profile, config=config)
        self.assertEqual(login['mode'], 'password')
        self.assertEqual(login['username'], 'camera-user')
        self.assertEqual(login['password'], 'camera-password')
        self.assertNotIn('admin_token', login)

    def test_account_login_builder_is_preserved(self):
        login = service._build_login_followup(self.config.device_id, 'account-device-token',
                                               self.config.controller_profile, config=self.config)
        self.assertEqual(login['mode'], 'auto')
        self.assertEqual(login['admin_token'], 'account-device-token')

    def test_fast_start_is_limited_to_first_live_attempt(self):
        for enabled, expected in ((True, [True, False]), (False, [False, False])):
            with self.subTest(enabled=enabled):
                if not enabled:
                    self.path.write_text(json.dumps(dict(self.raw, fast_live_start=False)), encoding='utf8')
                config = load_monitor_config(self.path)
                with patch.dict(service.os.environ, {'ICSEE_RESPONSE_GATED_FIRST6611': ''}), \
                     patch.object(service, '_load_or_refresh_rps_tokens', return_value=('auth', {}, 'token', {})), \
                     patch.object(service, '_agent_client_token', return_value='client'), \
                     patch.object(service, '_cached_status_servers', return_value=[]), \
                     patch.object(service, '_save_relay_cache_server'), \
                     patch.object(service.legacy_api.RpsLiveChain, 'run', side_effect=[{}, {}]) as run:
                    service.run_monitor_live_stream(config, quality='sd', attempts=2)
                self.assertEqual([call.kwargs['fast_live_start'] for call in run.call_args_list], expected)

    def test_cloud_messages_do_not_fall_back_to_a_saved_account(self):
        with self.assertRaisesRegex(service.MonitorCaptureError, 'account sign-in'):
            service.fetch_monitor_messages(self.cloud_config())

    def test_recording_uses_fast_start_once_and_preserves_playback_range(self):
        item = service.RecordingItem('Test', '2026-01-02 11:10:01', '2026-01-02 11:10:22', 21)
        with patch.object(service, '_load_or_refresh_rps_tokens', return_value=('auth', {}, 'token', {})), \
             patch.object(service, '_agent_client_token', return_value='client'), \
             patch.object(service, '_cached_status_servers', return_value=[]), \
             patch.object(service, '_save_relay_cache_server'), \
             patch.object(service.legacy_api.RpsLiveChain, 'run', side_effect=lambda **kwargs: {}) as run:
            service.run_recording_playback_stream(self.config, item, attempts=2)
            service.run_recording_playback_stream(self.config, item, attempts=1, fast_start=False)
            self.path.write_text(json.dumps(dict(self.raw, fast_recording_start=False)), encoding='utf8')
            service.run_recording_playback_stream(load_monitor_config(self.path), item, attempts=1)
        calls = [call.kwargs for call in run.call_args_list]
        self.assertEqual([call['fast_recording_start'] for call in calls], [True, False, False, False])
        for call in calls:
            self.assertFalse(call['plain_handoff'])
            self.assertFalse(call.get('fast_live_start'))
            commands = call['encrypted_followup_frames']
            payloads = [json.loads(command['plain_payload_text'])['OPPlayBack'] for command in commands]
            self.assertEqual([p['Action'] for p in payloads], ['Claim', 'SetIntelligentType', 'Start'])
            self.assertEqual(payloads[-1]['StartTime'], item.start_time)
            self.assertEqual(payloads[-1]['EndTime'], item.end_time)
            self.assertEqual(commands[1]['wait_for_response_ret'], 100)

    def test_rejected_device_password_stops_monitor_retries(self):
        result = {'tcp_encrypted_probe': {'frames': {'control_frames': [
            {'cmd': 0x03E9, 'dataenc_decrypted_json': {'Ret': 203}}]}}}
        with self.assertRaisesRegex(service.MonitorCaptureError, 'rejected sign-in'):
            service._check_device_login(self.cloud_config(), result)
        service._check_device_login(self.config, result)


if __name__ == '__main__':
    unittest.main()
