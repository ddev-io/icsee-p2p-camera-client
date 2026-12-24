import base64
import json
import socket
import threading
import time
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

from xmplayer.core import legacy_api as api
from xmplayer.core import legacy_cli, service


class FakeAgentRelay:
    """In-memory relay and camera: handshake, claim, login, config query."""
    def __init__(self, key='', ack_code='200', claim_aes=True):
        self.key = key
        self.ack_code = ack_code
        self.claim_aes = claim_aes
        self.rx = api._XorKeystream(key) if key else None
        self.tx = api._XorKeystream(key) if key else None
        self.incoming = []
        self.handshake_wire = None
        self.frames = []
        self.wire_frames = []
        self.closed = False

    def settimeout(self, timeout):
        pass

    def close(self):
        self.closed = True

    def recv(self, size):
        if self.incoming:
            data = self.incoming.pop(0)
            if len(data) > size:
                self.incoming.insert(0, data[size:])
            return data[:size]
        time.sleep(0.001)
        raise socket.timeout()

    def sendall(self, wire):
        if self.handshake_wire is None:
            if not wire.endswith(b'XXEE'):
                raise AssertionError('relay requires a literal XXEE terminator')
            fields = base64.b64decode(wire[:-4], validate=True).decode().split(':')
            if len(fields) != 4:
                raise AssertionError('expected four handshake fields')
            self.handshake_wire = wire
            ack = base64.b64encode(json.dumps({'ErrorNum': self.ack_code}).encode()) + b'XXEE'
            self.incoming.extend([ack[:-2], ack[-2:]])
            return
        self.wire_frames.append(wire)
        clear = self.rx.apply(wire) if self.rx else wire
        frames, remainder = api._parse_tcp_frames(clear)
        if remainder or not frames:
            raise AssertionError('invalid control frame or wrong stream cipher')
        for frame in frames:
            self.frames.append(frame)
            if frame.cmd == 0x0585:
                body = json.dumps({'Ret': 100, 'SessionID': '0x77', 'NotEncryptMsgID': []}).encode()
                if self.claim_aes:
                    body += b'\0' * (-len(body) % 16)
                    body = base64.b64encode(api._AES.new(api.SPECIAL_LOGIN_AES_KEY, api._AES.MODE_CBC,
                                                        iv=b'\0' * 16).encrypt(body))
                self.reply(0x0586, body, session=1099999 if self.claim_aes else 0x77)
            elif frame.cmd == 0x03E8:
                self.reply(0x03E9, json.dumps({'Ret': 100, 'SessionID': '0x77'}).encode())
            elif frame.cmd == 0x0590:
                self.reply(0x0591, b'{"Ret":100}')
            elif frame.cmd == 0x0412:
                self.reply(0x0413, json.dumps({'Ret': 100, 'Name': 'NetWork.Wifi',
                                             'NetWork.Wifi': {'SSID': 'Test network'}}).encode())

    def reply(self, cmd, payload, session=0x77):
        frame = api._build_tcp_frame(msg_type=0, session_id=session, msg_id=56,
                                     code=0, cmd=cmd, payload=payload + b'\0')
        self.incoming.append(self.tx.apply(frame) if self.tx else frame)


def login_candidate(**kwargs):
    return {'status': 'ok', 'mode': 'test-token-login',
            'frame': {'cmd': 0x03E8, 'session_id': 0x77, 'msg_id': 56},
            'transport': {'payload_text': '{"Name":"Login","SessionID":"0x77"}'}}


def query_template():
    return {'cmd': 0x0412, 'msg_id': 72, 'send_phase': 'post_login',
            'plain_payload_text': '{"Name":"NetWork.Wifi","SessionID":"{{SESSION_ID}}"}',
            'stop_after_response_cmd': 0x0413}


class RecordingListTests(unittest.TestCase):
    day = datetime(2026, 1, 2)

    def page(self, offset, count):
        rows = []
        for i in range(offset, offset + count):
            begin = self.day + timedelta(seconds=i * 10)
            rows.append({'FileName': str(i), 'BeginTime': str(begin),
                         'EndTime': str(begin + timedelta(seconds=9))})
        return {'Ret': 100, 'OPFileQuery': rows}

    def fetch(self, sessions, *, fast=True, limit=8, stop=None):
        requests = []
        key = 'a' * 32

        class FileRelay(FakeAgentRelay):
            def __init__(self, replies):
                super().__init__()
                self.replies = iter(replies)

            def sendall(self, wire):
                super().sendall(wire)
                if not self.frames or self.frames[-1].cmd != 0x05A0:
                    return
                frame = self.frames[-1]
                payload = api._frame_json_payload(api._summarize_tcp_frame(frame, dataenc_key=key))
                requests.append((frame.msg_id, payload['OPFileQuery']['BeginTime']))
                response = next(self.replies)
                if response is None:
                    self.incoming.append(b'')
                    return
                if stop is not None:
                    stop.set()
                body = api._aes_cbc_zero_pad_encrypt_base64(json.dumps(response).encode(), key)
                self.reply(0x05A1, body.encode())

        config = SimpleNamespace(device_id='test-camera', controller_profile='app_reference_first_6611',
                                 runtime_mode='experimental_current', fast_recording_list=fast)
        route = {'AgentProtocol': {'Header': {'ErrorNum': '200'}, 'Body': {
            'AgentServerIp': 'relay.test', 'AgentServerPort': 6611, 'ProtocolMode': 'tcp'}}}
        login = dict(login_candidate(), communicate_key_raw=key)
        with patch.object(service, '_connection_login_text', return_value=''), \
             patch.object(service, '_load_or_refresh_rps_tokens', return_value=('auth', {}, 'token', {})), \
             patch.object(service, '_agent_client_token', return_value='client'), \
             patch.object(service, '_cached_status_servers', return_value=[('test', '6510')]), \
             patch.object(service, '_save_relay_cache_server'), \
             patch.object(api, 'run_idr_status_probe', return_value={}), \
             patch.object(api, 'agent_protocol_query', return_value=api.HttpResult(True, 'test', 200, route, '')), \
             patch.object(api, 'build_6611_login_candidate', return_value=login), \
             patch.object(api, '_create_tcp_connection', side_effect=[FileRelay(s) for s in sessions]) as connect:
            items, meta = service.fetch_device_recordings(config, day=self.day, max_pages=limit, stop_event=stop)
        self.assertEqual(connect.call_count, len(sessions))
        return items, meta, requests

    def test_one_session_preserves_order_deduplicates_and_advances_by_one_second(self):
        items, meta, requests = self.fetch([[self.page(0, 64), self.page(63, 3)]])
        self.assertEqual([item.file_name for item in items], [str(i) for i in reversed(range(66))])
        self.assertEqual([page['new_count'] for page in meta['pages']], [64, 2])
        self.assertEqual(requests, [(72, '2026-01-02 00:00:00'), (80, '2026-01-02 00:10:40')])

    def test_failed_continuation_resumes_at_first_missing_page(self):
        for interrupted in (None, self.page(0, 64), {'Ret': 101}):
            with self.subTest(reply='eof' if interrupted is None else interrupted['Ret']):
                items, meta, requests = self.fetch([[self.page(0, 64), interrupted], [self.page(64, 1)]])
                self.assertEqual(len(items), 65)
                self.assertEqual(meta['page_count'], 2)
                self.assertEqual([r[1] for r in requests[1:]], ['2026-01-02 00:10:40'] * 2)

    def test_limit_and_empty_page_end_session(self):
        self.assertEqual(len(self.fetch([[self.page(0, 64)]], limit=1)[0]), 64)
        self.assertEqual(self.fetch([[self.page(0, 0)]])[0], [])

    def test_cancellation_does_not_start_another_page(self):
        with self.assertRaises(service.MonitorCancelled):
            self.fetch([[self.page(0, 64)]], stop=threading.Event())

    def test_original_mode_reconnects_per_page(self):
        items, _, requests = self.fetch([[self.page(0, 64)], [self.page(64, 1)]], fast=False)
        self.assertEqual(len(items), 65)
        self.assertEqual([r[0] for r in requests], [72, 72])


class AgentTransportTests(unittest.TestCase):
    def test_fast_start_uses_idr_only_for_missing_route(self):
        route = {'ServerIP': 'status.test', 'ServerPort': '6510'}
        for live, recording, entry, lookup in (
            (True, False, route, False), (True, False, {}, True), (False, False, route, True),
            (False, True, route, False), (False, True, {}, True),
        ):
            with self.subTest(live=live, recording=recording, entry=entry):
                status = api.HttpResult(True, 'test', 200, {'StatusProtocol': {'Body': [entry]}}, '')
                with patch.object(api, 'status_protocol_query', return_value=status), \
                     patch.object(api, 'run_idr_status_probe', return_value={'entry': route}) as idr, \
                     patch.object(api, 'agent_protocol_query', return_value=api.HttpResult(False, 'test', 500, {}, '')) as agent:
                    api.RpsLiveChain().run(
                        serial_number='camera', authcode='auth', client_token='client', session_id='session',
                        dest_port='34567', service_type='RpsCmd', encrypt='1', step='0', protocol_mode='tcp',
                        timeout=1, channel=0, stream_type='Main', trans_mode='TCP', combine_mode='NONE',
                        msg_id=24, code=0x8505, code_endian='be', capture_seconds=1, max_frames=8,
                        tcp_mode='encrypted', plain_handoff=not recording, runtime_mode='experimental_current',
                        fast_live_start=live, fast_recording_start=recording)
                self.assertEqual(idr.called, lookup)
                self.assertEqual(agent.call_args.kwargs['url'], 'https://status.test:6510/')

    def test_recording_start_respects_claim_and_wakes_on_silent_socket(self):
        relay = FakeAgentRelay()
        stop = threading.Event()
        now = 100.0
        sent = []

        def read(size):
            nonlocal now
            self.assertTrue(relay.incoming, 'unexpected read on silent recording socket')
            if relay.frames and relay.frames[-1].cmd == 0x0590:
                now += 0.3
            return FakeAgentRelay.recv(relay, size)

        def poll(readers, writers, errors, timeout):
            nonlocal now
            self.assertFalse(relay.incoming, 'must first process the playback Claim reply')
            now += timeout
            return [], [], []

        def progress(message):
            if message.startswith('TCP request sent cmd=0x058c'):
                sent.append(now)
                if len(sent) == 2:
                    stop.set()

        relay.recv = read
        commands = [
            {'cmd': 0x0590, 'msg_id': 80},
            {'cmd': 0x058C, 'msg_id': 88, 'wait_for_response_cmd': 0x0591,
             'wait_for_response_ret': 100, 'delay_before': 0.05},
            {'cmd': 0x058C, 'msg_id': 96, 'delay_before': 0.15},
        ]
        with patch.object(api, '_create_tcp_connection', return_value=relay), \
             patch.object(api, 'build_6611_login_candidate', side_effect=login_candidate), \
             patch.object(api.select, 'select', side_effect=poll), \
             patch.object(api, 'time', wraps=time) as clock:
            clock.time.side_effect = lambda: now
            api.AgentTcpEncryptedClaimProbe().run_probe(
                host='test', port=6611, authcode='auth', client_token='client', serial='camera',
                session='session', xor_key='', claim_random_a='test', session_int=99999,
                channel=0, stream_type='Main', trans_mode='TCP', combine_mode='NONE', msg_id=48,
                unk=99, cmd=0x0585, timeout=1, capture_seconds=6, max_frames=8, stop_event=stop,
                login_followup_builder={'admin_token': 'token'}, followup_frames=commands,
                fast_recording_start=True, progress_callback=progress)
        self.assertEqual([frame.cmd for frame in relay.frames], [0x0585, 0x03E8, 0x0590, 0x058C, 0x058C])
        self.assertAlmostEqual(sent[0], 100.3)
        self.assertAlmostEqual(sent[1] - sent[0], 0.15)

    def test_only_successful_media_claim_signals_readiness(self):
        for cmd, ret, accepted in ((0x0586, 100, True), (0x0586, 103, False), (0x0413, 100, False)):
            with self.subTest(cmd=cmd, ret=ret):
                signal = threading.Event()
                sock = Mock()
                sock.recv.return_value = api._build_tcp_frame(
                    msg_type=0, session_id=119, msg_id=24, code=0, cmd=cmd,
                    payload=json.dumps({'Ret': ret}).encode() + b'\0')
                with patch.object(api, '_create_tcp_connection', return_value=sock):
                    api.AgentTcpLiveProbe().run_probe(
                        host='relay.test', port=6611, authcode='auth', client_token='client', serial='camera',
                        session='session', session_int=119, channel=0, stream_type='Extra1', trans_mode='TCP',
                        combine_mode='NONE', msg_id=24, code=0x8505, code_endian='be', timeout=1,
                        capture_seconds=1, max_frames=1, skip_handshake=True, media_claim_accepted=signal)
                self.assertEqual(signal.is_set(), accepted)

    def test_fast_start_preserves_commands_and_post_start_timing(self):
        for stream in ('Extra1', 'Main'):
            options = dict(profile='app_reference_first_6611', runtime_session_id=119, runtime_msg_id=64,
                           communicate_key='a' * 32, vekey1='A' * 64, channel=0, stream_type=stream)
            original = api.build_controller_auto_followups(**options)
            fast = api.build_controller_auto_followups(**options, fast_live_start=True)
            for frames in (original, fast):
                self.assertEqual([frame['cmd'] for frame in frames[:5]], [0x0412] * 4 + [0x0582])
            self.assertEqual([frame['payload_bytes'] for frame in fast], [frame['payload_bytes'] for frame in original])
            self.assertEqual(fast[5:], original[5:])
            self.assertEqual([frame.get('delay_before', 0) for frame in original[:5]], [0.48, 0.629, 1.25, 0, 0.75])
            self.assertTrue(all('delay_before' not in frame for frame in fast[:4]))
            self.assertAlmostEqual(fast[4]['delay_before'], 3.109)

    def test_fast_start_uses_claim_or_original_deadline(self):
        for acknowledged in (True, False):
            with self.subTest(acknowledged=acknowledged):
                relay = FakeAgentRelay()
                stop = threading.Event()
                handoff_started = threading.Event()
                now = 100.0

                def media(**kwargs):
                    if acknowledged:
                        kwargs['media_claim_accepted'].set()
                    handoff_started.set()
                    return {}

                def poll(readers, writers, errors, timeout):
                    nonlocal now
                    self.assertTrue(handoff_started.wait(1))
                    now += timeout
                    return (readers if relay.incoming else []), [], []

                def read(size):
                    self.assertTrue(relay.incoming, 'unexpected blocking read during startup')
                    return FakeAgentRelay.recv(relay, size)

                relay.recv = read

                def progress(message):
                    if message.startswith('TCP request sent cmd=0x0582'):
                        stop.set()

                login = dict(login_candidate(), communicate_key_raw='a' * 32, vekey1_raw='A' * 64)
                with patch.object(api, '_create_tcp_connection', return_value=relay), \
                     patch.object(api, 'build_6611_login_candidate', return_value=login), \
                     patch.object(api, 'select_agent_server_via_query', return_value=([], {}, {'ip': 'test', 'port': 1})), \
                     patch.object(api.LocalAgentTcpBindProxy, 'start'), \
                     patch.object(api.LocalAgentTcpBindProxy, 'summary', return_value={'local_port': 1}), \
                     patch.object(api, 'run_prebound_local_agent_live_probe', side_effect=media), \
                     patch.object(api.select, 'select', side_effect=poll), \
                     patch.object(api, 'time', wraps=time) as clock:
                    clock.time.side_effect = lambda: now
                    result = api.AgentTcpEncryptedClaimProbe().run_probe(
                        host='relay.test', port=6611, authcode='auth', client_token='client', serial='camera',
                        session='session', xor_key='', claim_random_a='test', session_int=99999,
                        channel=0, stream_type='Extra1', trans_mode='TCP', combine_mode='NONE', msg_id=48,
                        unk=99, cmd=0x0585, timeout=1, capture_seconds=6, max_frames=8, stop_event=stop,
                        login_followup_builder={'admin_token': 'token'}, controller_auto=True,
                        controller_profile='app_reference_first_6611', progress_callback=progress,
                        plain_handoff_config={'fast_live_start': True, 'status_server_ip': 'test', 'status_server_port': '6510'})
                self.assertEqual(result['plain_handoff_start_reason'], 'after_login')
                self.assertEqual([f.cmd for f in relay.frames], [0x0585, 0x03E8] + [0x0412] * 4 + [0x0582])
                self.assertEqual(len(relay.wire_frames), 4)
                if acknowledged:
                    self.assertLessEqual(now - 100, 0.051)
                else:
                    self.assertAlmostEqual(now - 100, 3.109)

    def probe(self, relay):
        with patch.object(api, '_create_tcp_connection', return_value=relay), \
             patch.object(api, 'build_6611_login_candidate', side_effect=login_candidate) as builder:
            result = api.AgentTcpEncryptedClaimProbe().run_probe(
                host='relay.test', port=6611, authcode='test-auth', client_token='test-client',
                serial='test-camera', session='test-session', xor_key=relay.key, claim_random_a='test-random-a',
                session_int=99999, channel=0, stream_type='Main', trans_mode='TCP', combine_mode='CONNECT_ALL',
                msg_id=48, unk=99, cmd=0x0585, timeout=0.2, capture_seconds=0.5, max_frames=8,
                login_followup_builder={'admin_token': 'test-admin-token'}, followup_frames=[query_template()],
            )
            return result, builder

    def test_no_randomstr_keeps_claim_token_login_and_post_login_query(self):
        relay = FakeAgentRelay()
        result, builder = self.probe(relay)
        self.assertTrue(result['handshake']['ok'])
        self.assertEqual(result['stream_encoding'], 'none')
        self.assertEqual([frame.cmd for frame in relay.frames], [0x0585, 0x03E8, 0x0412])
        self.assertEqual(builder.call_args.kwargs['admin_token'], 'test-admin-token')
        self.assertEqual(relay.frames[-1].session_id, 0x77)
        self.assertIn(b'"SessionID":"0x77"', relay.frames[-1].payload)
        self.assertEqual(result['frames']['control'], 3)
        self.assertTrue(relay.closed)

    def test_randomstr_keeps_xor_in_both_directions(self):
        relay = FakeAgentRelay('ABCDEFGH')
        result, _ = self.probe(relay)
        self.assertEqual(result['stream_encoding'], 'xor')
        self.assertFalse(relay.wire_frames[0].startswith(api.TCP_MAGIC))
        self.assertEqual([frame.cmd for frame in relay.frames], [0x0585, 0x03E8, 0x0412])
        self.assertEqual(result['frames']['control'], 3)

    def test_plain_claim_json_can_still_build_camera_login(self):
        relay = FakeAgentRelay(claim_aes=False)
        result, builder = self.probe(relay)
        self.assertTrue(result['handshake']['ok'])
        builder.assert_called_once()
        self.assertEqual([frame.cmd for frame in relay.frames], [0x0585, 0x03E8, 0x0412])

    def test_relay_rejection_stops_before_camera_commands(self):
        relay = FakeAgentRelay(ack_code='403')
        result, builder = self.probe(relay)
        self.assertFalse(result['handshake']['ok'])
        self.assertIn('ErrorNum=403', result['error'])
        self.assertEqual(relay.frames, [])
        builder.assert_not_called()

    def test_chain_routes_missing_randomstr_through_full_control_engine(self):
        relay = FakeAgentRelay()
        response = {'AgentProtocol': {'Header': {'ErrorNum': '200'}, 'Body': {
            'AgentServerIp': 'relay.test', 'AgentServerPort': 6611, 'ProtocolMode': 'tcp'}}}
        with patch.object(api, '_create_tcp_connection', return_value=relay), \
             patch.object(api, 'build_6611_login_candidate', side_effect=login_candidate), \
             patch.object(api, 'agent_protocol_query', return_value=api.HttpResult(True, 'test', 200, response, '')), \
             patch.object(api.AgentTcpLiveProbe, 'run_probe', side_effect=AssertionError('legacy plain probe loses login')):
            result = api.RpsLiveChain().run(
                serial_number='test-camera', authcode='test-auth', client_token='test-client', session_id='test-session',
                status_server_ip='status.test', status_server_port='6510', dest_port='34567', service_type='RpsCmd',
                encrypt='1', step='0', protocol_mode='tcp', timeout=1, channel=0, stream_type='Main', trans_mode='TCP',
                combine_mode='NONE', msg_id=24, code=0x8505, code_endian='be', capture_seconds=0.5, max_frames=8,
                tcp_mode='encrypted', encrypted_login_followup={'admin_token': 'test-admin-token'},
                encrypted_followup_frames=[query_template()], wakeup_probe_enabled=False,
            )
        probe = result['tcp_encrypted_probe']
        self.assertEqual(probe['stream_encoding'], 'none')
        self.assertEqual(probe['frames']['control'], 3)
        self.assertEqual(service.describe_capture_failure(result), '')

    def test_all_base64_padding_alignments_use_external_terminator(self):
        for length in range(3):
            raw = f'auth:token:camera:session{"x" * length}'.encode()
            wire = api.AgentTcpLiveProbe().build_handshake('auth', 'token', 'camera', 'session' + 'x' * length)
            self.assertEqual(wire, base64.b64encode(raw) + b'XXEE')

    def test_cli_reference_parser_handles_actual_wire(self):
        wire = api.AgentTcpLiveProbe().build_handshake('a', 'b', 'c', 'd').decode()
        parsed = legacy_cli._split_handshake_text(wire)
        self.assertEqual(parsed['parts_count'], 4)
        self.assertEqual(parsed['session'], 'd')
        self.assertEqual(parsed['wire_terminator'], 'XXEE')


class AgentProtocolResponseTests(unittest.TestCase):
    @staticmethod
    def response(**body):
        return {'AgentProtocol': {'Header': {'MessageType': 'Ack'}, 'Body': body}}

    def test_auto_without_randomstr_is_treated_as_tcp(self):
        parsed = api.parse_agent_protocol_response(self.response(ProtocolMode='auto', AgentServerIp='192.0.2.10', AgentServerPort=6611))
        self.assertEqual(parsed['protocol_mode'], 'tcp')
        self.assertIsNone(parsed['random_str'])

    def test_auto_match_is_case_insensitive_and_empty_randomstr_counts_as_missing(self):
        parsed = api.parse_agent_protocol_response(self.response(ProtocolMode='Auto', RandomStr=''))
        self.assertEqual(parsed['protocol_mode'], 'tcp')
        self.assertEqual(parsed['random_str'], '')

    def test_auto_with_randomstr_stays_auto(self):
        parsed = api.parse_agent_protocol_response(self.response(ProtocolMode='auto', RandomStr='ABCDEFGH'))
        self.assertEqual(parsed['protocol_mode'], 'auto')
        self.assertEqual(parsed['random_str'], 'ABCDEFGH')

    def test_other_modes_are_unchanged(self):
        for mode in ('tcp', 'udp', 'TCP', '', None):
            with self.subTest(mode=mode):
                parsed = api.parse_agent_protocol_response(self.response(ProtocolMode=mode))
                self.assertEqual(parsed['protocol_mode'], mode)

    def test_non_dict_input_returns_empty_dict(self):
        for value in (None, [], 'auto', 42):
            with self.subTest(value=value):
                self.assertEqual(api.parse_agent_protocol_response(value), {})


if __name__ == '__main__':
    unittest.main()
