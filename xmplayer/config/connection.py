"""Persist the selected connection in the user's local configuration."""
from pathlib import Path

from .loader import MonitorConfig, local_endpoint
from .settings import account_credentials, read_settings, save_settings
from ..core.cloud_id import validate_cloud_id, CloudIdError


def save_connection_settings(config: MonitorConfig, *, mode: str,
                             account: str = '', account_password: str = '',
                             cloud_id: str = '', device_username: str = 'admin',
                             device_password: str = '',
                             local_ip: str = '', local_username: str = 'admin', local_password: str = '',
                             local_video: str = 'auto', local_dvrip_port: int | str = 34567,
                             local_rtsp_port: int | str = 554) -> Path:
    raw = read_settings(config.config_path)
    account_changed = False
    if mode == 'local_ip':
        address, dvrip, rtsp = local_endpoint(local_ip, local_username, local_video,
                                             local_dvrip_port, local_rtsp_port)
        raw.update(connection_mode=mode, local_ip=address, local_username=local_username.strip(),
                   local_password=local_password, local_video=local_video,
                   local_dvrip_port=dvrip, local_rtsp_port=rtsp)
    elif mode == 'cloud_id':
        try:
            serial = validate_cloud_id(cloud_id)
        except CloudIdError:
            raise ValueError('Enter a valid camera Cloud ID') from None
        username = device_username.strip()
        if not username:
            raise ValueError('Enter the camera username')
        raw.update(connection_mode=mode, cloud_id=serial, device_id=serial,
                   device_username=username, device_password=device_password)
    elif mode == 'account':
        account = account.strip()
        if not account or not account_password:
            raise ValueError('Enter the app account and password')
        account_changed = account_credentials(raw) != (account, account_password)
        if config.connection_mode == 'cloud_id' or account_changed or (
                config.connection_mode == 'local_ip' and raw.get('device_id') == raw.get('cloud_id')):
            raw['device_id'] = ''  # Discover the selected account's camera.
        raw.update(connection_mode=mode, account=account, account_password=account_password)
    else:
        raise ValueError('Choose Account, Cloud ID or Local IP')
    raw.pop('cloud_login_file', None)
    if raw.get('device_id') != config.device_id or account_changed:
        for key in ('alarm_auth', 'alarm_user_id', 'alarm_account_id', 'ams_preferred_base'):
            raw.pop(key, None)
    save_settings(config.config_path, raw)
    return config.config_path
