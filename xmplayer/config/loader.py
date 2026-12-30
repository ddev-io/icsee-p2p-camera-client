from __future__ import annotations

from ipaddress import ip_address
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from ..core.ams_regions import normalize_ams_base
from .settings import account_credentials, ensure_settings, load_settings


@dataclass(slots=True)
class WindowConfig:
    width: int = 1440
    height: int = 900
    start_fullscreen: bool = False


@dataclass(slots=True)
class PathsConfig:
    logs_dir: Path
    screenshots_dir: Path


@dataclass(slots=True)
class MonitorConfig:
    project_root: Path
    config_path: Path
    device_id: str
    device_name: str
    account: str = field(repr=False)
    account_password: str = field(repr=False)
    runtime_mode: str
    controller_profile: str
    agent_client_id: str
    default_quality: str
    capture_seconds: float
    max_frames: int
    attempts: int
    playback_fps: float
    display_mode: str
    window: WindowConfig
    paths: PathsConfig
    ams_base: str = ''
    connection_mode: str = 'account'
    local_ip: str = ''
    local_username: str = 'admin'
    local_password: str = field(default='', repr=False)
    local_video: str = 'auto'
    local_dvrip_port: int = 34567
    local_rtsp_port: int = 554
    cloud_id: str = ''
    device_username: str = 'admin'
    device_password: str = field(default='', repr=False)
    fast_live_start: bool = True
    fast_recording_start: bool = True
    fast_recording_list: bool = True


def _resolve_path(project_root: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (project_root / path).resolve()


def local_endpoint(host: str, username: str, video: str, dvrip_port, rtsp_port) -> tuple[str, int, int]:
    try:
        address = ip_address(host.strip())
    except ValueError:
        raise ValueError('Enter the local IP address of your camera') from None
    if (address.is_unspecified or address.is_loopback or address.is_multicast
            or address.is_reserved or not address.is_private or '%' in host):
        raise ValueError('Use a private network address, for example 192.168.1.20')
    if not username.strip():
        raise ValueError('Enter the camera username')
    if video not in {'auto', 'dvrip', 'rtsp'}:
        raise ValueError('Select Auto, DVRIP or RTSP')
    try:
        ports = [int(str(port)) for port in (dvrip_port, rtsp_port)]
        if any(not 1 <= port <= 65535 for port in ports):
            raise ValueError
    except ValueError:
        raise ValueError('Enter port numbers from 1 to 65535') from None
    return str(address), ports[0], ports[1]


def validate_connection_credentials(config: MonitorConfig) -> str | None:
    if getattr(config, 'connection_mode', 'account') == 'local_ip':
        try:
            local_endpoint(config.local_ip, config.local_username, config.local_video,
                           config.local_dvrip_port, config.local_rtsp_port)
        except ValueError as exc:
            return str(exc)
        return None
    if getattr(config, 'connection_mode', 'account') == 'cloud_id':
        from ..core.cloud_id import CloudIdError, validate_cloud_id
        try:
            validate_cloud_id(config.device_id)
        except CloudIdError:
            return 'Enter the camera Cloud ID'
        if not config.device_username.strip():
            return 'Enter the camera username'
        return None  # An empty camera password is valid.
    if not config.account or not config.account_password:
        return 'Enter the app account and password'
    return None


def load_monitor_config(config_path: str | Path | None = None) -> MonitorConfig:
    project_root = Path(__file__).resolve().parents[2]
    if config_path is None:
        resolved_config = ensure_settings(project_root)
    else:
        resolved_config = _resolve_path(project_root, str(config_path))
    if not resolved_config.exists():
        raise FileNotFoundError(f'config not found: {resolved_config}')
    raw = load_settings(resolved_config)
    account, password = account_credentials(raw)
    connection_mode = str(raw.get('connection_mode') or 'account').strip()
    if connection_mode not in {'account', 'cloud_id', 'local_ip'}:
        raise ValueError('connection_mode must be account, cloud_id or local_ip')
    window_raw: dict[str, Any] = raw.get('window') or {}
    paths_raw: dict[str, Any] = raw.get('paths') or {}
    window = WindowConfig(
        width=int(window_raw.get('width') or 1440),
        height=int(window_raw.get('height') or 900),
        start_fullscreen=bool(window_raw.get('start_fullscreen', False)),
    )
    paths = PathsConfig(
        logs_dir=_resolve_path(project_root, str(paths_raw.get('logs_dir') or 'logs')),
        screenshots_dir=_resolve_path(project_root, str(paths_raw.get('screenshots_dir') or 'screenshots')),
    )
    paths.screenshots_dir.mkdir(parents=True, exist_ok=True)
    cfg = MonitorConfig(
        project_root=project_root,
        config_path=resolved_config,
        device_id=str((raw.get('cloud_id') or raw.get('device_id') or '') if connection_mode == 'cloud_id'
                      else raw.get('device_id') or '').strip(),
        device_name=str(raw.get('device_name') or 'Camera').strip() or 'Camera',
        account=account,
        account_password=password,
        runtime_mode=str(raw.get('runtime_mode') or 'experimental_current').strip() or 'experimental_current',
        controller_profile=str(raw.get('controller_profile') or 'app_reference_first_6611').strip() or 'app_reference_first_6611',
        agent_client_id=str(raw.get('agent_client_id') or '').strip(),
        default_quality=str(raw.get('default_quality') or 'sd').strip().lower() or 'sd',
        capture_seconds=max(float(raw.get('capture_seconds') or 40.0), 6.0),
        max_frames=max(int(raw.get('max_frames') or 1024), 64),
        attempts=max(int(raw.get('attempts') or 3), 1),
        playback_fps=max(float(raw.get('playback_fps') or 12.0), 1.0),
        display_mode=str(raw.get('display_mode') or 'stacked_split').strip().lower() or 'stacked_split',
        window=window,
        paths=paths,
        ams_base=normalize_ams_base(raw.get('ams_base') or ''),
        connection_mode=connection_mode,
        local_ip=str(raw.get('local_ip') or '').strip(),
        local_username=str(raw.get('local_username', 'admin')).strip(),
        local_password=str(raw.get('local_password') or ''),
        local_video=str(raw.get('local_video', 'auto')).strip().lower(),
        local_dvrip_port=raw.get('local_dvrip_port', 34567),
        local_rtsp_port=raw.get('local_rtsp_port', 554),
        cloud_id=str(raw.get('cloud_id') or '').strip(),
        device_username=str(raw.get('device_username') or 'admin').strip(),
        device_password=str(raw.get('device_password') or ''),
        fast_live_start=raw.get('fast_live_start', True) is True,
        fast_recording_start=raw.get('fast_recording_start', True) is True,
        fast_recording_list=raw.get('fast_recording_list', True) is True,
    )
    if cfg.default_quality not in {'sd', 'hd'}:
        raise ValueError('default_quality must be sd or hd')
    if cfg.agent_client_id and (len(cfg.agent_client_id) != 26 or not cfg.agent_client_id.startswith('c_')):
        raise ValueError('agent_client_id must be an iCSee AgentProtocol client id like c_...')
    if cfg.display_mode not in {'raw', 'stacked_split'}:
        raise ValueError('display_mode must be raw or stacked_split')
    return cfg
