"""Local settings shared with the Windows client."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any


def read_settings(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(data, dict):
        raise ValueError(f'{path.name} must contain a JSON object')
    return data


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                prefix=path.name + '.', suffix='.tmp', delete=False)
    temporary = Path(handle.name)
    try:
        with handle:
            handle.write(text)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def save_settings(path: Path, settings: dict[str, Any]) -> None:
    write_atomic(path, json.dumps(settings, ensure_ascii=False, indent=2) + '\n')


def account_credentials(data: dict[str, Any]) -> tuple[str, str]:
    login, password = data.get('account'), data.get('account_password')
    if not isinstance(login, str) or not isinstance(password, str):
        return '', ''
    login = login.strip()
    if not login or not password or (login, password) in {
        ('your_login', 'your_password'), ('login', 'password'), ('email', 'password'),
    }:
        return '', ''
    return login, password


def load_settings(path: Path) -> dict[str, Any]:
    """Import a legacy two-line login once, preserving any existing JSON account."""
    data = read_settings(path)
    if path.name != 'desktop_monitor.json' and 'cloud_login_file' not in data:
        return data
    if data.get('account') or data.get('account_password'):
        if 'cloud_login_file' in data:
            data.pop('cloud_login_file')
            save_settings(path, data)
        return data
    legacy = path.parent / (data.get('cloud_login_file') or 'login.txt')
    if legacy.is_file() and not legacy.is_symlink() and not legacy.samefile(path):
        lines = legacy.read_text(encoding='utf-8-sig').splitlines()
        if len(lines) != 2:
            return data
        old = {'account': lines[0].strip(), 'account_password': lines[1]}
        if not all(account_credentials(old)):
            return data
        data.update(old)
        data.pop('cloud_login_file', None)
        save_settings(path, data)
        if account_credentials(read_settings(path)) != account_credentials(old):
            raise OSError('Account migration could not be verified')
        # Never delete custom paths, shared login files or symbolic links.
        if (path.name == 'desktop_monitor.json' and legacy == path.parent / 'login.txt'
                and not legacy.is_symlink()
                and legacy.stat().st_nlink == 1 and legacy.read_text(encoding='utf-8-sig').splitlines() == lines):
            legacy.unlink()
    elif 'cloud_login_file' in data:
        data.pop('cloud_login_file')
        save_settings(path, data)
    return data


def ensure_settings(root: Path) -> Path:
    path = root / 'desktop_monitor.json'
    legacy = root / 'desktop_monitor.local.json'
    if legacy.exists():
        # Older Python versions used the local file as a complete profile.
        # Keep Windows-only fields, but never transfer another camera's credentials.
        previous = read_settings(path) if path.exists() else {}
        local = read_settings(legacy)
        if local.get('connection_mode') == 'cloud_id' and local.get('cloud_id'):
            local['device_id'] = local['cloud_id']
        same_camera = bool(local.get('device_id')) and local['device_id'] == previous.get('device_id')
        if not same_camera:
            for key in ('alarm_auth', 'alarm_user_id', 'alarm_account_id', 'device_name',
                        'cloud_id', 'device_username', 'device_password'):
                previous.pop(key, None)
        elif local.get('device_name') in ('', 'Camera') and previous.get('device_name'):
            local.pop('device_name')
        save_settings(path, {**previous, **local})
        legacy.unlink(missing_ok=True)
    elif not path.exists():
        save_settings(path, read_settings(root / 'desktop_monitor.example.json'))
    return path
