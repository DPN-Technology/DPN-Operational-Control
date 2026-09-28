"""Isolated end-to-end fixtures. Never use an operator's runtime database."""
import os
import tempfile
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
_import_data = tempfile.TemporaryDirectory(prefix='dpn-import-test-')
os.environ['DPN_OC_DATA_DIR'] = _import_data.name

import pytest
from fastapi.testclient import TestClient
from app import main

PASSWORD = 'Test-Control-Password-0326!'

@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DATA_DIR', tmp_path)
    monkeypatch.setattr(main, 'DB_PATH', tmp_path / 'operational_control.db')
    monkeypatch.setattr(main, 'CONFIG_PATH', tmp_path / 'control_config.json')
    monkeypatch.setattr(main, 'IDENTITY_PRIVATE_KEY_PATH', tmp_path / 'private.pem')
    monkeypatch.setattr(main, 'IDENTITY_PUBLIC_KEY_PATH', tmp_path / 'public.pem')
    monkeypatch.setattr(main, 'CONFIG', dict(main.CONFIG))
    monkeypatch.setattr(main, '_telemetry_thread_started', True)
    with TestClient(main.app, raise_server_exceptions=False) as client:
        response = client.post('/api/v1/setup/bootstrap', json={
            'username':'test_exec', 'display_name':'Test Executive', 'password':PASSWORD})
        assert response.status_code == 200, response.text
        bootstrap = response.json()
        client.headers['Authorization'] = 'Bearer ' + bootstrap['token']
        yield client, main, bootstrap

@pytest.fixture
def exec_api(api):
    client, main, bootstrap = api
    response = client.post('/api/v1/auth/mfa/setup', json={'password':PASSWORD})
    assert response.status_code == 200, response.text
    secret = response.json()['secret']
    response = client.post('/api/v1/auth/mfa/confirm', json={'code':main.totp_code(secret)})
    assert response.status_code == 200, response.text
    bootstrap['mfa_secret'] = secret
    yield api
