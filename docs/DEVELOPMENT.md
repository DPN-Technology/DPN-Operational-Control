# Development and Verification

## Supported working setup

Python 3.11+ is recommended for development. Node.js is used only for the framework-free UI behavior test suite. Windows is required for the pywin32-backed service paths; API/unit testing can run on non-Windows hosts.

## Install

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

## Start the server

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8844
```

The first start creates local deployment state under `runtime_data/`. That directory is ignored except for its explanatory README.

## Verification

```bash
python -m compileall -q app agent sdk desktop.py windows_service.py
node --check app/static/app.js
python -m pytest -q
node --test tests/ui_behavior.test.cjs
```

## Production readiness

Do not expose the identity/control plane directly to the Internet from the engineering defaults. Validate TLS termination, a stable HTTPS issuer, key protection and rotation, Windows service packaging, executable signing, PostgreSQL migration, backup/restore, and external OIDC interoperability first.
