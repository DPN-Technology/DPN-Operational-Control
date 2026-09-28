#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
if [[ ! -x .venv/bin/python ]]; then python3 -m venv .venv; fi
.venv/bin/python -m pip install -r requirements.txt
exec .venv/bin/python -c 'import os, uvicorn; from app.main import CONFIG; uvicorn.run("app.main:app", host=os.getenv("DPN_OC_HOST", CONFIG["bind_host"]), port=int(os.getenv("DPN_OC_PORT", CONFIG["bind_port"])))'
