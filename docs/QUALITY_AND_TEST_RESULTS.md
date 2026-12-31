# Quality and Test Results

**Repository:** DPN-Technology/DPN-Operational-Control
**Branch:** `development/a-to-z-application-overhaul`
**Last updated:** 2026-12-31

## Current verified baseline

| Check | Command | Result |
|---|---|---|
| Python tests | `.venv\Scripts\python.exe -m pytest -q` | 78 passed; 1 FastAPI/Starlette deprecation warning |
| UI behavior tests | `node --test tests/ui_behavior.test.cjs` | 8 passed |
| Ruff | `.venv\Scripts\python.exe -m ruff check .` | Passed |
| Python compile | `.venv\Scripts\python.exe -m compileall -q app agent sdk tools desktop.py windows_service.py` | Passed |
| JavaScript syntax | `node --check app/static/app.js` | Passed |
| Dependency consistency | `.venv\Scripts\python.exe -m pip check` | No broken requirements |
| Dependency audit | `.venv\Scripts\python.exe -m pip_audit -r requirements.txt` | No known vulnerabilities |
| Security scan | `.venv\Scripts\python.exe -m bandit -q -r app agent desktop.py windows_service.py` | Findings require triage; no critical confirmed exploit |
| Desktop build | `build_windows_exe.ps1` | PyInstaller build succeeded; executable produced |
| Agent build | `agent\build_agent_exe.ps1` | PyInstaller build succeeded; executable produced |
| Package manifest | `python -m json.tool PACKAGE_MANIFEST.json` | Valid JSON |

## Test gap classification

- **Verified locally:** Python unit/integration behavior, UI behavior mocks, lint, compile, dependency audit, desktop build, agent build.
- **Not browser-automated:** Live desktop window interactions and responsive visual layout in a real browser session.
- **Not service-tested:** Real Windows service install/start/stop/remove lifecycle.
- **Not external-integration-tested:** Live DPN products and real credentials.
- **Not Android-tested:** No Android application exists in the repository.
- **GitHub not locally sufficient:** Required status checks, approvals, merge conflicts, and branch policy require live PR inspection.
