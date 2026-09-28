from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(label: str, command: list[str]) -> None:
    print(f"\n==> {label}")
    subprocess.run(command, cwd=ROOT, check=True)


def module_available(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def main() -> int:
    run("Python compile", [sys.executable, "-m", "compileall", "-q", "app", "agent", "sdk", "tools", "desktop.py", "windows_service.py"])
    run("DPN source security gate", [sys.executable, "tools/security_gate.py"])

    if module_available("ruff"):
        run("Ruff correctness gate", [sys.executable, "-m", "ruff", "check", "."])
    else:
        print("\nSKIP: Ruff is not installed. Install requirements-dev.txt for the full local gate.")

    if module_available("bandit"):
        run("Bandit application scan", [sys.executable, "-m", "bandit", "-q", "-lll", "-ii", "-r", "app", "agent", "sdk", "tools"])
        run("Bandit root scripts scan", [sys.executable, "-m", "bandit", "-q", "-lll", "-ii", "desktop.py", "windows_service.py"])
    else:
        print("\nSKIP: Bandit is not installed. Install requirements-dev.txt for the full local gate.")

    run("Python tests", [sys.executable, "-m", "pytest", "-q", "-W", "error::DeprecationWarning"])

    if not shutil.which("node"):
        raise RuntimeError("Node.js is required for JavaScript syntax and UI behavior checks.")
    run("JavaScript syntax", ["node", "--check", "app/static/app.js"])
    run("UI behavior tests", ["node", "--test", "tests/ui_behavior.test.cjs"])

    if module_available("pip_audit"):
        run("Dependency vulnerability audit", [sys.executable, "-m", "pip_audit", "-r", "requirements.txt", "--strict"])
    else:
        print("\nSKIP: pip-audit is not installed. Install requirements-dev.txt for the full local gate.")

    print("\nDPN repository verification passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
