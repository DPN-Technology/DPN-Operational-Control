from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".db", ".sqlite", ".sqlite3"}
FORBIDDEN_EXACT = {
    ".env",
    "config/control_config.json",
    "agent/agent_config.json",
}
ALLOWED_RUNTIME = {"runtime_data/README.txt"}

SECRET_PATTERNS = {
    "private key material": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "AWS access key": re.compile(r"\\bAKIA[0-9A-Z]{16}\\b"),
    "GitHub token": re.compile(r"\\bgh[pousr]_[A-Za-z0-9]{30,}\\b"),
    "OpenAI-style API key": re.compile(r"\\bsk-[A-Za-z0-9_-]{20,}\\b"),
    "Slack token": re.compile(r"\\bxox[baprs]-[A-Za-z0-9-]{20,}\\b"),
}

TEXT_SUFFIXES = {
    ".py", ".js", ".cjs", ".mjs", ".ts", ".tsx", ".json", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".env", ".md", ".txt", ".ps1", ".bat", ".sh",
}
PYTHON_SCAN_DIRS = ("app", "agent", "sdk", "tools")
PYTHON_ROOT_FILES = ("desktop.py", "windows_service.py")


def tracked_files() -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    return [ROOT / item.decode() for item in result.stdout.split(b"\\0") if item]


def relative(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def check_forbidden_files(files: list[Path]) -> list[str]:
    issues: list[str] = []
    for path in files:
        rel = relative(path)
        if rel in ALLOWED_RUNTIME:
            continue
        if rel.startswith("runtime_data/"):
            issues.append(f"forbidden runtime artifact tracked: {rel}")
        if rel in FORBIDDEN_EXACT or path.suffix.lower() in FORBIDDEN_SUFFIXES:
            issues.append(f"forbidden secret/runtime file tracked: {rel}")
    return issues


def check_secret_patterns(files: list[Path]) -> list[str]:
    issues: list[str] = []
    for path in files:
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {"Dockerfile", "Makefile"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for name, pattern in SECRET_PATTERNS.items():
            match = pattern.search(text)
            if match:
                line = text.count("\\n", 0, match.start()) + 1
                issues.append(f"possible {name}: {relative(path)}:{line}")
    return issues


def qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = qualified_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def check_python_ast(path: Path) -> list[str]:
    issues: list[str] = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return [f"unable to safely parse {relative(path)}: {exc}"]

    dangerous_calls = {
        "eval": "dynamic eval() execution",
        "exec": "dynamic exec() execution",
        "os.system": "os.system shell execution",
        "pickle.load": "unsafe pickle deserialization",
        "pickle.loads": "unsafe pickle deserialization",
        "marshal.load": "unsafe marshal deserialization",
        "marshal.loads": "unsafe marshal deserialization",
    }

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = qualified_name(node.func)
        if name in dangerous_calls:
            issues.append(f"{relative(path)}:{node.lineno}: {dangerous_calls[name]} ({name})")
        if name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    issues.append(f"{relative(path)}:{node.lineno}: subprocess call uses shell=True")
        if name == "yaml.load":
            loader_names = {qualified_name(kw.value) for kw in node.keywords if kw.arg == "Loader"}
            if not any("SafeLoader" in loader for loader in loader_names):
                issues.append(f"{relative(path)}:{node.lineno}: yaml.load without SafeLoader")
    return issues


def python_files() -> list[Path]:
    paths: list[Path] = []
    for directory in PYTHON_SCAN_DIRS:
        base = ROOT / directory
        if base.exists():
            paths.extend(base.rglob("*.py"))
    for name in PYTHON_ROOT_FILES:
        path = ROOT / name
        if path.exists():
            paths.append(path)
    return paths


def main() -> int:
    files = tracked_files()
    issues = check_forbidden_files(files)
    issues.extend(check_secret_patterns(files))
    for path in python_files():
        issues.extend(check_python_ast(path))

    if issues:
        print("DPN security gate FAILED:")
        for issue in sorted(set(issues)):
            print(f"  - {issue}")
        return 1

    print(f"DPN security gate passed ({len(files)} tracked files inspected).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
