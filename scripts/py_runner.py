"""Stdlib launcher that prefers CyberPlug's .venv Python when installed."""

from __future__ import annotations

import os
from pathlib import Path
import runpy
import subprocess
import sys

TARGET_SCRIPTS = {
    "hook": "cyberplug_hook.py",
    "mcp": "cyberplug_mcp.py",
    "redteam": "cyberplug_redteam_agent.py",
}


def resolve_plugin_root() -> Path:
    """Return the CyberPlug root directory."""
    return Path(__file__).resolve().parent.parent


def resolve_python_executable(plugin_root: Path | None = None) -> Path:
    """Return .venv Python when present, otherwise the current Python interpreter."""
    root = plugin_root or resolve_plugin_root()
    venv_py = (
        root / ".venv" / "Scripts" / "python.exe"
        if os.name == "nt"
        else root / ".venv" / "bin" / "python"
    )
    return venv_py if venv_py.exists() else Path(sys.executable)


def resolve_target_script(mode: str, plugin_root: Path | None = None) -> Path:
    """Map launcher mode to the target script path inside scripts/."""
    if mode not in TARGET_SCRIPTS:
        raise ValueError(f"Unsupported runner mode: {mode}")
    root = plugin_root or resolve_plugin_root()
    return root / "scripts" / TARGET_SCRIPTS[mode]


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        return 2
    mode, rest = args[0], args[1:]
    root = resolve_plugin_root()
    target = resolve_target_script(mode, root)
    preferred = resolve_python_executable(root)

    if preferred.resolve() != Path(sys.executable).resolve():
        proc = subprocess.run([str(preferred), str(target), *rest], check=False)
        return proc.returncode

    sys.argv = [str(target), *rest]
    try:
        runpy.run_path(str(target), run_name="__main__")
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else (0 if code is None else 1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
