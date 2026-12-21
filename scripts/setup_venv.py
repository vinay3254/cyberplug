"""Bootstrap CyberPlug's isolated .venv with OpenCV and Antigravity SDK dependencies."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    venv_dir = root / ".venv"
    venv_py = (
        venv_dir / "Scripts" / "python.exe"
        if os.name == "nt"
        else venv_dir / "bin" / "python"
    )
    if not venv_py.exists():
        subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)

    req_file = root / "requirements.txt"
    subprocess.run([str(venv_py), "-m", "pip", "install", "--upgrade", "pip"], check=True)
    subprocess.run([str(venv_py), "-m", "pip", "install", "-r", str(req_file)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
