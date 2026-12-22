"""Build a release: the dashboard, then a wheel and sdist that include it.

    python scripts/build_release.py

Needs Node 18+ and `pip install build`. Output goes to dist/.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"
WEB = ROOT / "apkscope" / "web"


def run(cmd: list[str], cwd: Path) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, check=True, shell=sys.platform == "win32")


def main() -> None:
    run(["npm", "ci", "--no-audit", "--no-fund"], FRONTEND)
    run(["npm", "run", "build"], FRONTEND)
    if WEB.exists():
        shutil.rmtree(WEB)
    shutil.copytree(FRONTEND / "dist", WEB)
    for stale in ("build", "dist"):
        shutil.rmtree(ROOT / stale, ignore_errors=True)
    run([sys.executable, "-m", "build"], ROOT)
    print("Built:", ", ".join(p.name for p in (ROOT / "dist").iterdir()))


if __name__ == "__main__":
    main()
