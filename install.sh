#!/usr/bin/env sh
# APKScope installer for macOS and Linux.
#   curl -fsSL https://raw.githubusercontent.com/alanjoseph77/APKScope/main/install.sh | sh
# Installs the latest release into ~/.apkscope/app, links `apkscope` into ~/.local/bin,
# then runs `apkscope setup` to fetch jadx (and Java if needed). Needs Python 3.11+.
set -eu
REPO="alanjoseph77/APKScope"
APP_DIR="${APKSCOPE_HOME:-$HOME/.apkscope}/app"
BIN_DIR="${APKSCOPE_BIN_DIR:-$HOME/.local/bin}"

py=""
for c in python3.13 python3.12 python3.11 python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    py="$c"; break
  fi
done
[ -n "$py" ] || { echo "APKScope needs Python 3.11 or newer: https://www.python.org/downloads/" >&2; exit 1; }

echo "Finding the latest APKScope release..."
wheel=$("$py" - "$REPO" <<'PY'
import json, sys, urllib.request
req = urllib.request.Request(f"https://api.github.com/repos/{sys.argv[1]}/releases/latest",
                             headers={"Accept": "application/vnd.github+json", "User-Agent": "apkscope-installer"})
try:
    assets = json.load(urllib.request.urlopen(req, timeout=30))["assets"]
except Exception:
    assets = []
print(next((a["browser_download_url"] for a in assets if a["name"].endswith(".whl")), ""))
PY
)
if [ -z "$wheel" ]; then
  echo "No release found; installing from the main branch (API only, no dashboard)."
  wheel="git+https://github.com/$REPO.git"
fi

echo "Installing into $APP_DIR ..."
"$py" -m venv "$APP_DIR"
"$APP_DIR/bin/python" -m pip install --quiet --upgrade pip
"$APP_DIR/bin/python" -m pip install --quiet --upgrade "$wheel"
mkdir -p "$BIN_DIR"
ln -sf "$APP_DIR/bin/apkscope" "$BIN_DIR/apkscope"

"$APP_DIR/bin/apkscope" setup

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo; echo "Add $BIN_DIR to your PATH, e.g.:  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.profile" ;;
esac
echo; echo "Done. Run:  apkscope serve   then open http://127.0.0.1:8000"
