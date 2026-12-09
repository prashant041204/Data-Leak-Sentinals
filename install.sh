#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_NAME="DataLeak Sentinel"
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$ROOT_DIR/.venv"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; exit 1; }

[[ "$(uname -s)" == "Linux" ]] || die "This installer currently supports Linux only."

if [[ -r /etc/os-release ]]; then
    . /etc/os-release
else
    die "Cannot identify Linux distribution (/etc/os-release missing)."
fi

case "${ID:-}" in
    kali|debian|ubuntu|linuxmint|parrot) ;;
    *)
        case " ${ID_LIKE:-} " in
            *" debian "*) warn "Unverified Debian-derived distribution: ${PRETTY_NAME:-unknown}" ;;
            *) die "Unsupported distribution: ${PRETTY_NAME:-unknown}. Use Kali Linux or Debian-based Linux." ;;
        esac
        ;;
esac

command -v apt-get >/dev/null 2>&1 || die "apt-get is required."
command -v sudo >/dev/null 2>&1 || die "sudo is required to install system packages."

info "Installing system prerequisites..."
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip python3-psutil python3-rich git

command -v python3 >/dev/null 2>&1 || die "python3 was not installed."
PYTHON_VERSION="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
info "Detected Python $PYTHON_VERSION"

if [[ ! -d "$VENV_DIR" ]]; then
    python3 -m venv "$VENV_DIR"
fi

info "Installing Python packages into the project virtual environment..."
"$VENV_DIR/bin/python" -m pip install --upgrade pip
"$VENV_DIR/bin/python" -m pip install -r "$ROOT_DIR/requirements.txt"

mkdir -p "$ROOT_DIR/reports"
touch "$ROOT_DIR/reports/.gitkeep"
chmod +x "$ROOT_DIR/run.sh" "$ROOT_DIR/sentinel.py"

"$VENV_DIR/bin/python" - <<'PY'
import psutil
try:
    import rich
    rich_version = getattr(rich, "__version__", "installed")
except ImportError:
    rich_version = "not installed (optional)"
print("Dependency check passed:")
print("  psutil:", psutil.__version__)
print("  rich:", rich_version)
PY

ok "$PROJECT_NAME installed successfully."
printf '\nNext steps:\n'
printf '  Scan:       cd "%s" && ./run.sh\n' "$ROOT_DIR"
printf '  Full scan:  cd "%s" && sudo ./run.sh\n' "$ROOT_DIR"
printf '  Tests:      cd "%s" && ./.venv/bin/python -m unittest discover -s tests -v\n' "$ROOT_DIR"
printf '\nNote: sudo ./run.sh may use the virtual environment interpreter and provides broader process/socket visibility.\n'
