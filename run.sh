#!/usr/bin/env bash
# Start the IIoT intrusion-detection dashboard on Linux (or macOS) with the
# settings needed for live capture and the device simulator.
#
#   ./run.sh                       # http://127.0.0.1:5001
#   IIOT_HOST=0.0.0.0 ./run.sh     # reachable from other computers on the LAN
#   IIOT_BUNDLE=~/ciciot2023_artifacts_final-03.zip ./run.sh
#
# Everything is overridable with the usual IIOT_* environment variables (see
# README.md); this script only fills in the capture and simulator
# values when they are not already set.
#
# The trained model is delivered separately as a bundle named like
# ciciot2023_artifacts_final-03.zip. Put it in this folder (or set IIOT_BUNDLE):
# the newest one is installed before the server starts, unless exactly that model
# is installed already, and the script stops with instructions when there is none.
#
# Live capture needs root or CAP_NET_RAW. Without it the app still starts, and
# starting capture reports "PermissionError: [Errno 1] Operation not permitted".

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

VENV="${IIOT_VENV:-.venv}"
PYTHON="$VENV/bin/python"
REQUIREMENTS="backend/requirements.txt"

# TensorFlow 2.21 and the pinned pandas publish packages for these Python versions only.
# The first one found, in this order, is used, whatever "python3" means on this computer.
SUPPORTED_PYTHON="3.12 3.13 3.11"

python_version() {
    "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true
}

is_supported() {
    case " $SUPPORTED_PYTHON " in
        *" $1 "*) return 0 ;;
    esac
    return 1
}

find_python() {
    local name
    for name in python3.12 python3.13 python3.11 python3 python; do
        if command -v "$name" >/dev/null 2>&1 && is_supported "$(python_version "$name")"; then
            command -v "$name"
            return 0
        fi
    done
    return 1
}

# An environment made with an unsupported Python (or one that no longer starts) is replaced.
if [ -d "$VENV" ]; then
    FOUND_VERSION=""
    if [ -x "$PYTHON" ]; then
        FOUND_VERSION="$(python_version "$PYTHON")"
    fi
    if ! is_supported "$FOUND_VERSION"; then
        echo "The environment in $VENV uses Python ${FOUND_VERSION:-that does not start}, which the application's packages do not support."
        echo "Replacing it with a supported one."
        rm -rf "$VENV"
    fi
fi

if [ ! -x "$PYTHON" ]; then
    if BASE_PYTHON="$(find_python)"; then
        echo "Creating the Python environment in $VENV with Python $(python_version "$BASE_PYTHON") ($BASE_PYTHON)."
        "$BASE_PYTHON" -m venv "$VENV"
    elif command -v uv >/dev/null 2>&1; then
        echo "No Python 3.11, 3.12 or 3.13 was found; uv provides Python 3.12 for this application."
        uv venv --seed --python 3.12 "$VENV"
    else
        echo "No Python 3.11, 3.12 or 3.13 was found on this computer." >&2
        echo "The application's packages (TensorFlow) do not support newer versions such as 3.14." >&2
        echo "Install one of them, for example:" >&2
        echo "  Debian/Ubuntu:  sudo apt install python3.12 python3.12-venv" >&2
        echo "  any system:     curl -LsSf https://astral.sh/uv/install.sh | sh   (then start again)" >&2
        exit 1
    fi
fi

# Packages: installed on the first start, and again when the list of requirements changes
# or an earlier installation did not finish.
REQUIREMENTS_MARKER="$VENV/.requirements-installed"
REQUIREMENTS_HASH="$("$PYTHON" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$REQUIREMENTS")"
if [ "$(cat "$REQUIREMENTS_MARKER" 2>/dev/null || true)" != "$REQUIREMENTS_HASH" ]; then
    echo "Installing the required packages. The first time this downloads about 600 MB and takes several minutes."
    if ! "$PYTHON" -m pip install --disable-pip-version-check --only-binary=:all: -r "$REQUIREMENTS"; then
        echo "Installing the packages of $REQUIREMENTS failed; the messages above give the reason." >&2
        echo "Check the internet connection and the free disk space (2 GB), then start again." >&2
        exit 1
    fi
    printf '%s\n' "$REQUIREMENTS_HASH" > "$REQUIREMENTS_MARKER"
fi

# The trained model: install the bundle placed in this folder (or IIOT_BUNDLE) when it is new.
if [ -n "${IIOT_BUNDLE:-}" ]; then
    "$PYTHON" -m backend.artifacts --setup --folder "$PWD" --bundle "$IIOT_BUNDLE"
else
    "$PYTHON" -m backend.artifacts --setup --folder "$PWD"
fi

# Authorized capture and the loopback device simulator. Both are safe defaults
# for a demo laptop: the simulator only talks between 127.0.10.x addresses, and
# the monitoring page selects the loopback adapter for you.
export IIOT_CAPTURE_AUTHORIZED="${IIOT_CAPTURE_AUTHORIZED:-true}"
export IIOT_SIMULATOR_ENABLED="${IIOT_SIMULATOR_ENABLED:-true}"
export IIOT_HOST="${IIOT_HOST:-127.0.0.1}"
export IIOT_PORT="${IIOT_PORT:-5001}"

echo "Settings: capture authorized, simulator enabled, listening on ${IIOT_HOST}:${IIOT_PORT}"
echo "Open http://localhost:${IIOT_PORT} (or http://${IIOT_HOST}:${IIOT_PORT}) and sign in."

if [ "${IIOT_HOST}" != "127.0.0.1" ] && [ "${IIOT_HOST}" != "localhost" ]; then
    echo "Note: the app is reachable from the network. Use a test network only."
fi

# Fail with a plain message instead of a Waitress traceback when an earlier
# instance still owns the port.
if ! "$PYTHON" - "$IIOT_PORT" <<'PY'
import socket, sys
sock = socket.socket()
try:
    sock.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    sock.close()
PY
then
    echo "Port ${IIOT_PORT} is already in use. Stop the other process or run with IIOT_PORT=<other port>." >&2
    echo "Find it with: ss -ltnp | grep :${IIOT_PORT}" >&2
    exit 1
fi

# Live capture needs a raw socket. Ask the Python that will run the server, because it is
# Python, not this shell, that may hold CAP_NET_RAW (root, or setcap on the interpreter).
if [ "$(uname -s)" = "Linux" ] && ! "$PYTHON" -c \
        'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()' 2>/dev/null; then
    echo "Note: this user may not capture packets, so live capture will fail (CSV upload still works)."
    echo "      Run as root, or allow it once: sudo setcap cap_net_raw,cap_net_admin=eip \"$(readlink -f "$PYTHON")\""
fi

exec "$PYTHON" -m backend.serve
