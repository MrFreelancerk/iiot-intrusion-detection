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

if [ ! -x "$PYTHON" ]; then
    echo "No virtual environment at $VENV."
    echo "Creating it and installing backend/requirements.txt (first run only, several minutes)."
    python3 -m venv "$VENV"
    "$VENV/bin/python" -m pip install --quiet --upgrade pip
    "$VENV/bin/python" -m pip install -r backend/requirements.txt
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
