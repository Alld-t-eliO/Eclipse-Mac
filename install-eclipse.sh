#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -IB gui/deploy.py --cli "$@"
