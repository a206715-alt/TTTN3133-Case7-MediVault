#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 sast/run_sast.py
