#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
docker compose build demo
docker compose run --rm demo
