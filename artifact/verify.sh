#!/usr/bin/env bash
# Runs DachsHound on the 20 websites of Table 4: self-test, a visit of each of the 25
# pages, the T1/T2 rules, and a report per website (also in results/verify.tsv).
# Uses its own Compose project with fresh volumes, separate from the dataset of Experiment 2.
#   ./verify.sh [jobs]    jobs: pages visited at a time (default 4)
set -euo pipefail
cd "$(dirname "$0")"
dc() { docker compose -p dachshound-verify "$@"; }
dc down -v --remove-orphans > /dev/null 2>&1 || true
dc build
dc run --rm crawler just verify "${1:-4}"
dc run --rm -T --entrypoint cat crawler results/verify.tsv > verify.tsv
echo "Report in verify.tsv. A finding with its full flow: docker compose -p dachshound-verify run --rm crawler just flow <uuid>"
echo "Remove the containers and volumes: docker compose -p dachshound-verify down -v"
