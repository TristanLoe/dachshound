#!/usr/bin/env bash
# Visits the given pages, then applies the T1/T2 rules to all findings recorded so far.
#   ./crawl.sh https://example.org/ [more URLs]
set -euo pipefail
cd "$(dirname "$0")"
if [ $# -eq 0 ]; then
    echo "usage: $0 <url>..." >&2
    exit 1
fi
docker compose run --rm crawler bash -c 'for url; do just vp "$url"; done' _ "$@"
docker compose run --rm crawler just rules
