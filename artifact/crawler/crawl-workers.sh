#!/usr/bin/env bash
# Crawls all queued pages with N workers; each takes the pages whose root id is its
# shard (root % N), and is restarted until its shard is done.
#   bash crawl-workers.sh N [main.js options]
set -u
cd "$(dirname "$0")"
total=${1:?number of workers}
shift
mkdir -p logs
for id in $(seq 0 $((total - 1))); do
    (
        until node --max-old-space-size=4096 main.js --task=crawl --id="$id" --total="$total" "$@" \
                >> "logs/crawl$id.txt" 2>&1; do
            echo "[$(date -Is)] worker $id restarting" >> "logs/crawl$id.txt"
            sleep 10
        done
    ) &
done
wait
