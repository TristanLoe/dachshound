#!/usr/bin/env bash
# Waits for MariaDB and MongoDB, starts the instrumentation server (:8080) and the
# findings bridge (:3000), creates the tables, then runs the given command.
set -euo pipefail
cd /dachshound/crawler

wait_for() {
    for _ in $(seq 180); do
        (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && return 0
        sleep 1
    done
    echo "no service at $1:$2" >&2
    exit 1
}

wait_for "${DB_HOST:-127.0.0.1}" "${DB_PORT:-3306}"
wait_for "${MONGO_HOST:-127.0.0.1}" "${MONGO_PORT:-27017}"

node --max-old-space-size=8192 instrServer.js >> logs/instr-server.log 2>&1 &
(cd mongo_server && exec node app.js) >> logs/findings-bridge.log 2>&1 &
wait_for 127.0.0.1 8080
wait_for 127.0.0.1 3000

just seed >> logs/seed.log 2>&1
exec "$@"
