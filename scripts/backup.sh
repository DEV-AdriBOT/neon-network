#!/bin/sh
set -eu
umask 077
destination=${1:-/var/backups/neon-network}
mkdir -p "$destination"
docker compose exec -T db pg_dump -U neon -d neon -Fc > "$destination/neon-$(date -u +%Y%m%dT%H%M%SZ).dump"
find "$destination" -type f -name 'neon-*.dump' -mtime +14 -delete
