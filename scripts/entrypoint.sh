#!/bin/sh
set -eu
chown 1000:1000 /data
exec su-exec neon:neon neon-network
