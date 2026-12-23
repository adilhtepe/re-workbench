#!/bin/sh
# Shared launcher: the symlink name picks the jar.
exec java -jar "/opt/mobile/$(basename "$0").jar" "$@"
