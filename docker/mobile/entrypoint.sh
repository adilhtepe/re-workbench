#!/bin/sh
# `docker run <image> <tool> [args]`; with no arguments, list the versions.
set -e
if [ "${1:-versions}" = "versions" ]; then
    echo "jadx $(jadx --version)"
    echo "apktool $(apktool --version)"
    echo "baksmali $(baksmali --version | head -n 1)"
    echo "bundletool $(bundletool version)"
    echo "apksigner $(apksigner --version)"
    aapt2 version 2>&1
    echo "ghidra $(sed -n 's/^application.version=//p' /ghidra/Ghidra/application.properties)"
    python3 --version
    java -version 2>&1 | head -n 1
    exit 0
fi
exec "$@"
