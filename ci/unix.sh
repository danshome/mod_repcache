#!/usr/bin/env bash
# bash ci/unix.sh [module|hosting]: the module as it is packaged, the store
# owner with a test stand-in, or with no argument both, one after the other.
set -euo pipefail
part="${1:-all}"
case "$part" in
    all|module|hosting) ;;
    *) echo "Usage: bash ci/unix.sh [module|hosting]" >&2; exit 2 ;;
esac
if [[ $(uname -s) == Darwin ]]; then
    export PATH="$(brew --prefix openssl@3)/bin:$PATH"
    export CMAKE_PREFIX_PATH="$(brew --prefix httpd):$(brew --prefix apr):$(brew --prefix apr-util):$(brew --prefix openssl@3)${CMAKE_PREFIX_PATH:+:$CMAKE_PREFIX_PATH}"
    httpd="$(brew --prefix httpd)/bin/httpd"
    modules="$(brew --prefix httpd)/lib/httpd/modules"
else
    httpd="${HTTPD:-/usr/sbin/apache2}"
    modules="${HTTPD_MODULES:-/usr/lib/apache2/modules}"
fi
if [[ $part != hosting ]]; then
    python3 -B tests/package.py
    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build --parallel
    ctest --test-dir build --output-on-failure
    cmake --install build --prefix "$PWD/dist"
    python3 -B tests/httpd.py "$httpd" "$modules" dist
    python3 -B tests/pairing.py dist/bin/repcache-pair
    python3 -B tests/cluster.py "$httpd" "$modules" dist
    python3 -B tests/recovery.py "$httpd" "$modules" dist
    python3 -B tests/maps.py "$httpd" "$modules" dist
fi
if [[ $part != module ]]; then
    # The store owner with a stand-in for the node. None of this build is packaged.
    cmake -S . -B build/hosting -DCMAKE_BUILD_TYPE=Release -DREPCACHE_STAND_IN=ON
    cmake --build build/hosting --parallel
    ctest --test-dir build/hosting -R rs_owner --output-on-failure --timeout 300
    cmake --install build/hosting --prefix "$PWD/dist-hosting"
    mpms=event
    [[ $(uname -s) == Darwin ]] || mpms="event worker prefork"
    for mpm in $mpms; do
        python3 -B tests/hosting.py "$httpd" "$modules" dist-hosting --mpm "$mpm"
    done
fi
