#!/usr/bin/env bash
set -euo pipefail
python3 -B tests/package.py
if [[ $(uname -s) == Darwin ]]; then
    export PATH="$(brew --prefix openssl@3)/bin:$PATH"
    export CMAKE_PREFIX_PATH="$(brew --prefix httpd):$(brew --prefix apr):$(brew --prefix apr-util):$(brew --prefix openssl@3)${CMAKE_PREFIX_PATH:+:$CMAKE_PREFIX_PATH}"
    httpd="$(brew --prefix httpd)/bin/httpd"
    modules="$(brew --prefix httpd)/lib/httpd/modules"
else
    httpd="${HTTPD:-/usr/sbin/apache2}"
    modules="${HTTPD_MODULES:-/usr/lib/apache2/modules}"
fi
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
cmake --install build --prefix "$PWD/dist"
python3 -B tests/httpd.py "$httpd" "$modules" dist
python3 -B tests/pairing.py dist/bin/repcache-pair
python3 -B tests/cluster.py "$httpd" "$modules" dist
python3 -B tests/recovery.py "$httpd" "$modules" dist
python3 -B tests/maps.py "$httpd" "$modules" dist
python3 -B tests/stores.py build/rl_node
