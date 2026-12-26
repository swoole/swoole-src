#!/usr/bin/env bash
# Run inside the Termux Docker image, from the extracted Swoole source tree.
set -euo pipefail

echo "Termux architecture: $(dpkg --print-architecture)"
test "$(dpkg --print-architecture)" = "$(uname -m)"

export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
    composer clang make autoconf pkg-config libtool libandroid-glob libresolv-wrapper

# Use Termux's packaged Composer only to autoload the local SwooleTest classes.
composer --no-plugins --working-dir=tests/include/lib dump-autoload --no-scripts

export CONFIG_SHELL="$PREFIX/bin/bash"
export SHELL="$CONFIG_SHELL"
clang --version
bash scripts/ci-android-php.sh
export PATH="$HOME/php-zts/bin:$PATH"
php -v
php -r 'if (!PHP_ZTS) { throw new RuntimeException("Expected ZTS PHP"); }'
phpize
bash ./configure --with-php-config="$HOME/php-zts/bin/php-config" \
    --enable-swoole-thread CFLAGS=-O0 CXXFLAGS=-O0
make -s -j"$(nproc)"

# The test bootstrap starts another PHP process, which also needs this extension.
export PHPRC="$PWD/php.ini"
echo "extension=$PWD/modules/swoole.so" > "$PHPRC"
php --ri swoole
php -r 'if (!class_exists(Swoole\Thread::class, false) || !defined("SWOOLE_THREAD")) {
    throw new RuntimeException("ZTS PHP with Swoole thread support is required");
}
echo Swoole\Thread::API_NAME, PHP_EOL;'

tests=(
    tests/swoole_channel_coro/basic.phpt
    tests/swoole_coroutine/defer/defer.phpt
    tests/swoole_http_server/0.phpt
    tests/swoole_http_server/create_request_large_upgrade.phpt
    tests/swoole_http_server/create_request_upload_nested.phpt
    tests/swoole_process/getaffinity.phpt
    tests/swoole_process/wait.phpt
    tests/swoole_server/cpu_affinity_workers.phpt
    tests/swoole_server/heartbeat_shutdown.phpt
    tests/swoole_server/shutdown_in_master.phpt
    tests/swoole_server/task/task_socket_access.phpt
    tests/swoole_socket_coro/accept.phpt
    tests/swoole_thread/affinity.phpt
    tests/swoole_thread/arraylist.phpt
    tests/swoole_thread/atomic_ctor.phpt
    tests/swoole_thread/barrier.phpt
    tests/swoole_thread/entry_result.phpt
    tests/swoole_thread/entry_result_shutdown.phpt
    tests/swoole_thread/info.phpt
    tests/swoole_thread/internal_function_entry.phpt
    tests/swoole_thread/lock.phpt
    tests/swoole_thread/name.phpt
    tests/swoole_thread/queue.phpt
    tests/swoole_thread/server/base.phpt
    tests/swoole_thread/server/cpu_affinity.phpt
    tests/swoole_timer/after.phpt
)
PHPT=1 php run-tests.php -q --no-color --show-diff --set-timeout 30 \
    -W results.txt "${tests[@]}"

# A skipped smoke test must not make the job appear successful.
if [[ $(grep -c '^PASSED[[:space:]]' results.txt) -ne ${#tests[@]} ]]; then
    cat results.txt
    exit 1
fi
