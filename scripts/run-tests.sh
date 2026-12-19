#!/bin/sh -e
__CURRENT__=`pwd`
__DIR__=$(cd "$(dirname "$0")";pwd)

[ -z "${SWOOLE_BRANCH}" ] && export SWOOLE_BRANCH="master"

#-------------PHPT-------------
cd ${__DIR__} && cd ../tests/

# initialization
echo "" && echo "⭐️ Initialization for tests..." && echo ""

if [ "$SWOOLE_CI_IN_MACOS" = 1 ]; then
  echo "run in macOS, skip init database"
else
  php ./init
fi

cd ./include/lib
echo "composer install"
composer install
cd -
echo ""

# debug
for debug_file in ${__DIR__}/debug/*.php
do
    if test -f "${debug_file}";then
        debug_file_basename="`basename ${debug_file}`"
        echo "" && echo "====== RUN ${debug_file_basename} ======" && echo ""
        php "${debug_file}"
        echo "" && echo "========================================" && echo ""
    fi
done

# run tests @params($1=list_file, $2=options)
run_tests(){
    ./start.sh \
    "`tr '\n' ' ' < ${1} | xargs`" \
    -w ${1} \
    ${2}
}

has_failures(){
    cat tests.list
}

should_exit_with_error(){
    if [ "${SWOOLE_BRANCH}" = "valgrind" ]; then
        set +e
        find ./ -type f -name "*.mem"
        set -e
    else
        has_failures
    fi
}

touch tests.list
trap "rm -f tests.list; echo ''; echo '⌛ Done on '`date "+%Y-%m-%d %H:%M:%S"`;" EXIT

if [ -n "${SWOOLE_TEST_JOBS}" ]; then
    cpu_num="${SWOOLE_TEST_JOBS}"
elif [ "$SWOOLE_CI_IN_MACOS" = 1 ]; then
    # Each PHPT may start several server processes on the shared macOS runner.
    cpu_num="$(/usr/bin/env php -r "echo min(4, max(1, swoole_cpu_num()));")"
else
    cpu_num="$(/usr/bin/env php -r "echo swoole_cpu_num() * 2;")"
fi
case "${cpu_num}" in
    ''|*[!0-9]*|0)
        echo 'SWOOLE_TEST_JOBS must be a positive integer'
        exit 1
        ;;
esac

options=""

echo "" && echo "🌵️️ Current branch is ${SWOOLE_BRANCH}" && echo ""
if [ "${SWOOLE_BRANCH}" = "valgrind" ]; then
    dir="base"
    options="-m"
elif [ "$SWOOLE_THREAD" = 1 ]; then
    dir="swoole_thread"
elif [ "$SWOOLE_IOURING" = 1 ]; then
    dir="swoole_runtime/file_hook swoole_iouring swoole_http_client_coro/download_filename_bug.phpt \
        swoole_http_client_coro/websocket/ssl_2.phpt"
elif [ "$SWOOLE_CI_IN_MACOS" = 1 ]; then
    dir="swoole_atomic swoole_coroutine swoole_coroutine_wait_group swoole_global swoole_http_server swoole_process_pool  swoole_server_port \
        swoole_websocket_server swoole_channel_coro swoole_coroutine_lock swoole_curl swoole_http2_client_coro swoole_http_server_coro  \
        swoole_redis_server swoole_socket_coro swoole_client_async swoole_coroutine_scheduler swoole_event swoole_http2_server \
        swoole_runtime swoole_table swoole_client_coro swoole_coroutine_system  swoole_feature swoole_http2_server_coro swoole_library swoole_server \
        swoole_client_sync swoole_coroutine_util swoole_function swoole_http_client_coro swoole_lock swoole_mongodb swoole_process swoole_server_coro swoole_timer"
else
    dir="swoole_*"
fi

echo "${dir}"
echo "${dir}" > tests.list
for i in 1 2 3 4 5
do
    if [ "`has_failures`" ]; then
        if [ ${i} -gt "1" ]; then
            sleep ${i}
            echo "" && echo "😮 Retry failed tests#${i}:" && echo ""
        fi
        cat tests.list
        timeout=`echo | expr ${i} \* 15 + 15`
        test_jobs="${cpu_num}"
        if [ "$SWOOLE_CI_IN_MACOS" = 1 ] && [ ${i} -gt 1 ]; then
            test_jobs=1
        fi
        echo "PHPT workers: ${test_jobs}, timeout: ${timeout}s"
        status=0
        run_tests tests.list "-j${test_jobs} ${options} --set-timeout ${timeout}" || status=$?
        # 201 reports test failures, which tests.list retries; any other error stopped the run early.
        if [ ${status} -ne 0 ] && [ ${status} -ne 201 ]; then
            exit ${status}
        fi
    else
        break
    fi
done

if [ "`should_exit_with_error`" ]; then
    exit 255
fi
