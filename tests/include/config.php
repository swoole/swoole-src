<?php
/**
 * This file is part of Swoole.
 *
 * @link     https://www.swoole.com
 * @contact  team@swoole.com
 * @license  https://github.com/swoole/library/blob/master/LICENSE
 */

declare(strict_types=1);

use Swoole\NameResolver\Consul;
use Swoole\NameResolver\Redis;

/**
 * This file is part of Swoole, for internal use only
 *
 * @see     https://www.swoole.com/
 * @contact  team@swoole.com
 * @license  https://github.com/swoole/library/blob/master/LICENSE
 */

require_once __DIR__ . '/functions.php';

/* ============== Env =============== */
define('IS_MAC_OS', stripos(PHP_OS, 'Darwin') !== false);
define('IS_WIN', stripos(PHP_OS, 'WIN') === 0);
define('IS_IN_CI', (bool) getenv('GITHUB_ACTIONS') or file_exists('/.cienv'));
define('IS_PHPTESTSING', (bool) getenv('PHPT'));
define('USE_VALGRIND', getenv('USE_ZEND_ALLOC') === '0');
define('HAS_SSL', defined('SWOOLE_SSL'));
define('HAS_HTTP2', class_exists('Swoole\Http2\Request', false));
define('DEV_NULL', IS_WIN ? 'NUL' : '/dev/null');

/* ============== Files ============== */
define('SOURCE_ROOT_PATH', realpath(__DIR__ . '/../../'));
define('TESTS_ROOT_PATH', realpath(__DIR__ . '/../'));
define('TESTS_API_PATH', TESTS_ROOT_PATH . '/include/api');
define('TESTS_LIB_PATH', TESTS_ROOT_PATH . '/include/lib');
define('SCRIPTS_DIR_PATH', SOURCE_ROOT_PATH . '/scripts');
define('TEST_IMAGE', __DIR__ . '/../../examples/test.jpg');
define('TEST_LINK_IMAGE', __DIR__ . '/../../examples/test_link.jpg');
define('TEST_IMAGE2', __DIR__ . '/../../docs/swoole-logo.svg');
define('TEST_LOG_FILE', IS_WIN ? sys_get_temp_dir() . '/swoole.log' : '/tmp/swoole.log');
define('TEST_PID_FILE', IS_WIN ? sys_get_temp_dir() . '/swoole.pid' : '/tmp/swoole.pid');
define('SSL_FILE_DIR', __DIR__ . '/ssl_certs/');
define('DOCUMENT_ROOT', __DIR__ . '/../../examples/www');
define('TEST_USER_AGENT', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36');

/* ============ Socket ============ */
if (IS_MAC_OS) {
    define('DGRAM_MAX_SIZE', 4096);
} else {
    define('DGRAM_MAX_SIZE', 8192);
}

/* ============ Servers ============ */
if (defined('SWOOLE_BASE') && defined('SWOOLE_PROCESS')) {
    define('SERVER_MODE_RANDOM', array_random([SWOOLE_BASE, SWOOLE_PROCESS]));
}
define('UNIXSOCK_PATH', IS_WIN ? sys_get_temp_dir() . '/unix-sock-test.sock' : '/tmp/unix-sock-test.sock');

define('TCP_SERVER_HOST', '127.0.0.1');
define('TCP_SERVER_PORT', 9001);

define('HTTP_SERVER_HOST', '127.0.0.1');
define('HTTP_SERVER_PORT', 9002);
define('WEBSOCKET_SERVER_HOST', '127.0.0.1');
define('WEBSOCKET_SERVER_PORT', 9003);

define('UDP_SERVER_HOST', '127.0.0.1');
define('UDP_SERVER_PORT', 9003);

/* ============== MySQL ============== */
define('MYSQL_SERVER_PATH', getenv('MYSQL_SERVER_PATH')
    ?: (IS_IN_CI ? SCRIPTS_DIR_PATH . '/data/run/mysqld/mysqld.sock'
        : (IS_MAC_OS ? '/tmp/mysql.sock' : '/var/run/mysqld/mysqld.sock')));
define('MYSQL_SERVER_HOST', getenv('MYSQL_SERVER_HOST') ?: (IS_IN_CI ? 'mysql' : '127.0.0.1'));
define('MYSQL_SERVER_PORT', (int) (getenv('MYSQL_SERVER_PORT') ?: 3306));
define('MYSQL_SERVER_USER', getenv('MYSQL_SERVER_USER') ?: 'root');
define('MYSQL_SERVER_PWD', getenv('MYSQL_SERVER_PWD') ?: 'root');
define('MYSQL_SERVER_DB', getenv('MYSQL_SERVER_DB') ?: 'test');

/* ============== PostgreSQL ============== */
if (IS_IN_CI) {
    define('PGSQL_HOST', 'pgsql');
    define('PGSQL_USER', 'root');
    define('PGSQL_PASSWORD', 'root');
    define('PGSQL_DBNAME', 'test');
} else {
    define('PGSQL_HOST', '127.0.0.1');
    define('PGSQL_USER', 'postgres');
    define('PGSQL_PASSWORD', 'postgres');
    define('PGSQL_DBNAME', 'postgres');
}
define('PGSQL_PORT', '5432');

define('PGSQL_CONNECTION_STRING', getenv('PGSQL_CONNECTION_STRING')
    ?: ('host=' . PGSQL_HOST . ' port=' . PGSQL_PORT . ' dbname=' . PGSQL_DBNAME . ' user=' . PGSQL_USER . ' password=' . PGSQL_PASSWORD));

/* ============== Oracle ============== */
define('ORACLE_PORT', '1521');
define('ORACLE_SERVICE_NAME', 'freepdb1');
define('ORACLE_USER', 'system');
define('ORACLE_PASSWORD', 'oracle');
if (IS_IN_CI) {
    define('ORACLE_TNS', 'oci:dbname=oracle:' . ORACLE_PORT . '/' . ORACLE_SERVICE_NAME . ';charset=AL32UTF8');
} else {
    define('ORACLE_TNS', 'oci:dbname=127.0.0.1:' . ORACLE_PORT . '/' . ORACLE_SERVICE_NAME . ';charset=AL32UTF8');
}

/* ============== Firebird ============== */
if (IS_IN_CI) {
    define('FIREBIRD_HOST', 'firebirdsql');
} else {
    define('FIREBIRD_HOST', '127.0.0.1');
}

define('FIREBIRD_USER', 'test');
define('FIREBIRD_PASSWORD', 'test');
define('FIREBIRD_DBNAME', '/var/lib/firebird/data/test.fdb');
define('FIREBIRD_PORT', '3050');
define('FIREBIRD_DSN', 'firebird:dbname=' . FIREBIRD_HOST . '/' . FIREBIRD_PORT . ':' . FIREBIRD_DBNAME);

/* ============== Sqlite ============== */
define('SQLITE_DSN', 'sqlite::memory:');

/* ============== MongoDB ============== */
define('MONGODB_URI', getenv('MONGODB_URI') ?: (IS_IN_CI ? 'mongodb://mongodb/' : 'mongodb://127.0.0.1/'));
define('MONGODB_DATABASE', getenv('MONGODB_DATABASE') ?: 'swoole_test');

/* ============== Redis ============== */
define('REDIS_SERVER_PATH', getenv('REDIS_SERVER_PATH')
    ?: (IS_IN_CI ? SCRIPTS_DIR_PATH . '/data/run/redis/redis.sock'
        : (IS_MAC_OS ? '/tmp/redis.sock' : '/var/run/redis/redis-server.sock')));
define('REDIS_SERVER_HOST', getenv('REDIS_SERVER_HOST') ?: (IS_IN_CI && !IS_MAC_OS ? 'redis' : '127.0.0.1'));
define('REDIS_SERVER_PORT', (int) (getenv('REDIS_SERVER_PORT') ?: 6379));
define('REDIS_SERVER_PWD', getenv('REDIS_SERVER_PWD') ?: 'root');
define('REDIS_SERVER_DB', (int) (getenv('REDIS_SERVER_DB') ?: 0));

if (getenv('SWOOLE_TEST_IN_DOCKER')) {
    if (!empty($info = shell_exec('docker ps 2>&1 | grep httpbin 2>&1'))
        && preg_match('/\s+?[^:]+:(\d+)->\d+\/tcp\s+/', $info, $matches)
        && is_numeric($matches[1])) {
        define('HTTPBIN_SERVER_PORT_IN_DOCKER', (int) $matches[1]);
    }
}

/* ============== ODBC ============== */
if (IS_IN_CI) {
    define('ODBC_DSN', 'odbc:mysql-test');
} else {
    define('ODBC_DSN', 'odbc:mysql-test');
}

define('SWOOLE_TEST_ECHO', empty(getenv('SWOOLE_TEST_NO_ECHO')));

/* ============== Http ============== */
if (IS_IN_CI && !IS_MAC_OS) {
    define('HTTPBIN_SERVER_HOST', 'httpbin');
    define('HTTPBIN_SERVER_PORT', 80);
    define('HTTPBIN_LOCALLY', true);
} elseif (defined('HTTPBIN_SERVER_PORT_IN_DOCKER')) {
    define('HTTPBIN_SERVER_HOST', '127.0.0.1');
    define('HTTPBIN_SERVER_PORT', HTTPBIN_SERVER_PORT_IN_DOCKER);
    define('HTTPBIN_LOCALLY', true);
} elseif (getenv('HTTPBIN_SERVER_HOST')) {
    define('HTTPBIN_SERVER_HOST', getenv('HTTPBIN_SERVER_HOST'));
    define('HTTPBIN_SERVER_PORT', (int) getenv('HTTPBIN_SERVER_PORT'));
    define('HTTPBIN_LOCALLY', true);
} else {
    define('HTTPBIN_SERVER_HOST', 'httpbin.org');
    define('HTTPBIN_SERVER_PORT', 80);
}

if (IS_IN_CI) {
    define('TEST_HTTP2_SERVERPUSH_URL', 'https://golang-h2demo:4430/serverpush');
    define('TEST_NAME_RESOLVER', [
        'class' => Redis::class,
        'server_url' => 'tcp://' . REDIS_SERVER_HOST . ':' . REDIS_SERVER_PORT,
    ]);
} else {
    define('TEST_HTTP2_SERVERPUSH_URL', 'https://127.0.0.1:4430/serverpush');
    define('TEST_NAME_RESOLVER', [
        'class' => Consul::class,
        'server_url' => 'http://127.0.0.1:8500',
    ]);
}

if (IS_IN_CI) {
    define('TEST_DOMAIN_1', 'www.google.com');
    define('TEST_DOMAIN_2', 'www.yahoo.com');
} else {
    define('TEST_DOMAIN_1', 'www.baidu.com');
    define('TEST_DOMAIN_2', 'www.qq.com');
}

define('TEST_DOMAIN_3', 'www.gov.cn');

define('TEST_MAX_CPU_EXEC_DURATION', 12); // msec

/* =============== IP ================ */
define('IP_REGEX', '/^(?:[\d]{1,3}\.){3}[\d]{1,3}$/');

/* ============= Proxy ============== */
define('HTTP_PROXY_HOST', IS_IN_CI ? 'tinyproxy' : '127.0.0.1');
define('HTTP_PROXY_PORT', IS_IN_CI ? 8888 : 1080);
define('SOCKS5_PROXY_HOST', IS_IN_CI ? 'socks5' : '127.0.0.1');
define('SOCKS5_PROXY_PORT', 1080);

/* ============== Pressure ============== */
define('PRESSURE_LOW', 1);
define('PRESSURE_MID', 2);
define('PRESSURE_NORMAL', 3);

if (IS_MAC_OS) {
    define('PRESSURE_LEVEL', 1);
} else {
    define(
        'PRESSURE_LEVEL',
        USE_VALGRIND ? (IS_IN_CI ? PRESSURE_LOW - 1 : PRESSURE_LOW) : ((IS_IN_CI || swoole_cpu_num() === 1) ? PRESSURE_MID : PRESSURE_NORMAL)
    );
}


/* ============== Time ============== */
define('SERVER_PREHEATING_TIME', 0.1);
define('REQUESTS_WAIT_TIME', [0.005, 0.005, 0.05, 0.1][PRESSURE_LEVEL]);

/* ============== Times ============== */
define('MAX_CONCURRENCY', [16, 32, 64, 256][PRESSURE_LEVEL]);
define('MAX_CONCURRENCY_MID', [8, 16, 32, 128][PRESSURE_LEVEL]);
define('MAX_CONCURRENCY_LOW', [4, 8, 16, 64][PRESSURE_LEVEL]);
define('MAX_REQUESTS', [12, 24, 50, 100][PRESSURE_LEVEL]);
define('MAX_REQUESTS_MID', [8, 16, 32, 64][PRESSURE_LEVEL]);
define('MAX_REQUESTS_LOW', [4, 8, 10, 25][PRESSURE_LEVEL]);
define('MAX_LOOPS', [12, 24, 100, 1000][PRESSURE_LEVEL] * 1000);
define('MAX_PROCESS_NUM', [2, 4, 6, 8][PRESSURE_LEVEL]);
define('MAX_PACKET_NUM', [1024, 2048, 4096, 10000][PRESSURE_LEVEL]);

/* ============== FTP ============== */
define('FTP_HOST', getenv('FTP_HOST') ?: (IS_IN_CI ? 'ftp' : '127.0.0.1'));
define('FTP_PORT', (int) (getenv('FTP_PORT') ?: 21));
define('FTP_USER', getenv('FTP_USER') ?: 'admin');
define('FTP_PASS', getenv('FTP_PASS') ?: 'admin');
define('FTP_TEST_FILE', IS_IN_CI ? 'test.txt' : 'work/test.txt');
