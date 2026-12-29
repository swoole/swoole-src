<?php
define('SWOOLE_COLOR_RED', 1);
define('SWOOLE_COLOR_GREEN', 2);
define('SWOOLE_COLOR_YELLOW', 3);
define('SWOOLE_COLOR_BLUE', 4);
define('SWOOLE_COLOR_MAGENTA', 5);
define('SWOOLE_COLOR_CYAN', 6);
define('SWOOLE_COLOR_WHITE', 7);

skip(
    'Swoole extension is required',
    !extension_loaded('swoole'),
    SWOOLE_COLOR_RED
);
skip(
    'Please set "swoole.use_shortname = On"',
    !SWOOLE_USE_SHORTNAME,
    SWOOLE_COLOR_RED
);

(function () {
    global $argv;
    skip_if_php_version_lower_than('7.0');
    if (!getenv('PHPT') && str_ends_with($argv[0], '.php')) {
        skip('please read ' . dirname(__FILE__, 2) . '/README.md and try again');
    }
    if (preg_match('#/(swoole_[^/]+)/#', $_SERVER['SCRIPT_FILENAME'], $dir)) {
        $dir = $dir[1];
        if (stripos($dir, 'http2') !== false) {
            skip_if_no_http2();
        }
    }
})();

function swoole_color(string $content, int $color): string
{
    return "\033[3{$color}m{$content}\033[0m";
}

function skip(string $reason, bool $is_skip = true, int $color = SWOOLE_COLOR_YELLOW)
{
    if ($is_skip) {
        exit('skip ' . swoole_color($reason, $color) . "\n");
    }
}

function skip_if_php_version_lower_than($require_version = '7.0')
{
    if (version_compare(PHP_VERSION, $require_version, '<')) {
        skip('need php version >= ' . $require_version);
    }
}

function skip_if_php_version_ge($require_version = '7.0')
{
    if (version_compare(PHP_VERSION, $require_version, '>=')) {
        skip('need php version >= ' . $require_version);
    }
}

function skip_if_php_version_between($a, $b)
{
    if (version_compare(PHP_VERSION, $a, '>=') && version_compare(PHP_VERSION, $b, '<=')) {
        skip("unsupported php version between {$a} and {$b}");
    }
}

function skip_if_not_debug_version()
{
    skip('only in swoole debug version', !SWOOLE_DEBUG);
}

function skip_if_ini_bool_equal_to(string $name, bool $value)
{
    if (((bool)ini_get($name)) === $value) {
        $value = $value ? 'enable' : 'disable';
        skip("{$name} is {$value}");
    }
}

function skip_if_no_nghttp(): void
{
    if (!str_contains(shell_exec("nghttp --version 2>&1"), 'nghttp2')) {
        skip('no nghttp');
    }
}

function skip_if_constant_not_defined(string $constant_name): void
{
    require_once __DIR__ . '/config.php';
    skip("{$constant_name} is not defined", !defined($constant_name));
}

function skip_if_function_not_exist(string $function_name)
{
    skip("{$function_name} not exist", !function_exists($function_name));
}

function skip_if_no_php_cgi(): void
{
    require_once __DIR__ . '/functions.php';
    skip('php-cgi is required to serve consecutive FastCGI requests', get_php_cgi_executable() === null);
}

function skip_if_class_not_exist(string $class_name)
{
    skip("{$class_name} not exist", !class_exists($class_name, false));
}

function skip_if_extension_not_exist(string $extension_name)
{
    skip("{$extension_name} not exist", !extension_loaded($extension_name));
}

function skip_if_file_not_exist(string $filename)
{
    skip("file {$filename} is not exist", !file_exists($filename));
}

function skip_if_command_not_found(string $command)
{
    skip("command {$command} not found", empty(shell_exec("{$command} --help 2>&1 | grep -i usage")));
}

function skip_if_no_ssl()
{
    if (!defined("SWOOLE_SSL")) {
        skip('no ssl');
    }
}

function skip_if_openssl_version_lower_than($version = '1.0.0')
{
    skip_if_no_ssl();
    $exist = preg_match('/openssl => openssl ([\d\.]+)/i', shell_exec("php --ri swoole"), $match);
    assert($exist);
    if (version_compare($match[1], $version, '<')) {
        skip("openssl version {$match[1]} is lower than {$version}");
    }
}

function skip_if_no_http2()
{
    skip('no http2', !class_exists(Swoole\Http2\Request::class, false));
}

function skip_if_curl_no_http2(): void
{
    skip_if_function_not_exist('curl_init');
    skip_if_constant_not_defined('CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE');
    skip('libcurl has no HTTP/2 support', !(curl_version()['features'] & CURL_VERSION_HTTP2));
}

function skip_if_no_ipv6()
{
    skip('no ipv6 address', !@stream_socket_server('tcp://[::1]:0'));
}

function skip_if_no_top()
{
    skip_if_darwin();
    skip('top provided by busybox (not support)', !empty(shell_exec("top --help 2>&1 | grep -i busybox")));
    skip('no top', empty(shell_exec("top help 2>&1 | grep -i usage")));
}

function skip_if_darwin()
{
    skip('not support on darwin', stripos(PHP_OS, 'Darwin') !== false);
}

function skip_if_darwin_todo($msg = 'Need to review')
{
    skip($msg, getenv('MACOS_DEV') === false && stripos(PHP_OS, 'Darwin') !== false);
}

function skip_if_win()
{
    skip('not support on Windows', stripos(PHP_OS, 'WIN') === 0);
}

function skip_if_not_win()
{
    skip('only support Windows', stripos(PHP_OS, 'WIN') !== 0);
}

function skip_if_not_darwin()
{
    skip('only support darwin', stripos(PHP_OS, 'Darwin') === false);
}

function skip_if_nts()
{
    skip('thread support is required', !class_exists(Swoole\Thread::class, false));
}

function skip_if_not_linux()
{
    skip('only support linux', PHP_OS !== 'Linux');
}

function skip_if_musl_libc()
{
    skip('not support when use musl libc', !empty(shell_exec("ldd 2>&1 | grep -i musl")));
}

function skip_if_no_process_affinity()
{
    skip('no process affinity', !method_exists(Swoole\Process::class, 'setaffinity'));
}

function skip_if_in_valgrind(string $reason = 'valgrind is too slow')
{
    skip($reason, getenv('USE_ZEND_ALLOC') === '0');
}

function skip_if_in_ci(string $reason = 'not support in CI')
{
    skip($reason, !!getenv('GITHUB_ACTIONS') or file_exists('/.cienv'));
}

function skip_if_in_docker(string $reason = 'not support in docker')
{
    skip($reason, file_exists('/.dockerenv'));
}

function skip_if_offline()
{
    if (getenv("SKIP_ONLINE_TESTS")) {
        skip('it\'s the online test but you are offline');
    }
}

function skip_if_no_proxy(string $host, string $port)
{
    skip('no available proxy', !check_tcp_port($host, $port));
}

function skip_if_no_http_proxy()
{
    require_once __DIR__ . '/config.php';
    skip_if_no_proxy(HTTP_PROXY_HOST, HTTP_PROXY_PORT);
}

function skip_if_no_socks5_proxy()
{
    require_once __DIR__ . '/config.php';
    skip_if_no_proxy(SOCKS5_PROXY_HOST, SOCKS5_PROXY_PORT);
}

function skip_if_pdo_not_support_mysql8()
{
    skip_if_no_database();
    require_once __DIR__ . '/config.php';
    try {
        new PDO(
            "mysql:host=" . MYSQL_SERVER_HOST . ";port=" . MYSQL_SERVER_PORT . ";dbname=" . MYSQL_SERVER_DB . ";charset=utf8",
            MYSQL_SERVER_USER, MYSQL_SERVER_PWD
        );
    } catch (\PDOException $e) {
        if ($e->getCode() === 2054) {
            skip('pdo auth not support');
        }
    }
}

function skip_if_no_database()
{
    skip("no database", !!getenv('SWOOLE_CI_IN_MACOS'));
}

function skip_if_no_mysql_unix_socket(): void
{
    skip_if_no_database();
    require_once __DIR__ . '/config.php';
    skip('no mysql unix socket', !file_exists(MYSQL_SERVER_PATH));
}

function skip_if_mysql_plugin_not_active(string $plugin): void
{
    skip_if_no_database();
    skip_if_extension_not_exist('pdo_mysql');
    require_once __DIR__ . '/config.php';
    $pdo = new PDO('mysql:host=' . MYSQL_SERVER_HOST . ';port=' . MYSQL_SERVER_PORT, MYSQL_SERVER_USER, MYSQL_SERVER_PWD);
    $statement = $pdo->prepare('SELECT PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME = ?');
    $statement->execute([$plugin]);
    skip('require ' . $plugin, $statement->fetchColumn() !== 'ACTIVE');
}

function skip_if_libpq_version_lower_than(int $major)
{
    $version = 0;
    Swoole\Coroutine\run(function () use (&$version) {
        $server = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
        $server->bind('127.0.0.1', 0);
        $server->listen();
        Swoole\Coroutine::create(function () use ($server) {
            $client = $server->accept();
            $client->recv();
            $client->sendAll("R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I");
        });

        $port = $server->getsockname()['port'];
        $pdo = new PDO("pgsql:host=127.0.0.1;port={$port};dbname=test;sslmode=disable", 'user', 'pass');
        $version = (int) $pdo->getAttribute(PDO::ATTR_CLIENT_VERSION);
    });
    skip("require libpq {$major} or later", $version < $major);
}

function skip_if_not_mysql8()
{
    skip_if_no_database();
    require_once __DIR__ . '/config.php';
    $skip = true;
    Swoole\Coroutine\run(function () use (&$skip) {
        try {
            if (preg_match(
                '/caching_sha2_password/',
                httpGetBody('http://' . MYSQL_SERVER_HOST . ':' . MYSQL_SERVER_PORT))
            ) {
                $skip = false;
            }
        } catch (Throwable $throwable) {
            // ignored
        }
    });
    if ($skip) {
        skip('require mysql8');
    }
}

function skip_if_not_redis5()
{
    require_once __DIR__ . '/config.php';
    $skip = false;
    go(function () use (&$skip) {
        $redis = new Swoole\Coroutine\Redis();
        $redis->setOptions(['compatibility_mode' => true]);
        $redis->connect(REDIS_SERVER_HOST, REDIS_SERVER_PORT);
        $info = $redis->eval("return redis.call('info')");
        if (preg_match('/redis_version:(\d+)/U', $info, $version)) {
            if ($version[1] < 5) {
                $skip = true;
            }
        }
    });
    Swoole\Event::wait();
    if ($skip) {
        skip('require redis5');
    }
}

function skip_unsupported(string $message = '')
{
    skip($message ?: 'the test cannot continue to work for some implementation reasons');
}

function skip_if_no_coroutine_get_execute_time()
{
    skip('no Swoole\Coroutine::getExecuteTime', !method_exists(Swoole\Coroutine::class, 'getExecuteTime'));
}

function skip_if_no_ftp()
{
    require_once __DIR__ . '/config.php';
    skip('no available ftp server', !check_tcp_port(FTP_HOST, FTP_PORT));
}

function skip_if_not_root()
{
    skip('not root user', !function_exists('posix_geteuid') || posix_geteuid() !== 0);
}

function skip_if_no_iouring() {
    skip('no io-uring supports', !defined('SWOOLE_IOURING_DEFAULT'));
}

function skip_if_no_io_poll_hook()
{
    skip_if_php_version_lower_than('8.6');
    $backend = (new Io\Poll\Context())->getBackend();
    skip(
        "Io\\Poll uses the {$backend->name} backend, which is not hooked",
        $backend !== Io\Poll\Backend::Epoll && $backend !== Io\Poll\Backend::Kqueue
    );
}

function skip_if_not_defined(string $name)
{
    skip("`$name` is not defined", !defined($name));
}
