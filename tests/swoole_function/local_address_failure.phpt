--TEST--
swoole_function: local address queries throw when a socket cannot be opened
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_linux();
skip_if_function_not_exist('posix_setrlimit');
?>
--FILE--
<?php
$limits = posix_getrlimit();
$soft = $limits['soft openfiles'] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits['soft openfiles'];
$hard = $limits['hard openfiles'] === 'unlimited' ? POSIX_RLIMIT_INFINITY : $limits['hard openfiles'];

// Prevent this process from opening new sockets without consuming any file descriptors.
if (!posix_setrlimit(POSIX_RLIMIT_NOFILE, 0, $hard)) {
    throw new RuntimeException('Failed to lower the open file limit');
}
try {
    foreach (['swoole_get_local_ip', 'swoole_get_local_mac'] as $query) {
        try {
            $query();
        } catch (Swoole\Exception $e) {
            echo $query, ' ', $e->getMessage(), "\n";
            var_dump($e->getCode() > 0);
        }
    }
} finally {
    posix_setrlimit(POSIX_RLIMIT_NOFILE, $soft, $hard);
}

var_dump(is_array(swoole_get_local_ip()), is_array(swoole_get_local_mac()));
?>
--EXPECT--
swoole_get_local_ip getifaddrs() failed
bool(true)
swoole_get_local_mac socket() failed
bool(true)
bool(true)
bool(true)
