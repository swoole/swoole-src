--TEST--
swoole_function: module constants retain their types, values, aliases and case sensitivity
--SKIPIF--
<?php if (!extension_loaded('swoole')) die('skip swoole required'); ?>
--FILE--
<?php
function check(bool $condition): void
{
    if (!$condition) {
        throw new RuntimeException('Constant registration changed');
    }
}

$constants = (new ReflectionExtension('swoole'))->getConstants();
$grouped = get_defined_constants(true)['swoole'];
ksort($constants);
ksort($grouped);
check($constants === $grouped);
check($constants['SWOOLE_VERSION'] === swoole_version());
check(is_string($constants['SWOOLE_EXTRA_VERSION']));
foreach (['SWOOLE_VERSION_ID', 'SWOOLE_SOCK_TCP',
    'SWOOLE_CHANNEL_OK', 'SWOOLE_CORO_INIT', 'SWOOLE_HTTP_CLIENT_ESTATUS_CONNECT_FAILED'] as $name) {
    check(is_int($constants[$name]));
}
// Swoole\Client and its constants are not registered on Windows.
foreach (['SWOOLE_SYNC', 'SWOOLE_ASYNC', 'SWOOLE_KEEP'] as $name) {
    if (PHP_OS_FAMILY === 'Windows') {
        check(!array_key_exists($name, $constants));
    } else {
        check(is_int($constants[$name]));
    }
}
foreach (['SWOOLE_DEBUG', 'SWOOLE_USE_HTTP2', 'SWOOLE_USE_SHORTNAME', 'SWOOLE_HAVE_COMPRESSION',
    'SWOOLE_HAVE_ZLIB', 'SWOOLE_HAVE_BROTLI'] as $name) {
    if (array_key_exists($name, $constants)) {
        check(is_bool($constants[$name]));
    }
}
check($constants['SWOOLE_SOCK_SYNC'] === false);
check($constants['SWOOLE_SOCK_ASYNC'] === true);
check(is_float($constants['SWOOLE_TIMER_MIN_SEC']));
check($constants['SWOOLE_TIMER_MIN_SEC'] === 0.001);
check(is_float($constants['SWOOLE_TIMER_MAX_SEC']));
check($constants['SWOOLE_TCP'] === $constants['SWOOLE_SOCK_TCP']);
check($constants['WEBSOCKET_OPCODE_TEXT'] === $constants['SWOOLE_WEBSOCKET_OPCODE_TEXT']);
check(!defined('swoole_version'));

$warnings = [];
set_error_handler(function (int $level, string $message) use (&$warnings): bool {
    $warnings[] = [$level, $message];
    return true;
});
try {
    check(define('SWOOLE_VERSION', 'replacement') === false);
} finally {
    restore_error_handler();
}
check(count($warnings) === 1);
check($warnings[0][0] === E_WARNING);
// PHP 8.5 appends a notice that this will become an error in PHP 9.
check(str_starts_with($warnings[0][1], 'Constant SWOOLE_VERSION already defined'));
check(SWOOLE_VERSION === $constants['SWOOLE_VERSION']);
echo "DONE\n";
?>
--EXPECT--
DONE
