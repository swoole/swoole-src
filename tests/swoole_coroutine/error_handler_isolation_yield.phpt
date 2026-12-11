--TEST--
swoole_coroutine: enable_error_handler_isolation keeps a suspended error handler installed
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
use Swoole\Coroutine;

function handler(int $type, string $message): bool
{
    echo "handling: {$message}\n";
    if ($message === 'first') {
        Coroutine::yield();
    }
    echo "handled: {$message}\n";
    return true;
}

function temporary(int $type, string $message): bool
{
    return true;
}

Coroutine::set(['enable_error_handler_isolation' => true]);
set_error_handler('handler');

Coroutine\run(function () {
    $cid = Coroutine::create(function () {
        trigger_error('first', E_USER_WARNING);
        trigger_error('third', E_USER_WARNING);
    });
    // PHP removes a handler while it runs, so the suspended one must not leave this coroutine without it.
    trigger_error('second', E_USER_WARNING);
    // PHP releases the suspended handler if it returns while another one is installed.
    set_error_handler('temporary');
    Coroutine::resume($cid);
    restore_error_handler();
});

$handler = set_error_handler(null);
restore_error_handler();
var_dump($handler);
?>
--EXPECT--
handling: first
handling: second
handled: second
handled: first
handling: third
handled: third
string(7) "handler"
