--TEST--
swoole_client_async: enableSSL requires a non-null callable before checking the connection
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
$cli = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
$param = (new ReflectionMethod($cli, 'enableSSL'))->getParameters()[0];
var_dump((string) $param->getType(), $param->isDefaultValueAvailable());
foreach ([[], [null], [123]] as $args) {
    try {
        $cli->enableSSL(...$args);
    } catch (TypeError $e) {
        echo get_class($e), "\n";
    }
}
Swoole\Event::wait();
?>
--EXPECT--
string(8) "callable"
bool(false)
ArgumentCountError
TypeError
TypeError
