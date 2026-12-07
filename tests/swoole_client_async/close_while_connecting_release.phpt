--TEST--
swoole_client_async: close() while the connection is still pending releases the client
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
error_reporting(E_ALL & ~E_DEPRECATED);

$cli = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
// A connection that was never established reports nothing, like the core client itself.
foreach (['connect', 'receive', 'close', 'error'] as $event) {
    $cli->on($event, function () use ($event) {
        echo "unexpected $event\n";
    });
}
// An unroutable address keeps the TCP handshake pending (same host as connect_timeout.phpt).
if ($cli->connect('192.0.0.1', 9000, 5)) {
    Assert::false($cli->isConnected());
    Assert::true($cli->close());
    Assert::eq($cli->sock, -1);
    Assert::false($cli->isConnected());
    // A second close() reports that there is nothing to close.
    Assert::false(@$cli->close());
}
$ref = WeakReference::create($cli);
unset($cli);
Assert::null($ref->get());
Swoole\Event::wait();
echo "DONE\n";
?>
--EXPECT--
DONE
