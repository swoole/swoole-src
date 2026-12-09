--TEST--
swoole_client_async: close() in the connect warning handler sees a released client
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--INI--
swoole.display_errors=On
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
error_reporting(E_ALL & ~E_DEPRECATED);

$client = new Swoole\Async\Client(SWOOLE_SOCK_UNIX_STREAM);
foreach (['connect', 'receive', 'close', 'error'] as $event) {
    $client->on($event, static function () use ($event) {
        echo "unexpected $event\n";
    });
}

$warnings = 0;
set_error_handler(static function ($level, $message) use ($client, &$warnings) {
    if (!str_contains($message, 'connect to server[')) {
        return false;
    }
    $warnings++;
    Assert::same($client->sock, -1);
    Assert::true($client->errCode !== 0);
    Assert::false(@$client->close());
    return true;
}, E_WARNING);
try {
    // An overlong Unix socket path fails before a connection can be established.
    Assert::false($client->connect('/tmp/' . str_repeat('a', 200)));
} finally {
    restore_error_handler();
}
Assert::same($warnings, 1);
$ref = WeakReference::create($client);
unset($client);
Assert::null($ref->get());
echo "DONE\n";
?>
--EXPECT--
DONE
