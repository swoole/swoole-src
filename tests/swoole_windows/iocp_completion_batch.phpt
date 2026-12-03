--TEST--
swoole_windows: collect ready socket completions before running deferred consumers
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Event;
use Swoole\Timer;

$clients = $peers = [];
for ($i = 0; $i < 3; ++$i) {
    $listener = stream_socket_server('tcp://127.0.0.1:0');
    $clients[] = stream_socket_client('tcp://' . stream_socket_get_name($listener, false));
    $peers[] = stream_socket_accept($listener);
    fclose($listener);
    Assert::same(fwrite($peers[$i], 'x'), 1);
    // Ensure each descriptor is already readable before registering the whole batch.
    $read = [$clients[$i]];
    $write = $except = null;
    Assert::same(stream_select($read, $write, $except, 1), 1);
}

$seen = 0;
$watchdog = Timer::after(3000, static function () {
    Assert::true(false, 'ready socket completions were not dispatched');
    Event::exit();
});
foreach ($clients as $client) {
    Event::add($client, static function ($stream) use (&$seen, $watchdog) {
        Assert::same(fread($stream, 1), 'x');
        Assert::true(Event::del($stream));
        if (++$seen === 1) {
            Event::defer(static function () use (&$seen, $watchdog) {
                // A deferred stream_select consumer would release every registration at this point.
                Assert::same($seen, 3);
                Timer::clear($watchdog);
                Event::exit();
            });
        }
    });
}
Event::wait();
Assert::same($seen, 3);
foreach (array_merge($clients, $peers) as $stream) {
    fclose($stream);
}
echo "DONE\n";
?>
--EXPECT--
DONE
