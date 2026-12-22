--TEST--
swoole_client: synchronous and coroutine EOF reads preserve split delimiters across buffer growth
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

const DELIMITER = "aaaaaaa\0";
// The first delimiter starts seven bytes before the 128 KiB boundary.
$packet = str_repeat('a', 128 * 1024 - 7) . DELIMITER;
$pm = new ProcessManager();
$pm->childFunc = function () use ($pm, $packet) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $data = $packet . DELIMITER . 'next' . DELIMITER;
    for ($i = 0; $i < 2; $i++) {
        $peer = stream_socket_accept($server, 5);
        Assert::same(fwrite($peer, $data), strlen($data));
        fclose($peer);
    }
    fclose($server);
};
$pm->parentFunc = function () use ($pm, $packet) {
    $receive = function ($client) use ($pm, $packet) {
        $client->set(['open_eof_check' => true, 'package_eof' => DELIMITER]);
        Assert::true($client->connect('127.0.0.1', $pm->getFreePort(), 5));
        Assert::same($client->recv(), $packet);
        Assert::same($client->recv(), DELIMITER);
        Assert::same($client->recv(), 'next' . DELIMITER);
        $client->close();
    };
    $receive(new Swoole\Client(SWOOLE_SOCK_TCP));
    Swoole\Coroutine\run(fn () => $receive(new Swoole\Coroutine\Client(SWOOLE_SOCK_TCP)));
};
$pm->childFirst();
$pm->run();
echo "DONE\n";
?>
--EXPECT--
DONE
