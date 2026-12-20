--TEST--
swoole_runtime: canceled fopen preserves swoole_last_error across cleanup close
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--INI--
default_socket_timeout=5
--FILE--
<?php
require __DIR__ . '/../include/Assert.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Runtime;
use SwooleTest\Assert;

Runtime::enableCoroutine(SWOOLE_HOOK_ALL);

$schemes = ['http'];
if (defined('SWOOLE_SSL') && in_array('https', stream_get_wrappers(), true)) {
    $schemes[] = 'https';
}

foreach ($schemes as $scheme) {
    Coroutine\run(static function () use ($scheme): void {
        $server = stream_socket_server('tcp://127.0.0.1:0');
        Assert::resource($server);
        $address = stream_socket_get_name($server, false);
        $release = new Channel(1);
        $clientCid = Coroutine::getCid();

        Coroutine::create(static function () use ($server, $release, $clientCid): void {
            $connection = stream_socket_accept($server, 5);
            Assert::resource($connection);
            Assert::stringNotEmpty(fread($connection, 4096));
            Assert::true(Coroutine::cancel($clientCid));
            $release->pop(5);
            fclose($connection);
        });

        $context = stream_context_create([
            'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
        ]);
        try {
            swoole_clear_error();
            $stream = @fopen("{$scheme}://{$address}/", 'r', false, $context);
            $lastError = swoole_last_error();
            Assert::false($stream);
            Assert::true(Coroutine::isCanceled());
            Assert::same($lastError, SOCKET_ECANCELED);
        } finally {
            $release->push(true);
            fclose($server);
        }
    });
}

echo "DONE\n";
?>
--EXPECT--
DONE
