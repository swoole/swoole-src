--TEST--
swoole_http_server_coro: shutdown() keeps the server alive while start() releases its last reference
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Http\Server;

final class Listener
{
    private ?Server $server;

    public function __construct()
    {
        $this->server = new Server('127.0.0.1', 0);
        $this->server->handle('/', static function ($req, $res) {
            $res->end('ok');
        });
    }

    public function run(): void
    {
        try {
            $this->server->start();
        } finally {
            echo "clearing property\n";
            $this->server = null;
        }
    }

    public function stop(): WeakReference
    {
        $server = WeakReference::create($this->server);
        $this->server->shutdown();
        return $server;
    }
}

Swoole\Coroutine\run(function () use (&$server) {
    $listener = new Listener();
    Swoole\Coroutine::create([$listener, 'run']);
    $server = $listener->stop();
});
// Cancelling accept() can resume start() before or after shutdown() returns.
Assert::null($server->get());
echo "DONE\n";
?>
--EXPECT--
clearing property
DONE
