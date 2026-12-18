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

    public function stop(): void
    {
        $this->server->shutdown();
        echo "shutdown returned\n";
    }
}

Swoole\Coroutine\run(function () {
    $listener = new Listener();
    Swoole\Coroutine::create([$listener, 'run']);
    $listener->stop();
});
echo "DONE\n";
?>
--EXPECT--
shutdown returned
clearing property
DONE
