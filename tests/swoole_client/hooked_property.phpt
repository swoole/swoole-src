--TEST--
swoole_property: hooked properties in user subclasses do not break internal property access
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
if (PHP_VERSION_ID < 80400) {
    skip('property hooks require PHP 8.4');
}
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

class HookedClient extends Swoole\Client
{
    public $setting {
        get => 'hooked';
        set => throw new RuntimeException('set hook must not run');
    }
}

class HookedRequest extends Swoole\Http2\Request
{
    public $method {
        get => 'HOOKED';
    }
}

class HookedHttpClient extends Swoole\Coroutine\Http\Client
{
    public $requestBody {
        get => 'hooked';
    }
}

class HookedFrame extends Swoole\WebSocket\Frame
{
    public $opcode {
        get => 99;
    }
}

$client = new HookedClient(SWOOLE_SOCK_TCP);
$client->set(['timeout' => 1]);
Assert::same(@$client->connect('127.0.0.1', 1, 0.1), false);

$request = new HookedRequest;
Assert::same($request->method, 'HOOKED');

Swoole\Coroutine\run(function () {
    $cli = new HookedHttpClient('127.0.0.1', 1);
    $cli->set(['timeout' => 0.1]);
    $cli->get('/');

    $frame = new HookedFrame;
    $frame->data = 'x';
    Assert::same(Swoole\WebSocket\Server::pack($frame) !== '', true);
});
echo "DONE\n";
?>
--EXPECT--
DONE
