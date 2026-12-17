--TEST--
swoole_client: client methods reject extra arguments while empty destructors ignore them
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use SwooleTest\Assert;
use function SwooleTest\checkEmptyDestructor;
use function SwooleTest\rejectExtraArguments;

$client = new Swoole\Client(SWOOLE_SOCK_TCP);
rejectExtraArguments($client, ['__destruct', 'isConnected', 'getsockname', 'getpeername', 'getPeerCert']);
if (method_exists($client, 'getSocket')) {
    rejectExtraArguments($client, ['getSocket']);
}
Assert::null($client->__destruct());

$async = new Swoole\Async\Client(SWOOLE_SOCK_TCP);
rejectExtraArguments($async, ['__destruct', 'isConnected', 'sleep', 'wakeup']);
Assert::null($async->__destruct());

$coroutine = new Swoole\Coroutine\Client(SWOOLE_SOCK_TCP);
rejectExtraArguments($coroutine, [
    'isConnected', 'getsockname', 'exportSocket', 'getpeername', 'close', 'enableSSL', 'getPeerCert',
]);
checkEmptyDestructor($coroutine);

$http = new Swoole\Coroutine\Http\Client('127.0.0.1');
rejectExtraArguments($http, [
    'getDefer', 'close', 'getBody', 'getHeaders', 'getCookies', 'getStatusCode',
    'getHeaderOut', 'getsockname', 'getpeername', 'getPeerCert',
]);
checkEmptyDestructor($http);

$http2 = new Swoole\Coroutine\Http2\Client('127.0.0.1');
rejectExtraArguments($http2, ['close', 'connect', 'ping']);
checkEmptyDestructor($http2);

$socket = new Swoole\Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
rejectExtraArguments($socket, ['checkLiveness', 'close', 'getsockname', 'getpeername', 'sslHandshake', 'isClosed']);
Assert::false($socket->isClosed());
$socket->close();

Swoole\Event::wait();
echo "DONE\n";
?>
--EXPECT--
DONE
