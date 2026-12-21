--TEST--
swoole: validate arguments on disconnected clients and closed sockets
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
?>
--FILE--
<?php
require __DIR__ . '/assertions.inc';

use Swoole\Coroutine;

rejectTypes(new Swoole\Client(SWOOLE_SOCK_TCP), ['shutdown', 'verifyPeerCert']);
rejectTypes(new Coroutine\Client(SWOOLE_SOCK_TCP), ['verifyPeerCert']);

$http = new Coroutine\Http\Client('127.0.0.1');
rejectTypes($http, ['__construct', 'setDefer', 'execute', 'get', 'upgrade', 'recv', 'ping', 'disconnect']);
rejectTypes($http, ['set'], [false]);
rejectTypes($http, ['setBasicAuth', 'addFile', 'addData', 'post', 'download'], [[], 'data']);
rejectTypes($http, ['setData', 'push'], ['data', []]);

$http2 = new Coroutine\Http2\Client('127.0.0.1');
rejectTypes($http2, ['send', 'recv', 'read', 'stats', 'goaway']);
rejectTypes($http2, ['set'], [false]);
rejectTypes($http2, ['write'], [[], 'data']);

$socket = new Coroutine\Socket(AF_INET, SOCK_STREAM, 0);
$socket->close();
rejectTypes($socket, ['cancel']);
rejectTypes($socket, ['setProtocol'], [false]);
expectParameterError('swoole_async_set', [false]);
Swoole\Event::wait();

echo "DONE\n";
?>
--EXPECT--
DONE
