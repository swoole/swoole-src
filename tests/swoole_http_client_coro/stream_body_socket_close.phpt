--TEST--
swoole_http_client_coro: closing the socket directly from a request body stream read fails the upload cleanly
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http_client_request_body.php';
require __DIR__ . '/../include/api/http_client_upload_stream.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Http\Client;

Assert::setThrowException(true);
Coroutine\run(function () {
    $listener = http_client_body_listener(false);
    $client = new Client('127.0.0.1', $listener->getsockname()['port']);
    $client->set(['timeout' => 5]);
    [$source, $state] = HttpClientUploadStream::open(16 * 1024 * 1024, false);
    $client->setData($source, $state->length);
    $state->onRead = fn () => $client->socket->close();
    $done = new Channel(1);
    Coroutine::create(function () use ($listener, $state, $done) {
        $peer = $listener->accept(5);
        Assert::notSame($peer, false);
        $buffer = '';
        $request = http_client_body_headers($peer, $buffer);
        Assert::same($request['length'], $state->length);
        $received = strlen($buffer);
        while (($chunk = $peer->recv(65536, 5)) !== '') {
            if ($chunk === false) {
                break;
            }
            $received += strlen($chunk);
        }
        Assert::lessThan($received, $request['length']);
        $peer->close();
        $done->push(true);
    });
    Assert::false($client->execute('/upload'));
    Assert::false($client->connected);
    Assert::same($client->statusCode, SWOOLE_HTTP_CLIENT_ESTATUS_SEND_FAILED);
    Assert::notSame($client->errCode, 0);
    Assert::true($done->pop(5));
    fclose($source);
    $client->close();
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE