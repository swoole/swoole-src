--TEST--
swoole_http2_client_coro: drain in-flight streams after a normal GOAWAY
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;
use Swoole\Http2\Response;

Assert::setThrowException(true);

function readFrame(Socket $peer, int $type): array
{
    $header = $peer->recvAll(9, 2);
    Assert::same(strlen($header), 9);
    Assert::same(ord($header[3]), $type);
    $length = unpack('N', "\0" . substr($header, 0, 3))[1];
    $data = $length ? $peer->recvAll($length, 2) : '';
    Assert::same(strlen($data), $length);
    return [unpack('N', substr($header, 5, 4))[1], ord($header[4]), $data];
}

function connectPeer(Client $client, Socket $listener): Socket
{
    Assert::true($client->connect());
    $peer = $listener->accept(2);
    Assert::true($peer instanceof Socket);
    Assert::same($peer->recvAll(24, 2), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    readFrame($peer, 4);
    return $peer;
}

function sendFrames(Socket $peer, string $frames): void
{
    Assert::same($peer->sendAll($frames), strlen($frames));
}

function goaway(int $last, string $message): string
{
    return http2_test_frame(7, 0, 0, pack('NN', $last, SWOOLE_HTTP2_ERROR_NO_ERROR) . $message);
}

function checkRefused(Client $client, int $stream): void
{
    $response = $client->recv(2);
    Assert::true($response instanceof Response);
    Assert::same($response->streamId, $stream);
    Assert::same($response->statusCode, SWOOLE_HTTP_CLIENT_ESTATUS_SERVER_RESET);
    Assert::same($response->errCode, SWOOLE_HTTP2_ERROR_REFUSED_STREAM);
    Assert::false($client->isStreamExist($stream));
}

function startDrainingPoll(Client $client, Socket $listener, string $message): array
{
    $peer = connectPeer($client, $listener);
    $allowed = $client->send(new Request());
    $refused = $client->send(new Request());
    Assert::same(readFrame($peer, 1)[0], $allowed);
    Assert::same(readFrame($peer, 1)[0], $refused);
    sendFrames($peer, goaway($allowed, $message));
    checkRefused($client, $refused);
    Assert::false($client->recv(0.03));
    Assert::true($client->connected);
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    return [$peer, $allowed];
}

Coroutine\run(function () {
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1', 0) && $listener->listen());
    $client = new Client('127.0.0.1', $listener->getsockname()['port']);

    $peer = connectPeer($client, $listener);
    $request = new Request();
    $request->pipeline = true;
    $first = $client->send($request);
    $second = $client->send(new Request());
    $third = $client->send(new Request());
    foreach ([$first, $second, $third] as $id) {
        Assert::same(readFrame($peer, 1)[0], $id);
    }

    sendFrames($peer, goaway($second, ''));
    checkRefused($client, $third);
    Assert::true($client->connected);
    Assert::same($client->serverLastStreamId, $second);
    Assert::false($client->send(new Request()));
    Assert::same($client->errCode, SWOOLE_ERROR_SESSION_CLOSING);
    Assert::same(swoole_last_error(), SWOOLE_ERROR_SESSION_CLOSING);
    Assert::contains($client->errMsg, 'draining');
    Assert::false($client->write($third, 'x'));
    Assert::same($client->errCode, SOCKET_EINVAL);
    Assert::false($client->send(new Request()));
    Assert::same($client->errCode, SWOOLE_ERROR_SESSION_CLOSING);
    Assert::same(swoole_last_error(), SWOOLE_ERROR_SESSION_CLOSING);
    Assert::contains($client->errMsg, 'draining');
    Assert::same($client->stats('active_stream_num'), 2);

    sendFrames($peer, goaway($first, 'finish drain')
        . http2_test_frame(1, 4, $first, "\x88")
        . http2_test_frame(0, 1, $first, 'response'));
    checkRefused($client, $second);
    $response = $client->read(2);
    Assert::true($response instanceof Response);
    Assert::same($response->streamId, $first);
    Assert::same($response->statusCode, 200);
    Assert::same($response->data, 'response');
    Assert::true($client->connected);
    Assert::false($client->send(new Request()));
    Assert::same($client->errCode, SWOOLE_ERROR_SESSION_CLOSING);
    Assert::same(swoole_last_error(), SWOOLE_ERROR_SESSION_CLOSING);
    Assert::contains($client->errMsg, 'draining');
    Assert::true($client->write($first, 'upload tail', true));
    Assert::same(readFrame($peer, 0), [$first, 1, 'upload tail']);
    Assert::same($peer->recv(1, 2), '');
    Assert::false($client->connected);
    Assert::false($client->recv(2));
    Assert::same($client->errCode, SWOOLE_HTTP2_ERROR_NO_ERROR);
    Assert::same($client->errMsg, 'finish drain');
    Assert::same($client->serverLastStreamId, $first);
    $peer->close();

    // A blocked write reports its own reset before read() finishes draining the connection.
    $peer = connectPeer($client, $listener);
    $upload = $client->send($request);
    $refused = $client->send(new Request());
    Assert::same(readFrame($peer, 1)[0], $upload);
    Assert::same(readFrame($peer, 1)[0], $refused);
    sendFrames($peer, http2_test_frame(4, 0, 0, pack('nN', 4, 0)) . goaway($upload, 'last upload'));
    checkRefused($client, $refused);
    Assert::same(readFrame($peer, 4), [0, 1, '']);
    sendFrames($peer, http2_test_frame(3, 0, $upload, pack('N', SWOOLE_HTTP2_ERROR_CANCEL)));
    Assert::false($client->write($upload, 'body', true));
    Assert::same($client->errCode, SWOOLE_ERROR_HTTP2_STREAM_NOT_FOUND);
    $reset = $client->read(2);
    Assert::same($reset->streamId, $upload);
    Assert::same($reset->errCode, SWOOLE_HTTP2_ERROR_CANCEL);
    Assert::false($client->read(2));
    Assert::same($client->errCode, SWOOLE_HTTP2_ERROR_NO_ERROR);
    Assert::same(swoole_last_error(), SWOOLE_HTTP2_ERROR_NO_ERROR);
    Assert::same($client->errMsg, 'last upload');
    $peer->close();

    // A later connection error takes precedence over an earlier graceful GOAWAY.
    $peer = connectPeer($client, $listener);
    $id = $client->send(new Request());
    Assert::same(readFrame($peer, 1)[0], $id);
    sendFrames($peer, goaway($id, 'draining')
        . http2_test_frame(7, 0, 0, pack('NN', $id, SWOOLE_HTTP2_ERROR_INTERNAL_ERROR) . 'failed'));
    Assert::false($client->recv(2));
    Assert::false($client->recv(2));
    Assert::same($client->errCode, SWOOLE_HTTP2_ERROR_INTERNAL_ERROR);
    Assert::same($client->errMsg, 'failed');
    $peer->close();

    // A reconnect accepts new requests. A complete final response is returned before closing.
    $peer = connectPeer($client, $listener);
    $id = $client->send(new Request());
    Assert::same(readFrame($peer, 1)[0], $id);
    sendFrames($peer, goaway($id | 0x80000000, 'done') . http2_test_frame(1, 5, $id, "\x88"));
    $response = $client->recv(2);
    Assert::true($response instanceof Response);
    Assert::same($response->streamId, $id);
    Assert::same($response->statusCode, 200);
    Assert::same($client->serverLastStreamId, $id);
    Assert::false($client->connected);
    Assert::same($peer->recv(1, 2), '');
    $peer->close();

    // Short recv() timeouts while draining keep the connection open, including across fragmented frames.
    $client->set(['read_timeout' => 2.0]);
    [$peer, $allowed] = startDrainingPoll($client, $listener, 'poll drain');
    Assert::true($client->isStreamExist($allowed));
    Assert::same($client->serverLastStreamId, $allowed);
    $body = 'fragmented draining body';
    $data = http2_test_frame(0, 1, $allowed, $body);
    sendFrames($peer, http2_test_frame(1, 4, $allowed, "\x88") . substr($data, 0, 12));
    Assert::false($client->recv(0.03));
    Assert::true($client->connected);
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    sendFrames($peer, substr($data, 12));
    $response = $client->recv(2);
    Assert::true($response instanceof Response);
    Assert::same($response->streamId, $allowed);
    Assert::same($response->statusCode, 200);
    Assert::same($response->data, $body);
    Assert::false($client->connected);
    Assert::same($client->errCode, SWOOLE_HTTP2_ERROR_NO_ERROR);
    Assert::same($client->errMsg, 'poll drain');
    Assert::false($client->recv(2));
    Assert::same($client->errCode, SWOOLE_HTTP2_ERROR_NO_ERROR);
    Assert::same($client->errMsg, 'poll drain');
    Assert::same($peer->recv(1, 2), '');
    $peer->close();

    // Peer EOF or TCP reset between polls still closes a draining connection immediately.
    foreach ([false, true] as $reset) {
        [$peer] = startDrainingPoll($client, $listener, 'peer drop');
        if ($reset) {
            Assert::true($peer->setOption(SOL_SOCKET, SO_LINGER, ['l_onoff' => 1, 'l_linger' => 0]));
        }
        $peer->close();
        if ($reset) {
            Coroutine::sleep(0.05);
        }
        Assert::false($client->recv(2));
        Assert::false($client->connected);
        Assert::same($client->errCode, $reset ? SOCKET_ECONNRESET : 0);
    }

    // A draining upload credit timeout closes before waking a queued reader on read_lock.
    $client->set(['read_timeout' => 2.0, 'write_timeout' => 0.08]);
    $peer = connectPeer($client, $listener);
    $upload = $client->send($request);
    $refused = $client->send(new Request());
    Assert::same(readFrame($peer, 1)[0], $upload);
    Assert::same(readFrame($peer, 1)[0], $refused);
    sendFrames($peer, http2_test_frame(4, 0, 0, pack('nN', 4, 0)) . goaway($upload, 'upload timeout'));
    checkRefused($client, $refused);
    Assert::same(readFrame($peer, 4), [0, 1, '']);
    $writerDone = new Coroutine\Channel(1);
    Coroutine::create(function () use ($client, $upload, $writerDone) {
        $written = $client->write($upload, 'body', true);
        $writerDone->push([$written, $client->errCode]);
    });
    Assert::false($client->recv(2));
    Assert::same($writerDone->pop(2), [false, SOCKET_ETIMEDOUT]);
    Assert::false($client->connected);
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    Assert::same($peer->recv(1, 2), '');
    $peer->close();

    // The drain deadline applies both to an indefinite recv() and to an idle client,
    // even after earlier short recv() polls timed out.
    $client->set(['read_timeout' => 0.2, 'write_timeout' => 2.0]);
    foreach ([true, false] as $waiting) {
        [$peer, $allowed] = startDrainingPoll($client, $listener, 'waiting');
        if (!$waiting) {
            Coroutine::sleep(0.3);
        }
        Assert::false($client->recv(-1));
        Assert::false($client->connected);
        Assert::same($client->errCode, SOCKET_ETIMEDOUT);
        Assert::same($client->errMsg, 'HTTP/2 GOAWAY drain timed out');
        Assert::same($client->serverLastStreamId, $allowed);
        Assert::same($peer->recv(1, 2), '');
        $peer->close();
    }
    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
