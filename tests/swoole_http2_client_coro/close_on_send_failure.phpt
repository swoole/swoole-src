--TEST--
swoole_http2_client_coro: close the connection when a write fails
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;

function readFrame(Socket $socket, int $type): array
{
    $header = $socket->recvAll(9, 2);
    Assert::same(strlen($header), 9);
    Assert::same(ord($header[3]), $type);
    $length = unpack('N', "\0" . substr($header, 0, 3))[1];
    $data   = $length === 0 ? '' : $socket->recvAll($length, 2);
    Assert::same(strlen($data), $length);
    return [unpack('N', substr($header, 5, 4))[1], ord($header[4]), $data];
}

function connectWithPeer(Client $client, Channel $accepted): Socket
{
    Assert::true($client->connect());
    $peer = $accepted->pop(2);
    Assert::isInstanceOf($peer, Socket::class);
    Assert::same($peer->recvAll(24, 2), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    readFrame($peer, 4);
    return $peer;
}

function startZeroCreditUpload(Client $client, Channel $accepted): array
{
    $peer                  = connectWithPeer($client, $accepted);
    $pipeRequest           = new Request();
    $pipeRequest->method   = 'POST';
    $pipeRequest->pipeline = true;
    $upload                = $client->send($pipeRequest);
    $warmup                = $client->send(new Request());
    Assert::same(readFrame($peer, 1)[0], $upload);
    Assert::same(readFrame($peer, 1)[0], $warmup);
    Assert::greaterThan($peer->sendAll(
        http2_test_frame(4, 0, 0, pack('nN', 4, 0))
        . http2_test_frame(1, 5, $warmup, "\x88"),
        2
    ), 0);
    Assert::same($client->recv(2)->streamId, $warmup);
    Assert::same(readFrame($peer, 4), [0, 1, '']);
    return [$peer, $upload];
}

Coroutine\run(function () {
    // The peer never reads, so a large request body waits for the socket. $peer keeps each connection open.
    $listener = new Socket(AF_INET, SOCK_STREAM, 0);
    Assert::true($listener->bind('127.0.0.1') && $listener->listen());
    $accepted = new Channel(1);
    Coroutine::create(function () use ($listener, $accepted) {
        while (($peer = $listener->accept(-1)) !== false) {
            $accepted->push($peer);
        }
    });
    $request         = new Request();
    $request->method = 'POST';
    $request->data   = ['data' => str_repeat('a', 8 * 1024 * 1024)];

    // A failed write closes the connection and keeps its error.
    $client = new Client('127.0.0.1', $listener->getsockname()['port']);
    $client->set(['write_timeout' => 0.5]);
    Assert::true($client->connect());
    $peer = $accepted->pop(1);
    Assert::false($client->send($request));
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    $timeoutMsg = $client->errMsg;
    Assert::notEmpty($timeoutMsg);
    Assert::false($client->connected);
    Assert::false($client->send(new Request()));
    Assert::same($client->errCode, SWOOLE_ERROR_CLIENT_NO_CONNECTION);
    $peer->close();

    // A coroutine waiting in recv() is woken up and finishes the close without replacing the write error.
    Assert::true($client->connect());
    $peer   = $accepted->pop(1);
    $reader = new Channel(1);
    Coroutine::create(function () use ($client, $reader) {
        $reader->push([$client->recv(-1), $client->errCode, $client->errMsg]);
    });
    Assert::false($client->send($request));
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    Assert::same($client->errMsg, $timeoutMsg);
    Assert::same($reader->pop(1), [false, SOCKET_ETIMEDOUT, $timeoutMsg]);
    Assert::null($client->socket);
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    Assert::same($client->errMsg, $timeoutMsg);
    $peer->close();

    // A GOAWAY while send_all() waits closes the connection and keeps the server's error after the writer wakes.
    $client->set(['read_timeout' => 2.0, 'write_timeout' => 5]);
    $peer   = connectWithPeer($client, $accepted);
    $warmup = $client->send(new Request());
    Assert::same(readFrame($peer, 1)[0], $warmup);
    $window = 16 * 1024 * 1024;
    Assert::greaterThan($peer->sendAll(
        http2_test_frame(4, 0, 0, pack('nN', 4, $window))
        . http2_test_frame(8, 0, 0, pack('N', $window))
        . http2_test_frame(1, 5, $warmup, "\x88"),
        2
    ), 0);
    Assert::same($client->recv(2)->streamId, $warmup);
    Assert::same(readFrame($peer, 4), [0, 1, '']);
    $peer->setOption(SOL_SOCKET, SO_RCVBUF, 4096);
    $client->socket->setOption(SOL_SOCKET, SO_SNDBUF, 4096);
    $writer    = new Channel(1);
    $writerCid = Coroutine::create(function () use ($client, $request, $writer) {
        $writer->push([$client->send($request), $client->errCode, $client->errMsg]);
    });
    Assert::same($client->socket->getBoundCid(SWOOLE_EVENT_WRITE), $writerCid);
    $goaway = pack('NN', 0, SWOOLE_HTTP2_ERROR_ENHANCE_YOUR_CALM) . 'slow down';
    $peer->sendAll(http2_test_frame(7, 0, 0, $goaway));
    Assert::false($client->recv(5));
    Assert::same($client->errCode, SWOOLE_HTTP2_ERROR_ENHANCE_YOUR_CALM);
    Assert::same($client->errMsg, 'slow down');
    Assert::same($writer->pop(1), [false, SWOOLE_HTTP2_ERROR_ENHANCE_YOUR_CALM, 'slow down']);
    Assert::false($client->connected);
    Assert::same($client->errCode, SWOOLE_HTTP2_ERROR_ENHANCE_YOUR_CALM);
    Assert::same($client->errMsg, 'slow down');
    $peer->close();

    // Upload credit timeouts close the connection and keep ETIMEDOUT regardless of read_lock ordering.
    foreach ([true, false] as $writerFirst) {
        $client->set(['read_timeout' => 2.0, 'write_timeout' => 0.08]);
        [$peer, $upload] = startZeroCreditUpload($client, $accepted);

        $done = new Channel(1);
        if ($writerFirst) {
            Coroutine::create(function () use ($client, $upload, $done) {
                $done->push([$client->write($upload, 'body', true), $client->errCode, $client->errMsg]);
            });
            Assert::false($client->recv(2));
        } else {
            Coroutine::create(function () use ($client, $done) {
                $done->push([$client->recv(2), $client->errCode, $client->errMsg]);
            });
            Assert::false($client->write($upload, 'body', true));
        }
        Assert::same($client->errCode, SOCKET_ETIMEDOUT);
        Assert::same($client->errMsg, $timeoutMsg);
        Assert::same($done->pop(2), [false, SOCKET_ETIMEDOUT, $timeoutMsg]);
        Assert::false($client->connected);
        Assert::same($client->errCode, SOCKET_ETIMEDOUT);
        Assert::same($client->errMsg, $timeoutMsg);
        Assert::same($peer->recv(1, 2), '');
        $peer->close();
    }

    // Explicit close() interrupting recv() after a prior poll timeout reports ECANCELED, not ETIMEDOUT or EBADF.
    $client->set(['read_timeout' => 2.0, 'write_timeout' => 2.0]);
    $peer = connectWithPeer($client, $accepted);
    Assert::false($client->recv(0.03));
    Assert::true($client->connected);
    Assert::same($client->errCode, SOCKET_ETIMEDOUT);
    $reader    = new Channel(1);
    $readerCid = Coroutine::create(function () use ($client, $reader) {
        $reader->push([$client->recv(2), $client->errCode]);
    });
    Assert::same($client->socket->getBoundCid(SWOOLE_EVENT_READ), $readerCid);
    Assert::true($client->close());
    Assert::same($reader->pop(2), [false, SOCKET_ECANCELED]);
    Assert::false($client->connected);
    Assert::same($client->errCode, SOCKET_ECANCELED);
    $peer->close();

    // Closing synchronously during a read_lock handoff after the reader's deadline expired must not crash.
    $client->set(['read_timeout' => 2.0, 'write_timeout' => 2.0]);
    [$peer, $upload] = startZeroCreditUpload($client, $accepted);
    $reader          = new Channel(1);
    Coroutine::create(function () use ($client, $reader) {
        $reader->push($client->recv(0.05) === false);
    });
    Coroutine::create(function () use ($client, $upload) {
        Assert::true($client->write($upload, 'body', true));
        // Spin without yielding so the reader's deadline expires before receive_frame() returns.
        $deadline = hrtime(true) + 70_000_000;
        while (hrtime(true) < $deadline) {
        }
        Assert::true($client->close());
    });
    Assert::greaterThan($peer->sendAll(http2_test_frame(8, 0, $upload, pack('N', 10)), 2), 0);
    Assert::true($reader->pop(2));
    Assert::false($client->connected);
    $peer->close();

    $listener->close();
});
echo "DONE\n";
?>
--EXPECT--
DONE
