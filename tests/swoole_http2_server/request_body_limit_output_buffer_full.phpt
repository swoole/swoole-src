--TEST--
swoole_http2_server: close the connection when a request over the body limit arrives while a response waits for the output buffer
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine\Http2\Client;
use Swoole\Coroutine\Socket;
use Swoole\Http2\Request;

const RESPONSE_SIZE = 16 * 1024 * 1024;

function http2_frame(int $type, int $flags, int $streamId, string $payload = ''): string
{
    return substr(pack('N', strlen($payload)), 1) . chr($type) . chr($flags) . pack('N', $streamId) . $payload;
}

function worker_pid(int $port): string
{
    $client = new Client('127.0.0.1', $port);
    Assert::true($client->connect());
    $request       = new Request();
    $request->path = '/pid';
    Assert::greaterThan($client->send($request), 0);
    $response = $client->recv(5);
    $client->close();
    Assert::isInstanceOf($response, Swoole\Http2\Response::class);
    return $response->data;
}

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    $pm             = new ProcessManager();
    $full           = new Swoole\Atomic();
    $closed         = new Swoole\Atomic();
    $pm->parentFunc = function () use ($pm, $full, $closed) {
        Co\run(function () use ($pm, $full, $closed) {
            $port = $pm->getFreePort();
            $pid  = worker_pid($port);

            $headers = "\x83\x86\x01\x09localhost\x04\x07/upload";
            $large   = "\x82\x86\x01\x09localhost\x04\x06/large";
            $cases   = [
                // content-length over the limit
                [http2_frame(1, 5, 1, $large), http2_frame(1, 4, 3, $headers . "\x0f\x0d\x06100000")],
                // the same, with the header block still unfinished
                [http2_frame(1, 5, 1, $large), http2_frame(1, 0, 3, $headers . "\x0f\x0d\x06100000")],
                // DATA over the limit. The server returns the credit for the first 50000 bytes before it handles /large,
                // so the upload stays within the 65535-byte connection window.
                [
                    http2_frame(1, 4, 1, $headers) . str_repeat(http2_frame(0, 0, 1, str_repeat('a', 12500)), 4)
                        . http2_frame(1, 5, 3, $large),
                    http2_frame(0, 0, 1, str_repeat('a', 16000)),
                ],
            ];
            foreach ($cases as [$request, $upload]) {
                // Keep a tiny receive window until rejection: a larger window can drain the server's queue between
                // BufferFull and the upload, allowing a normal 413 instead of exercising the failed-send branch.
                $socket = new Socket(AF_INET, SOCK_STREAM, 0);
                Assert::true($socket->setOption(SOL_SOCKET, SO_RCVBUF, 4096));
                Assert::true($socket->connect('127.0.0.1', $port, 2));
                // One DATA frame must exceed the receive window by enough that kernel buffering cannot clear
                // overflow between BufferFull and the rejected upload, even with macOS loopback autotuning.
                $request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                    . http2_frame(4, 0, 0, pack('nNnN', 4, 0x7FFFFFFF, 5, 1024 * 1024))
                    . http2_frame(8, 0, 0, pack('N', 0x7FFF0000))
                    . $request;
                Assert::same($socket->sendAll($request), strlen($request));
                // Wait for actual backpressure instead of assuming a fixed delay filled the output buffer.
                Assert::true($full->wait(10));
                Assert::same($socket->sendAll($upload), strlen($upload));

                // Keep the receive buffer full until the worker has processed the rejected upload and closed it.
                // Draining it immediately can make room for a valid 413 response instead of exercising send failure.
                // BufferFull may be rearmed while output progresses. Only onClose can satisfy this wait.
                Assert::true($closed->wait(10));
                // Enlarge only after rejection, so draining on macOS does not retain a sub-MSS receive window.
                Assert::true($socket->setOption(SOL_SOCKET, SO_RCVBUF, 256 * 1024));

                // The server can't queue the 413 and RST_STREAM, so it closes the connection rather than leave the
                // upload unanswered.
                do {
                    $data = $socket->recv(65536, 5);
                } while (is_string($data) && $data !== '');
                $error = $socket->errCode;
                $socket->close();
                Assert::same($data, '', "recv failed with error $error");
            }

            Assert::same(worker_pid($port), $pid);
        });
        $pm->kill();
    };
    $pm->childFunc = function () use ($pm, $mode, $full, $closed) {
        $blockedFd = null;
        $fullNotified = false;
        $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), $mode);
        $server->set([
            'worker_num'          => 1,
            'open_http2_protocol' => true,
            'socket_buffer_size'  => 64 * 1024,
            'kernel_socket_send_buffer_size' => 4096,
            'package_max_length'  => 64 * 1024,
            'log_file'            => '/dev/null',
        ]);
        $server->on($mode === SWOOLE_PROCESS ? 'Start' : 'WorkerStart', function () use ($pm) {
            $pm->wakeup();
        });
        $server->on('BufferFull', function ($server, $fd) use ($full, &$blockedFd, &$fullNotified) {
            if ($fd === $blockedFd && !$fullNotified) {
                $fullNotified = true;
                // Full is an early high-water notification. Wait until kernel buffering has stopped making
                // progress and the remaining queue is still above the send limit before injecting the upload.
                $previous = null;
                Swoole\Timer::tick(1, function ($timer) use ($server, $fd, $full, &$previous) {
                    $info = $server->getClientInfo($fd);
                    if ($info === false) {
                        Swoole\Timer::clear($timer);
                        return;
                    }
                    $queued = $info['send_queued_bytes'];
                    if ($queued > 64 * 1024 && $queued === $previous) {
                        Swoole\Timer::clear($timer);
                        $full->wakeup();
                    }
                    $previous = $queued;
                });
            }
        });
        $server->on('Close', function ($server, $fd) use ($closed, &$blockedFd) {
            if ($fd === $blockedFd) {
                $blockedFd = null;
                $closed->wakeup();
            }
        });
        $server->on('Request', function ($request, $response) use (&$blockedFd, &$fullNotified) {
            if ($request->server['request_uri'] === '/large') {
                $blockedFd = $request->fd;
                $fullNotified = false;
            }
            $response->end($request->server['request_uri'] === '/pid' ? (string) getmypid() : str_repeat('a', RESPONSE_SIZE));
        });
        $server->start();
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
