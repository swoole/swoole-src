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
    $pm->parentFunc = function () use ($pm) {
        Co\run(function () use ($pm) {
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
                // Keep the receive window much smaller than the response, so the output still fills without reading.
                // A window below the loopback MSS can delay window updates on macOS and stall the later drain.
                $socket = new Socket(AF_INET, SOCK_STREAM, 0);
                Assert::true($socket->setOption(SOL_SOCKET, SO_RCVBUF, 64 * 1024));
                Assert::true($socket->connect('127.0.0.1', $port, 2));
                $request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                    . http2_frame(4, 0, 0, pack('nN', 4, 0x7FFFFFFF))
                    . http2_frame(8, 0, 0, pack('N', 0x7FFF0000))
                    . $request;
                Assert::same($socket->sendAll($request), strlen($request));
                // Wait for actual backpressure instead of assuming a fixed delay filled the output buffer.
                Assert::true($pm->wait());
                Assert::same($socket->sendAll($upload), strlen($upload));

                // Keep the receive buffer full until the worker has processed the rejected upload and closed it.
                // Draining it immediately can make room for a valid 413 response instead of exercising send failure.
                Assert::true($pm->wait());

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
    $pm->childFunc = function () use ($pm, $mode) {
        $blockedFd = null;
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
        $server->on('BufferFull', fn () => $pm->wakeup());
        $server->on('Close', function ($server, $fd) use ($pm, &$blockedFd) {
            if ($fd === $blockedFd) {
                $blockedFd = null;
                $pm->wakeup();
            }
        });
        $server->on('Request', function ($request, $response) use (&$blockedFd) {
            if ($request->server['request_uri'] === '/large') {
                $blockedFd = $request->fd;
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
