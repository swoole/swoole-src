--TEST--
swoole_http2_server: preserve a header sender's error when releasing its turn to another stream
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_extension_not_exist('sockets');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_raw_client.php';

use Swoole\Coroutine;
use Swoole\Event;

// Darwin can drain small output queues into autotuned TCP buffers without an application read.
// Keep enough user-space output pending for the owner's write deadline to expire.
const OUTPUT_BUFFER_SIZE = 16 * 1024 * 1024;

foreach (['cancel' => SWOOLE_ERROR_CO_CANCELED, 'timeout' => SWOOLE_ERROR_CO_TIMEDOUT] as $case => $error) {
    $pm             = new ProcessManager();
    $completed      = new Swoole\Atomic(0);
    $pm->parentFunc = function () use ($pm, $completed) {
        $socket = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
        Assert::true(socket_set_option($socket, SOL_SOCKET, SO_RCVBUF, 4096));
        Assert::true(socket_connect($socket, '127.0.0.1', $pm->getFreePort()));
        $client = socket_export_stream($socket);
        stream_set_timeout($client, 5);
        try {
            $request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                . http2_test_frame(SWOOLE_HTTP2_TYPE_SETTINGS, 0, 0)
                . http2_test_request_headers(1, '/owner')
                . http2_test_request_headers(3, '/follower');
            // Queue both requests together: a parent/worker round trip could let kqueue drain
            // the owner's output before the follower is parsed, even without a user-space read.
            Assert::same(fwrite($client, $request), strlen($request));
            // Do not drain the output until onClose: neither header block may escape the failed send.
            Assert::true($pm->wait());
            Assert::same($completed->get(), 2);
            while (($frame = @http2_test_read_frame($client)) !== false) {
                Assert::notEq($frame['type'], SWOOLE_HTTP2_TYPE_HEADERS);
            }
            Assert::false(stream_get_meta_data($client)['timed_out']);
            Assert::true(feof($client));
        } finally {
            fclose($client);
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $completed, $case, $error) {
        $server = new Swoole\Http\Server('127.0.0.1', $pm->getFreePort(), SWOOLE_BASE);
        $server->set([
            'worker_num'                     => 1,
            'log_file'                       => '/dev/null',
            'open_http2_protocol'            => true,
            'http_compression'               => false,
            'send_yield'                     => true,
            'send_timeout'                   => $case === 'timeout' ? 2 : 5,
            'socket_buffer_size'             => OUTPUT_BUFFER_SIZE,
            'kernel_socket_send_buffer_size' => 4096,
        ]);
        $server->on('WorkerStart', fn () => $pm->wakeup());
        $server->on('Close', fn () => $pm->wakeup());
        $ownerCid = 0;
        $server->on('Request', function ($request, $response) use ($completed, $server, $case, $error, &$ownerCid) {
            if ($request->streamId === 1) {
                $ownerCid = Coroutine::getCid();
                http2_test_fill_send_buffer($server, $request->fd);
                Assert::greaterThanEq($server->getClientInfo($request->fd)['send_queued_bytes'], OUTPUT_BUFFER_SIZE);
                // Empty responses can only block on HEADERS, never on a subsequent DATA frame.
                Assert::false($response->end());
                Assert::same(swoole_last_error(), $error);
            } else {
                if ($case === 'cancel') {
                    // Run after this writer has suspended waiting for the owner's header turn.
                    Event::defer(fn () => Assert::true(Coroutine::cancel($ownerCid)));
                }
                Assert::false($response->end());
                Assert::same(swoole_last_error(), SWOOLE_ERROR_SESSION_CLOSED);
            }
            $completed->add();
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
