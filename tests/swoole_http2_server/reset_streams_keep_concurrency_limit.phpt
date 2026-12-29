--TEST--
swoole_http2_server: requests whose stream the client reset still count toward max_concurrent_streams
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

const MAX_STREAMS = 10;
const REQUESTS = 50;
const HTTP2_REFUSED_STREAM = 7;

Assert::setThrowException(true);
$settings = ['http2_max_concurrent_streams' => MAX_STREAMS];
foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = static function () use ($pm) {
        try {
            $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort(), $errno, $error, 2);
            Assert::resource($client);
            stream_set_timeout($client, 5);
            // each request is reset as soon as it is sent, while its handler is still waiting
            $frames = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . http2_test_frame(4, 0, 0);
            for ($i = 0; $i < REQUESTS; $i++) {
                $frames .= http2_test_request_headers(2 * $i + 1, '/') . http2_test_frame(3, 0, 2 * $i + 1, pack('N', 8));
            }
            Assert::same(fwrite($client, $frames), strlen($frames));

            // once those handlers have finished, the connection accepts requests again
            usleep(800000);
            $report = 2 * REQUESTS + 1;
            $request = http2_test_request_headers($report, '/report');
            Assert::same(fwrite($client, $request), strlen($request));
            $refused = 0;
            $body = null;
            while ($body === null) {
                $frame = http2_test_read_frame($client);
                Assert::isArray($frame);
                if ($frame['type'] === SWOOLE_HTTP2_TYPE_RST_STREAM) {
                    Assert::notSame($frame['streamId'], $report);
                    Assert::same(unpack('N', $frame['payload'])[1], HTTP2_REFUSED_STREAM);
                    $refused++;
                } elseif ($frame['type'] === SWOOLE_HTTP2_TYPE_DATA && $frame['streamId'] === $report) {
                    $body = $frame['payload'];
                }
            }
            // "<requests started>:<most running at once>"
            Assert::same($body, MAX_STREAMS . ':' . MAX_STREAMS);
            Assert::same($refused, REQUESTS - MAX_STREAMS);
            fclose($client);
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = static function () use ($pm, $mode, $settings) {
        // the coroutine server has no log file; keep its refused-stream warnings out of the output
        Swoole\Coroutine::set($settings + ['log_level' => SWOOLE_LOG_ERROR]);
        $started = $running = $most = 0;
        http2_flow_server($pm, $mode, static function ($request, $response) use (&$started, &$running, &$most) {
            if ($request->server['request_uri'] === '/report') {
                $response->end("$started:$most");
                return;
            }
            $started++;
            $most = max($most, ++$running);
            Swoole\Coroutine::sleep(0.3);
            $running--;
        }, false, $settings);
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
