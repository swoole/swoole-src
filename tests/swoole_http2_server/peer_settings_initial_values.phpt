--TEST--
swoole_http2_server: local settings do not override omitted peer settings
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

Assert::setThrowException(true);
$local = [
    'http2_header_table_size' => 8192,
    'http2_enable_push' => 0,
    'http2_max_concurrent_streams' => 3,
    'http2_init_window_size' => 100000,
    'http2_max_frame_size' => 65536,
    'http2_max_header_list_size' => 1024,
];
foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager();
    $pm->parentFunc = static function () use ($pm) {
        try {
            // A new session must also forget a previous connection's explicit larger limit.
            foreach ([pack('nN', 5, 32768), '', pack('nN', 4, 65535)] as $index => $settings) {
                $client = stream_socket_client('tcp://127.0.0.1:' . $pm->getFreePort(), $errno, $error, 2);
                Assert::resource($client);
                stream_set_timeout($client, 2);
                try {
                    $request = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                        . http2_test_frame(4, 0, 0, $settings)
                        . http2_test_request_headers(1, '/');
                    Assert::same(fwrite($client, $request), strlen($request));
                    $advertised = [];
                    $lengths = [];
                    $body = '';
                    while (true) {
                        $frame = http2_test_read_frame($client);
                        Assert::isArray($frame);
                        Assert::notSame($frame['type'], SWOOLE_HTTP2_TYPE_GOAWAY);
                        Assert::notSame($frame['type'], SWOOLE_HTTP2_TYPE_RST_STREAM);
                        if ($frame['type'] === SWOOLE_HTTP2_TYPE_SETTINGS && ($frame['flags'] & 1) === 0) {
                            for ($offset = 0; $offset < strlen($frame['payload']); $offset += 6) {
                                $item = unpack('nid/Nvalue', substr($frame['payload'], $offset, 6));
                                $advertised[$item['id']] = $item['value'];
                            }
                            Assert::same(fwrite($client, http2_test_frame(4, 1, 0)), 9);
                        }
                        if ($frame['type'] === SWOOLE_HTTP2_TYPE_DATA && $frame['streamId'] === 1) {
                            $lengths[] = strlen($frame['payload']);
                            $body .= $frame['payload'];
                            if ($frame['flags'] & 1) {
                                break;
                            }
                        }
                    }
                    Assert::same($advertised, [1 => 8192, 3 => 3, 4 => 100000, 5 => 65536, 6 => 1024]);
                    Assert::same($body, str_repeat('a', 40000));
                    Assert::same($lengths, $index === 0 ? [32768, 7232] : [16384, 16384, 7232]);
                } finally {
                    fclose($client);
                }
            }
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = static function () use ($pm, $mode, $local) {
        // The coroutine server shares these configurable local HTTP/2 defaults as well.
        Swoole\Coroutine::set($local);
        http2_flow_server($pm, $mode, static function ($request, $response) {
            Assert::true($response->end(str_repeat('a', 40000)));
        }, false, $local);
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
