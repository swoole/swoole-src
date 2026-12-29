--TEST--
swoole_http2_server: a failed sendfile read resets only its stream
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_linux();
$file = '/sys/devices/system/cpu/online';
skip('requires a readable sysfs file with a larger advertised size', !is_readable($file));
skip('requires a short-read sysfs file', filesize($file) <= strlen(file_get_contents($file)));
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

function wait_for_reset(Http2FlowPeer $peer, int $id): void
{
    do {
        $frame = $peer->read();
    } while ($frame['type'] !== 3);
    Assert::same($frame['streamId'], $id);
    Assert::same(unpack('N', $frame['payload'])[1], SWOOLE_HTTP2_ERROR_INTERNAL_ERROR);
}

foreach ([SWOOLE_BASE, SWOOLE_PROCESS, 'coroutine'] as $mode) {
    $pm = new ProcessManager;
    $pm->parentFunc = function () use ($pm) {
        try {
            $peer = new Http2FlowPeer($pm->getFreePort());
            $peer->request(1, '/');
            wait_for_reset($peer, 1);
            $peer->request(3, '/health');
            $peer->bytes(3, 1);
            Assert::same($peer->bodies[3], 'K');
            $peer->close();

            // After GOAWAY, the connection closes once the last failed stream has been reset
            $peer = new Http2FlowPeer($pm->getFreePort());
            $peer->request(1, '/', false);
            $peer->request(3, '/goaway');
            do {
                $frame = $peer->read();
            } while ($frame['type'] !== 7);
            wait_for_reset($peer, 3);
            $peer->send(0, 1, 1);
            wait_for_reset($peer, 1);
            $peer->closed();
            $peer->close();
        } finally {
            $pm->kill();
        }
    };
    $pm->childFunc = function () use ($pm, $mode) {
        http2_flow_server($pm, $mode, function ($request, $response) {
            if ($request->server['request_uri'] === '/health') {
                $response->end('K');
                return;
            }
            if ($request->server['request_uri'] === '/goaway') {
                Assert::true($response->goaway());
            }
            // sysfs advertises a page, but returns only the short CPU-list text
            Assert::false($response->sendfile('/sys/devices/system/cpu/online'));
        });
    };
    $pm->childFirst();
    $pm->run();
}
echo "DONE\n";
?>
--EXPECT--
DONE
