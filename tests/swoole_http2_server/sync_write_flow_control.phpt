--TEST--
swoole_http2_server: synchronous write rejects an entire chunk when flow control credit is insufficient
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/http2_flow_control.php';

function finish_sync_stream(Http2FlowPeer $peer, int $id): void
{
    while (!isset($peer->ended[$id])) {
        $peer->read();
    }
}

class ConsumeConnectionCredit
{
    public function __construct(private Swoole\Http\Response $response)
    {
    }

    public function __toString(): string
    {
        Assert::true($this->response->write('abc'));
        Assert::true($this->response->end());
        return 'consumed';
    }
}

foreach ([SWOOLE_BASE, SWOOLE_PROCESS] as $mode) {
    foreach (defined('SWOOLE_SSL') ? [false, true] : [false] as $tls) {
        $pm             = new ProcessManager();
        $pm->parentFunc = function () use ($pm, $tls) {
            try {
                $peer = new Http2FlowPeer($pm->getFreePort(), 3, $tls);
                $peer->request(1, '/block');
                $peer->barrier();
                Assert::same($peer->bodies[1] ?? '', '');
                Assert::false(isset($peer->ended[1]));
                $peer->update(1, 6);
                $peer->request(3, '/retry');
                finish_sync_stream($peer, 1);
                Assert::same($peer->bodies[1], 'abcdef');
                $peer->close();

                $peer = new Http2FlowPeer($pm->getFreePort(), 65535, $tls);
                $peer->request(1, '/drain-connection');
                finish_sync_stream($peer, 1);
                Assert::same($peer->total, 65532);
                $peer->request(3, '/block');
                $peer->barrier();
                Assert::same($peer->bodies[3] ?? '', '');
                $peer->update(0, 6);
                $peer->request(5, '/retry');
                finish_sync_stream($peer, 3);
                Assert::same($peer->bodies[3], 'abcdef');
                $peer->close();

                $peer = new Http2FlowPeer($pm->getFreePort(), 6, $tls);
                $peer->request(1, '/reduce');
                $peer->barrier();
                Assert::same($peer->bodies[1], 'abc');
                // Reducing the initial window from 6 to 0 leaves this stream with -3 credit.
                $peer->settings(0);
                $peer->barrier();
                $peer->request(3, '/probe-negative');
                $peer->barrier();
                Assert::same($peer->bodies[1], 'abc');
                $peer->update(1, 9);
                $peer->request(5, '/retry');
                finish_sync_stream($peer, 1);
                Assert::same($peer->bodies[1], 'abcabcdef');
                $peer->close();

                $peer = new Http2FlowPeer($pm->getFreePort(), 65535, $tls);
                $peer->request(1, '/drain-for-reentry');
                finish_sync_stream($peer, 1);
                Assert::same($peer->total, 65529);
                $peer->request(3, '/hold');
                $peer->request(5, '/reenter');
                $peer->barrier();
                Assert::same($peer->bodies[3], 'abc');
                Assert::same($peer->bodies[5] ?? '', '');
                $peer->update(0, 6);
                $peer->request(7, '/retry');
                finish_sync_stream($peer, 5);
                Assert::same($peer->bodies[5], 'abcdef');
                $peer->close();

                $peer = new Http2FlowPeer($pm->getFreePort(), 65535, $tls);
                $peer->request(1, '/frames');
                $sizes = [];
                while (!isset($peer->ended[1])) {
                    $frame = $peer->read();
                    if ($frame['type'] === SWOOLE_HTTP2_TYPE_DATA && $frame['payload'] !== '') {
                        $sizes[] = strlen($frame['payload']);
                    }
                }
                Assert::same($sizes, [16384, 16384, 1]);
                Assert::same($peer->bodies[1], str_repeat('F', 32769));
                $peer->close();
            } finally {
                $pm->kill();
            }
        };
        $pm->childFunc = function () use ($pm, $mode, $tls) {
            $pending = null;
            $held    = null;
            http2_flow_server($pm, $mode, function ($request, $response) use (&$pending, &$held) {
                Assert::same(Swoole\Coroutine::getCid(), -1);
                switch ($request->server['request_uri']) {
                    case '/block':
                        Assert::false($response->write('abcdef'));
                        Assert::same(swoole_last_error(), SWOOLE_ERROR_OUTPUT_SEND_YIELD);
                        Assert::true($response->isWritable());
                        $pending = $response;
                        break;
                    case '/retry':
                        Assert::true($pending->write('abcdef'));
                        Assert::true($pending->end());
                        $pending = null;
                        Assert::true($response->end());
                        break;
                    case '/drain-connection':
                    case '/drain-for-reentry':
                        Assert::true($response->write(str_repeat('P',
                            $request->server['request_uri'] === '/drain-connection' ? 65532 : 65529)));
                        Assert::true($response->end());
                        break;
                    case '/reduce':
                        Assert::true($response->write('abc'));
                        $pending = $response;
                        break;
                    case '/probe-negative':
                        Assert::false($pending->write('abcdef'));
                        Assert::same(swoole_last_error(), SWOOLE_ERROR_OUTPUT_SEND_YIELD);
                        Assert::true($response->end());
                        break;
                    case '/hold':
                        $held = $response;
                        break;
                    case '/reenter':
                        $response->header = ['x-consume-credit' => new ConsumeConnectionCredit($held)];
                        Assert::false($response->write('abcdef'));
                        Assert::same(swoole_last_error(), SWOOLE_ERROR_OUTPUT_SEND_YIELD);
                        $pending = $response;
                        $held    = null;
                        break;
                    case '/frames':
                        Assert::true($response->write(str_repeat('F', 32769)));
                        Assert::true($response->end());
                        break;
                }
            }, $tls, ['enable_coroutine' => false]);
        };
        $pm->childFirst();
        $pm->run();
    }
}
echo "DONE\n";
?>
--EXPECT--
DONE
